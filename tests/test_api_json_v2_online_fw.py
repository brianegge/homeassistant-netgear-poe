"""Tests for the aj4 switch's own online firmware check and install.

Wire format per the switch's html/maintain_download_online.html (live
GS728TPPv3 V6.2.1.40); the check response below is a real one.
"""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from custom_components.netgear_poe.api import DualImageStatus, NetgearError
from custom_components.netgear_poe.api_json_v2 import NetgearJsonV2Api

LIVE_CHECK = {
    "data": {
        "img1Ver": "6.2.0.36",
        "img2Ver": "6.2.1.40",
        "curAct": "image2",
        "nextAct": "image2",
        "lastChecked": "Thu Dec 10 11:02:00 2026\n",
        "package": {
            "latest": {
                "file": "GS724_728_752TP_TPPv3_V6.2.1.41.bix",
                "size": "20115177",
                "sha256": "541dc127",
                "releaseNotes": "https://kb.netgear.com/000070848/",
            }
        },
    }
}


@pytest.fixture(autouse=True)
def _no_sleep():
    with patch(
        "custom_components.netgear_poe.api_json_v2.asyncio.sleep", new=AsyncMock()
    ):
        yield


def _dis(img1: str, img2: str, active: str, nxt: str | None = None) -> DualImageStatus:
    return DualImageStatus(
        versions={"image1": img1, "image2": img2},
        current_active=active,
        next_active=nxt or active,
    )


def _status(value: str) -> dict:
    return {"data": {"status": value}}


async def test_check_parses_live_response() -> None:
    api = NetgearJsonV2Api("host", "pw")
    api._authed_request = AsyncMock(return_value=LIVE_CHECK)

    release = await api.async_check_firmware_update()

    api._authed_request.assert_awaited_once_with("get.cgi", "file_fwUpdateCheck")
    assert release is not None
    assert release.version == "6.2.1.41"
    assert release.notes_url == "https://kb.netgear.com/000070848/"
    assert release.online is True
    assert release.url is None


async def test_check_failure_raises() -> None:
    """A failed check must not read as "nothing newer"."""
    api = NetgearJsonV2Api("host", "pw")
    api._authed_request = AsyncMock(
        return_value={"data": {"status": "fail", "msg": "errNoInternet"}}
    )
    with pytest.raises(NetgearError, match="errNoInternet"):
        await api.async_check_firmware_update()


async def test_check_without_package_is_none() -> None:
    api = NetgearJsonV2Api("host", "pw")
    api._authed_request = AsyncMock(
        return_value={"data": {"img1Ver": "6.2.0.36", "img2Ver": "6.2.1.40"}}
    )
    assert await api.async_check_firmware_update() is None


def _install_api(requests: list) -> NetgearJsonV2Api:
    api = NetgearJsonV2Api("host", "pw")
    api._xsrf = "tok"
    api._authed_request = AsyncMock(side_effect=requests)
    api.async_get_image_status = AsyncMock(
        side_effect=[
            _dis("6.2.0.36", "6.2.1.40", "image2"),  # before
            _dis("6.2.1.41", "6.2.1.40", "image2", "image1"),  # staged
            _dis("6.2.1.41", "6.2.1.40", "image2", "image1"),  # boot slot
        ]
    )
    api._async_reboot = AsyncMock()
    api._async_wait_for_firmware = AsyncMock()
    return api


async def test_install_writes_inactive_slot_then_reboots() -> None:
    api = _install_api(
        [
            {"status": "ok"},  # file_fwDownload
            _status("downloading"),
            _status("File download done"),
            {"status": "ok"},  # file_fwUploadSet
            _status("uploading"),
            _status("progressing"),
            _status("success"),
        ]
    )
    progress: list[int] = []

    await api.async_install_online_firmware("6.2.1.41", progress=progress.append)

    calls = api._authed_request.await_args_list
    assert calls[0].args[:2] == ("set.cgi", "file_fwDownload")
    # Running image2, so image1 (partition 0) is written and booted next.
    assert calls[0].args[2] == ('{"_ds=1&partition=0&nextActive=0&xsrf=tok&_de=1":{}}')
    assert calls[3].args == (
        "set.cgi",
        "file_fwUploadSet",
        '{"_ds=1&xsrf=tok&_de=1":{}}',
    )
    api._async_reboot.assert_awaited_once()
    api._async_wait_for_firmware.assert_awaited_once()
    assert progress == sorted(progress)
    assert progress[-1] == 100


async def test_install_download_failure_stops_before_flash() -> None:
    api = _install_api([{"status": "ok"}, _status("File info failure")])

    with pytest.raises(NetgearError, match="File info failure"):
        await api.async_install_online_firmware("6.2.1.41")

    assert len(api._authed_request.await_args_list) == 2
    api._async_reboot.assert_not_awaited()


async def test_install_refused_download_stops() -> None:
    api = _install_api([{"status": "err", "msgType": "x"}])
    with pytest.raises(NetgearError, match="file_fwDownload refused"):
        await api.async_install_online_firmware("6.2.1.41")
    api._async_reboot.assert_not_awaited()


async def test_install_no_reboot_when_boot_slot_not_set() -> None:
    api = _install_api(
        [
            {"status": "ok"},
            _status("File download done"),
            {"status": "ok"},
            _status("success"),
        ]
    )
    api.async_get_image_status = AsyncMock(
        side_effect=[
            _dis("6.2.0.36", "6.2.1.40", "image2"),
            _dis("6.2.1.41", "6.2.1.40", "image2"),
            _dis("6.2.1.41", "6.2.1.40", "image2"),  # nextActive ignored
        ]
    )
    with pytest.raises(NetgearError, match="boot image"):
        await api.async_install_online_firmware("6.2.1.41")
    api._async_reboot.assert_not_awaited()


async def test_request_tolerates_junk_bytes() -> None:
    """The idle file_fwDownloadStatus pads msg with non-UTF-8 bytes."""
    raw = b'\n\n{"data": {"status": "File info failure", "msg": "\xb83\xec\xe9\x7f"}}'
    resp = MagicMock()
    resp.raise_for_status = MagicMock()

    async def _json(content_type=None):
        return json.loads(raw.decode("utf-8"))

    resp.json = _json
    resp.text = AsyncMock(return_value=raw.decode("utf-8", errors="replace"))
    session = MagicMock()
    session.get = AsyncMock(return_value=resp)
    api = NetgearJsonV2Api("host", "pw", session=session)

    result = await api._request("get.cgi", "file_fwDownloadStatus")
    assert result["data"]["status"] == "File info failure"
