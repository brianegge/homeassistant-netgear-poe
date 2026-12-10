"""Client for the redesigned Bootstrap/Backbone JSON-CGI web UI ("aj4").

The GS728TPPv3 (firmware 6.2.x) ships a redesigned web UI whose root page
bootstraps to login.html?aj4=<ms>&bj4=md5(query) — that aj4 asset-version
parameter is the detection marker. The wire protocol was reverse-engineered
from the switch's own login.html, home.html, js/utility.js and js/url.js
(fetched from a live V6.2.0.36 GS728TPPv3):

* URLs and integrity hashes are unchanged: /cgi/get.cgi and /cgi/set.cgi
  with cmd=<cmd>&dummy=<ms>&bj4=md5(query) (utility.js urlParamHash()).
* The login handshake is the authId flow NetgearPoeApi already speaks:
  home_loginAuth returns an authId that is POSTed back to home_loginStatus
  until the session is granted. login.html only treats status == "error"
  as a rejected password, so this driver does the same instead of
  requiring status == "ok".
* The b64-decoded session splits tabid[0:32] + exponent[32:37] +
  modulus[37:] (home.html: sess.substring(37, sess.length)), and the blob
  ends with a C-string NUL after the modulus (observed live). jsbn's
  parser skips non-hex characters, so the modulus here is the remainder
  with non-hex bytes stripped — not a fixed [:-1] drop like the older
  firmware's parser, which happens to match today only because the junk
  is exactly one byte.
* Every set.cgi body carries an xsrf token (utility.js formDataGet()
  appends xsrf=<id> to each form). It starts as the literal "null"
  (login.html: var xsrfId = null), the real value arrives in home_home's
  data.xsrf after login, and any response carrying an xsrf field rotates
  it (_resp_status_print). A write with a stale token is answered with
  logout/invalidCsrf, so the token is harvested from every response.
"""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Callable
from typing import Any
from urllib.parse import quote

from .api import (
    NetgearError,
    NetgearPoeApi,
    _find_port_row,
    form_body,
    holds_web_session,
)
from .const import FirmwareRelease

_GET_CGI = "get.cgi"
_SET_CGI = "set.cgi"

_LOGGER = logging.getLogger(__name__)


# The aj4 port_port wire encoding for link settings, per the switch's own
# switch_ports_port.html: speed is a string ("Auto" or a bare Mbit/s number;
# comma lists like "10,100" are multi-speed advertisements), duplex is an
# enum (0 half, 1 full, 2 auto), autoNego a 0/1 flag.
_SPEED_WIRE = {"auto": "Auto", "10": "10", "100": "100", "1000": "1000"}
_DUPLEX_WIRE = {"half": 0, "full": 1, "auto": 2}

# Online firmware update, per the switch's own Maintenance > Update > Online
# page (html/maintain_download_online.html, live V6.2.1.40 GS728TPPv3):
#
# * get.cgi file_fwUpdateCheck asks Netgear for the newest release and answers
#   data.package.latest = {file, size, sha256, releaseNotes}; a failed check
#   answers data.status/msg instead. The version is the _V<a.b.c.d> in file.
# * set.cgi file_fwDownload {partition, nextActive} has the switch fetch that
#   image into slot `partition` (0 = image1, 1 = image2) and boot `nextActive`
#   next; file_fwDownloadStatus reads "downloading"/"progressing" until
#   "File download done". Idle, it reads "File info failure" with a junk msg.
# * set.cgi file_fwUploadSet (empty body) then writes it to flash;
#   file_fwUpdateStatus reads "uploading"/"progressing" until "success".
# * The page then offers a sys_reboot; it never reboots by itself.
_ONLINE_VERSION_RE = re.compile(r"_V(\d+\.\d+\.\d+\.\d+)")
_ONLINE_SLOT_INDEX = {"image1": 0, "image2": 1}
_ONLINE_POLL_SECONDS = 3
# 20 MB over the switch's own internet path; 10 min is generous.
_ONLINE_DOWNLOAD_ATTEMPTS = 200
# A flash write takes minutes on these switches; allow 20.
_ONLINE_WRITE_ATTEMPTS = 400


class NetgearJsonV2Api(NetgearPoeApi):
    """Async PoE client for the aj4 JSON-CGI web UI (GS728TPPv3 6.2.x)."""

    supports_port_speed = True
    # The switch checks Netgear for new firmware and installs it itself
    # (see async_check_firmware_update / async_install_online_firmware).
    supports_online_firmware = True

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        # The body-level CSRF token; "null" mirrors the login page's
        # uninitialized xsrfId, which the switch accepts pre-login.
        self._xsrf = "null"

    def _form_body(self, fields: dict[str, Any]) -> str:
        """Carry the live xsrf token in every set.cgi body.

        Callers that spell out xsrf themselves (the base class uses
        "undefined") get it replaced in place; otherwise it is appended
        last, matching formDataGet()'s field order.
        """
        return form_body({**fields, "xsrf": self._xsrf})

    def _parse_sess(self, sess: str) -> tuple[str, str, str]:
        """The modulus is the remainder of the blob, minus any non-hex bytes.

        A real GS728TPPv3 V6.2.0.36 terminates the blob with a C-string NUL
        after the 256 hex chars of the modulus. home.html feeds the whole
        remainder to jsbn, whose parser silently skips non-hex characters —
        so mirror that instead of assuming a fixed amount of trailing junk
        (the base class's [:-1] and this NUL agree today, but only by luck).
        """
        modulus = "".join(c for c in sess[37:] if c in "0123456789abcdefABCDEF")
        return sess[:32], sess[32:37], modulus

    def _login_auth_ok(self, result: dict[str, Any]) -> bool:
        """login.html only checks for status == "error", not for "ok"."""
        return str(result.get("status", "")).lower() != "error"

    async def _request(
        self,
        cgi: str,
        cmd: str,
        body: str | None = None,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        result = await super()._request(cgi, cmd, body, params)
        self._harvest_xsrf(result)
        return result

    def _harvest_xsrf(self, result: dict[str, Any]) -> None:
        """Pick up a rotated xsrf token from a response.

        Set responses carry it at the top level; home_home nests it in data.
        """
        xsrf = result.get("xsrf")
        if not xsrf:
            data = result.get("data")
            if isinstance(data, dict):
                xsrf = data.get("xsrf")
        if xsrf:
            self._xsrf = str(xsrf)

    async def async_login(self) -> None:
        """Log in, then fetch the initial xsrf token from home_home."""
        self._xsrf = "null"
        await super().async_login()
        # Reads work without it, so a hiccup here only defers writes to the
        # next token a response hands us rather than failing the login.
        try:
            await self._request("get.cgi", "home_home")
        except NetgearError:
            _LOGGER.debug(
                "Could not fetch the xsrf token from %s", self.host, exc_info=True
            )

    async def _async_port_row(self, port: int) -> dict[str, Any]:
        """Return the port_port row for a port, matched by its ifindex."""
        return _find_port_row(await self._async_read_port_config(), port)

    async def async_set_port_name(self, port: int, name: str) -> None:
        """Set a port's description (aj4 wire format).

        This firmware renamed the port-edit exchange: reads and writes both
        go through cmd=port_port (the older generation writes to
        port_portEdit), the row fields are admin/autoNego/speed/duplex/
        flowCtrl/trap (not adminStatus/adminSpeed/...), and the edited row
        is addressed by a 0-based selEntry index — all per the switch's own
        switch_ports_port.html formEdit(). The base implementation would
        refuse with "Port settings incomplete" on every port here.

        Held under the port-edit lock: the write echoes the row's link
        settings, so a concurrent speed change could otherwise be undone.
        """
        async with self._port_edit_lock:
            row = await self._async_port_row(port)
            fields = {
                "descp": quote(name, safe=""),
                "trap": row.get("trap", 1),
                "admin": row.get("admin", 1),
                "autoNego": row.get("autoNego", 1),
                "speed": row.get("speed", "Auto"),
                "duplex": row.get("duplex", 2),
                "flowCtrl": row.get("flowCtrl", 0),
                "selEntry": port - 1,
            }
            result = await self._authed_request(
                _SET_CGI, "port_port", self._form_body(fields)
            )
        if result.get("status") != "ok":
            raise NetgearError(f"Port name set failed: {result}")
        if name:
            self._port_names[port] = name
        else:
            self._port_names.pop(port, None)

    async def async_set_port_speed(
        self, port: int, speed: str, duplex: str = "auto", autoneg: bool = True
    ) -> None:
        """Set a port's link speed and duplex (aj4 wire format).

        With autoneg on, a specific speed restricts what the port
        advertises — the peer keeps negotiating and lands on that rate with
        the right duplex, so this is the safe way to pin a marginal link
        (no duplex-mismatch risk). autoneg off hard-forces speed/duplex and
        requires both to be explicit, mirroring the switch UI's validation.
        The description and every other port setting are preserved.

        The switch's own page also refuses speeds other than Auto/1000 on
        its fiber (SFP) ports; that rule lives in client-side JS, so here
        the firmware gets the final say — a write it ignores fails the
        read-back verification below.
        """
        if speed not in _SPEED_WIRE or duplex not in _DUPLEX_WIRE:
            raise NetgearError(f"Invalid speed {speed!r} / duplex {duplex!r}")
        if not autoneg and (speed == "auto" or duplex == "auto"):
            raise NetgearError(
                "Disabling autonegotiation requires an explicit speed and duplex"
            )
        if speed == "1000" and duplex == "half":
            raise NetgearError("1000M does not support half duplex")
        # The whole read-write-readback runs under the port-edit lock so a
        # concurrent rename (which echoes link settings) or another speed
        # change can't interleave and restore stale values.
        async with self._port_edit_lock:
            row = await self._async_port_row(port)
            fields = {
                "descp": quote(str(row.get("descp", "")), safe=""),
                "trap": row.get("trap", 1),
                "admin": row.get("admin", 1),
                "autoNego": 1 if autoneg else 0,
                "speed": _SPEED_WIRE[speed],
                "duplex": _DUPLEX_WIRE[duplex],
                "flowCtrl": row.get("flowCtrl", 0),
                "selEntry": port - 1,
            }
            result = await self._authed_request(
                _SET_CGI, "port_port", self._form_body(fields)
            )
            if result.get("status") != "ok":
                raise NetgearError(f"Port speed set failed: {result}")
            after = await self._async_port_row(port)
        wanted = (1 if autoneg else 0, _SPEED_WIRE[speed], _DUPLEX_WIRE[duplex])
        got = (
            int(after.get("autoNego", -1)),
            str(after.get("speed", "")),
            int(after.get("duplex", -1)),
        )
        if got != wanted:
            raise NetgearError(
                f"Port {port} speed did not stick (wanted autoNego/speed/duplex "
                f"{wanted}, switch reports {got})"
            )

    async def async_logout(self) -> None:
        await super().async_logout()
        self._xsrf = "null"

    async def async_check_firmware_update(self) -> FirmwareRelease | None:
        """Ask the switch which firmware Netgear currently ships for it.

        Returns the latest release whatever is installed (the caller compares
        versions), or None when the answer names no versioned image. A check
        the switch reports as failed (no internet, Netgear unreachable)
        raises, so the caller keeps what it knew rather than reporting
        "up to date".
        """
        result = await self._authed_request(_GET_CGI, "file_fwUpdateCheck")
        data = result.get("data")
        if not isinstance(data, dict):
            raise NetgearError(f"Unexpected file_fwUpdateCheck response: {result}")
        if data.get("status"):
            raise NetgearError(
                f"Online firmware check failed: {data.get('msg') or data['status']}"
            )
        package = data.get("package")
        latest = package.get("latest") if isinstance(package, dict) else None
        if not isinstance(latest, dict):
            return None
        match = _ONLINE_VERSION_RE.search(str(latest.get("file", "")))
        if match is None:
            return None
        return FirmwareRelease(
            version=match.group(1),
            notes_url=str(latest.get("releaseNotes") or "") or None,
            online=True,
        )

    async def _async_wait_online(
        self, cmd: str, done: str, busy: tuple[str, ...], attempts: int
    ) -> None:
        """Poll an online-update status read until it reports `done`.

        Any state that is neither busy nor done is a failure, exactly as the
        switch's own page treats it.
        """
        for _ in range(attempts):
            await asyncio.sleep(_ONLINE_POLL_SECONDS)
            result = await self._authed_request(_GET_CGI, cmd)
            data = result.get("data")
            status = str(data.get("status", "")) if isinstance(data, dict) else ""
            if status.lower() == done:
                return
            if status.lower() not in busy:
                raise NetgearError(f"Firmware update failed ({cmd}): {status!r}")
        raise NetgearError(f"Firmware update timed out waiting on {cmd}")

    async def _async_set_ok(self, cmd: str, fields: dict[str, Any]) -> None:
        """Send an online-update set.cgi command; anything but ok fails."""
        result = await self._authed_request(_SET_CGI, cmd, self._form_body(fields))
        if str(result.get("status", "")).lower() != "ok":
            raise NetgearError(f"{cmd} refused: {result}")

    @holds_web_session
    async def async_install_online_firmware(
        self, version: str, progress: Callable[[int], None] | None = None
    ) -> None:
        """Have the switch download, flash and boot `version` by itself.

        The image goes into the slot the switch is NOT running, and that slot
        is set to boot next, so the running firmware stays as a rollback. The
        same fail-closed checks as the upload path run before the reboot: the
        new version must be in a slot and be the next boot image. The reboot
        drops PoE and the switch's own link for around a minute.
        """

        def report(percent: int) -> None:
            if progress is not None:
                progress(percent)

        before = await self.async_get_image_status()
        target = before.inactive
        slot = _ONLINE_SLOT_INDEX[target]
        _LOGGER.info(
            "%s: online firmware update to %s into %s (running %s from %s)",
            self.host,
            version,
            target,
            before.versions.get(before.current_active, "?"),
            before.current_active,
        )
        report(5)
        await self._async_set_ok(
            "file_fwDownload", {"partition": slot, "nextActive": slot}
        )
        await self._async_wait_online(
            "file_fwDownloadStatus",
            done="file download done",
            busy=("downloading", "progressing"),
            attempts=_ONLINE_DOWNLOAD_ATTEMPTS,
        )
        report(30)
        await self._async_set_ok("file_fwUploadSet", {})
        await self._async_wait_online(
            "file_fwUpdateStatus",
            done="success",
            busy=("uploading", "progressing"),
            attempts=_ONLINE_WRITE_ATTEMPTS,
        )
        report(60)
        await self._async_verify_staged(version)
        await self._async_verify_boot_slot(version)
        report(70)

        _LOGGER.info("Rebooting %s into %s; PoE will drop briefly", self.host, version)
        await self._async_reboot()
        report(80)
        await self._async_wait_for_firmware(version, progress)
        report(100)
        _LOGGER.info("%s is now running firmware %s", self.host, version)
