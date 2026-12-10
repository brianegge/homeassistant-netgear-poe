"""Update platform exposing — and installing — the switch's firmware.

Switches whose web UI has an online check (the aj4 GS728TPPv3 class) are
asked every few hours which release Netgear currently ships, and install it
by having the switch download and flash the image itself. For every other
switch, whether a newer firmware is known comes from the hand-maintained
LATEST_FIRMWARE map. On backends that can flash (the classic /base/ web UI),
the entity also offers Install: it downloads Netgear's zip, extracts the .stk
image, uploads it to the switch's inactive firmware slot, activates it and
reboots. The reboot drops PoE — every powered camera and AP — and the
switch's own uplink for around a minute, and the previously running firmware
stays flashed in the other slot as a rollback.
"""

from __future__ import annotations

import io
import logging
import zipfile
from datetime import datetime, timedelta
from typing import Any

import aiohttp
from awesomeversion import AwesomeVersion, AwesomeVersionException
from homeassistant.components.update import (
    UpdateDeviceClass,
    UpdateEntity,
    UpdateEntityFeature,
)
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.event import async_track_time_interval

from . import NetgearPoeConfigEntry
from .api import NetgearError
from .const import FIRMWARE_CHECK_INTERVAL_HOURS, LATEST_FIRMWARE, FirmwareRelease
from .entity import NetgearPoeEntity

_LOGGER = logging.getLogger(__name__)

_DOWNLOAD_TIMEOUT = 120


def _is_newer(release: FirmwareRelease, installed: str) -> bool:
    """Whether `release` is newer than `installed`; unparseable is not."""
    if not installed:
        return True
    try:
        return AwesomeVersion(release.version) > AwesomeVersion(installed)
    except AwesomeVersionException:
        return False


def resolve_release(
    installed: str, sys_object_id: str, model: str
) -> FirmwareRelease | None:
    """Return the bundled release if it is newer than what is running.

    None means nothing newer is known: the model is absent from the map, the
    versions match, or the device is ahead of the map (never advertise a
    downgrade). Unparseable versions also return None rather than risk a
    false alarm.
    """
    release = LATEST_FIRMWARE.get(sys_object_id) or LATEST_FIRMWARE.get(model)
    if release is None or not _is_newer(release, installed):
        return None
    return release


# The flashable member of Netgear's zip: .stk on the classic /base/ models,
# .ros on the xui ones, .bix on the JSON CGI (GS310TP-class) ones. The rest of
# the zip is release notes.
_IMAGE_SUFFIXES = (".stk", ".ros", ".bix")


def _extract_image(blob: bytes, url: str) -> tuple[str, bytes]:
    """Return (filename, image) from a download; Netgear zips the image.

    Only a URL that names the image itself may pass its body through
    unwrapped. Anything else must be a real zip: a proxy or CDN error page
    served with HTTP 200 for a .zip URL would otherwise be handed to the
    switch and overwrite the rollback slot with junk.
    """
    name = url.rsplit("/", 1)[-1]
    if blob.startswith(b"PK"):
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            for member in archive.namelist():
                if member.lower().endswith(_IMAGE_SUFFIXES):
                    return member.rsplit("/", 1)[-1], archive.read(member)
        raise HomeAssistantError(
            "No firmware image ("
            + "/".join(_IMAGE_SUFFIXES)
            + ") in the downloaded archive"
        )
    if name.lower().endswith(_IMAGE_SUFFIXES):
        return name, blob
    raise HomeAssistantError(
        f"{url} did not return a firmware image (got {len(blob)} bytes that "
        "are neither a zip nor a named image)"
    )


async def async_setup_entry(
    hass: HomeAssistant,
    entry: NetgearPoeConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up the firmware update entity from a config entry."""
    async_add_entities([NetgearPoeFirmwareUpdate(entry)])


class NetgearPoeFirmwareUpdate(NetgearPoeEntity, UpdateEntity):
    """Reports the switch's firmware version and installs known updates."""

    _attr_device_class = UpdateDeviceClass.FIRMWARE

    def __init__(self, entry: NetgearPoeConfigEntry) -> None:
        """Initialize."""
        runtime = entry.runtime_data
        super().__init__(runtime.coordinator, entry)
        self._entry = entry
        self._attr_unique_id = f"{entry.entry_id}_firmware"
        self._attr_installed_version = runtime.firmware or None
        self._online_check = bool(
            getattr(runtime.api, "supports_online_firmware", False)
        )
        self._installing = False
        self._apply_release(
            resolve_release(runtime.firmware, runtime.sys_object_id, runtime.model)
        )

    def _apply_release(self, release: FirmwareRelease | None) -> None:
        """Show `release` as available (None: up to date) and gate Install."""
        self._release = release
        installed = self._entry.runtime_data.firmware
        if release is None:
            self._attr_latest_version = installed or None
            self._attr_release_url = None
            self._attr_supported_features = UpdateEntityFeature(0)
            return
        self._attr_latest_version = release.version
        self._attr_release_url = release.notes_url
        api = self._entry.runtime_data.api
        installable = (
            getattr(api, "supports_online_firmware", False)
            if release.online
            else bool(release.url) and getattr(api, "supports_firmware_install", False)
        )
        self._attr_supported_features = (
            UpdateEntityFeature.INSTALL | UpdateEntityFeature.PROGRESS
            if installable
            else UpdateEntityFeature(0)
        )

    async def async_added_to_hass(self) -> None:
        """Start the periodic online check on switches that have one."""
        await super().async_added_to_hass()
        if not self._online_check:
            return
        self.async_on_remove(
            async_track_time_interval(
                self.hass,
                self._async_scheduled_check,
                timedelta(hours=FIRMWARE_CHECK_INTERVAL_HOURS),
            )
        )
        self._entry.async_create_background_task(
            self.hass,
            self._async_check_online(),
            f"netgear_poe firmware check {self._entry.entry_id}",
        )

    async def _async_scheduled_check(self, _now: datetime) -> None:
        await self._async_check_online()

    async def _async_check_online(self) -> None:
        """Ask the switch what Netgear ships now and update the entity.

        A failed check keeps the previous answer: no internet on the switch
        must not turn a known update into "up to date", or vice versa.
        """
        if self._installing:
            return
        api = self._entry.runtime_data.api
        try:
            release = await api.async_check_firmware_update()
        except NetgearError as err:
            _LOGGER.debug("Online firmware check on %s failed: %s", api.host, err)
            return
        finally:
            release_idle = getattr(api, "async_release_idle_session", None)
            if release_idle is not None:
                await release_idle()
        installed = self._entry.runtime_data.firmware
        if release is not None and not _is_newer(release, installed):
            release = None
        if self._installing:
            return
        self._apply_release(release)
        self.async_write_ha_state()

    async def async_install(
        self, version: str | None, backup: bool, **kwargs: Any
    ) -> None:
        """Download the release and install it on the switch.

        Polling is suspended for the duration. These switches allow very few
        concurrent web sessions (as few as four) and take tens of minutes to
        write flash, so a 30-second poll would both compete for a session slot
        and hammer a switch that is busy upgrading. The switch also reboots at
        the end, dropping PoE (cameras, APs) and its own link.
        """
        release = self._release
        if release is None or not (release.url or release.online):
            raise HomeAssistantError("No downloadable firmware known for this switch")
        self._installing = True
        self._report_progress(1)
        coordinator = self.coordinator
        poll_interval = coordinator.update_interval
        # Suspend polling: clearing the interval stops future refreshes, and
        # unscheduling drops the one already queued (the coordinator has no
        # public pause API). Without the second call a poll still lands in the
        # first 30 s of the install.
        coordinator.update_interval = None
        coordinator._unschedule_refresh()
        api = self._entry.runtime_data.api
        try:
            if release.online:
                # The switch fetches (and checks) the image from Netgear itself.
                await api.async_install_online_firmware(
                    release.version, progress=self._report_progress
                )
            else:
                filename, image = await self._async_download(release.url)
                self._report_progress(10)
                await api.async_install_firmware(
                    image,
                    release.version,
                    filename=filename,
                    progress=self._report_progress,
                )
        except NetgearError as err:
            raise HomeAssistantError(f"Firmware install failed: {err}") from err
        finally:
            self._installing = False
            coordinator.update_interval = poll_interval  # resume polling
            self._attr_in_progress = False
            self._attr_update_percentage = None
            self.async_write_ha_state()
        self._note_installed(release.version)
        self._apply_release(None)
        self.async_write_ha_state()
        await self.coordinator.async_request_refresh()

    async def _async_download(self, url: str) -> tuple[str, bytes]:
        """Fetch the release and return the image to flash."""
        session = async_get_clientsession(self.hass)
        try:
            async with session.get(
                url, timeout=aiohttp.ClientTimeout(total=_DOWNLOAD_TIMEOUT)
            ) as resp:
                resp.raise_for_status()
                blob = await resp.read()
        except (aiohttp.ClientError, TimeoutError) as err:
            raise HomeAssistantError(f"Could not download firmware: {err}") from err
        return await self.hass.async_add_executor_job(_extract_image, blob, url)

    @callback
    def _report_progress(self, percent: int) -> None:
        """Surface install progress on the entity."""
        self._attr_in_progress = True
        self._attr_update_percentage = percent
        self.async_write_ha_state()

    @callback
    def _note_installed(self, version: str) -> None:
        """Record the new firmware everywhere the old one was shown."""
        self._attr_installed_version = version
        self._entry.runtime_data.firmware = version
        self.async_write_ha_state()
        if self.device_entry is not None:
            dr.async_get(self.hass).async_update_device(
                self.device_entry.id, sw_version=version
            )
