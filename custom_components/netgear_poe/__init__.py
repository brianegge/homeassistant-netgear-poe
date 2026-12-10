"""Netgear PoE Switch integration."""

from __future__ import annotations

import asyncio
import logging
import socket
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta
from ipaddress import IPv4Interface

from homeassistant.components import network
from homeassistant.config_entries import SOURCE_INTEGRATION_DISCOVERY, ConfigEntry
from homeassistant.const import CONF_HOST, CONF_PASSWORD, EVENT_HOMEASSISTANT_STARTED
from homeassistant.core import Event, HomeAssistant, callback
from homeassistant.exceptions import ConfigEntryAuthFailed, ConfigEntryNotReady
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers import discovery_flow
from homeassistant.helpers.device_registry import format_mac
from homeassistant.helpers.typing import ConfigType
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .api import NetgearAuthError, NetgearError, PoeData
from .api_legacy import NetgearAnyApi, async_detect_api, async_probe_supported
from .const import (
    CONF_COMMUNITY,
    CONF_ENABLE_TRAPS,
    CONF_TRAP_BRIDGE_HOST,
    CONF_TRAP_MODE,
    DISCOVERY_INTERVAL_SECONDS,
    DISCOVERY_SCAN_SECONDS,
    DOMAIN,
    PLATFORMS,
    POE_STALL_THRESHOLD,
    PORT_POWER_WEB_INTERVAL_SECONDS,
    SCAN_INTERVAL_SECONDS,
    TRAP_MODE_DISABLED,
    TRAP_MODE_LOCAL,
    TRAP_MODE_MQTT,
)
from .mqtt_traps import async_setup_mqtt_traps
from .nsdp import async_discover
from .snmp import SnmpLinkMonitor
from .trap_receiver import SnmpTrapReceiver

_LOGGER = logging.getLogger(__name__)

# A bare `netgear_poe:` in configuration.yaml turns on NSDP discovery; no options.
CONFIG_SCHEMA = cv.empty_config_schema(DOMAIN)
_DISCOVERY_STARTED = f"{DOMAIN}_discovery_started"


@dataclass
class NetgearPoeRuntimeData:
    """Runtime data for the Netgear PoE integration."""

    api: NetgearAnyApi
    coordinator: NetgearPoeCoordinator
    sys_name: str
    model: str
    firmware: str
    sys_object_id: str
    link_monitor: SnmpLinkMonitor | None
    trap_receiver: SnmpTrapReceiver | None
    mqtt_trap_unsub: Callable[[], None] | None


type NetgearPoeConfigEntry = ConfigEntry[NetgearPoeRuntimeData]


class NetgearPoeCoordinator(DataUpdateCoordinator[PoeData]):
    """Coordinator polling PoE state: over SNMP when it can, else the web API.

    The web API is still what changes anything (enable/disable, power-cycle);
    reading over SNMP just keeps routine polls off the switch's web server,
    which on some firmware hangs on the PoE status page.
    """

    def __init__(
        self,
        hass: HomeAssistant,
        api: NetgearAnyApi,
        link_monitor: SnmpLinkMonitor | None,
    ) -> None:
        super().__init__(
            hass,
            _LOGGER,
            name=f"Netgear PoE ({api.host})",
            update_interval=timedelta(seconds=SCAN_INTERVAL_SECONDS),
        )
        self.api = api
        self.link_monitor = link_monitor
        # Set when the switch answers management reads but its PoE-telemetry
        # query keeps timing out — a wedged PoE controller that a cold
        # power-cycle clears (the PoE power itself keeps flowing). Surfaced by
        # the "PoE controller stalled" problem binary sensor.
        self.poe_stalled = False
        self._poe_stall_count = 0
        # Per-port watts from the last web poe_port read, for switches whose
        # SNMP agent has no per-port power (see _async_fill_port_power).
        self._web_port_power: dict[int, float | None] = {}
        self._web_port_power_at: float | None = None

    async def _async_update_data(self) -> PoeData:
        data = await self._async_snmp_poe_data()
        if data is not None:
            self._reset_stall()
            # This poll read over SNMP, so the web session (if one is held) sat
            # unused; release it once it has been idle long enough. Only the
            # SNMP path does this — a web-fallback poll keeps its session, since
            # it just used it and will again next poll.
            await self.api.async_release_idle_session()
            return data
        try:
            data = await self.api.async_get_data()
        except NetgearAuthError as err:
            raise ConfigEntryAuthFailed(str(err)) from err
        except NetgearError as err:
            # Tell a wedged PoE controller apart from an unreachable switch: if
            # the management plane still answers a cheap identity read, the PoE
            # telemetry query is hanging on its own (a firmware fault cleared by
            # a cold power-cycle). Keep the device available and raise the
            # problem flag instead of blacking every entity out. A switch that
            # answers neither read is genuinely down.
            #
            # This also covers a switch already wedged at startup: the first
            # refresh has no last-known data, so fall back to empty PoE data
            # rather than failing setup — that keeps the device-level entities
            # (the Reboot button and this stall sensor) available, which is the
            # only way to recover the switch from Home Assistant. On a
            # already-running switch the last-known PoE figures are kept, since
            # power is still being delivered while only the readout is stuck.
            if await self._switch_reachable():
                self._poe_stall_count += 1
                if self._poe_stall_count == POE_STALL_THRESHOLD:
                    self.poe_stalled = True
                    _LOGGER.warning(
                        "PoE telemetry on %s has stalled for %d polls while the "
                        "switch stays reachable; a cold power-cycle is likely "
                        "needed to recover the PoE controller",
                        self.api.host,
                        self._poe_stall_count,
                    )
                data = self.data if self.data is not None else PoeData()
                await self._apply_link_info(data)
                return data
            self._reset_stall()
            raise UpdateFailed(
                translation_domain=DOMAIN,
                translation_key="communication_error",
                translation_placeholders={"host": self.api.host, "error": str(err)},
            ) from err
        self._reset_stall()
        await self._apply_link_info(data)
        return data

    async def _async_snmp_poe_data(self) -> PoeData | None:
        """PoE state read entirely over SNMP, or None to use the web API.

        Port names come from ifAlias as on the web path. If SNMP answers PoE
        but not names, the last-known names are kept so entities don't fall
        back to "Port N"; with no earlier data (first poll) the web read runs
        instead, since it brings names of its own.
        """
        if self.link_monitor is None:
            return None
        data = await self.link_monitor.async_get_poe_data()
        if data is None:
            return None
        data.link, names = await self.link_monitor.async_get_port_info()
        if not names and self.data is None:
            return None
        self._apply_port_names(data, names)
        previous = self.data.ports if self.data is not None else {}
        for port, port_data in data.ports.items():
            port_data.alias = names.get(port) or (
                previous[port].alias if port in previous else ""
            )
        await self._async_fill_port_power(data)
        return data

    async def _async_fill_port_power(self, data: PoeData) -> None:
        """Fill in per-port watts over the web when SNMP has none.

        Read at most every PORT_POWER_WEB_INTERVAL_SECONDS; the polls in
        between reuse the last reading. A failed read is retried at the next
        interval, keeping the previous values meanwhile: the power keeps
        flowing while the web UI is busy.
        """
        if not getattr(self.api, "supports_web_port_power", False):
            return
        if not data.ports or any(
            port.power_watts is not None for port in data.ports.values()
        ):
            return
        now = time.monotonic()
        if (
            self._web_port_power_at is None
            or now - self._web_port_power_at >= PORT_POWER_WEB_INTERVAL_SECONDS
        ):
            self._web_port_power_at = now
            try:
                web = await self.api.async_get_data()
            except NetgearAuthError as err:
                # SNMP polls never log in, so this read is often the only
                # place a changed password shows up; ask for reauth rather
                # than quietly losing the watts.
                raise ConfigEntryAuthFailed(str(err)) from err
            except NetgearError as err:
                _LOGGER.debug(
                    "Per-port PoE power read on %s failed: %s", self.api.host, err
                )
            else:
                self._web_port_power = {
                    port: port_data.power_watts for port, port_data in web.ports.items()
                }
        for port, watts in self._web_port_power.items():
            if port in data.ports:
                data.ports[port].power_watts = watts

    async def _switch_reachable(self) -> bool:
        """Whether the switch still answers a cheap management read.

        Used to tell a stalled PoE controller (this returns True) from a switch
        that has dropped off the network entirely (False).
        """
        try:
            await self.api.async_get_info()
        except NetgearError:
            return False
        return True

    def _reset_stall(self) -> None:
        self._poe_stall_count = 0
        self.poe_stalled = False

    async def _apply_link_info(self, data: PoeData) -> None:
        """Overlay SNMP link state and ifAlias names onto the PoE data."""
        if self.link_monitor is None:
            return
        data.link, names = await self.link_monitor.async_get_port_info()
        self._apply_port_names(data, names)
        # SNMP ifAlias is the same source LibreNMS uses and needs no web
        # login, so prefer it for port names when available. A hung agent
        # returns no names at all, which leaves each port on the web CGI
        # name the API already set rather than blanking it.
        for port, name in names.items():
            if port in data.ports:
                data.ports[port].alias = name
        # Stop re-reading the web UI's name page for as long as SNMP keeps
        # answering with names, and put it back the moment SNMP goes quiet.
        # This lags a poll behind — the API has already fetched by the time we
        # get here — which is what makes the switchover free: the names the
        # first poll read stay cached on the API and keep feeding the aliases,
        # so the fallback is in place before it is ever needed.
        self.api.web_port_names_enabled = not names

    def _apply_port_names(self, data: PoeData, names: dict[int, str]) -> None:
        """Record every port's ifAlias, keeping the last-known names on a miss.

        PoE ports also carry their name on PoePort.alias; this map covers the
        non-PoE ports too, whose link sensors have no PoePort to read it from.
        """
        if names:
            data.port_names = dict(names)
        elif self.data is not None and data is not self.data:
            data.port_names = dict(self.data.port_names)

    @callback
    def apply_link_trap(self, port: int, up: bool) -> None:
        """Apply an out-of-band link change from a trap and notify entities."""
        if self.data is None:
            return
        if self.data.link.get(port) == up:
            return
        self.data.link[port] = up
        self.async_update_listeners()
        # Reconcile authoritative state (PoE draw etc.) soon after.
        self.hass.async_create_task(self.async_request_refresh())


def _get_source_ip(target_host: str) -> str | None:
    """Return the local IP the OS would use to reach the switch."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect((target_host, 161))
        return sock.getsockname()[0]
    except OSError:
        return None
    finally:
        sock.close()


def resolve_trap_mode(entry: NetgearPoeConfigEntry) -> str:
    """Effective trap mode, honoring the legacy enable_traps boolean."""
    mode = entry.data.get(CONF_TRAP_MODE)
    if mode is not None:
        return mode
    return (
        TRAP_MODE_LOCAL
        if entry.data.get(CONF_ENABLE_TRAPS, True)
        else TRAP_MODE_DISABLED
    )


async def _async_register_bridge_destination(
    entry: NetgearPoeConfigEntry, api: NetgearAnyApi, community: str
) -> None:
    """Point the switch's trap destination at the snmptrap2mqtt bridge host."""
    bridge_host = entry.data.get(CONF_TRAP_BRIDGE_HOST)
    if not bridge_host:
        _LOGGER.debug("No bridge host configured; not registering a trap destination")
        return
    try:
        await api.async_ensure_trap_destination(bridge_host, community)
    except NetgearError as err:
        _LOGGER.warning("Could not register trap destination on switch: %s", err)
    else:
        _LOGGER.info(
            "Registered bridge %s as SNMP trap destination on switch", bridge_host
        )


async def _async_setup_traps(
    hass: HomeAssistant,
    entry: NetgearPoeConfigEntry,
    api: NetgearAnyApi,
    community: str,
    coordinator: NetgearPoeCoordinator,
) -> SnmpTrapReceiver | None:
    """Start the trap receiver and register HA as a destination. Best-effort."""
    source_ip = await hass.async_add_executor_job(_get_source_ip, entry.data[CONF_HOST])
    if not source_ip:
        _LOGGER.warning("Could not determine local IP; SNMP traps disabled")
        return None

    receiver = SnmpTrapReceiver(
        community=community,
        on_link_change=coordinator.apply_link_trap,
    )
    try:
        await receiver.async_start()
    except OSError as err:
        _LOGGER.warning(
            "Could not bind SNMP trap port 162 (%s); falling back to polling", err
        )
        return None

    try:
        await api.async_ensure_trap_destination(source_ip, community)
    except NetgearError as err:
        _LOGGER.warning("Could not register trap destination on switch: %s", err)
    else:
        _LOGGER.info("Registered %s as SNMP trap destination on switch", source_ip)
    return receiver


async def _async_scan_addrs(
    hass: HomeAssistant,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Broadcast targets and local bind addresses for the NSDP scan.

    The global 255.255.255.255 only leaves via the default-route interface,
    so on a multi-homed host (VLANs, Docker, a second NIC) switches on any
    other subnet never hear the request. Returns (broadcast_addrs,
    local_addrs): the global broadcast plus each interface's subnet-directed
    one, and each interface's own IP so the scanner can also bind a socket
    per interface like Netgear's discovery tools do.
    """
    broadcast = {"255.255.255.255"}
    local: set[str] = set()
    try:
        adapters = await network.async_get_adapters(hass)
    except Exception:  # discovery must survive without adapter enumeration
        _LOGGER.debug("Could not enumerate network adapters", exc_info=True)
        return tuple(broadcast), ()
    for adapter in adapters:
        if not adapter["enabled"]:
            continue
        for ip in adapter["ipv4"]:
            iface = IPv4Interface(f"{ip['address']}/{ip['network_prefix']}")
            # /31, /32 and loopback have no usable directed broadcast.
            if iface.ip.is_loopback or iface.network.prefixlen >= 31:
                continue
            broadcast.add(str(iface.network.broadcast_address))
            local.add(str(iface.ip))
    return tuple(sorted(broadcast)), tuple(sorted(local))


async def _async_run_discovery(hass: HomeAssistant) -> None:
    """Run one NSDP scan and offer any new supported switches for setup."""
    configured = {
        entry.unique_id
        for entry in hass.config_entries.async_entries(DOMAIN)
        if entry.unique_id
    }
    try:
        broadcast_addrs, local_addrs = await _async_scan_addrs(hass)
        switches = await async_discover(
            duration=DISCOVERY_SCAN_SECONDS,
            broadcast_addrs=broadcast_addrs,
            local_addrs=local_addrs,
        )
    except Exception:
        _LOGGER.debug("NSDP discovery scan failed", exc_info=True)
        return
    _LOGGER.debug(
        "NSDP scan found %d switch(es): %s",
        len(switches),
        ", ".join(f"{s.name}/{s.model}" for s in switches),
    )
    for switch in switches:
        if format_mac(switch.mac) in configured:
            continue
        # Pro-port switches always run a supported web API. Plus-port
        # switches are a mix — base-UI/cheetah generations are supported,
        # ProSAFE-Plus-only models are not — so probe the web UI first.
        if not switch.is_pro and not await async_probe_supported(switch.host):
            _LOGGER.debug(
                "NSDP found %s (%s) at %s but its web UI is not a "
                "supported generation; skipping",
                switch.name or switch.mac,
                switch.model,
                switch.host,
            )
            continue
        _LOGGER.info(
            "NSDP discovered %s (%s) at %s — offering setup",
            switch.name or switch.mac,
            switch.model,
            switch.host,
        )
        discovery_flow.async_create_flow(
            hass,
            DOMAIN,
            context={"source": SOURCE_INTEGRATION_DISCOVERY},
            data={
                CONF_HOST: switch.host,
                "mac": switch.mac,
                "model": switch.model,
                "name": switch.name,
            },
        )


@callback
def _async_start_discovery(hass: HomeAssistant) -> None:
    """Start the periodic NSDP discovery scan once per HA run."""
    if hass.data.get(_DISCOVERY_STARTED):
        return
    hass.data[_DISCOVERY_STARTED] = True

    async def _scan_loop() -> None:
        while True:
            await _async_run_discovery(hass)
            await asyncio.sleep(DISCOVERY_INTERVAL_SECONDS)

    hass.async_create_background_task(_scan_loop(), f"{DOMAIN}_discovery")


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Enable NSDP discovery when the integration is listed in configuration.yaml."""

    @callback
    def _start(_event: Event) -> None:
        _async_start_discovery(hass)

    # Defer the first scan until HA has started so it doesn't slow startup.
    hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STARTED, _start)
    return True


async def async_setup_entry(hass: HomeAssistant, entry: NetgearPoeConfigEntry) -> bool:
    """Set up Netgear PoE Switch from a config entry."""
    # Once any switch is configured, keep scanning to surface the others.
    if hass.is_running:
        _async_start_discovery(hass)
    else:
        hass.bus.async_listen_once(
            EVENT_HOMEASSISTANT_STARTED, lambda _e: _async_start_discovery(hass)
        )

    try:
        api = await async_detect_api(
            host=entry.data[CONF_HOST],
            password=entry.data[CONF_PASSWORD],
        )
    except NetgearError as err:
        raise ConfigEntryNotReady(
            translation_domain=DOMAIN,
            translation_key="connection_failed",
            translation_placeholders={"host": entry.data[CONF_HOST], "error": str(err)},
        ) from err

    try:
        info = await api.async_get_info()
    except NetgearAuthError as err:
        await api.async_close()
        raise ConfigEntryAuthFailed(str(err)) from err
    except NetgearError as err:
        await api.async_close()
        raise ConfigEntryNotReady(
            translation_domain=DOMAIN,
            translation_key="connection_failed",
            translation_placeholders={"host": entry.data[CONF_HOST], "error": str(err)},
        ) from err

    community = entry.data.get(CONF_COMMUNITY)
    link_monitor = (
        SnmpLinkMonitor(entry.data[CONF_HOST], community) if community else None
    )
    # Port names come from the web CGI on the first poll, after which SNMP
    # ifAlias takes over and the coordinator switches the CGI fetch back off
    # (see _apply_link_info). Disabling it up front, merely because a
    # community was configured, left the ports nameless for as long as the
    # SNMP agent stayed wedged — a known failure mode of this firmware.

    coordinator = NetgearPoeCoordinator(hass, api, link_monitor)
    await coordinator.async_config_entry_first_refresh()

    trap_mode = resolve_trap_mode(entry)
    trap_receiver: SnmpTrapReceiver | None = None
    mqtt_trap_unsub: Callable[[], None] | None = None
    if trap_mode == TRAP_MODE_LOCAL and community:
        trap_receiver = await _async_setup_traps(
            hass, entry, api, community, coordinator
        )
    elif trap_mode == TRAP_MODE_MQTT:
        mqtt_trap_unsub = await async_setup_mqtt_traps(hass, entry, coordinator)
        if community:
            await _async_register_bridge_destination(entry, api, community)

    entry.runtime_data = NetgearPoeRuntimeData(
        api=api,
        coordinator=coordinator,
        sys_name=info.name,
        model=info.model,
        firmware=info.firmware,
        sys_object_id=info.sys_object_id,
        link_monitor=link_monitor,
        trap_receiver=trap_receiver,
        mqtt_trap_unsub=mqtt_trap_unsub,
    )

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: NetgearPoeConfigEntry) -> bool:
    """Unload a config entry."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unload_ok:
        runtime = entry.runtime_data
        await runtime.api.async_close()
        if runtime.link_monitor is not None:
            await runtime.link_monitor.async_close()
        if runtime.trap_receiver is not None:
            await runtime.trap_receiver.async_stop()
        if runtime.mqtt_trap_unsub is not None:
            runtime.mqtt_trap_unsub()
    return unload_ok
