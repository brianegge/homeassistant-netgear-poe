"""Sensor platform for Netgear PoE power consumption."""

from __future__ import annotations

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorStateClass,
)
from homeassistant.const import UnitOfPower
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from . import NetgearPoeConfigEntry, NetgearPoeCoordinator
from .entity import NetgearPoeEntity, NetgearPoePortEntity

PARALLEL_UPDATES = 1


async def async_setup_entry(
    hass: HomeAssistant,
    entry: NetgearPoeConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up the total and per-port PoE power sensors.

    A port gets a power sensor once the switch reports watts for it (over
    SNMP, or the periodic web read on switches whose agent has no per-port
    power), so ports are added as that data first appears.
    """
    coordinator = entry.runtime_data.coordinator
    if coordinator.data.consumption_watts is not None:
        async_add_entities([NetgearPoePowerSensor(coordinator, entry)])

    known: set[int] = set()

    @callback
    def _async_add_port_sensors() -> None:
        data = coordinator.data
        if data is None:
            return
        new = [
            NetgearPoePortPowerSensor(coordinator, entry, port)
            for port, port_data in sorted(data.ports.items())
            if port not in known and port_data.power_watts is not None
        ]
        known.update(sensor.port for sensor in new)
        if new:
            async_add_entities(new)

    _async_add_port_sensors()
    entry.async_on_unload(coordinator.async_add_listener(_async_add_port_sensors))


class NetgearPoePowerSensor(NetgearPoeEntity, SensorEntity):
    """Total PoE power delivered by the switch."""

    _attr_translation_key = "poe_power"
    _attr_device_class = SensorDeviceClass.POWER
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_native_unit_of_measurement = UnitOfPower.WATT

    def __init__(
        self, coordinator: NetgearPoeCoordinator, entry: NetgearPoeConfigEntry
    ) -> None:
        """Initialize."""
        super().__init__(coordinator, entry)
        self._attr_unique_id = f"{entry.entry_id}_poe_power"

    @property
    def native_value(self) -> int | None:
        """Return total PoE consumption in watts."""
        return self.coordinator.data.consumption_watts


class NetgearPoePortPowerSensor(NetgearPoePortEntity, SensorEntity):
    """PoE power one port is delivering.

    Some switches only report this over the web UI, read every few minutes
    (PORT_POWER_WEB_INTERVAL_SECONDS) rather than every poll; the value is
    meant for history and power profiling, not fast reaction.
    """

    _attr_device_class = SensorDeviceClass.POWER
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_native_unit_of_measurement = UnitOfPower.WATT
    _attr_suggested_display_precision = 1
    _name_suffix = "PoE power"

    def __init__(
        self,
        coordinator: NetgearPoeCoordinator,
        entry: NetgearPoeConfigEntry,
        port: int,
    ) -> None:
        """Initialize."""
        super().__init__(coordinator, entry, port)
        self._attr_unique_id = f"{entry.entry_id}_port_{port}_poe_power"

    @property
    def port(self) -> int:
        """The switch port this sensor measures."""
        return self._port

    @property
    def native_value(self) -> float | None:
        """Return the port's PoE draw in watts."""
        port_data = self.port_data
        return port_data.power_watts if port_data is not None else None
