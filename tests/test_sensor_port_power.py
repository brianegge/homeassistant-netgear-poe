"""Tests for the per-port PoE power sensors and their web supplement."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from homeassistant.core import HomeAssistant
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.netgear_poe.api import NetgearError, PoeData, PoePort

from .conftest import make_poe_data, setup_integration

PORT1_POWER = "sensor.boiler_switch_port_1_driveway_cam_poe_power"
PORT2_POWER = "sensor.boiler_switch_port_2_poe_power"


def snmp_without_port_power() -> PoeData:
    """SNMP PoE data from an agent with no per-port power table."""
    return PoeData(
        ports={
            1: PoePort(port=1, admin_enabled=True, detection_status="delivering"),
            2: PoePort(port=2, admin_enabled=False, detection_status="disabled"),
        },
        consumption_watts=6.5,
    )


async def test_port_power_sensors_from_web_data(
    hass: HomeAssistant,
    mock_api: MagicMock,
    mock_config_entry: MockConfigEntry,
) -> None:
    """Each port with a power reading gets a watts sensor."""
    await setup_integration(hass, mock_config_entry)

    state = hass.states.get(PORT1_POWER)
    assert state is not None
    assert float(state.state) == 6.5
    assert state.attributes["unit_of_measurement"] == "W"
    assert state.attributes["device_class"] == "power"
    assert state.attributes["state_class"] == "measurement"
    assert float(hass.states.get(PORT2_POWER).state) == 0.0


async def test_no_port_sensors_without_power(
    hass: HomeAssistant,
    mock_api: MagicMock,
    mock_link_monitor: MagicMock,
    mock_config_entry: MockConfigEntry,
) -> None:
    """A switch that reports no per-port watts gets no empty sensors."""
    mock_link_monitor.async_get_poe_data.return_value = snmp_without_port_power()
    await setup_integration(hass, mock_config_entry)

    assert hass.states.get(PORT1_POWER) is None
    mock_api.async_get_data.assert_not_called()


async def test_web_supplement_fills_snmp_gaps_at_its_own_pace(
    hass: HomeAssistant,
    mock_api: MagicMock,
    mock_link_monitor: MagicMock,
    mock_config_entry: MockConfigEntry,
) -> None:
    """SNMP without per-port power: watts come from a periodic web read.

    The web read happens on the first poll, is reused by polls within the
    interval, and is repeated once the interval has passed.
    """
    mock_api.supports_web_port_power = True
    mock_link_monitor.async_get_poe_data.side_effect = lambda: snmp_without_port_power()
    clock = [1000.0]
    with patch(
        "custom_components.netgear_poe.time.monotonic", side_effect=lambda: clock[0]
    ):
        await setup_integration(hass, mock_config_entry)
        coordinator = mock_config_entry.runtime_data.coordinator
        assert mock_api.async_get_data.await_count == 1
        assert float(hass.states.get(PORT1_POWER).state) == 6.5

        mock_api.async_get_data.return_value = make_poe_data(port_2_enabled=True)
        mock_api.async_get_data.return_value.ports[1].power_watts = 7.0
        clock[0] += 60
        await coordinator.async_refresh()
        await hass.async_block_till_done()
        assert mock_api.async_get_data.await_count == 1
        assert float(hass.states.get(PORT1_POWER).state) == 6.5

        clock[0] += 300
        await coordinator.async_refresh()
        await hass.async_block_till_done()
        assert mock_api.async_get_data.await_count == 2
        assert float(hass.states.get(PORT1_POWER).state) == 7.0


async def test_failed_web_supplement_keeps_last_reading(
    hass: HomeAssistant,
    mock_api: MagicMock,
    mock_link_monitor: MagicMock,
    mock_config_entry: MockConfigEntry,
) -> None:
    """A busy web UI keeps the last watts rather than blanking them."""
    mock_api.supports_web_port_power = True
    mock_link_monitor.async_get_poe_data.side_effect = lambda: snmp_without_port_power()
    clock = [1000.0]
    with patch(
        "custom_components.netgear_poe.time.monotonic", side_effect=lambda: clock[0]
    ):
        await setup_integration(hass, mock_config_entry)
        coordinator = mock_config_entry.runtime_data.coordinator

        mock_api.async_get_data.side_effect = NetgearError("busy")
        clock[0] += 400
        await coordinator.async_refresh()
        await hass.async_block_till_done()

    assert coordinator.last_update_success
    assert float(hass.states.get(PORT1_POWER).state) == 6.5
