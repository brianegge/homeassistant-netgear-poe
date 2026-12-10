"""Constants for the Netgear PoE Switch integration."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

DOMAIN: Final = "netgear_poe"

CONF_COMMUNITY: Final = "community"
CONF_ENABLE_TRAPS: Final = "enable_traps"  # legacy bool; superseded by trap_mode
CONF_TRAP_MODE: Final = "trap_mode"
CONF_TRAP_BRIDGE_HOST: Final = "trap_bridge_host"
CONF_TRAP_TOPIC: Final = "trap_topic"

TRAP_MODE_LOCAL: Final = "local"
TRAP_MODE_MQTT: Final = "mqtt"
TRAP_MODE_DISABLED: Final = "disabled"
TRAP_MODES: Final[list[str]] = [TRAP_MODE_LOCAL, TRAP_MODE_MQTT, TRAP_MODE_DISABLED]

# Base topic of the snmptrap2mqtt bridge feeding TRAP_MODE_MQTT.
DEFAULT_TRAP_TOPIC: Final = "snmptrap2mqtt"

SERVICE_SET_PORT_NAME: Final = "set_port_name"
SERVICE_GET_VLAN_MEMBERSHIP: Final = "get_vlan_membership"
SERVICE_SET_VLAN_MEMBERSHIP: Final = "set_vlan_membership"
SERVICE_SET_PORT_SPEED: Final = "set_port_speed"

# HA-facing choices for set_port_speed; switch.py strips the "M" suffix
# before handing the bare rate to the API layer.
PORT_SPEEDS: Final[list[str]] = ["auto", "10M", "100M", "1000M"]
PORT_DUPLEXES: Final[list[str]] = ["auto", "half", "full"]

# HA-facing names for the api.py VLAN_* membership states (and read-only
# "dynamic" for state 3, which writes map to "none" like the switch UI does).
VLAN_MEMBERSHIP_NONE: Final = "none"
VLAN_MEMBERSHIP_UNTAGGED: Final = "untagged"
VLAN_MEMBERSHIP_TAGGED: Final = "tagged"
VLAN_MEMBERSHIP_DYNAMIC: Final = "dynamic"
VLAN_MEMBERSHIP_STATES: Final[list[str]] = [
    VLAN_MEMBERSHIP_NONE,
    VLAN_MEMBERSHIP_UNTAGGED,
    VLAN_MEMBERSHIP_TAGGED,
]

SCAN_INTERVAL_SECONDS: Final = 30
# Some switches (GS728TPPv3) answer PoE over SNMP but have no per-port power
# table; on those, per-port watts come from one web poe_port read this often
# rather than on every poll, keeping routine polls off the web server.
PORT_POWER_WEB_INTERVAL_SECONDS: Final = 300

# How long a web session may sit unused before a poll logs it out: enough for
# the next step of a multi-request write to reuse the session. Operations in
# flight hold the session themselves (see holds_web_session), however long
# they take, so this window does not have to outlast them.
WEB_SESSION_IDLE_SECONDS: Final = 20

# Consecutive PoE-read failures (while the switch is otherwise reachable) before
# the "PoE controller stalled" problem sensor turns on. A wedged PoE controller
# is a firmware fault a cold power-cycle clears; requiring two polls avoids
# flagging a single transient timeout.
POE_STALL_THRESHOLD: Final = 2

# NSDP discovery: switches answer probabilistically, so each scan runs a while.
DISCOVERY_SCAN_SECONDS: Final = 45
DISCOVERY_INTERVAL_SECONDS: Final = 600

PLATFORMS: Final[list[str]] = [
    "binary_sensor",
    "button",
    "sensor",
    "switch",
    "update",
]


@dataclass(frozen=True)
class FirmwareRelease:
    """A firmware release Netgear ships for a switch model."""

    version: str
    # Direct download; Netgear zips the flashable .stk with its release notes.
    url: str | None = None
    # Human-readable release notes (KB article).
    notes_url: str | None = None
    # Reported by the switch's own online check rather than this map: the
    # switch fetches and verifies the image itself, so Install asks it to
    # (see async_install_online_firmware) instead of downloading `url`.
    online: bool = False


# How often to ask a switch with an online firmware check (the aj4 UI's
# file_fwUpdateCheck) whether Netgear has shipped something newer. Each check
# takes one of the switch's few web sessions and reaches out to Netgear.
FIRMWARE_CHECK_INTERVAL_HOURS: Final = 6


# Latest firmware per model, maintained by hand from Netgear's download pages.
# Keyed by SNMP sysObjectID (model-exact) with the clean model name as a
# fallback key. When a switch matches, HA surfaces an "update available" if it
# is running something older. Bump these as Netgear ships releases; an unknown
# model just reports "up to date" (never a false alarm).
#
# Take the sysObjectID from the KB article's *exact* model list, not from a
# family name: entries here choose the image the update entity downloads and
# writes to a live switch, so a wrong key flashes the wrong hardware. Netgear
# ships GS110TP, GS110TPv2 and GS110TPv3 as different products under one
# family, and the v3 is different silicon that answers the JSON CGI API.
LATEST_FIRMWARE: Final[dict[str, FirmwareRelease]] = {
    # GS108Tv2 — still current, unlike the GS110TP (v1) it used to share a
    # release with; 5.4.2.36 names GS108Tv2 and GS110TPv2 only.
    "1.3.6.1.4.1.4526.100.4.18": FirmwareRelease(
        version="5.4.2.36",
        url=(
            "https://www.downloads.netgear.com/files/GDC/GS110TP/"
            "GS108Tv2_GS110TPv2_V5.4.2.36.zip"
        ),
        notes_url=(
            "https://kb.netgear.com/000064041/"
            "GS110TPv2-GS108Tv2-Firmware-Version-5-4-2-36"
        ),
    ),
    # GS110TP (v1) — 5.4.2.35 is the last release for this hardware. Do NOT
    # bump to 5.4.2.36: that article covers GS108Tv2 and GS110TP*v2*, and a
    # v1 reports "GS110TP" with this sysObjectID. Netgear only publishes
    # GS108Tv2_GS110TPv2_V5.4.2.36.zip — there is no v1 build of it.
    "1.3.6.1.4.1.4526.100.4.19": FirmwareRelease(
        version="5.4.2.35",
        url=(
            "https://www.downloads.netgear.com/files/GDC/GS110TP/"
            "GS108Tv2_GS110TP_V5.4.2.35.zip"
        ),
        notes_url=(
            "https://kb.netgear.com/000062837/"
            "GS110TP-GS108Tv2-Firmware-Version-5-4-2-35"
        ),
    ),
    # GS728TP (v1) — xui firmware, same 6.0.1.x line as the GS516TP; one zip
    # covers GS728TP/GS728TPP/GS752TP.
    "1.3.6.1.4.1.4526.100.4.25": FirmwareRelease(
        version="6.0.1.30",
        url=(
            "https://www.downloads.netgear.com/files/GDC/GS728TP/"
            "GS728TP_GS728TPP_GS752TP_V6.0.1.30.zip"
        ),
        notes_url=(
            "https://kb.netgear.com/000062486/"
            "GS728TP-GS728TPP-GS752TP-Firmware-Version-6-0-1-30"
        ),
    ),
    # GS516TP
    "1.3.6.1.4.1.4526.100.4.29": FirmwareRelease(
        version="6.0.1.30",
        url=(
            "https://www.downloads.netgear.com/files/GDC/GS516TP/GS516TP_V6.0.1.30.zip"
        ),
        notes_url="https://kb.netgear.com/000062485/GS516TP-Firmware-Version-6-0-1-30",
    ),
    # GS310TP on early 1.0.0.x firmware reports this sysObjectID (a switch on
    # 1.0.0.9 answers ...4.48 where its 1.0.1.x+ siblings answer ...4.53); the
    # same GS308T/GS310TP release applies.
    "1.3.6.1.4.1.4526.100.4.48": FirmwareRelease(
        version="1.0.5.12",
        url=(
            "https://www.downloads.netgear.com/files/GDC/GS308T/"
            "GS308T_GS310TP_V1.0.5.12.zip"
        ),
        notes_url=(
            "https://kb.netgear.com/000065851/GS308T-GS310TP-Firmware-Version-1-0-5-12"
        ),
    ),
    # GS308T / GS310TP (S350 hardware answering the JSON CGI API, which has no
    # install path — this entry only surfaces "update available" with notes).
    "1.3.6.1.4.1.4526.100.4.53": FirmwareRelease(
        version="1.0.5.12",
        url=(
            "https://www.downloads.netgear.com/files/GDC/GS308T/"
            "GS308T_GS310TP_V1.0.5.12.zip"
        ),
        notes_url=(
            "https://kb.netgear.com/000065851/GS308T-GS310TP-Firmware-Version-1-0-5-12"
        ),
    ),
    # GS324T / GS324TP (S350). Netgear ships one image for both, from the
    # GS324T directory.
    "1.3.6.1.4.1.4526.100.4.55": FirmwareRelease(
        version="1.0.0.44",
        url=(
            "https://www.downloads.netgear.com/files/GDC/GS324T/"
            "GS324Tv1_GS324TPv1_V1.0.0.44.zip"
        ),
        notes_url=(
            "https://kb.netgear.com/000066439/GS324T-GS324TP-Firmware-Version-1-0-0-44"
        ),
    ),
    # GS108Tv3 / GS110TPv3 / GS110TPP — one zip for the family.
    "1.3.6.1.4.1.4526.100.4.58": FirmwareRelease(
        version="7.1.1.13",
        url=(
            "https://www.downloads.netgear.com/files/GDC/GS108Tv3/"
            "GS108Tv3_GS110TPv3_GS110TPPv1_V7.1.1.13.zip"
        ),
        notes_url=(
            "https://kb.netgear.com/000070462/"
            "GS108Tv3-GS110TPv3-GS110TPP-Firmware-Version-7-1-1-13"
        ),
    ),
    # GS728TPv3 / GS728TPPv3 / GS752TPv3 / GS752TPPv3 — one zip for the family.
    # Only a fallback: these switches answer the online check, which tracks
    # new releases without this entry being bumped.
    "1.3.6.1.4.1.4526.100.4.69": FirmwareRelease(
        version="6.2.1.41",
        url=(
            "https://www.downloads.netgear.com/files/GDC/GS728TPPv3/"
            "GS728TPv3_GS728TPPv3_GS752TPv3_GS752TPPv3_V6.2.1.41.zip"
        ),
        notes_url="https://kb.netgear.com/000070848/",
    ),
}
