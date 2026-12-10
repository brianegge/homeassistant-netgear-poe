"""HTTP client for Netgear Smart Managed Pro switches (Realtek RTL83xx web API).

The GS728TPv2 (firmware 6.x) exposes a JSON CGI API at /cgi/get.cgi and
/cgi/set.cgi. Authentication posts an obfuscated password to
cmd=home_loginAuth, then all writes carry an RSA-encrypted session token in
the X-CSRF-XSID header. Protocol reference: https://github.com/tai/gs310tp

Two login handshakes exist across firmware revisions. Older firmware (e.g.
GS310TP 1.0.1.x) treats home_loginAuth as establishing the session and returns
the session token from a follow-up GET home_loginStatus. Newer firmware (e.g.
GS310TP 1.0.5.x, GS728TPPv3 6.2.x) instead returns an authId from
home_loginAuth and expects it POSTed back to home_loginStatus to obtain the
token. Newer firmware also renamed the request-integrity query parameter from
hash to bj4; async_login detects which the switch wants and both drivers reuse
the same md5(query) value.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import json
import logging
import re
import secrets
import time
from base64 import b64decode, b64encode
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine
from dataclasses import dataclass, field
from hashlib import md5
from typing import Any, Final
from urllib.parse import quote

import aiohttp

from ._upload import _multipart_upload_body
from .const import WEB_SESSION_IDLE_SECONDS

_LOGGER = logging.getLogger(__name__)

# The two CGI endpoints every command goes through (reads vs. writes).
_GET_CGI = "get.cgi"
_SET_CGI = "set.cgi"

# Firmware install. The switch writes flash while the upload POST is in flight
# and then reports progress only as coarse state strings, so the byte upload
# drives the progress bar and the flash-write phase is polled without a percent.
# The image is POSTed to a bare httpupload.cgi (no query string);
# get.cgi?cmd=file_http_download is only the precheck. The directory varies by
# model — GS310TP uses /cgi-bin/httpupload.cgi, GS728TPPv3 /cgi/httpupload.cgi —
# so the path is read from the switch's own upload form (see _async_upload_path).
_DEFAULT_UPLOAD_PATH = "/cgi-bin/httpupload.cgi"
_UPLOAD_FORM_PAGE = "html/maintain_download_http.html"
_UPLOAD_PATH_RE = re.compile(r"""["'](/[^"']*httpupload\.cgi)["']""")

_FIRMWARE_UPLOAD_TIMEOUT = 600
_DOWNLOAD_STATUS_POLL_SECONDS = 3
# 600 s / 3 s: a flash write can take several minutes on these switches.
_DOWNLOAD_STATUS_ATTEMPTS = 200
# The post-reboot version poll: a reboot is ~a minute, so wait comfortably past.
_REBOOT_POLL_SECONDS = 5
_REBOOT_POLL_ATTEMPTS = 60


def _insecure_connector() -> aiohttp.TCPConnector:
    """A connector for HTTPS switches, which present a self-signed certificate.

    The management interface is on the local network and identified by IP, so
    certificate verification would only ever fail on the self-signed cert;
    disabling it is what a browser reaching this UI does too.
    """
    return aiohttp.TCPConnector(ssl=False)


class NetgearError(Exception):
    """Request to the switch failed.

    `status` carries the HTTP status when the failure came from a response
    (None for timeouts, connection resets and non-HTTP errors), so callers can
    react to a specific code without re-parsing the message.
    """

    status: int | None = None


class NetgearAuthError(NetgearError):
    """Authentication failed."""


def encode_password(password: str) -> str:
    """Obfuscate the password into Netgear's 320-char login format.

    Password characters are placed in reverse order at every 7th position,
    the length is embedded at fixed offsets, and the rest is random filler.
    """
    chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    buf = [secrets.choice(chars) for _ in range(320)]
    for i, ch in enumerate(reversed(password)):
        buf[6 + 7 * i] = ch
    buf[122] = str(len(password) // 10)
    buf[288] = str(len(password) % 10)
    return "".join(buf)


def rsa_encrypt(message: str, exponent_hex: str, modulus_hex: str) -> str:
    """RSA-encrypt with PKCS#1 v1.5 padding, compatible with jsbn rsa.js.

    Returns base64 of the big-endian ciphertext, as the switch expects in
    the X-CSRF-XSID header.
    """
    n = int(modulus_hex, 16)
    e = int(exponent_hex, 16)
    k = (n.bit_length() + 7) // 8

    data = message.encode()
    if len(data) > k - 11:
        raise NetgearError("RSA message too long")
    padding = bytes(secrets.randbelow(255) + 1 for _ in range(k - 3 - len(data)))
    block = b"\x00\x02" + padding + b"\x00" + data
    cipher = pow(int.from_bytes(block, "big"), e, n)
    return b64encode(cipher.to_bytes(k, "big")).decode()


def form_body(fields: dict[str, Any]) -> str:
    """Build the odd JSON body the API expects: {"_ds=1&k=v&_de=1":{}}."""
    parts = "&".join(f"{k}={v}" for k, v in fields.items())
    return '{"_ds=1&' + parts + '&_de=1":{}}'


@dataclass
class SwitchInfo:
    """Identity of the switch."""

    name: str
    model: str
    firmware: str = ""
    # SNMP sysObjectID (e.g. "1.3.6.1.4.1.4526.100.4.29"); a model-exact key.
    sys_object_id: str = ""


@dataclass
class PoePort:
    """State of a single PoE port."""

    port: int
    admin_enabled: bool
    detection_status: str = "searching"
    power_watts: float | None = None
    alias: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class PoeData:
    """State of the switch."""

    ports: dict[int, PoePort] = field(default_factory=dict)
    consumption_watts: float | None = None
    # Per-port link state from SNMP; empty when SNMP is unavailable
    link: dict[int, bool] = field(default_factory=dict)
    # SNMP ifAlias for every port, PoE or not — names the link sensors of
    # ports that have no PoE data (and so no PoePort.alias).
    port_names: dict[int, str] = field(default_factory=dict)


# 802.1Q membership states, as the vlan_membership CGI encodes them. Reads can
# also return 3 (a dynamically-learned member, e.g. GVRP); the switch's own UI
# posts those back as 0, so writes here do the same.
VLAN_NOT_MEMBER: Final = 0
VLAN_UNTAGGED: Final = 1
VLAN_TAGGED: Final = 2


@dataclass
class VlanMembership:
    """802.1Q membership of every port and LAG in one VLAN.

    States are keyed by 1-based front-panel port / LAG number and hold the
    VLAN_* constants above (reads may also hold 3 for a dynamic member).
    `vlans` lists every VLAN configured on the switch, as returned alongside
    the membership read.
    """

    vid: int
    name: str
    ports: dict[int, int]
    lags: dict[int, int]
    vlans: list[int] = field(default_factory=list)


async def apply_vlan_port_change(
    get_membership: Callable[[int], Awaitable[VlanMembership]],
    set_membership: Callable[[VlanMembership], Awaitable[None]],
    lock: asyncio.Lock,
    vid: int,
    port: int,
    state: int,
) -> VlanMembership:
    """Change one port's VLAN membership, preserving every other port.

    Shared by the JSON and legacy clients: read the map, change the one
    port, write the whole map back, then re-read to verify — all under
    `lock` so concurrent single-port changes can't each start from the same
    map and clobber one another. Returns the re-read membership.
    """
    async with lock:
        membership = await get_membership(vid)
        if port not in membership.ports:
            raise NetgearError(f"Port {port} not found in VLAN membership")
        membership.ports[port] = state
        await set_membership(membership)
        after = await get_membership(vid)
    if after.ports.get(port) != state:
        raise NetgearError(
            f"VLAN {vid} membership of port {port} did not stick "
            f"(wanted {state}, switch reports {after.ports.get(port)})"
        )
    return after


@dataclass
class DualImageStatus:
    """What each firmware slot holds and which one the switch is running.

    Both firmware-capable generations keep two flash slots and boot whichever
    is marked next-active, so an upgrade writes to the inactive one and the
    running image stays as a rollback.
    """

    versions: dict[str, str]  # {"image1": "5.4.2.35", "image2": "5.4.2.33"}
    current_active: str  # the slot the switch booted from
    next_active: str  # the slot it will boot next

    @property
    def inactive(self) -> str:
        """The slot that is safe to overwrite."""
        return "image2" if self.current_active == "image1" else "image1"


class IdleWebSession:
    """Mixin letting a web backend drop a session it is only holding idle.

    Reads now come over SNMP (see the coordinator), so a web session exists
    only to change something and otherwise sits unused until the switch's
    short idle timeout evicts it — which is what left a stale session able to
    answer a write with an empty/unauthenticated reply. The design is to hold
    a session only while it is being used: each backend marks the operations
    that use the web UI with ``holds_web_session`` and the coordinator calls
    ``async_release_idle_session`` after a poll that did not touch the web UI,
    which logs the session out once nothing is using it and it has been unused
    for ``WEB_SESSION_IDLE_SECONDS``.

    An operation in flight keeps its session however long it runs. The idle
    clock alone could not promise that: a write on a slow switch (login, an
    attempt, a re-login) or a firmware install outlasts any fixed window.
    """

    def __init__(self) -> None:
        # time.monotonic() when the session was last used; 0.0 means "never
        # used", which reads as long-idle so a release before any use is a
        # no-op logout.
        self._last_web_use = 0.0
        # Operations holding the session right now (see holds_web_session).
        self._web_users = 0
        # Held while a release logs out, so a request that starts meanwhile
        # waits and logs in afresh instead of riding the dying session (and
        # having its new session forgotten when the logout finishes).
        self._release_lock = asyncio.Lock()

    def _note_web_use(self) -> None:
        """Record that the web session was just used."""
        self._last_web_use = time.monotonic()

    @contextlib.asynccontextmanager
    async def _web_session_in_use(self) -> AsyncIterator[None]:
        """Keep the session from being released for the duration."""
        async with self._release_lock:
            self._web_users += 1
        try:
            yield
        finally:
            self._web_users -= 1
            # Stamped when the operation ends, not when it starts, so the
            # idle window is measured from the last moment it was needed.
            self._note_web_use()

    async def async_logout(self) -> None:
        """End the web session. Each backend implements its own request."""
        raise NotImplementedError

    async def async_release_idle_session(self) -> None:
        """Log out unless the web session is in use or was used just now."""
        if self._web_users:
            return
        if time.monotonic() - self._last_web_use < WEB_SESSION_IDLE_SECONDS:
            return
        async with self._release_lock:
            # An operation may have taken the session while this waited.
            if self._web_users:
                return
            await self.async_logout()


def holds_web_session[**P, R](
    func: Callable[P, Coroutine[Any, Any, R]],
) -> Callable[P, Coroutine[Any, Any, R]]:
    """Mark an IdleWebSession method as using the web session while it runs.

    Covers whole operations, not just single requests: a firmware install
    posts its upload directly and then waits, and must not be logged out by
    a refresh that lands in between.
    """

    @functools.wraps(func)
    async def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        this: IdleWebSession = args[0]  # type: ignore[assignment]
        async with this._web_session_in_use():
            return await func(*args, **kwargs)

    return wrapper


class NetgearPoeApi(IdleWebSession):
    """Async client for PoE control over the switch's web API."""

    # Flash firmware via the file_http_download / file_dualConf / sys_reboot
    # CGI commands (see async_install_firmware). Inherited by NetgearJsonV2Api.
    supports_firmware_install = True
    # 802.1Q membership read/write via the vlan_membership CGI command
    # (verified live on a GS728TPPv3 6.2.x; both JSON generations share their
    # command set). The other web UI generations don't implement it yet.
    supports_vlan_membership = True
    # Link speed/duplex configuration. Only the aj4 generation implements it
    # so far: this firmware's port-edit form (port_portEdit) does echo
    # adminSpeed/adminDuplex, but the labels a forced speed posts are
    # unverified on a live switch, so guessing here could rewrite a port's
    # link config wrong. See NetgearJsonV2Api.async_set_port_speed.
    supports_port_speed = False
    # The poe_port read carries per-port milliwatts (verified on a GS728TPPv3
    # 6.2.x), so the coordinator can fill in watts that SNMP lacks. Off on the
    # other generations: the xui GS728TP's PoE page is the one that hangs.
    supports_web_port_power = True

    def __init__(
        self,
        host: str,
        password: str,
        session: aiohttp.ClientSession | None = None,
        use_https: bool = False,
    ) -> None:
        super().__init__()
        self.host = host
        self._password = password
        self._session = session
        self._owns_session = session is None
        # Some switches are configured to force HTTPS (and redirect HTTP to it);
        # detection records which so every request uses the right scheme.
        self.use_https = use_https
        self._scheme = "https" if use_https else "http"
        # The query-integrity parameter name: newer firmware wants "bj4", older
        # accepts either; async_login falls back to "hash" if "bj4" is rejected.
        self._hash_param = "bj4"
        self._xsid_header: str | None = None
        # Firmware-upload CGI path; probed from the switch's form on first use.
        self._upload_path: str | None = None
        self._login_lock = asyncio.Lock()
        # Serializes the VLAN membership read-modify-write so concurrent
        # single-port changes can't each start from the same map and clobber
        # one another (see async_set_vlan_port_membership).
        self._vlan_lock = asyncio.Lock()
        # Serializes port-row edits (rename, speed): each reads the row and
        # echoes its other settings back, so concurrent edits of the same
        # switch could otherwise restore stale values over one another.
        self._port_edit_lock = asyncio.Lock()
        self._port_names: dict[int, str] = {}
        self._poll_count = 0
        # Fetch port names over the web CGI; disabled when SNMP (ifAlias) is
        # the name source, to avoid an extra web login per refresh.
        self.web_port_names_enabled = True
        # LAG slot count for splitting port-indexed arrays; read once from
        # home_home (see _async_lag_count).
        self._lag_count: int | None = None

    def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None:
            self._session = aiohttp.ClientSession(
                cookie_jar=aiohttp.CookieJar(unsafe=True),
                timeout=aiohttp.ClientTimeout(total=15),
                # These switches present a self-signed certificate over HTTPS.
                connector=_insecure_connector() if self.use_https else None,
            )
        return self._session

    def _form_body(self, fields: dict[str, Any]) -> str:
        """Build a set.cgi body; a subclass hook for firmware that adds
        generation-specific fields (e.g. the aj4 UI's rotating xsrf token)."""
        return form_body(fields)

    def _parse_sess(self, sess: str) -> tuple[str, str, str]:
        """Split the b64-decoded session into (tabid, exponent, modulus).

        This firmware's home.html slices substring(37, length-1) — the last
        byte of the session blob is not part of the modulus. The aj4 UI keeps
        the whole remainder and overrides this.
        """
        return sess[:32], sess[32:37], sess[37:-1]

    def _login_auth_ok(self, result: dict[str, Any]) -> bool:
        """Whether the home_loginAuth response accepted the password post."""
        return result.get("status") == "ok"

    def _url(self, cgi: str, cmd: str, params: dict[str, Any] | None = None) -> str:
        query = f"cmd={cmd}"
        for key, value in (params or {}).items():
            query += f"&{key}={value}"
        query += f"&dummy={int(time.time() * 1000)}"
        checksum = md5(query.encode()).hexdigest()
        return (
            f"{self._scheme}://{self.host}/cgi/{cgi}"
            f"?{query}&{self._hash_param}={checksum}"
        )

    async def _request(
        self,
        cgi: str,
        cmd: str,
        body: str | None = None,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        session = self._get_session()
        headers = {}
        if self._xsid_header:
            headers["X-CSRF-XSID"] = self._xsid_header
        try:
            if body is None:
                resp = await session.get(self._url(cgi, cmd, params), headers=headers)
            else:
                headers["Content-Type"] = "application/json"
                resp = await session.post(
                    self._url(cgi, cmd, params), data=body, headers=headers
                )
            resp.raise_for_status()
            try:
                return await resp.json(content_type=None)
            except UnicodeDecodeError:
                # Some status reads pad a field with uninitialised bytes (the
                # aj4 file_fwDownloadStatus "msg" when idle); the JSON itself
                # is fine, so decode leniently rather than lose the reply.
                return json.loads(await resp.text(errors="replace"))
        except ValueError as err:
            # e.g. an HTML login page from firmware this driver doesn't speak
            raise NetgearError(f"Non-JSON response to {cmd}: {err}") from err
        except (aiohttp.ClientError, TimeoutError) as err:
            error = NetgearError(f"Request {cmd} failed: {err}")
            if isinstance(err, aiohttp.ClientResponseError):
                error.status = err.status
            raise error from err

    async def async_probe(self) -> bool:
        """Whether the host serves the JSON CGI at all (no auth needed).

        Generation detection falls through to this client for any web UI it
        doesn't recognize, so NSDP discovery calls this to confirm the CGI
        actually answers before offering the switch for setup. The two login
        dialects expose different unauthenticated reads (verified on real
        switches): newer firmware (GS728TPPv3 6.2.x, GS310TP 1.0.2.x)
        answers GET home_login with bj4, older firmware (GS310TP 1.0.0.x)
        answers GET home_loginStatus with hash — each 4xx/5xxes the other.
        """
        try:
            await self._request(_GET_CGI, "home_login")
            return True
        except NetgearError:
            pass
        self._hash_param = "hash"
        try:
            await self._request(_GET_CGI, "home_loginStatus")
            return True
        except NetgearError:
            return False

    async def async_login(self) -> None:
        """Authenticate and store the CSRF session header.

        Handles both firmware login handshakes (see the module docstring): the
        password post returns either a ready session or an authId that must be
        posted back. The follow-up loops because the switch can take a moment
        to mark the session ready.
        """
        self._xsid_header = None
        result = await self._login_auth()
        if not self._login_auth_ok(result):
            raise NetgearAuthError(f"Login rejected: {result}")
        # Newer firmware returns an authId to hand back to home_loginStatus;
        # older firmware establishes the session here and answers a plain GET.
        auth_id = result.get("authId")

        for _ in range(5):
            if auth_id:
                status = await self._request(
                    _SET_CGI,
                    "home_loginStatus",
                    self._form_body({"authId": auth_id, "xsrf": "undefined"}),
                )
            else:
                status = await self._request(_GET_CGI, "home_loginStatus")
            data = status.get("data", {})
            if data.get("status") == "ok" and data.get("sess"):
                sess = b64decode(data["sess"]).decode()
                tabid, expo, modulus = self._parse_sess(sess)
                self._xsid_header = rsa_encrypt(tabid, expo, modulus)
                return
            if str(data.get("status", "")).lower() == "fail":
                raise NetgearAuthError("Login failed (wrong password?)")
            await asyncio.sleep(1)
        raise NetgearAuthError("Login failed: no session granted (wrong password?)")

    async def _login_auth(self) -> dict[str, Any]:
        """Post the password, tolerating the two request-parameter spellings.

        Newer firmware rejects the legacy "hash" query parameter (400); older
        firmware accepts either. Try the modern "bj4" first, and only when the
        switch rejects it with a 400 flip to "hash" and cache the result so
        every later request uses the spelling that works. Any other failure
        (timeout, reset, server error) is re-raised unchanged — flipping the
        parameter on those would leave a "bj4" switch stuck on "hash".
        """
        body = self._form_body({"pwd": encode_password(self._password)})
        try:
            return await self._request(_SET_CGI, "home_loginAuth", body)
        except NetgearError as err:
            if err.status != 400 or self._hash_param != "bj4":
                raise
            self._hash_param = "hash"
            return await self._request(_SET_CGI, "home_loginAuth", body)

    @holds_web_session
    async def _authed_request(
        self,
        cgi: str,
        cmd: str,
        body: str | None = None,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Request with automatic (re)login."""
        async with self._login_lock:
            if self._xsid_header is None:
                await self.async_login()
        result = await self._request(cgi, cmd, body, params)
        if _is_auth_failure(result):
            async with self._login_lock:
                await self.async_login()
            result = await self._request(cgi, cmd, body, params)
            if _is_auth_failure(result):
                raise NetgearAuthError(f"Re-login failed for {cmd}: {result}")
        return result

    async def _async_read_port_config(self) -> dict[str, Any]:
        """Read port_port, forcing one re-login if no port list comes back.

        An evicted session answers with a payload `_is_auth_failure` doesn't
        recognise, so `_authed_request` sees nothing to retry. Dropping the
        cached session header makes the next call log in again — the same
        thing a config entry reload used to be needed for.
        """
        result = await self._authed_request(_GET_CGI, "port_port")
        if _port_config_rows(result):
            return result
        _LOGGER.debug(
            "No port list from %s; retrying once with a fresh login", self.host
        )
        async with self._login_lock:
            self._xsid_header = None
        return await self._authed_request(_GET_CGI, "port_port")

    async def _async_fetch_port_names(self, retries: int = 0) -> dict[int, str]:
        """Return {port: assigned description} from the port config page.

        Entity names are set from the first poll, so the initial fetch retries
        to ride out a transient switch error (login throttle, a stray 502).

        The rows are located the tolerant way the PoE table is rather than
        under a hardcoded "ports" key, and the description is read under any
        spelling the generations use. A response that parses but yields no
        names is reported with the keys the rows actually carried: the failure
        is otherwise completely silent and leaves every port named "Port N".
        """
        last_exc: NetgearError | None = None
        unnamed: list[dict[str, Any]] = []
        for attempt in range(retries + 1):
            try:
                result = await self._authed_request(_GET_CGI, "port_port")
            except NetgearError as err:
                last_exc = err
            else:
                rows = _port_rows(result)
                names: dict[int, str] = {}
                for index, row in enumerate(rows):
                    descp = _row_port_name(row)
                    if descp:
                        names[_row_port_index(row, index + 1)] = descp
                if names:
                    return names
                unnamed = rows
            if attempt < retries:
                await asyncio.sleep(1.5)
        # Rows that carry a known key but leave it blank are a switch with no
        # descriptions set — a real answer. Rows carrying none of the keys are
        # a parse this driver got wrong, which is the case worth reporting.
        if unnamed and not any(key in unnamed[0] for key in _PORT_NAME_KEYS):
            _LOGGER.warning(
                "Port names on %s could not be read: port_port returned %d "
                "row(s) carrying none of %s. Keys present: %s",
                self.host,
                len(unnamed),
                ", ".join(_PORT_NAME_KEYS),
                ", ".join(sorted(unnamed[0])) or "(none)",
            )
        if last_exc is not None:
            raise last_exc
        return {}

    async def async_get_data(self) -> PoeData:
        """Fetch PoE state for all ports."""
        result = await self._authed_request(_GET_CGI, "poe_port")
        rows = _port_rows(result)
        if not rows:
            raise NetgearError(f"No PoE ports in poe_port response: {result}")

        # Port names rarely change; refresh them on the first poll (with
        # retries so entities come up named) and occasionally thereafter to
        # pick up renames without a reload.
        if self.web_port_names_enabled and (
            not self._port_names or self._poll_count % 20 == 0
        ):
            initial = not self._port_names
            try:
                names = await self._async_fetch_port_names(retries=3 if initial else 0)
                if names:
                    self._port_names = names
            except NetgearError:
                if initial:
                    _LOGGER.warning(
                        "Could not fetch port names from %s; ports will be "
                        "unnamed until the next refresh",
                        self.host,
                    )
        self._poll_count += 1

        data = PoeData()
        total = 0.0
        have_power = False
        for index, row in enumerate(rows):
            port = int(row.get("port", index + 1))
            power = _row_power_watts(row)
            if power is not None:
                total += power
                have_power = True
            data.ports[port] = PoePort(
                port=port,
                admin_enabled=_row_enabled(row),
                detection_status=_parse_lang_key(
                    str(row.get("status", "unknown")), "txtPortStatus"
                ).lower(),
                power_watts=power,
                alias=self._port_names.get(port, ""),
                raw=row,
            )
        if have_power:
            data.consumption_watts = round(total, 1)
        return data

    async def async_set_port_enabled(self, port: int, enabled: bool) -> None:
        """Enable or disable PoE on a port, preserving its other settings."""
        data = await self.async_get_data()
        if port not in data.ports:
            raise NetgearError(f"Port {port} not found")
        fields = _set_fields(data.ports[port].raw, port)
        fields["state"] = 1 if enabled else 0
        result = await self._authed_request(
            _SET_CGI, "poe_port", self._form_body(fields)
        )
        if result.get("status") != "ok":
            raise NetgearError(f"PoE set failed: {result}")

    async def async_power_cycle_port(self, port: int) -> None:
        """Power cycle a port using the switch's native PoE reset."""
        data = await self.async_get_data()
        if port not in data.ports:
            raise NetgearError(f"Port {port} not found")
        fields = _set_fields(data.ports[port].raw, port)
        fields["state"] = 1
        result = await self._authed_request(
            _SET_CGI, "poe_portReset", self._form_body(fields)
        )
        if result.get("status") != "ok":
            raise NetgearError(f"PoE reset failed: {result}")

    async def async_set_port_name(self, port: int, name: str) -> None:
        """Set a port's description (the switch UI name / SNMP ifAlias).

        The edit form echoes the port's link settings alongside the new
        description, so the current port_port row is fetched first — under
        the port-edit lock, so a concurrent edit can't be echoed stale.
        """
        async with self._port_edit_lock:
            result = await self._async_read_port_config()
            row = _find_port_row(result, port)
            fields = {
                "portList": quote(str(row.get("portName", port)), safe=""),
                "descp": quote(name, safe=""),
                "adminStatus": _port_edit_value(row, "adminStatus"),
                "adminSpeed": _port_edit_value(row, "adminSpeed"),
                "adminDuplex": _port_edit_value(row, "adminDuplex"),
                "adminFlowCtrl": _port_edit_value(row, "adminFlowCtrl"),
                "xsrf": "undefined",
            }
            result = await self._authed_request(
                _SET_CGI, "port_portEdit", self._form_body(fields)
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
        """Set a port's link speed/duplex; only some generations support it.

        Callers gate on `supports_port_speed`; this base raises so an
        unsupported backend fails loudly rather than silently doing nothing.
        """
        raise NetgearError(
            f"Port speed control is not implemented for {type(self).__name__}"
        )

    async def _async_lag_count(self) -> int:
        """How many LAG slots trail the physical ports in port-indexed arrays.

        The vlan_membership read returns one flat array of ports followed by
        LAGs with no marker between them; the switch's own home.html derives
        the split from home_home's lags list, so this does the same. Cached —
        the LAG count is hardware, it never changes at runtime.
        """
        if self._lag_count is None:
            result = await self._authed_request(_GET_CGI, "home_home")
            lags = result.get("data", {}).get("lags")
            self._lag_count = len(lags) if isinstance(lags, list) else 0
        return self._lag_count

    async def async_get_vlan_membership(self, vid: int) -> VlanMembership:
        """Read which ports and LAGs are members of a VLAN, and how.

        Wire format (reverse-engineered from the switch's own
        switch_vlan_mbr.html): GET vlan_membership with a `vlan` query
        parameter answers data.ports[i].state for every port, then every
        LAG. The switch never rejects a bad VID — asked about one it does
        not have, it echoes it back with an all-zero map (observed live on a
        GS728TPPv3), and firmware that ignores the parameter answers for
        another VLAN entirely. Both are errors here, not data: the VID must
        appear in the response's own list of configured VLANs.
        """
        result = await self._authed_request(
            _GET_CGI, "vlan_membership", params={"vlan": vid}
        )
        data = result.get("data", {})
        vlans = [int(v) for v in data.get("vlans", [])]
        if vid not in vlans or int(data.get("selVid", 0)) != vid:
            raise NetgearError(
                f"VLAN {vid} is not configured on {self.host} "
                f"(configured: {vlans or 'unknown'})"
            )
        states = [int(row.get("state", 0)) for row in data.get("ports", [])]
        num_lags = min(await self._async_lag_count(), len(states))
        num_ports = len(states) - num_lags
        return VlanMembership(
            vid=vid,
            name=str(data.get("name", "")),
            ports={i + 1: state for i, state in enumerate(states[:num_ports])},
            lags={i + 1: state for i, state in enumerate(states[num_ports:])},
            vlans=vlans,
        )

    async def async_set_vlan_membership(self, membership: VlanMembership) -> None:
        """Write a VLAN's full port/LAG membership map.

        The CGI takes the whole map per write (field names vlan_<i> for
        ports, vlanLag_<i> for LAGs, both 0-indexed), so callers wanting a
        single-port change go through async_set_vlan_port_membership. Reads
        can hold state 3 for dynamically-learned members; the switch UI
        posts those back as "not a member" and so does this. PVID is a
        separate setting and is left untouched.
        """
        fields: dict[str, Any] = {"vlan": membership.vid}
        for port, state in sorted(membership.ports.items()):
            fields[f"vlan_{port - 1}"] = 0 if state == 3 else state
        for lag, state in sorted(membership.lags.items()):
            fields[f"vlanLag_{lag - 1}"] = 0 if state == 3 else state
        fields["xsrf"] = "undefined"
        result = await self._authed_request(
            _SET_CGI, "vlan_membership", self._form_body(fields)
        )
        if result.get("status") != "ok":
            raise NetgearError(f"VLAN membership set failed: {result}")

    async def async_set_vlan_port_membership(
        self, vid: int, port: int, state: int
    ) -> VlanMembership:
        """Set one port's membership in a VLAN, preserving all other ports.

        Returns the membership as re-read from the switch, so callers can
        verify the write landed. The read-modify-write is held under a lock
        so concurrent single-port changes don't clobber each other.
        """
        return await apply_vlan_port_change(
            self.async_get_vlan_membership,
            self.async_set_vlan_membership,
            self._vlan_lock,
            vid,
            port,
            state,
        )

    async def async_ensure_trap_destination(self, dest_ip: str, community: str) -> None:
        """Register an enabled v2c trap destination on the switch.

        Field names/values match the switch's Trap Configuration form:
        version 1 = SNMPv2, snmpStatus 1 = Enable. The switch tolerates a
        duplicate recipient IP, so this is safe to call on every setup.
        linkUpDown/PoE trap flags are left as configured on the switch.
        """
        await self._authed_request(
            _SET_CGI,
            "snmp_trapConfgAdd",
            self._form_body(
                {
                    "recipientsIP": dest_ip,
                    "version": 1,
                    "communityStr": community,
                    "snmpStatus": 1,
                }
            ),
        )

    async def async_get_info(self) -> SwitchInfo:
        """Return the switch's name, model and firmware version.

        Models sharing this JSON CGI API name the fields differently: the
        GS728TPv2 sends fwVer/sysObjectID, the GS310TP txtSwVer/sysObjectOid
        (and a plain txtVerModelName alongside the lang()-wrapped sysProduct).
        Read both spellings so neither generation reports blanks.
        """
        result = await self._authed_request(_GET_CGI, "sys_info")
        data = result.get("data", {})
        model = _parse_lang_key(
            str(data.get("sysProduct", "")), "txtModelDescp"
        ) or str(data.get("txtVerModelName", ""))
        return SwitchInfo(
            name=str(data.get("sysName", "")),
            model=model,
            firmware=str(data.get("fwVer") or data.get("txtSwVer") or ""),
            sys_object_id=str(
                data.get("sysObjectID") or data.get("sysObjectOid") or ""
            ).lstrip("."),
        )

    async def async_get_image_status(self) -> DualImageStatus:
        """Read the two flash slots and which one is active / boots next."""
        result = await self._authed_request(_GET_CGI, "file_dualStatus")
        return _parse_dual_status(result)

    async def _async_upload_path(self) -> str:
        """The httpupload.cgi path this switch uses, read from its upload form.

        The directory varies by model (/cgi-bin vs /cgi), so rather than guess,
        read the form's upload action once and cache it. On any trouble reading
        the page, fall back to the GS310TP default.
        """
        if self._upload_path is None:
            self._upload_path = _DEFAULT_UPLOAD_PATH
            try:
                url = f"{self._scheme}://{self.host}/{_UPLOAD_FORM_PAGE}"
                async with self._get_session().get(url) as resp:
                    resp.raise_for_status()
                    match = _UPLOAD_PATH_RE.search(await resp.text())
                    if match:
                        self._upload_path = match.group(1)
            except (aiohttp.ClientError, TimeoutError):
                _LOGGER.debug("Could not read %s; using default upload path", url)
        return self._upload_path

    async def _async_upload_firmware(
        self,
        image: bytes,
        filename: str,
        progress: Callable[[int], None] | None = None,
    ) -> None:
        """Upload a firmware image, then poll until the switch has stored it.

        Posted directly rather than through _request: the body is multipart and
        the switch writes flash while reading it, so it needs its own generous
        timeout. imgName is the constant "1" — a "standby image" indicator, not
        a slot number; the switch writes the inactive slot itself (imgName="2"
        is rejected as an invalid image). async_install_firmware then verifies
        where the image actually landed before doing anything irreversible.
        xsrf is the literal string the form carries (the real token is the
        X-CSRF-XSID header).

        The body is sent in one shot rather than chunk-streamed with progress:
        this switch resets the connection ("cannot write request body") on a
        streamed HTTPS upload, so the bar holds at its pre-upload value until
        the upload returns. `progress` is accepted for interface parity.
        """
        fields: list[tuple[str, str | None]] = [
            ("fileType", "0"),
            ("xsrf", "undefined"),
            ("imgName", "1"),
            ("fileName", None),
        ]
        url = f"{self._scheme}://{self.host}{await self._async_upload_path()}"
        body, content_type = _multipart_upload_body(fields, filename, image)
        headers = {
            "X-Requested-With": "XMLHttpRequest",
            "Referer": f"{self._scheme}://{self.host}/",
            "Content-Type": content_type,
        }
        if self._xsid_header:
            headers["X-CSRF-XSID"] = self._xsid_header
        try:
            async with self._get_session().post(
                url,
                data=body,
                headers=headers,
                timeout=aiohttp.ClientTimeout(total=_FIRMWARE_UPLOAD_TIMEOUT),
            ) as resp:
                resp.raise_for_status()
                await resp.read()
        except (aiohttp.ClientError, TimeoutError) as err:
            raise NetgearError(f"Firmware upload failed: {err}") from err

        await self._async_wait_for_upload()

    async def _async_wait_for_upload(self) -> None:
        """Poll file_http_downloadStatus until the flash write finishes.

        The status is a state string with no percent: "uploading" while the
        switch writes flash, then "success". Anything mentioning a failure ends
        the wait immediately rather than sitting out the whole timeout.

        Goes through _authed_request like the rest of the install: this loop can
        run for minutes, so a session that expires mid-write re-logs-in instead
        of spinning to the timeout and masking the auth failure.
        """
        for _ in range(_DOWNLOAD_STATUS_ATTEMPTS):
            result = await self._authed_request(_GET_CGI, "file_http_downloadStatus")
            status = str(result.get("data", {}).get("status", "")).lower()
            if status == "success":
                return
            if any(word in status for word in ("fail", "error", "abort")):
                raise NetgearError(f"Firmware write failed: {status}")
            await asyncio.sleep(_DOWNLOAD_STATUS_POLL_SECONDS)
        raise NetgearError("Firmware write did not complete in time")

    async def _async_activate_image(self, version: str) -> None:
        """Mark the freshly uploaded image as the one to boot next.

        imgName is the same constant "1" the upload used; imgDescriptor +
        imgActive select and activate the slot. The response shape varies, so
        the real check is the caller re-reading file_dualStatus and confirming
        next_active moved — an activation that silently did nothing fails there.
        """
        await self._authed_request(
            _SET_CGI,
            "file_dualConf",
            self._form_body(
                {
                    "imgName": 1,
                    "imgDescriptor": version,
                    "imgActive": "on",
                    "xsrf": "undefined",
                }
            ),
        )

    @holds_web_session
    async def async_reboot(self) -> None:
        """Reboot the switch (drops PoE and the switch's uplink for ~a minute).

        A cold reboot from the web UI, the recovery for a wedged PoE
        controller or a hung SNMP agent. Establishes a session first so the
        reboot command is authenticated, then issues it.
        """
        async with self._login_lock:
            if self._xsid_header is None:
                await self.async_login()
        await self._async_reboot()

    async def _async_reboot(self) -> None:
        """Reboot the switch. Losing the connection here IS the reboot."""
        try:
            await self._request(
                _SET_CGI,
                "sys_reboot",
                self._form_body({"reboot": "on", "xsrf": "undefined"}),
            )
        except NetgearError:
            # The switch drops the connection as it goes down; that is success,
            # not failure. A reboot that didn't take is caught by the version
            # poll below timing out.
            _LOGGER.debug("Reboot request connection dropped (expected)", exc_info=True)
        self._xsid_header = None

    async def _async_wait_for_firmware(
        self, version: str, progress: Callable[[int], None] | None = None
    ) -> None:
        """Poll until the rebooted switch reports `version`.

        Early polls can still reach the old firmware (the switch answers for a
        few seconds before going down) or fail while it is booting, so a
        mismatch keeps waiting; only the deadline gives up. Progress walks
        80 -> 95 as the retry budget is spent — each poll is a real step.
        """
        observed = ""
        for attempt in range(1, _REBOOT_POLL_ATTEMPTS + 1):
            await asyncio.sleep(_REBOOT_POLL_SECONDS)
            if progress is not None:
                progress(80 + (attempt * 15) // _REBOOT_POLL_ATTEMPTS)
            try:
                observed = (await self.async_get_info()).firmware
            except NetgearError:
                continue
            if observed == version:
                return
        raise NetgearError(
            f"Switch did not come back on firmware {version} within "
            f"{_REBOOT_POLL_ATTEMPTS * _REBOOT_POLL_SECONDS} s"
            + (f" (last reported {observed})" if observed else "")
        )

    async def _async_verify_staged(self, version: str) -> None:
        """Fail-closed: confirm some slot now holds the new version.

        Which physical slot the switch writes is not predictable — on one
        GS310TP the image landed in the inactive slot, on another it overwrote
        the active one — so this checks by version, not by slot. If the upload
        reported success but neither slot reports the new version, it never got
        stored; raise rather than activate or reboot.
        """
        staged = await self.async_get_image_status()
        if version not in staged.versions.values():
            raise NetgearError(
                f"Upload finished but no slot reports {version} "
                f"(slots: {staged.versions}); refusing to activate or reboot"
            )

    async def _async_verify_boot_slot(self, version: str) -> None:
        """Confirm the switch will boot the new version next.

        file_dualConf selects the slot by its version descriptor, so verify the
        next-active slot actually holds `version` — an activation that silently
        did nothing (or picked the wrong slot) stops here.
        """
        status = await self.async_get_image_status()
        if status.versions.get(status.next_active) != version:
            raise NetgearError(
                f"Could not make the {version} image the boot image "
                f"(next-active {status.next_active} holds "
                f"{status.versions.get(status.next_active)})"
            )

    @holds_web_session
    async def async_install_firmware(
        self,
        image: bytes,
        version: str,
        filename: str,
        progress: Callable[[int], None] | None = None,
    ) -> None:
        """Install a firmware image: upload, verify, activate, reboot.

        The switch writes the upload (imgName is the constant "1") and picks
        the slot itself — usually the inactive one, but on some firmware it
        overwrites the active slot, leaving the other slot as an older
        rollback. Either way the checks are by version, not slot (see the
        verify helpers), and are fail-closed: nothing irreversible happens
        unless the new version is actually stored and set to boot next. The
        final reboot drops PoE — and the switch's own link — for around a
        minute. `version` must match what the image reports after flashing.
        """

        def report(percent: int) -> None:
            if progress is not None:
                progress(percent)

        before = await self.async_get_image_status()
        _LOGGER.info(
            "Uploading firmware %s to %s (running %s from %s)",
            version,
            self.host,
            before.versions.get(before.current_active, "?"),
            before.current_active,
        )
        report(20)
        await self._async_upload_firmware(image, filename, progress)
        await self._async_verify_staged(version)
        report(60)

        await self._async_activate_image(version)
        await self._async_verify_boot_slot(version)
        report(70)

        _LOGGER.info("Rebooting %s into %s; PoE will drop briefly", self.host, version)
        await self._async_reboot()
        report(80)
        await self._async_wait_for_firmware(version, progress)
        report(100)
        _LOGGER.info("%s is now running firmware %s", self.host, version)

    async def async_logout(self) -> None:
        """Log out to free the switch's limited session slots."""
        if self._xsid_header is None:
            return
        try:
            await self._request(
                _SET_CGI,
                "home_logout",
                self._form_body({"empty": 1, "xsrf": "undefined"}),
            )
        except NetgearError:
            _LOGGER.debug("Logout request failed", exc_info=True)
        self._xsid_header = None

    async def async_close(self) -> None:
        """Log out and close the HTTP session if we own it."""
        await self.async_logout()
        if self._owns_session and self._session is not None:
            await self._session.close()
            self._session = None


def _resolve_slot(marker: Any, versions: dict[str, str]) -> str:
    """Map a file_dualStatus active/next marker to an "image1"/"image2" key.

    The marker has been seen as a slot number ("1"/"2") and as slot names;
    tolerate both, and — since the exact form is not verified across firmware —
    also resolve a version-string marker by matching it against slot contents.
    """
    text = str(marker).strip()
    low = text.lower()
    if low in ("1", "image1", "img1"):
        return "image1"
    if low in ("2", "image2", "img2"):
        return "image2"
    for slot, ver in versions.items():
        if ver and ver == text:
            return slot
    return low


def _parse_dual_status(result: dict[str, Any]) -> DualImageStatus:
    """Parse a file_dualStatus response into a DualImageStatus.

    Shape: {"data":{"status":[{img1Ver,img2Ver,curAct,nextAct}]}} (a one-row
    list); tolerate the row being given directly as the dict too.
    """
    data = result.get("data", result)
    rows = data.get("status") if isinstance(data, dict) else None
    if isinstance(rows, list):
        row = rows[0] if rows else {}
    elif isinstance(rows, dict):
        row = rows
    else:
        row = data if isinstance(data, dict) else {}
    versions = {
        "image1": str(row.get("img1Ver", "")),
        "image2": str(row.get("img2Ver", "")),
    }
    return DualImageStatus(
        versions=versions,
        current_active=_resolve_slot(row.get("curAct"), versions),
        next_active=_resolve_slot(row.get("nextAct"), versions),
    )


def _is_auth_failure(result: dict[str, Any]) -> bool:
    """True when the switch is telling us the session is no longer valid.

    Besides the ``status``/``msgType`` spellings, a session the switch has
    evicted (idle timeout, or an admin logging in from a browser) answers
    every command with ``{"logout": true, "reason": "notAuth"}``. Before this
    was recognised, ``poe_port`` reads on the poll and power-cycle path raised
    "No PoE ports in poe_port response" instead of re-logging in, and the
    entry stayed broken until it was reloaded.
    """
    status = str(result.get("status", "")).lower()
    msg = str(result.get("msgType", "")).lower()
    reason = str(result.get("reason", "")).lower()
    return (
        status in ("unauth", "unauthorized")
        or "login" in msg
        or bool(result.get("logout"))
        or "auth" in reason
        or (status == "err" and "auth" in str(result).lower())
    )


def _port_rows(result: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract the list of per-port dicts from a poe_port response."""
    data = result.get("data", result)
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for value in data.values():
            if isinstance(value, list) and value and isinstance(value[0], dict):
                return value
    return []


# Firmware generations disagree on how the port-config row spells its
# description and its index, the same way _row_enabled has to accept three
# spellings of the admin state.
_PORT_NAME_KEYS = ("descp", "description", "desc", "portDescr", "portName", "name")
_PORT_INDEX_KEYS = ("ifindex", "ifIndex", "portId", "port")


def _row_port_name(row: dict[str, Any]) -> str:
    """Return a port-config row's description under whichever key it uses."""
    for key in _PORT_NAME_KEYS:
        value = row.get(key)
        if value is not None and str(value).strip():
            return str(value).strip()
    return ""


def _row_port_index(row: dict[str, Any], fallback: int) -> int:
    """Return a port-config row's port number, falling back to row order.

    "port" is checked last and guarded: some generations spell it "g1" there
    while carrying the real number in "ifindex".
    """
    for key in _PORT_INDEX_KEYS:
        value = row.get(key)
        if value is None:
            continue
        try:
            return int(value)
        except (TypeError, ValueError):
            continue
    return fallback


def _port_config_rows(result: dict[str, Any]) -> list[dict[str, Any]]:
    """Return the per-port rows of a port_port response, or [] if absent."""
    data = result.get("data")
    rows = data.get("ports") if isinstance(data, dict) else None
    return rows if isinstance(rows, list) else []


def _find_port_row(result: dict[str, Any], port: int) -> dict[str, Any]:
    """Return the port_port row whose ifindex is `port`.

    Keeps "the switch sent no port list" distinct from "that port isn't in
    it". A web session the switch has quietly evicted still answers the read,
    but without a usable `data` payload, and reporting that as "Port N not
    found" sends people looking for a cabling or port-numbering fault that
    doesn't exist. The raw response is quoted so the real failure is visible.
    """
    rows = _port_config_rows(result)
    if not rows:
        raise NetgearError(
            f"No port list in the port_port response "
            f"(the switch session may have expired): {result}"
        )
    for index, candidate in enumerate(rows):
        if _row_port_index(candidate, index + 1) == port:
            return candidate
    raise NetgearError(f"Port {port} not found")


def _row_enabled(row: dict[str, Any]) -> bool:
    state = row.get("state", row.get("adminState", row.get("enable", 0)))
    if isinstance(state, str):
        return state.strip().lower() in ("1", "on", "enable", "enabled", "true")
    return bool(int(state))


def _parse_lang_key(value: str, prefix: str) -> str:
    """Turn lang('poe','txtPortStatusDelivering') into 'Delivering'."""
    if "'" not in value:
        return value
    key = value.rsplit("'", 2)[-2]
    if key.startswith(prefix):
        key = key[len(prefix) :]
    return key


def _port_edit_value(row: dict[str, Any], field: str) -> str:
    """Map a port_port row value to the label the port edit form posts.

    Rows carry lang() artifacts like lang('common','lblAuto') or, for the
    admin status, numeric flags; the set form wants lowercase labels ("on",
    "auto", "disable"). The edit form echoes every link setting back, so a
    value this can't read is an error: defaulting it would silently rewrite
    the port's configuration on a rename.
    """
    value = row.get(field)
    if value in (None, ""):
        raise NetgearError(f"Port settings incomplete ({field} missing); not renaming")
    text = str(value)
    if text.isdigit():
        # Only the admin status is a plain on/off flag; a numeric speed,
        # duplex or flow-control code has no safe label to map to.
        if field == "adminStatus":
            return "on" if int(text) else "disable"
        raise NetgearError(f"Port settings unreadable ({field}={text!r}); not renaming")
    label = _parse_lang_key(text, "lbl").lower()
    return {"enabled": "on", "enable": "on", "disabled": "disable"}.get(label, label)


def _row_power_watts(row: dict[str, Any]) -> float | None:
    """Return port power in watts; the switch reports milliwatts."""
    if "power" not in row:
        return None
    try:
        return round(float(row["power"]) / 1000, 1)
    except (TypeError, ValueError):
        return None


def _set_fields(raw: dict[str, Any], port: int) -> dict[str, Any]:
    """Build the poe_port set fields, echoing current settings."""
    return {
        "state": (_row_enabled(raw) and 1) or 0,
        "priority": raw.get("priority", 0),
        "powerMode": raw.get("powerMode", 3),
        "powerLimitMode": raw.get("powerLimitMode", 2),
        "adminPower": raw.get("adminPower", 30000),
        "detectMode": raw.get("detectMode", 0),
        "sched": "%3F",
        "selEntry": port - 1,
        "xsrf": "undefined",
    }
