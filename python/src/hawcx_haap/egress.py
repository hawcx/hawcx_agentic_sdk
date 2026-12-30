"""Optional egress transport — route an agent's outbound HTTP through the
per-agent SOCKS5-over-UDS egress broker (ADR-0048).

An OS sandbox pins a sandboxed agent's entire outbound network to a single
UNIX-domain socket (``egress-broker.sock``); that socket is a SOCKS5 proxy.
No SOCKS proxy *URL* can name a filesystem path
(``socks5h:///tmp/…/egress-broker.sock`` parses to ``host=''``), so every
stock SOCKS transport — which dials ``(host, port)`` — cannot reach a UDS.
Hence this shim: it opens the UDS, performs the SOCKS5 ``CONNECT`` handshake,
and hands the connected stream to httpx for **end-to-end** TLS + HTTP. The
broker never terminates TLS and neither does this shim — certificate
verification stays exactly as the caller configured it.

Opt in with one line::

    import hawcx_haap.egress as egress

    with egress.client() as http:          # a configured httpx.Client
        r = http.get("https://api.example.com/v1/models")

The HTTP client is an **optional** extra (the SDK core is zero-dependency).
Two API-identical httpx lineages exist; install whichever your client needs::

    pip install 'hawcx-haap[httpx2]'    # Anthropic SDK 1.x and other httpx2 clients
    pip install 'hawcx-haap[httpx]'     # the original httpx lineage
    pip install 'hawcx-haap[requests]'  # requests_session(), for google-auth et al

When **both** httpx lineages are installed, ``httpx2`` wins; see
:func:`flavor` for why, how to tell which you got, and how to override it.

The Google client libraries are ``requests``-based and the httpx transport
cannot carry them, so :func:`requests_session` brokers those under the same
no-fallback contract.

Per ADR-0048 the shim always sends ``ATYP=0x03`` (DOMAINNAME) and never
resolves DNS locally: the broker resolves the name the agent actually asked
for, which is what makes its hostname allowlist meaningful (``socks5h``
semantics). IP-literal hosts are passed through *as a name* — the broker,
not the shim, decides on them.

**Windows.** A confined Windows agent has no AF_UNIX broker socket. The
supervisor instead places one pipe handle in the agent and names it in
``$HAAP_EGRESS_BROKER_HANDLE``; per connection the shim asks over it for
``host:port`` and receives a fresh pipe already connected to that endpoint
(see "Windows: the placed control channel" below). :func:`client` and
:func:`async_client` use it transparently, with the same end-to-end TLS and
``Egress*`` errors. :func:`requests_session` is not available there and says
so. Unset or malformed, the variable raises; there is no direct-network path.
"""

from __future__ import annotations

import importlib
import importlib.util
import io
import math
import os
import socket
import ssl
import stat
import sys
import threading
from typing import Any

from hawcx_haap.errors import (
    EgressBrokerBusy,
    EgressBrokerRequesterRefused,
    EgressConfigError,
    EgressConfigTypeError,
    EgressConfigValueError,
    EgressError,
    EgressHostUnreachable,
    EgressHTTPStatusError,
    EgressPeerCredError,
    EgressPolicyDenied,
    EgressProtocolError,
    IpcError,
)

# EgressHTTPTransport / EgressAsyncHTTPTransport are provided lazily via
# module __getattr__ (they need the optional httpx extra), so they are not
# listed here — `egress.EgressHTTPTransport` still resolves.
__all__ = [
    "ENV_OS_TRUST_ROOTS",
    "add_os_trust_roots",
    "client",
    "async_client",
    "flavor",
    "requests_session",
    "resolve_broker_handle",
    "os_trust_roots_path",
    "resolve_socket_path",
    "tls_context",
]

# SOCKS5, one method offered: NO-AUTH (0x00). The transport authenticates via
# SO_PEERCRED on the UDS (ADR-0048 D48-3), so there is no in-band credential.
_GREETING = b"\x05\x01\x00"
_DEFAULT_TIMEOUT = 30.0


def _validate_egress_timeout(timeout: Any, name: str = "timeout") -> float | None:
    """Validate a numeric or ``None`` timeout fail-closed (I3 / V-17e)."""
    if timeout is None:
        return None
    if isinstance(timeout, bool) or not (type(timeout) is int or type(timeout) is float):
        raise EgressConfigTypeError(
            f"{name} must be float, int, or None; got {type(timeout).__name__}"
        )
    val = float(timeout)
    if math.isnan(val) or math.isinf(val) or val < 0:
        raise EgressConfigValueError(
            f"{name} must be a finite non-negative number; got {timeout!r}"
        )
    return val


def _validate_httpx_client_timeout(raw_timeout: Any, httpx_mod: Any) -> None:
    """Validate ``timeout=`` passed to :func:`client` / :func:`async_client`."""
    if raw_timeout is None:
        return
    timeout_cls = getattr(httpx_mod, "Timeout", None)
    if isinstance(timeout_cls, type) and isinstance(raw_timeout, timeout_cls):
        for phase in ("connect", "read", "write", "pool"):
            _validate_egress_timeout(getattr(raw_timeout, phase, None), f"timeout.{phase}")
        return
    _validate_egress_timeout(raw_timeout, "timeout")


# ── socket resolution ───────────────────────────────────────────────────────


def resolve_socket_path(socket_path: str | None = None) -> str:
    """Resolve the broker socket path, or raise. Never returns a path that is
    not an existing socket — a silent fallback to the direct network would
    defeat the entire control (ADR-0048 D48-5).

    Order: explicit arg → ``$HAAP_EGRESS_BROKER_SOCKET`` →
    ``$HAAP_AGENT_SOCKET_DIR/$HAAP_AGENT_INSTANCE_ID/egress-broker.sock``.
    """
    path = socket_path or os.environ.get("HAAP_EGRESS_BROKER_SOCKET")
    if not path:
        base = os.environ.get("HAAP_AGENT_SOCKET_DIR")
        inst = os.environ.get("HAAP_AGENT_INSTANCE_ID")
        if base and inst:
            path = os.path.join(base, inst, "egress-broker.sock")
    if not path:
        raise EgressConfigError(
            "no egress broker socket configured — set HAAP_EGRESS_BROKER_SOCKET, "
            "or HAAP_AGENT_SOCKET_DIR + HAAP_AGENT_INSTANCE_ID, or pass socket_path=. "
            "Refusing to fall back to direct network access."
        )
    try:
        is_sock = stat.S_ISSOCK(os.stat(path).st_mode)
    except OSError as exc:
        raise EgressConfigError(
            f"egress broker socket {path!r} not found ({exc.strerror}) — "
            "refusing to fall back to direct network access."
        ) from exc
    if not is_sock:
        raise EgressConfigError(
            f"egress broker path {path!r} is not a socket — "
            "refusing to fall back to direct network access."
        )
    return path


# ── OS trust roots staged by the supervisor (TLS-inspecting proxies) ────────
#
# The broker relays opaque bytes; the AGENT terminates TLS to its provider. On a
# corporate laptop behind a TLS-inspecting proxy (Zscaler, Netskope) every such
# connection is re-signed by a root MDM installed in the OS trust store — which
# a Seatbelt-confined agent cannot consult (the macOS trust evaluation needs the
# `trustd` mach service, denied in the sandbox; `truststore` fails there with
# OSStatus -26276), and which certifi does not contain. So the supervisor, which
# CAN read the store, exports it to a read-only PEM file at spawn and names it
# in ``$HAAP_AGENT_OS_TRUST_ROOTS`` — only under the ``standard`` posture
# (refused under ``windows-hardened``, and off with ``HAWCX_TRUST_OS_ROOTS=0``).
#
# These roots are loaded IN ADDITION to the caller's own (certifi / OpenSSL
# defaults): a network that is not inspected verifies exactly as before, and
# verification is never turned off.

ENV_OS_TRUST_ROOTS = "HAAP_AGENT_OS_TRUST_ROOTS"


def os_trust_roots_path() -> str | None:
    """The supervisor-staged OS trust bundle, or ``None`` when none was staged
    (posture refused it, the switch is off, or no supervisor launched us)."""
    path = os.environ.get(ENV_OS_TRUST_ROOTS)
    if path and os.path.isfile(path):
        return path
    return None


def add_os_trust_roots(ctx: ssl.SSLContext) -> ssl.SSLContext:
    """Load the staged OS roots into ``ctx`` ADDITIVELY and return it. A no-op
    when nothing is staged. A staged file that cannot be parsed raises — a
    bundle the supervisor wrote and the agent silently ignored would hide
    exactly the failure this exists to fix."""
    path = os_trust_roots_path()
    if path is not None:
        ctx.load_verify_locations(cafile=path)
    return ctx


def _default_cafile() -> str | None:
    """certifi's bundle when certifi is importable (it ships with httpx and
    requests), else ``None`` for OpenSSL's own default store."""
    try:
        return importlib.import_module("certifi").where()
    except (ImportError, AttributeError):
        return None


def tls_context(cafile: str | None = None) -> ssl.SSLContext:
    """A verifying OpenSSL context: ``cafile`` (default: certifi when present,
    else OpenSSL's defaults) PLUS the supervisor-staged OS trust roots.

    Pass it as ``verify=`` to :func:`client` / :func:`async_client` when you
    build your own context; the default ``verify=True`` already uses it when a
    bundle is staged."""
    ctx = ssl.create_default_context(cafile=cafile if cafile is not None else _default_cafile())
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return add_os_trust_roots(ctx)


def _effective_verify(verify: Any) -> Any:
    """``verify=True`` becomes :func:`tls_context` when the supervisor staged OS
    roots; every other value (False, a path, a caller's SSLContext) is the
    caller's decision and passes through untouched."""
    if verify is True and os_trust_roots_path() is not None:
        return tls_context()
    return verify


# ── SOCKS5 wire helpers (pure, no IO) ───────────────────────────────────────


def _encode_host(host: str) -> bytes:
    """Encode a hostname into the DOMAINNAME octets, or raise a defined error.

    Never resolves DNS. ASCII (incl. already-punycoded) passes through; other
    Unicode is IDNA-encoded. NUL, empty, and >255 bytes cannot be represented
    on the wire, so they raise rather than emit a malformed frame."""
    if not isinstance(host, str) or host == "":
        raise EgressProtocolError("empty egress host")
    try:
        raw = host.encode("ascii")
    except UnicodeEncodeError:
        try:
            raw = host.encode("idna")
        except (UnicodeError, ValueError) as exc:
            raise EgressProtocolError(f"egress host not encodable as a DNS name: {host!r}") from exc
    if b"\x00" in raw:
        raise EgressProtocolError("NUL byte in egress host")
    if not 1 <= len(raw) <= 255:
        raise EgressProtocolError(
            f"egress host length {len(raw)} out of SOCKS5 DOMAINNAME range 1..255"
        )
    return raw


def _connect_request(host: str, port: int) -> bytes:
    """Build the SOCKS5 CONNECT request. ATYP is ALWAYS 0x03 (DOMAINNAME) —
    the shim never sends 0x01/0x04 literal-IP requests (ADR-0048)."""
    if not (type(port) is int and not isinstance(port, bool)) or not 0 <= port <= 0xFFFF:
        raise EgressProtocolError(f"egress port {port!r} out of range 0..65535")
    raw = _encode_host(host)
    return b"\x05\x01\x00\x03" + bytes([len(raw)]) + raw + port.to_bytes(2, "big")


def _check_method_reply(reply: bytes) -> None:
    """Validate the 2-byte method-selection reply."""
    if reply[0] != 0x05:
        raise EgressProtocolError(f"bad SOCKS version {reply[0]:#04x} in method reply")
    method = reply[1]
    if method == 0xFF:
        raise EgressProtocolError(
            "broker refused method negotiation (05 FF): it did not accept NO-AUTH (0x00)"
        )
    if method != 0x00:
        raise EgressProtocolError(f"broker selected unsupported SOCKS5 method {method:#04x}")


def _reply_exception(rep: int, host: str, port: int) -> Exception:
    """Map a non-zero SOCKS5 CONNECT reply code to a distinguishable error."""
    if rep == 0x02:
        return EgressPolicyDenied(host, port)
    if rep == 0x04:
        return EgressHostUnreachable(host, port)
    if rep == 0x07:
        return EgressProtocolError(
            "SOCKS5 reply 0x07 (command not supported) — shim bug: CONNECT must always be accepted"
        )
    if rep == 0x08:
        return EgressProtocolError(
            "SOCKS5 reply 0x08 (address type not supported) — shim bug: DOMAINNAME must be accepted"
        )
    return EgressProtocolError(f"SOCKS5 CONNECT failed with reply code {rep:#04x}")


def _bound_trailer_len(atyp: int) -> int | None:
    """Bytes of BND.ADDR+BND.PORT to drain after a success reply header, given
    ATYP. ``None`` means DOMAINNAME (a length byte must be read first)."""
    if atyp == 0x01:  # IPv4
        return 4 + 2
    if atyp == 0x04:  # IPv6
        return 16 + 2
    if atyp == 0x03:  # DOMAINNAME
        return None
    raise EgressProtocolError(f"unsupported ATYP {atyp:#04x} in broker reply")


# ── sync driver ─────────────────────────────────────────────────────────────


def _closed_mid_handshake(*, peer_cred: bool, got_bytes: bool) -> EgressError:
    """Classify "the broker went away" — a clean EOF and an RST are one event.

    A connection reset is not a distinct failure from an orderly close. Linux
    sends RST when a peer closes a socket that still has unread data queued (the
    greeting we just wrote is exactly that), while macOS reports the same broker
    behaviour as a clean EOF. Routing both here is what keeps the shim's public
    contract — "only EgressError subclasses escape" — true on every platform.
    """
    if peer_cred and not got_bytes:
        return EgressPeerCredError(
            "broker closed the connection without a reply — "
            "peer-credential (SO_PEERCRED) check likely failed"
        )
    return EgressProtocolError("broker closed connection mid-handshake (truncated reply)")


def _sendall_sync(sock: socket.socket, data: bytes, *, peer_cred: bool) -> None:
    try:
        sock.sendall(data)
    # socket.timeout / BlockingIOError ARE OSError subclasses, so catch them first.
    except (socket.timeout, BlockingIOError) as exc:  # noqa: UP041 - socket.timeout is what sendall raises
        raise EgressProtocolError("timed out writing the broker handshake") from exc
    except OSError as exc:
        raise _closed_mid_handshake(peer_cred=peer_cred, got_bytes=False) from exc


def _recv_exact_sync(sock: socket.socket, n: int, *, peer_cred: bool) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
        except (socket.timeout, BlockingIOError) as exc:  # noqa: UP041 - socket.timeout is what recv raises
            raise EgressProtocolError("timed out awaiting broker handshake reply") from exc
        except OSError as exc:
            raise _closed_mid_handshake(peer_cred=peer_cred, got_bytes=bool(buf)) from exc
        if not chunk:
            raise _closed_mid_handshake(peer_cred=peer_cred, got_bytes=bool(buf))
        buf.extend(chunk)
    return bytes(buf)


def _socks5_connect_sync(
    socket_path: str, host: str, port: int, timeout: float | None
) -> socket.socket:
    validated_timeout = _validate_egress_timeout(timeout)
    if not hasattr(socket, "AF_UNIX"):
        raise EgressConfigError("egress broker requires AF_UNIX sockets (Unix only)")
    request = _connect_request(host, port)  # validate before touching the network
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(validated_timeout)
        try:
            sock.connect(socket_path)
        except OSError as exc:
            raise EgressConfigError(
                f"cannot connect to egress broker socket {socket_path!r}: {exc.strerror}"
            ) from exc
        _sendall_sync(sock, _GREETING, peer_cred=True)
        _check_method_reply(_recv_exact_sync(sock, 2, peer_cred=True))
        _sendall_sync(sock, request, peer_cred=False)
        header = _recv_exact_sync(sock, 4, peer_cred=False)
        if header[0] != 0x05:
            raise EgressProtocolError(f"bad SOCKS version {header[0]:#04x} in CONNECT reply")
        if header[1] != 0x00:
            raise _reply_exception(header[1], host, port)
        trailer = _bound_trailer_len(header[3])
        if trailer is None:  # DOMAINNAME: one length byte, then that many + port
            ln = _recv_exact_sync(sock, 1, peer_cred=False)[0]
            _recv_exact_sync(sock, ln + 2, peer_cred=False)
        else:
            _recv_exact_sync(sock, trailer, peer_cred=False)
    except BaseException:
        sock.close()
        raise
    return sock


# ── async driver ────────────────────────────────────────────────────────────


async def _recv_exact_async(stream: Any, n: int, *, peer_cred: bool) -> bytes:
    import anyio

    buf = bytearray()
    while len(buf) < n:
        try:
            chunk = await stream.receive(n - len(buf))
        # anyio surfaces a clean close as EndOfStream and an RST (ECONNRESET) as
        # BrokenResourceError; see _closed_mid_handshake for why they are one event.
        except (anyio.EndOfStream, anyio.BrokenResourceError) as exc:
            raise _closed_mid_handshake(peer_cred=peer_cred, got_bytes=bool(buf)) from exc
        buf.extend(chunk)
    return bytes(buf)


async def _send_all_async(stream: Any, data: bytes, *, peer_cred: bool) -> None:
    import anyio

    try:
        await stream.send(data)
    except anyio.BrokenResourceError as exc:
        raise _closed_mid_handshake(peer_cred=peer_cred, got_bytes=False) from exc


async def _socks5_connect_async(
    socket_path: str, host: str, port: int, timeout: float | None
) -> Any:
    validated_timeout = _validate_egress_timeout(timeout)
    import anyio

    request = _connect_request(host, port)  # validate before touching the network
    stream = None
    try:
        with anyio.fail_after(validated_timeout):
            try:
                stream = await anyio.connect_unix(socket_path)
            except OSError as exc:
                raise EgressConfigError(
                    f"cannot connect to egress broker socket {socket_path!r}: {exc}"
                ) from exc
            await _send_all_async(stream, _GREETING, peer_cred=True)
            _check_method_reply(await _recv_exact_async(stream, 2, peer_cred=True))
            await _send_all_async(stream, request, peer_cred=False)
            header = await _recv_exact_async(stream, 4, peer_cred=False)
            if header[0] != 0x05:
                raise EgressProtocolError(f"bad SOCKS version {header[0]:#04x} in CONNECT reply")
            if header[1] != 0x00:
                raise _reply_exception(header[1], host, port)
            trailer = _bound_trailer_len(header[3])
            if trailer is None:
                ln = (await _recv_exact_async(stream, 1, peer_cred=False))[0]
                await _recv_exact_async(stream, ln + 2, peer_cred=False)
            else:
                await _recv_exact_async(stream, trailer, peer_cred=False)
    except TimeoutError as exc:
        if stream is not None:
            await stream.aclose()
        raise EgressProtocolError("timed out awaiting broker handshake reply") from exc
    except BaseException:
        if stream is not None:
            await stream.aclose()
        raise
    return stream


# ── Windows: the placed control channel (#508 gap 1) ────────────────────────
#
# A confined Windows agent has no AF_UNIX rendezvous: the supervisor measured
# pathname AF_UNIX sockets and by-name pipes as unreachable from inside an
# AppContainer. What it does instead (hx_agent_client_auth_service,
# crates/haap-supervisor/src/egress_broker.rs `serve_placed_channel`):
#
#   * It PLACES one pipe handle in the agent at spawn
#     (PROC_THREAD_ATTRIBUTE_HANDLE_LIST) and names it by numeric value in
#     $HAAP_EGRESS_BROKER_HANDLE (graph.rs `ENV_EGRESS_BROKER_HANDLE`, set as a
#     decimal `usize`). Present means a broker is on the other end.
#   * That handle is a CONTROL channel for the life of the agent, one request at
#     a time. Per connection the agent writes
#         [0x02 REQ_CONNECT_FOR][pid b0][b1][b2][b3][port hi][port lo][host len][host bytes...]
#     and reads exactly six bytes back
#         [status][socks5 rep][handle b0][b1][b2][b3]      (big-endian)
#     (egress_broker.rs `pub mod mux`, `read_mux_request`, `write_mux_reply`).
#   * On status OK the supervisor has already screened and dialed host:port and
#     `DuplicateHandle`d a fresh pipe end into THIS process; the handle field is
#     its value here. That pipe carries raw bytes to the destination -- no
#     SOCKS5 handshake is owed. On any other status the handle field is 0 and
#     nothing was vended.
#   * `REQ_CONNECT_FOR` (`0x02`) names the requester's own PID (`os.getpid()`,
#     4 bytes big-endian, immediately after the opcode). This matters because
#     a PyInstaller onefile agent is a bootloader PARENT plus the Python CHILD
#     that actually runs this SDK — the process that adopted the placed
#     control handle is not necessarily the process the supervisor spawned,
#     and a vended handle value is only meaningful in the process it was
#     duplicated into. The broker vends into the claimed PID only if it is
#     the spawned process, or a process carrying exactly the spawned
#     process's AppContainer Package SID; otherwise it answers
#     `REQUESTER_REFUSED` (`0x04`) and vends nothing
#     (hx_agent_client_auth_service#821, `egress_broker::resolve_vend_target`).
#     The older `REQ_CONNECT` (`0x01`, no PID) still exists on the broker and
#     vends into the spawned process, but under a onefile build that process
#     is the bootloader, not this Python process, so this shim always sends
#     `0x02` and never falls back to `0x01` -- see `_mux_request`.
#
# Both the control handle and every vended one are pipe ends opened
# FILE_FLAG_OVERLAPPED (graph.rs `create_supervisor_channel_pair`,
# sandbox/windows.rs `connected_pipe_pair`), which is exactly what
# `pipe_win.WindowsPipeSocket` already drives (overlapped ReadFile/WriteFile via
# `_winapi`, with a real deadline). A pipe is not a socket, so `ssl` cannot wrap
# it; TLS runs over it through `ssl.MemoryBIO` instead, still end to end, still
# with the caller's own SSLContext (see _TlsOverStream).
#
# Fail closed, on every path: an absent, empty or malformed handle variable
# raises; a short, oversized or malformed reply raises and retires the control
# channel for the rest of the process (the next reply could belong to the
# request that just failed); nothing here ever opens a network socket.

_ENV_BROKER_HANDLE = "HAAP_EGRESS_BROKER_HANDLE"

_MUX_REQ_CONNECT = 0x01  # vends into the spawned process; unused by this shim, see _mux_request.
_MUX_REQ_CONNECT_FOR = 0x02  # + 4-byte BE pid; vends into the verified requester.
_MUX_OK = 0x00
_MUX_DENIED = 0x01
_MUX_BUSY = 0x02
_MUX_VEND_FAILED = 0x03
_MUX_REQUESTER_REFUSED = 0x04
_MUX_REPLY_LEN = 6

_FILE_TYPE_PIPE = 0x0003
# Largest value a handle can carry: the supervisor formats a `usize`.
_MAX_HANDLE_VALUE = 2**64 - 1
_TLS_READ_CHUNK = 65536


def _placed_channel_platform() -> bool:
    """True where the broker is a placed handle rather than an AF_UNIX socket.

    A function (not a constant) so tests can drive the Windows code path on a
    Unix CI host with only the OS handle layer faked."""
    return sys.platform == "win32"


def _parse_broker_handle(raw: str | None) -> int:
    """Parse ``$HAAP_EGRESS_BROKER_HANDLE``, or raise. Never falls back.

    Same acceptance as the supervisor's own reader
    (`haap_proc_hardening::parse_inherited_handle`): surrounding whitespace is
    trimmed, then ASCII decimal digits only, and 0 is refused. Unlike that
    reader, absent or empty is an ERROR here rather than "dial by name": there
    is no name to dial from inside a container, and the only other way out is
    the direct network this module exists to refuse.
    """
    if raw is None or raw.strip() == "":
        raise EgressConfigError(
            f"no egress broker channel configured — {_ENV_BROKER_HANDLE} is not set. "
            "On Windows the supervisor places the broker channel in the agent and names "
            "it there. Refusing to fall back to direct network access."
        )
    s = raw.strip()
    # str.isdigit() accepts non-ASCII digits; the contract is ASCII decimal.
    if not s.isascii() or not s.isdigit():
        raise EgressConfigError(
            f"{_ENV_BROKER_HANDLE}={s!r} is not a decimal handle value — "
            "refusing to fall back to direct network access."
        )
    value = int(s)
    if value == 0:
        raise EgressConfigError(f"{_ENV_BROKER_HANDLE}=0 is never a valid handle")
    if value > _MAX_HANDLE_VALUE:
        raise EgressConfigError(f"{_ENV_BROKER_HANDLE}={s!r} does not fit a handle")
    return value


def _mux_request(host: str, port: int) -> bytes:
    """Build one control request. Host rules are the SOCKS5 DOMAINNAME rules
    (1..255 bytes, no NUL, IDNA for non-ASCII, never resolved locally) because
    the wire carries the same one-byte length and the broker screens the same
    name either way.

    Always ``REQ_CONNECT_FOR`` (``0x02``), naming this process's own PID
    (``os.getpid()``, 4 bytes big-endian, right after the opcode) -- never
    the plain ``REQ_CONNECT`` (``0x01``). ``0x01`` vends into the process the
    supervisor spawned, which under a PyInstaller onefile build is the
    bootloader parent, not this (the real) Python process; the vended handle
    would be meaningless here. There is deliberately no fallback to ``0x01``:
    see the module docstring and ``_parse_mux_reply``."""
    if not (type(port) is int and not isinstance(port, bool)) or not 0 <= port <= 0xFFFF:
        raise EgressProtocolError(f"egress port {port!r} out of range 0..65535")
    raw = _encode_host(host)
    pid = os.getpid().to_bytes(4, "big")
    return bytes([_MUX_REQ_CONNECT_FOR]) + pid + port.to_bytes(2, "big") + bytes([len(raw)]) + raw


def _parse_mux_reply(reply: bytes, host: str, port: int) -> int:
    """Validate one control reply and return the vended handle value, or raise.

    Fixed width is the protocol's own integrity rule: a complete reply with a
    non-zero status is a refusal; anything else is the transport failing."""
    if len(reply) != _MUX_REPLY_LEN:
        raise EgressProtocolError(
            f"egress control reply is {len(reply)} bytes, expected {_MUX_REPLY_LEN}"
        )
    status, rep = reply[0], reply[1]
    handle = int.from_bytes(reply[2:6], "big")
    if status == _MUX_OK:
        if rep != 0x00:
            raise EgressProtocolError(f"egress control reply OK carries socks5 rep {rep:#04x}")
        if handle == 0:
            raise EgressProtocolError("egress broker replied OK with a null handle")
        return handle
    if handle != 0:
        raise EgressProtocolError(
            f"egress control refusal (status {status:#04x}) carries a non-zero handle"
        )
    if status == _MUX_DENIED:
        if rep == 0x00:
            raise EgressProtocolError("egress control refusal carries socks5 rep 0x00 (success)")
        raise _reply_exception(rep, host, port)
    if status == _MUX_BUSY:
        raise EgressBrokerBusy(host, port)
    if status == _MUX_VEND_FAILED:
        raise EgressProtocolError(
            "egress broker allowed the endpoint but could not place a channel in this "
            "process (vend_failed) — not a policy decision"
        )
    if status == _MUX_REQUESTER_REFUSED:
        raise EgressBrokerRequesterRefused(host, port)
    raise EgressProtocolError(f"unknown egress control status {status:#04x}")


# ---- OS handle layer (Windows only; the only part tests replace) -----------


def _k32() -> Any:
    """kernel32 with the two extra signatures this module calls declared."""
    import ctypes
    import ctypes.wintypes as wt  # type: ignore[attr-defined,unused-ignore]

    from hawcx_haap import pipe_win

    k32 = pipe_win._kernel32
    k32.GetFileType.argtypes = [wt.HANDLE]
    k32.GetFileType.restype = wt.DWORD
    k32.PeekNamedPipe.argtypes = [
        wt.HANDLE,
        ctypes.c_void_p,
        wt.DWORD,
        ctypes.POINTER(wt.DWORD),
        ctypes.POINTER(wt.DWORD),
        ctypes.POINTER(wt.DWORD),
    ]
    k32.PeekNamedPipe.restype = wt.BOOL
    return k32


def _win_adopt(handle: int) -> Any:
    """Wrap a handle this process holds as a socket-like pipe, after checking
    it really is a pipe. Never closes a handle it did not confirm: a value that
    names something else in this process is not ours to close."""
    from hawcx_haap import pipe_win

    if sys.platform != "win32":  # pragma: no cover - guarded by _placed_channel_platform
        raise EgressConfigError("placed egress channels exist only on Windows")
    ftype = _k32().GetFileType(handle)
    if ftype != _FILE_TYPE_PIPE:
        raise EgressConfigError(
            f"egress broker handle {handle} is not a pipe (GetFileType={ftype}) — "
            "refusing to use it"
        )
    return pipe_win.WindowsPipeSocket(handle)


def _win_is_readable(raw: Any) -> bool:
    """httpcore's "is_readable": data waiting, or the far end gone. An idle
    keep-alive the provider closed reads as broken here, so httpcore drops it
    instead of sending the next model call into a dead relay."""
    import ctypes
    import ctypes.wintypes as wt  # type: ignore[attr-defined,unused-ignore]

    avail = wt.DWORD(0)
    ok = _k32().PeekNamedPipe(raw._handle, None, 0, None, ctypes.byref(avail), None)
    return (not ok) or avail.value > 0


class _PipeStream:
    """A socket-like byte stream over one vended channel.

    The surface ``http.client`` and the TLS layer use: ``recv``, ``sendall``,
    ``settimeout``, ``makefile``, ``close``. Transport failures surface as
    ``OSError`` subclasses (timeouts as ``TimeoutError``), as a socket's do, so
    every caller's existing error mapping applies unchanged."""

    def __init__(self, raw: Any) -> None:
        self._raw = raw
        self._closed = False

    def settimeout(self, timeout: float | None) -> None:
        self._raw.settimeout(timeout)

    def recv(self, n: int) -> bytes:
        try:
            return bytes(self._raw.recv(n))
        except TimeoutError:
            raise
        except IpcError as exc:
            raise ConnectionError(str(exc)) from exc

    def sendall(self, data: bytes) -> None:
        try:
            self._raw.sendall(bytes(data))
        except TimeoutError:
            raise
        except IpcError as exc:
            raise ConnectionError(str(exc)) from exc

    def is_readable(self) -> bool:
        if self._closed:
            return True
        try:
            return _win_is_readable(self._raw)
        except OSError:
            return True

    def makefile(self, mode: str = "rb", *args: Any, **kwargs: Any) -> Any:
        return _makefile(self, mode)

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._raw.close()


class _RawReader(io.RawIOBase):
    def __init__(self, stream: Any) -> None:
        self._stream = stream

    def readable(self) -> bool:
        return True

    def readinto(self, b: Any) -> int:
        data = self._stream.recv(len(b))
        n = len(data)
        b[:n] = data
        return n


def _makefile(stream: Any, mode: str) -> Any:
    """``socket.makefile("rb")`` for a non-socket stream (what ``http.client``
    calls to read a response). Read-only on purpose: nothing here writes
    through a file object."""
    if "w" in mode or "b" not in mode:
        raise ValueError(f"egress channel makefile supports only binary read, not {mode!r}")
    return io.BufferedReader(_RawReader(stream))


class _TlsOverStream:
    """End-to-end TLS over a byte stream that is not a socket.

    ``SSLContext.wrap_bio`` with the CALLER's context, so certificate and
    hostname verification are exactly what they would be via ``wrap_socket``;
    the broker, the relay and this class only ever move ciphertext. Same
    technique as httpcore's own TLS-in-TLS stream."""

    def __init__(
        self, raw: Any, ctx: ssl.SSLContext, server_hostname: str | None, timeout: float | None
    ) -> None:
        self._raw = raw
        self._in = ssl.MemoryBIO()
        self._out = ssl.MemoryBIO()
        self._obj = ctx.wrap_bio(
            self._in, self._out, server_side=False, server_hostname=server_hostname
        )
        self._raw.settimeout(timeout)
        self._io(self._obj.do_handshake)

    @property
    def ssl_object(self) -> ssl.SSLObject:
        return self._obj

    def _flush(self) -> None:
        pending = self._out.read()
        if pending:
            self._raw.sendall(pending)

    def _io(self, fn: Any, *args: Any) -> Any:
        while True:
            try:
                result = fn(*args)
            except ssl.SSLWantReadError:
                self._flush()
                data = self._raw.recv(_TLS_READ_CHUNK)
                if data:
                    self._in.write(data)
                else:
                    self._in.write_eof()
                continue
            except ssl.SSLWantWriteError:  # pragma: no cover - MemoryBIO never blocks writes
                self._flush()
                continue
            self._flush()
            return result

    def settimeout(self, timeout: float | None) -> None:
        self._raw.settimeout(timeout)

    def recv(self, n: int) -> bytes:
        if n <= 0:
            return b""
        try:
            return bytes(self._io(self._obj.read, n))
        except ssl.SSLZeroReturnError:
            return b""

    def sendall(self, data: bytes) -> None:
        view = memoryview(bytes(data))
        while view:
            written = self._io(self._obj.write, view)
            view = view[written:]

    def is_readable(self) -> bool:
        return bool(self._obj.pending()) or bool(self._in.pending) or self._raw.is_readable()

    def makefile(self, mode: str = "rb", *args: Any, **kwargs: Any) -> Any:
        return _makefile(self, mode)

    def close(self) -> None:
        self._raw.close()


def _wrap_tls(sock: Any, ctx: ssl.SSLContext, host: str, timeout: float | None) -> Any:
    """TLS on whatever the broker handed back: a real socket (Unix, unchanged)
    or a placed pipe (Windows)."""
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    if isinstance(sock, socket.socket):
        return ctx.wrap_socket(sock, server_hostname=host)
    return _TlsOverStream(sock, ctx, host, timeout)


def _is_refusal(reply: bytes) -> bool:
    """A complete reply with a known non-OK status and no handle."""
    return (
        len(reply) == _MUX_REPLY_LEN
        and reply[0] in (_MUX_DENIED, _MUX_BUSY, _MUX_VEND_FAILED, _MUX_REQUESTER_REFUSED)
        and reply[2:6] == b"\x00\x00\x00\x00"
        and not (reply[0] == _MUX_DENIED and reply[1] == 0x00)
    )


class _ControlChannel:
    """This process's one placed control channel. Requests are serialised: the
    protocol has no request ids, so the reply read is the reply to the request
    just written only if nothing else is in flight."""

    def __init__(self, handle: int) -> None:
        self.handle = handle
        self._lock = threading.Lock()
        self._raw: Any = None
        self._broken: str | None = None

    def _retire(self, why: str) -> None:
        # Never closed: the handle is the supervisor's placement, and there is
        # no second one. Retiring it means every later request fails closed
        # instead of reading a reply that may belong to an abandoned request.
        self._broken = why

    def adopt(self) -> None:
        """Adopt the placed handle once (checking it is a pipe), so a bad
        handle fails at ``client()`` rather than at the first request."""
        with self._lock:
            if self._raw is None:
                self._raw = _PipeStream(_win_adopt(self.handle))

    def request(self, host: str, port: int, timeout: float | None) -> int:
        """Ask the broker for a channel to host:port; return the vended handle."""
        validated_timeout = _validate_egress_timeout(timeout)
        req = _mux_request(host, port)  # validate before touching the channel
        with self._lock:
            if self._broken is not None:
                raise EgressProtocolError(
                    f"egress control channel retired after an earlier failure ({self._broken}); "
                    "refusing to guess which reply is whose — restart the agent"
                )
            if self._raw is None:
                self._raw = _PipeStream(_win_adopt(self.handle))
            try:
                self._raw.settimeout(validated_timeout)
                self._raw.sendall(req)
                reply = bytearray()
                while len(reply) < _MUX_REPLY_LEN:
                    chunk = self._raw.recv(_MUX_REPLY_LEN - len(reply))
                    if not chunk:
                        break
                    reply.extend(chunk)
            except TimeoutError as exc:
                self._retire("timed out awaiting a reply")
                raise EgressProtocolError("timed out awaiting the egress control reply") from exc
            except OSError as exc:
                self._retire(f"transport error: {exc}")
                raise EgressProtocolError(f"egress control channel failed: {exc}") from exc
            if len(reply) != _MUX_REPLY_LEN:
                self._retire("broker closed the channel")
                raise EgressProtocolError(
                    "egress broker closed the control channel "
                    f"({len(reply)}/{_MUX_REPLY_LEN} reply bytes) — the broker is gone"
                )
            try:
                return _parse_mux_reply(bytes(reply), host, port)
            except EgressError as exc:
                # A complete, well-formed refusal leaves the channel in step;
                # anything else means the peer is not speaking this protocol.
                if not _is_refusal(bytes(reply)):
                    self._retire(f"malformed reply: {exc}")
                raise


_CONTROL_LOCK = threading.Lock()
_CONTROLS: dict[int, _ControlChannel] = {}


class _PlacedBroker:
    """The Windows broker endpoint: what ``client()`` holds instead of a path."""

    def __init__(self, handle: int) -> None:
        with _CONTROL_LOCK:
            control = _CONTROLS.get(handle)
            if control is None:
                control = _CONTROLS[handle] = _ControlChannel(handle)
        control.adopt()
        self._control = control

    def __repr__(self) -> str:
        return f"<placed egress broker handle={self._control.handle}>"

    def connect(self, host: str, port: int, timeout: float | None) -> _PipeStream:
        validated_timeout = _validate_egress_timeout(timeout)
        vended = self._control.request(host, port, validated_timeout)
        try:
            raw = _win_adopt(vended)
        except EgressConfigError as exc:
            self._control._retire("vended handle is not a pipe")
            raise EgressProtocolError(str(exc)) from exc
        stream = _PipeStream(raw)
        stream.settimeout(validated_timeout)
        return stream


def resolve_broker_handle(handle: int | str | None = None) -> int:
    """Resolve the Windows broker control handle, or raise. Never falls back.

    Order: explicit arg → ``$HAAP_EGRESS_BROKER_HANDLE``. Accepts exactly what
    the supervisor writes there: a decimal handle value (see
    :func:`_parse_broker_handle`)."""
    if handle is None:
        return _parse_broker_handle(os.environ.get(_ENV_BROKER_HANDLE))
    if isinstance(handle, bool) or not (type(handle) is int or type(handle) is str):
        raise EgressConfigTypeError(f"egress broker handle must be an int or str, not {handle!r}")
    return _parse_broker_handle(str(handle))


def _resolve_broker(socket_path: str | None) -> str | _PlacedBroker:
    """The broker this platform uses: an AF_UNIX path (Unix, unchanged) or the
    placed control channel (Windows). Raises rather than return nothing."""
    if not _placed_channel_platform():
        return resolve_socket_path(socket_path)
    if socket_path is not None:
        raise EgressConfigError(
            "socket_path= names an AF_UNIX egress broker, which is not a transport on "
            f"Windows; the broker is the placed channel in ${_ENV_BROKER_HANDLE}. "
            "Refusing to fall back to direct network access."
        )
    return _PlacedBroker(resolve_broker_handle())


def _broker_connect_sync(
    broker: str | _PlacedBroker, host: str, port: int, timeout: float | None
) -> Any:
    """One brokered connection to host:port — the ONLY way this module dials."""
    if isinstance(broker, _PlacedBroker):
        return broker.connect(host, port, timeout)
    return _socks5_connect_sync(broker, host, port, timeout)


# ── httpx / httpx2 transport wiring (lazy: needs an optional extra) ─────────

# Two httpx lineages ship the same public API and a process may hold both:
#
#   httpx2 + httpcore2 — what the Anthropic SDK 1.x requires. It rejects an
#                        old-httpx client at construction with a TypeError.
#   httpx  + httpcore  — the original lineage, still what most apps carry.
#
# Measured on 2026-09-21 against httpx2 2.13.0 / httpcore2 2.13.0: the transport
# seam (`Transport._pool._network_backend`), the `HTTPTransport.__init__`
# signature and the `_backends.{sync,anyio}.{SyncStream,AnyIOStream}` module
# paths are identical in both lineages. So the only real difference is which
# name gets imported, and one parameterised build covers both.
_FLAVOR_HTTPCORE = {"httpx2": "httpcore2", "httpx": "httpcore"}

# PRECEDENCE when BOTH are installed: httpx2 wins. httpx2 is present only
# because something in the process explicitly asked for it (the Anthropic SDK
# is the whole reason this shim needs it), whereas plain httpx is near
# ubiquitous and its presence says nothing about what the caller wants. Pass
# `flavor="httpx"` to override per call — this package deliberately installs no
# process-wide alias, because that is an application-level switch.
_FLAVOR_ORDER = ("httpx2", "httpx", "stdlib")

# The last resort, and the only one that always exists. An agent packaged by
# `hawcx_haap.source_bundle` runs from an offline closure that vendors the nine
# SDK files and NOTHING else -- "offline builds never run pip" -- so neither
# httpx lineage can be present, while `egress.py` itself is in that closure.
# Before this flavor, every frozen-bundle agent that called `client()` raised
# EgressConfigError at its first request: the SDK shipped a transport its own
# offline packaging path could not satisfy. `http.client` + `ssl` cover the
# whole job, because `_socks5_connect_sync` already hands back a connected
# socket and TLS is negotiated on top of it exactly as with the other flavors.
_STDLIB_FLAVOR = "stdlib"

_BUILT: dict[str, tuple[type, type]] = {}


def _select_flavor(name: str | None = None) -> str:
    """Resolve a flavor name, or raise. See :func:`flavor` for the contract."""
    if name is not None and name not in _FLAVOR_ORDER:
        raise EgressConfigError(
            f"unknown egress flavor {name!r}; expected one of {sorted(_FLAVOR_ORDER)}"
        )
    for candidate in ((name,) if name else _FLAVOR_ORDER):
        # Always available: it is stdlib. Last in _FLAVOR_ORDER, so a real
        # httpx lineage still wins and no working deployment changes.
        if candidate == _STDLIB_FLAVOR:
            return candidate
        # find_spec, not import: it answers "is this installed" without
        # executing the package, so a *broken* httpx2 install fails loudly in
        # _build_transports rather than silently demoting us to plain httpx.
        if importlib.util.find_spec(candidate) is not None:
            return candidate
    raise EgressConfigError(
        f"the egress transport requires {name or 'httpx2 or httpx'}: "
        "pip install 'hawcx-haap[httpx2]' (for the Anthropic SDK 1.x and other "
        "httpx2-based clients) or 'hawcx-haap[httpx]'"
    )


def flavor(name: str | None = None) -> str:
    """Return the httpx flavor this shim will use: ``"httpx2"`` or ``"httpx"``.

    The object returned by :func:`client` is an instance of *that* module's
    ``Client``, so this is how a caller tells which lineage they got without
    importing both — and why ``anthropic.Anthropic(http_client=...)`` now works:
    it accepts only an ``httpx2.Client``.

    With ``name`` given, checks that one specific flavor is installed. With no
    argument, resolves by precedence (``httpx2`` before ``httpx``). Raises
    :class:`EgressConfigError` — never ``ImportError`` — when nothing usable is
    installed, so the failure reads the same as every other egress
    misconfiguration.
    """
    return _select_flavor(name)


def _build_transports(flavor_name: str) -> tuple[type, type]:
    """Define the transport subclasses for one flavor lazily, so importing this
    module does not require either lineage. Cached per flavor."""
    cached = _BUILT.get(flavor_name)
    if cached is not None:
        return cached

    if flavor_name == _STDLIB_FLAVOR:  # pragma: no cover - guarded at both call sites
        raise EgressConfigError("the stdlib egress flavor has no httpx transport to build")
    core_name = _FLAVOR_HTTPCORE[flavor_name]
    try:
        httpx = importlib.import_module(flavor_name)
        httpcore = importlib.import_module(core_name)
        sync_stream = importlib.import_module(f"{core_name}._backends.sync").SyncStream
        anyio_stream = importlib.import_module(f"{core_name}._backends.anyio").AnyIOStream
    # AttributeError is in here on purpose: a renamed stream class must fail
    # loud exactly like a missing module, never silently direct.
    except (ModuleNotFoundError, ImportError, AttributeError) as exc:
        raise EgressConfigError(
            f"egress transport could not load the {core_name} network-backend seam: {exc}. "
            f"Requires {core_name} (installed with {flavor_name})."
        ) from exc

    class _PlacedStream(httpcore.NetworkStream):  # type: ignore[misc,name-defined]
        """httpcore's stream interface over a placed Windows channel (plain or
        TLS). Errors map to the same httpcore exceptions its socket stream
        raises, so httpx reports them identically on every platform."""

        def __init__(self, stream: Any) -> None:
            self._stream = stream

        def read(self, max_bytes, timeout=None):
            try:
                self._stream.settimeout(timeout)
                return self._stream.recv(max_bytes)
            except TimeoutError as exc:
                raise httpcore.ReadTimeout(exc) from exc
            except OSError as exc:
                raise httpcore.ReadError(exc) from exc

        def write(self, buffer, timeout=None):
            if not buffer:
                return
            try:
                self._stream.settimeout(timeout)
                self._stream.sendall(buffer)
            except TimeoutError as exc:
                raise httpcore.WriteTimeout(exc) from exc
            except OSError as exc:
                raise httpcore.WriteError(exc) from exc

        def close(self):
            self._stream.close()

        def start_tls(self, ssl_context, server_hostname=None, timeout=None):
            try:
                tls = _TlsOverStream(self._stream, ssl_context, server_hostname, timeout)
            except TimeoutError as exc:
                self._stream.close()
                raise httpcore.ConnectTimeout(exc) from exc
            except OSError as exc:  # ssl.SSLError included: verification failures
                self._stream.close()
                raise httpcore.ConnectError(exc) from exc
            return _PlacedStream(tls)

        def get_extra_info(self, info):
            if info == "ssl_object":
                return getattr(self._stream, "ssl_object", None)
            if info == "is_readable":
                return self._stream.is_readable()
            return None

    class _AsyncPlacedStream(httpcore.AsyncNetworkStream):  # type: ignore[misc,name-defined]
        """Async face of :class:`_PlacedStream`: the overlapped pipe I/O runs in
        a worker thread, where its own deadline still applies."""

        def __init__(self, stream: Any) -> None:
            self._sync = stream if isinstance(stream, _PlacedStream) else _PlacedStream(stream)

        async def read(self, max_bytes, timeout=None):
            import anyio

            return await anyio.to_thread.run_sync(self._sync.read, max_bytes, timeout)

        async def write(self, buffer, timeout=None):
            import anyio

            await anyio.to_thread.run_sync(self._sync.write, buffer, timeout)

        async def aclose(self):
            import anyio

            await anyio.to_thread.run_sync(self._sync.close)

        async def start_tls(self, ssl_context, server_hostname=None, timeout=None):
            import anyio

            tls = await anyio.to_thread.run_sync(
                self._sync.start_tls, ssl_context, server_hostname, timeout
            )
            return _AsyncPlacedStream(tls)

        def get_extra_info(self, info):
            return self._sync.get_extra_info(info)

    class _SyncBackend(httpcore.NetworkBackend):  # type: ignore[misc,name-defined]
        def __init__(self, socket_path: str | _PlacedBroker) -> None:
            self._socket_path = socket_path

        def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
            if isinstance(self._socket_path, _PlacedBroker):
                return _PlacedStream(self._socket_path.connect(host, port, timeout))
            sock = _socks5_connect_sync(self._socket_path, host, port, timeout)
            return sync_stream(sock)

        def connect_unix_socket(self, path, timeout=None, socket_options=None):  # pragma: no cover
            raise EgressProtocolError("egress transport connects only via the broker CONNECT path")

    class _AsyncBackend(httpcore.AsyncNetworkBackend):  # type: ignore[misc,name-defined]
        def __init__(self, socket_path: str | _PlacedBroker) -> None:
            self._socket_path = socket_path

        async def connect_tcp(
            self, host, port, timeout=None, local_address=None, socket_options=None
        ):
            if isinstance(self._socket_path, _PlacedBroker):
                import anyio

                placed = await anyio.to_thread.run_sync(
                    self._socket_path.connect, host, port, timeout
                )
                return _AsyncPlacedStream(placed)
            stream = await _socks5_connect_async(self._socket_path, host, port, timeout)
            return anyio_stream(stream)

        async def connect_unix_socket(
            self, path, timeout=None, socket_options=None
        ):  # pragma: no cover
            raise EgressProtocolError("egress transport connects only via the broker CONNECT path")

    class EgressHTTPTransport(httpx.HTTPTransport):  # type: ignore[name-defined]  # base resolved at runtime
        """A sync httpx transport whose TCP connect goes through the egress
        broker's SOCKS5 CONNECT. All other httpx knobs (verify, cert, http2,
        limits, timeouts) behave exactly as the stock transport."""

        def __init__(self, socket_path: str | _PlacedBroker, **httpx_kwargs: Any) -> None:
            super().__init__(**httpx_kwargs)
            # ponytail: swap the pool's network backend in place instead of
            # re-threading ~10 httpcore kwargs. Fails loud (AttributeError) if
            # httpcore ever renames it — never degrades to a direct dial.
            assert hasattr(self._pool, "_network_backend"), "httpcore ConnectionPool layout changed"
            self._pool._network_backend = _SyncBackend(socket_path)
            # httpx has no minimum-version knob; this also raises a caller-supplied context.
            self._pool._ssl_context.minimum_version = ssl.TLSVersion.TLSv1_3

    class EgressAsyncHTTPTransport(httpx.AsyncHTTPTransport):  # type: ignore[name-defined]  # base resolved at runtime
        """Async counterpart of :class:`EgressHTTPTransport`."""

        def __init__(self, socket_path: str | _PlacedBroker, **httpx_kwargs: Any) -> None:
            super().__init__(**httpx_kwargs)
            assert hasattr(self._pool, "_network_backend"), (
                "httpcore AsyncConnectionPool layout changed"
            )
            self._pool._network_backend = _AsyncBackend(socket_path)
            # httpx has no minimum-version knob; this also raises a caller-supplied context.
            self._pool._ssl_context.minimum_version = ssl.TLSVersion.TLSv1_3

    _BUILT[flavor_name] = (EgressHTTPTransport, EgressAsyncHTTPTransport)
    return _BUILT[flavor_name]


def __getattr__(name: str) -> Any:
    # Expose the transport classes as module attributes without importing httpx
    # at module load. `from hawcx_haap.egress import EgressHTTPTransport` works
    # iff one of the httpx extras is installed, and follows the same precedence.
    if name in ("EgressHTTPTransport", "EgressAsyncHTTPTransport"):
        sync_cls, async_cls = _build_transports(_select_flavor())
        return sync_cls if name == "EgressHTTPTransport" else async_cls
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


# ── stdlib transport (no third-party package, ever) ─────────────────────────


class _StdlibResponse:
    """The subset of the httpx response surface an agent actually uses.

    Deliberately not a full httpx clone: a partial imitation that answers to
    the same attribute names but diverges under load is worse than a small
    object whose limits are visible. `flavor()` returns ``"stdlib"`` so a
    caller can tell which one it holds.
    """

    __slots__ = ("status_code", "headers", "content", "url")

    def __init__(self, status_code: int, headers: dict[str, str], content: bytes, url: str):
        self.status_code = status_code
        self.headers = headers
        self.content = content
        self.url = url

    @property
    def is_success(self) -> bool:
        return 200 <= self.status_code < 300

    @property
    def text(self) -> str:
        # Charset from Content-Type when present; utf-8 is the right default
        # for every JSON API this transport exists to reach.
        ctype = self.headers.get("content-type", "")
        charset = "utf-8"
        for part in ctype.split(";")[1:]:
            key, _, value = part.strip().partition("=")
            if key.lower() == "charset" and value:
                charset = value.strip('"')
        return self.content.decode(charset, errors="replace")

    def json(self) -> Any:
        import json as _json

        return _json.loads(self.text)

    def raise_for_status(self) -> _StdlibResponse:
        if not self.is_success:
            raise EgressHTTPStatusError(self.status_code, self.url, self.text[:500])
        return self

    def __repr__(self) -> str:
        return f"<EgressResponse [{self.status_code}] {self.url}>"


class _StdlibClient:
    """An HTTP/1.1 client over the broker, built from `http.client` + `ssl`.

    Same guarantees as the httpx flavors: the CONNECT names the host, the
    broker resolves it, and TLS is negotiated end to end on the socket the
    broker relays -- this code never sees plaintext it did not produce.

    Known ceilings, stated rather than hidden: no connection pooling (one
    socket per request), no HTTP/2, no automatic redirect following, no
    transparent decompression. For an agent making JSON API calls through a
    per-host allowlist, none of those are load-bearing.
    ponytail: one socket per request; add pooling if call volume ever shows it.
    """

    def __init__(
        self,
        socket_path: str | _PlacedBroker,
        *,
        verify: Any = True,
        timeout: float | None = _DEFAULT_TIMEOUT,
        headers: dict[str, str] | None = None,
    ) -> None:
        self._socket_path = socket_path
        self._verify = verify
        self._timeout = _validate_egress_timeout(timeout)
        self._headers = dict(headers or {})

    # Context-manager parity with httpx.Client, so `with egress.client() as c:`
    # reads identically whichever flavor resolved.
    def __enter__(self) -> _StdlibClient:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def close(self) -> None:
        """No pool to drain; defined so callers can close unconditionally."""

    def _tls_context(self) -> Any:
        import ssl

        if self._verify is False:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return ctx
        if isinstance(self._verify, str):
            return ssl.create_default_context(cafile=self._verify)
        if self._verify is True:
            return add_os_trust_roots(ssl.create_default_context())
        return self._verify  # already an SSLContext

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        content: bytes | str | None = None,
        json: Any = None,
        timeout: float | None = None,
    ) -> _StdlibResponse:
        import http.client
        import json as _json
        from urllib.parse import urlsplit

        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise EgressProtocolError(f"unsupported URL scheme {parts.scheme!r} for egress")
        host = parts.hostname
        if not host:
            raise EgressProtocolError(f"no host in egress URL {url!r}")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        target = parts.path or "/"
        if parts.query:
            target = f"{target}?{parts.query}"

        body: bytes | None = None
        send_headers = dict(self._headers)
        if json is not None:
            if content is not None:
                raise EgressProtocolError("pass either content= or json=, not both")
            body = _json.dumps(json).encode("utf-8")
            send_headers.setdefault("Content-Type", "application/json")
        elif isinstance(content, str):
            body = content.encode("utf-8")
        elif content is not None:
            body = content
        send_headers.update(headers or {})

        effective_timeout = (
            self._timeout if timeout is None else _validate_egress_timeout(timeout)
        )
        sock = _broker_connect_sync(self._socket_path, host, port, effective_timeout)
        try:
            if parts.scheme == "https":
                sock = _wrap_tls(sock, self._tls_context(), host, effective_timeout)
            # A pre-connected socket: http.client only dials when `sock` is
            # None, so handing it one is how the broker stays the only path.
            conn = http.client.HTTPConnection(host, port, timeout=effective_timeout)
            conn.sock = sock
            conn.request(method.upper(), target, body=body, headers=send_headers)
            raw = conn.getresponse()
            payload = raw.read()
            return _StdlibResponse(
                raw.status,
                {k.lower(): v for k, v in raw.getheaders()},
                payload,
                url,
            )
        except (OSError, http.client.HTTPException) as exc:
            # Never let a bare socket/protocol error escape as something the
            # caller cannot tell from a policy denial.
            raise EgressProtocolError(f"egress request to {url!r} failed: {exc}") from exc
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def get(self, url: str, **kw: Any) -> _StdlibResponse:
        return self.request("GET", url, **kw)

    def post(self, url: str, **kw: Any) -> _StdlibResponse:
        return self.request("POST", url, **kw)


def client(
    *,
    socket_path: str | None = None,
    verify: Any = True,
    http2: bool = False,
    flavor: str | None = None,
    **client_kwargs: Any,
) -> Any:
    """Return an ``httpx2.Client`` (or ``httpx.Client``) whose outbound traffic
    tunnels through the per-agent egress broker.

    ``verify`` is forwarded to the transport unchanged (TLS is not terminated by
    the broker or the shim). ``flavor`` pins the lineage — see
    :func:`flavor` for the default precedence and how to tell which you got.
    Extra kwargs go to the client (timeout, headers, ...).

    The returned object is what ``anthropic.Anthropic(http_client=...)`` expects
    whenever ``httpx2`` is the resolved flavor.
    """
    if not isinstance(http2, bool):
        raise EgressConfigTypeError(f"http2 must be bool; got {type(http2).__name__}")
    flavor_name = _select_flavor(flavor)
    path = _resolve_broker(socket_path)
    if flavor_name == _STDLIB_FLAVOR:
        # No httpx lineage in this closure (the offline-bundle case). Same
        # broker, same TLS, a smaller response object -- see _StdlibClient.
        if http2:
            raise EgressConfigError(
                "http2=True needs the httpx2 or httpx flavor; the stdlib egress "
                "client speaks HTTP/1.1 only"
            )
        client_kwargs.setdefault("timeout", _DEFAULT_TIMEOUT)
        _validate_egress_timeout(client_kwargs["timeout"])
        return _StdlibClient(path, verify=verify, **client_kwargs)
    httpx = importlib.import_module(flavor_name)
    client_kwargs.setdefault("timeout", _DEFAULT_TIMEOUT)
    _validate_httpx_client_timeout(client_kwargs["timeout"], httpx)
    sync_cls, _ = _build_transports(flavor_name)
    transport = sync_cls(path, verify=_effective_verify(verify), http2=http2)
    return httpx.Client(transport=transport, **client_kwargs)


def async_client(
    *,
    socket_path: str | None = None,
    verify: Any = True,
    http2: bool = False,
    flavor: str | None = None,
    **client_kwargs: Any,
) -> Any:
    """Async counterpart of :func:`client`."""
    if not isinstance(http2, bool):
        raise EgressConfigTypeError(f"http2 must be bool; got {type(http2).__name__}")
    flavor_name = _select_flavor(flavor)
    if flavor_name == _STDLIB_FLAVOR:
        # No stdlib async counterpart: asyncio has no HTTP client, and writing
        # one is a bigger thing than this module should contain. An offline
        # bundle uses the sync client; anything else installs a real lineage.
        raise EgressConfigError(
            "no async egress client without httpx2 or httpx: "
            "pip install 'hawcx-haap[httpx2]', or use the sync client(), which "
            "falls back to a stdlib HTTP/1.1 implementation"
        )
    httpx = importlib.import_module(flavor_name)
    client_kwargs.setdefault("timeout", _DEFAULT_TIMEOUT)
    _validate_httpx_client_timeout(client_kwargs["timeout"], httpx)
    _, async_cls = _build_transports(flavor_name)
    path = _resolve_broker(socket_path)
    transport = async_cls(path, verify=_effective_verify(verify), http2=http2)
    return httpx.AsyncClient(transport=transport, **client_kwargs)


# ── requests transport wiring (lazy: needs the optional requests extra) ──────
#
# The Google client libraries are requests-based (google-auth's
# AuthorizedSession), so the httpx transport above cannot carry them. They
# default to gRPC, which cannot traverse a SOCKS5 proxy reachable only over a
# Unix socket, but every such client also ships a REST transport, and REST means
# requests, which means urllib3 — which has the same seam httpx does: the one
# place a TCP socket is created. So the shape below mirrors the httpx transport
# exactly. Swap the socket creation, change nothing else. TLS is still
# negotiated by urllib3 against the real hostname after the broker connects, so
# certificate verification is untouched and the broker never sees plaintext.


def _brokered_pool_classes(socket_path: str) -> tuple[type, type]:
    """Build urllib3 pool classes whose TCP connect goes via the broker.

    Built per socket path rather than reading the environment at connect time:
    a connection pool can outlive the call that created it, and re-reading the
    environment later would let a changed variable silently repoint live
    connections.
    """
    try:
        import urllib3.connection
        import urllib3.connectionpool
        from urllib3.util.timeout import (
            _DEFAULT_TIMEOUT as _URLLIB3_DEFAULT_TIMEOUT,
        )
        from urllib3.util.timeout import (
            Timeout as _Urllib3Timeout,
        )
    except (ModuleNotFoundError, ImportError) as exc:  # fail loud, never silently direct
        raise EgressConfigError(
            f"egress transport could not load the urllib3 connection seam: {exc}. "
            "Requires urllib3>=2 (installed with requests)."
        ) from exc

    def _new_conn(self):  # noqa: ANN001, ANN202 - urllib3 protocol
        # urllib3 represents "no timeout set" with a sentinel object, and
        # socket.settimeout raises TypeError on it rather than treating it as
        # None. Measured 2026-09-21 on urllib3 2.0.7 / 2.2.3 / 2.8.0:
        # HTTPConnection.__init__ already calls Timeout.resolve_default_timeout,
        # so self.timeout is resolved before we ever see it and this branch does
        # not currently fire. Kept because it costs one comparison, it is what
        # the proven downstream implementation does, and the failure it guards
        # against is a TypeError at connect time on every request.
        # ponytail: defensive, measured-unreachable on urllib3 2.x.
        raw_timeout = (
            self.timeout.connect_timeout
            if isinstance(self.timeout, _Urllib3Timeout)
            else self.timeout
        )
        timeout = _validate_egress_timeout(
            None if raw_timeout is _URLLIB3_DEFAULT_TIMEOUT else raw_timeout
        )
        # self.host, never self._dns_host: the broker must receive the name the
        # caller asked for. The allowlist is by hostname, so resolving locally
        # and dialling the result would be a security regression, not a style
        # one (ADR-0048, socks5h semantics).
        return _socks5_connect_sync(socket_path, self.host, self.port, timeout)

    def _connect_tls13(self):  # noqa: ANN001, ANN202
        # urllib3 ignores ssl_minimum_version when it was handed a context.
        if self.ssl_context is None:
            self.ssl_minimum_version = ssl.TLSVersion.TLSv1_3
        else:
            self.ssl_context.minimum_version = ssl.TLSVersion.TLSv1_3
        urllib3.connection.HTTPSConnection.connect(self)

    https_conn = type(
        "BrokeredHTTPSConnection",
        (urllib3.connection.HTTPSConnection,),
        {"_new_conn": _new_conn, "connect": _connect_tls13},
    )
    http_conn = type(
        "BrokeredHTTPConnection", (urllib3.connection.HTTPConnection,), {"_new_conn": _new_conn}
    )
    https_pool = type(
        "BrokeredHTTPSConnectionPool",
        (urllib3.connectionpool.HTTPSConnectionPool,),
        {"ConnectionCls": https_conn},
    )
    http_pool = type(
        "BrokeredHTTPConnectionPool",
        (urllib3.connectionpool.HTTPConnectionPool,),
        {"ConnectionCls": http_conn},
    )
    return https_pool, http_pool


def requests_session(*, socket_path: str | None = None, **adapter_kwargs: Any) -> Any:
    """Return a ``requests.Session`` whose outbound traffic tunnels through the
    per-agent egress broker.

    Same contract as :func:`client`: the socket is resolved and stat'd up front,
    and a broker that is unconfigured, absent or not a socket raises rather than
    handing back a session that would dial the network directly.

    Exists for the Google client libraries, whose REST transports build a
    ``google.auth.transport.requests.AuthorizedSession`` on top of ``requests``.
    Extra kwargs go to the ``HTTPAdapter`` (``pool_connections``,
    ``pool_maxsize``, ``max_retries``).

    ``requests`` is an optional extra::

        pip install 'hawcx-haap[requests]'
    """
    try:
        import requests
    except ModuleNotFoundError as exc:
        raise EgressConfigError(
            "the egress requests session requires requests: "
            "pip install 'hawcx-haap[requests]'"
        ) from exc

    if _placed_channel_platform():
        # urllib3 TLS-wraps whatever `_new_conn` returns with
        # `SSLContext.wrap_socket`, which needs a real socket; a placed pipe is
        # not one. Refuse rather than hand back a session that cannot use the
        # broker -- the httpx and stdlib clients carry the Windows channel.
        raise EgressConfigError(
            "requests_session() is not available on Windows: urllib3 needs a real socket "
            "and the Windows egress broker hands out pipe handles. Use egress.client() "
            "(httpx2, httpx or stdlib). Refusing to fall back to direct network access."
        )
    # Resolves and stats the socket, raising if it is absent or not a socket.
    path = resolve_socket_path(socket_path)
    https_pool, http_pool = _brokered_pool_classes(path)

    class _BrokeredAdapter(requests.adapters.HTTPAdapter):
        def init_poolmanager(self, *args: Any, **kw: Any) -> None:
            # Staged OS trust roots ride in a pool-wide SSLContext; requests
            # still hands urllib3 its own CA bundle (certifi, or the session's
            # ``verify=`` path) per connection, which urllib3 loads into this
            # same context — so the OS roots are ADDED, never substituted.
            if os_trust_roots_path() is not None and "ssl_context" not in kw:
                kw["ssl_context"] = add_os_trust_roots(ssl.create_default_context())
            super().init_poolmanager(*args, **kw)
            # Swap the pool classes in place rather than re-threading the
            # PoolManager's kwargs. Fails loud if urllib3 renames the mapping,
            # which is the right outcome: never degrade to a direct dial.
            assert hasattr(self.poolmanager, "pool_classes_by_scheme"), (
                "urllib3 PoolManager layout changed"
            )
            self.poolmanager.pool_classes_by_scheme = {"http": http_pool, "https": https_pool}

        def proxy_manager_for(self, proxy: str, **proxy_kwargs: Any) -> Any:
            # `requests` reads $HTTPS_PROXY/$HTTP_PROXY from the environment by
            # default (Session.trust_env), and a proxy manager builds STOCK
            # pools -- the brokered classes above are never consulted. Measured
            # 2026-09-22 against 0.1.11: with $HTTPS_PROXY set, the broker
            # observes ZERO CONNECTs and the request dials the proxy directly.
            # Inside the sandbox that is the hang this shim exists to replace;
            # outside it, it is a silent bypass of the egress control. Same
            # contract as resolve_socket_path: raise, never degrade.
            raise EgressConfigError(
                f"egress session refuses to route through an HTTP proxy ({proxy!r}): "
                "requests took it from $HTTPS_PROXY/$HTTP_PROXY or an explicit "
                "proxies= argument, and a proxied request would leave the broker. "
                "Unset those variables, or set session.trust_env = False."
            )

    session = requests.Session()
    adapter = _BrokeredAdapter(**adapter_kwargs)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session
