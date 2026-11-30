"""HAAP error types."""

from __future__ import annotations


class HawcxError(Exception):
    """Base class for all HAAP SDK errors."""


class InvalidIdentifierError(HawcxError, ValueError):
    """Invalid identifier or path segment (subclasses both HawcxError and ValueError)."""


class IpcError(HawcxError):
    """IPC transport errors (connection refused, framing, oversized message)."""


class HandshakeError(IpcError):
    """Version handshake failed."""

    def __init__(self, local_major: int, remote_major: int) -> None:
        super().__init__(
            f"IPC handshake version mismatch: local major={local_major} remote major={remote_major}"
        )
        self.local_major = local_major
        self.remote_major = remote_major


class RequestRejected(HawcxError):
    """The Assembler rejected the tool call (msg_type 0x54).

    Per ``crates/haap-ipc/src/messages/assembler.rs``, the rejection payload is
    a free-form reason string (no numeric reason-code enum). Callers can match
    on the reason text for known cases (e.g. ``"destination not in allowlist"``).
    """

    def __init__(self, request_id: str, reason: str) -> None:
        super().__init__(f"HAAP request {request_id!r} rejected: {reason}")
        self.request_id = request_id
        self.reason = reason


# ── Agent-to-Agent (CS v7.20.0 §51 / ADR-0115) ─────────────────────────────


class A2AError(HawcxError):
    """Base class for HAAP §51 Agent-to-Agent (A2A) caller and callee errors."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


class A2ACallRecordError(A2AError, ValueError):
    """Invalid/forged A2A call-record metadata (`0x0051`/`0x0058`) or missing chain (`0x0054`)."""


class A2AMethodNotPermittedError(A2AError, ValueError):
    """A2A method outside the §51.2 four-method allowlist (`0x004F A2AMethodNotPermitted`)."""

    def __init__(self, method: object) -> None:
        super().__init__(
            "0x004F",
            f"0x004F A2AMethodNotPermitted: method {method!r} is not permitted on the A2A door",
        )
        self.method = method


# ── Egress broker (ADR-0048) ───────────────────────────────────────────────
# Distinguishable exceptions for the SOCKS5-over-UDS egress transport. A SOCKS5
# reply code the caller cannot tell apart is an hour lost, so each failure mode
# is its own type. All subclass HawcxError and are importable without httpx.


class EgressError(HawcxError):
    """Base class for egress-broker transport errors (ADR-0048)."""


class EgressConfigError(EgressError):
    """Cannot use the egress transport: httpx extra missing, or no broker
    socket resolved. Never a silent fallback to the direct network."""


class EgressConfigTypeError(EgressConfigError, TypeError):
    """Invalid egress configuration argument type (subclasses EgressConfigError and TypeError)."""


class EgressConfigValueError(EgressConfigError, ValueError):
    """Invalid egress configuration argument value (subclasses EgressConfigError and ValueError)."""


class EgressProtocolError(EgressError):
    """The broker spoke something other than the agreed SOCKS5 handshake:
    truncated/oversized/malformed reply, bad version, or a reply code that
    should be impossible for a correct shim (``0x07`` command- / ``0x08``
    address-type-not-supported both indicate a shim bug)."""


class EgressPolicyDenied(EgressError):
    """SOCKS5 ``REP=0x02`` — host:port is not in the agent's signed egress
    policy. The connection was refused by the ruleset, not by the network."""

    def __init__(self, host: str, port: int) -> None:
        super().__init__(
            f"egress denied by policy: {host}:{port} not in the agent's signed egress allowlist"
        )
        self.host = host
        self.port = port


class EgressHostUnreachable(EgressError):
    """SOCKS5 ``REP=0x04`` — host unreachable. Includes the broker's SSRF
    refusal (the name resolved to a private/loopback/link-local/metadata
    address outside the endpoint's ``allowed_ips``). Distinct from a policy
    denial: the host was allowed by name but the dial was refused."""

    def __init__(self, host: str, port: int) -> None:
        super().__init__(
            f"egress host unreachable (or SSRF-refused after resolution): {host}:{port}"
        )
        self.host = host
        self.port = port


class EgressHTTPStatusError(EgressError):
    """A non-2xx response from `raise_for_status()` on the stdlib egress
    client. Its own type so a caller can tell an HTTP-level rejection from a
    broker-level one: the request reached the destination and was answered."""

    def __init__(self, status_code: int, url: str, body: str = "") -> None:
        self.status_code = status_code
        self.url = url
        self.body = body
        detail = f": {body}" if body else ""
        super().__init__(f"egress request to {url} returned HTTP {status_code}{detail}")


class EgressPeerCredError(EgressError):
    """The broker closed the connection without sending any reply — the
    peer-credential (SO_PEERCRED) check failed. Surfaced distinctly from a
    generic connection reset so a UID/sandbox misconfig is debuggable."""


class EgressBrokerBusy(EgressError):
    """Windows placed-channel broker status ``BUSY`` (``0x02``): the per-agent
    or process-wide relay cap is full. Not a policy decision and not a
    transport fault -- the broker answered, completely, and said "not now"."""

    def __init__(self, host: str, port: int) -> None:
        super().__init__(
            f"egress broker is at its connection cap; {host}:{port} was not dialed (retry later)"
        )
        self.host = host
        self.port = port


class EgressBrokerRequesterRefused(EgressError):
    """Windows placed-channel broker status ``REQUESTER_REFUSED`` (``0x04``):
    the broker could not verify this process as the spawned agent (PID match)
    or as a process carrying exactly the spawned agent's AppContainer Package
    SID, so nothing was dialed or vended
    (hx_agent_client_auth_service#821, ``egress_broker::resolve_vend_target``).
    Not a policy decision about the destination -- the *requesting process*
    was refused, not the host:port. There is no safe fallback: an older
    broker that does not understand ``REQ_CONNECT_FOR`` (``0x02``) closes the
    channel instead of answering this status, so seeing this exception means
    a current broker deliberately said no."""

    def __init__(self, host: str, port: int) -> None:
        super().__init__(
            "egress broker refused this process: it is not the enrolled agent's sandbox "
            f"({host}:{port} was not dialed)"
        )
        self.host = host
        self.port = port
