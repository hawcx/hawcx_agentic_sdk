"""HAAP CS v7.20.0 §51 / ADR-0115 — Agent-to-Agent (A2A) Caller, Callee Context & Agent Card.

Pure-Python and stdlib-only (`dependencies = []`), so agents importing this
module bundle cleanly into a single measurable `.pyz` via `hawcx bundle` with
zero native extensions.

Implements 1:1 wire parity with `haap-assembler::a2a` and `haap-rsv::a2a`:
  - Canonical extension URI (`https://spec.hawcx.com/haap/a2a/call-record/v1`),
    `A2A-Extensions` header, `X-Hawcx-Call-Id` local Assembler IPC header,
    1 MiB (`1,048,576` B) request body cap, and 4-method §51.2 allowlist
    (`SendMessage`, `CancelTask` -> `send`; `GetTask`, `ListTasks` -> `read`).
  - Strict 32-lowercase-ASCII-hex `call_id` validation (`0x0051`), request-level
    `params.metadata` extraction that rejects `Message.metadata` smuggling
    (`0x0058`), and `require_chain=True` enforcement (`0x0054`).
  - Async- and thread-safe `contextvars.ContextVar` propagation
    (`current_a2a_call_id` / `a2a_call_context`) consumed automatically by
    `Caller.call(...)` and `A2ACaller.call(...)`.
  - `A2ACaller` routing strictly to `{trust_zone_origin}/a2a/{callee_class}` over
    `HawcxAgent.invoke` with `TokenTransport.HTTP_HEADER` and fail-closed
    response classification.
  - `build_callee_agent_card` emitting an A2A 1.0 Agent Card advertising the
    HAAP §51.3 call-record extension with streaming and push notifications off.
"""

from __future__ import annotations

import contextvars
import ipaddress
import json
import unicodedata
import urllib.parse
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from hawcx_haap.errors import (
    A2ACallRecordError,
    A2AError,
    A2AMethodNotPermittedError,
    HawcxError,
    InvalidIdentifierError,
    RequestRejected,
)
from hawcx_haap.ipc import TokenTransport
from hawcx_haap.jcs import canonical_json
from hawcx_haap.mcp_caller import HAWCX_REJECT_CODES, Decision

HAAP_A2A_CALL_RECORD_EXTENSION_URI: str = "https://spec.hawcx.com/haap/a2a/call-record/v1"
A2A_EXTENSIONS_HEADER: str = "A2A-Extensions"
A2A_CALL_ID_HEADER: str = "X-Hawcx-Call-Id"
A2A_PARENT_CALL_RECORD_HEADER: str = "X-Hawcx-Parent-Call-Record"
A2A_DOOR_PATH_PREFIX: str = "/a2a/"
A2A_MAX_REQUEST_BODY_BYTES: int = 1_048_576
A2A_PROVIDER: str = "a2a"
CALL_ID_HEX_LEN: int = 32
MAX_CALLEE_CLASS_LEN: int = 128

A2A_PERMITTED_METHODS: dict[str, str] = {
    "SendMessage": "send",
    "CancelTask": "send",
    "GetTask": "read",
    "ListTasks": "read",
}
A2A_METADATA_CAPABLE_METHODS: frozenset[str] = frozenset({"SendMessage", "CancelTask"})

_PROTOTYPE_KEYS: frozenset[str] = frozenset(
    {"__proto__", "constructor", "prototype", "hasOwnProperty"}
)
_CLOUD_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "metadata",
    }
)
_IMDSV6_ADDR = ipaddress.IPv6Address("fd00:ec2::254")
_ACTIVE_A2A_CALL_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "hawcx_haap_a2a_call_id", default=None
)

__all__ = [
    "HAAP_A2A_CALL_RECORD_EXTENSION_URI",
    "A2A_EXTENSIONS_HEADER",
    "A2A_CALL_ID_HEADER",
    "A2A_PARENT_CALL_RECORD_HEADER",
    "A2A_DOOR_PATH_PREFIX",
    "A2A_MAX_REQUEST_BODY_BYTES",
    "A2A_PERMITTED_METHODS",
    "A2A_METADATA_CAPABLE_METHODS",
    "A2A_PROVIDER",
    "CALL_ID_HEX_LEN",
    "A2ACaller",
    "a2a_call_context",
    "build_callee_agent_card",
    "current_a2a_call_id",
    "extract_a2a_call_id",
    "resolve_a2a_door_url",
    "validate_a2a_call_id",
    "validate_callee_class",
    "validate_trust_zone_origin",
]


def _has_control_or_bidi(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            return True
        if unicodedata.category(ch).startswith("C"):
            return True
    return False


def _reject_prototype_keys(
    node: Any,
    *,
    _depth: int = 0,
    _seen: set[int] | None = None,
    max_depth: int = 64,
) -> None:
    if _depth > max_depth:
        raise A2ACallRecordError("0x0051", "0x0051 CallRecordNotFound: JSON exceeds max depth")
    if isinstance(node, Mapping):
        seen = _seen if _seen is not None else set()
        obj_id = id(node)
        if obj_id in seen:
            raise A2ACallRecordError("0x0051", "0x0051 CallRecordNotFound: cyclic JSON mapping")
        seen.add(obj_id)
        try:
            for k, v in node.items():
                if type(k) is not str or k in _PROTOTYPE_KEYS:
                    raise A2ACallRecordError(
                        "0x0051",
                        f"0x0051 CallRecordNotFound: forbidden or non-string key {k!r}",
                    )
                _reject_prototype_keys(v, _depth=_depth + 1, _seen=seen, max_depth=max_depth)
        finally:
            seen.discard(obj_id)
    elif isinstance(node, Sequence) and not isinstance(node, (str, bytes, bytearray)):
        seen = _seen if _seen is not None else set()
        obj_id = id(node)
        if obj_id in seen:
            raise A2ACallRecordError("0x0051", "0x0051 CallRecordNotFound: cyclic JSON sequence")
        seen.add(obj_id)
        try:
            for item in node:
                _reject_prototype_keys(item, _depth=_depth + 1, _seen=seen, max_depth=max_depth)
        finally:
            seen.discard(obj_id)


def validate_a2a_call_id(call_id: Any) -> str:
    """Validate a canonical §51.6 `call_id` (`[0-9a-f]{32}` lowercase ASCII hex).

    Never strips whitespace or normalizes case: any non-string, wrong length,
    uppercase character, whitespace, or control/Unicode character raises
    `A2ACallRecordError("0x0051", ...)`.
    """
    if type(call_id) is not str or len(call_id) != CALL_ID_HEX_LEN:
        raise A2ACallRecordError(
            "0x0051",
            "0x0051 CallRecordNotFound: call_id must be a 32-character lowercase hex string",
        )
    for ch in call_id:
        if not (("0" <= ch <= "9") or ("a" <= ch <= "f")):
            raise A2ACallRecordError(
                "0x0051",
                "0x0051 CallRecordNotFound: call_id must contain only lowercase hex [0-9a-f]",
            )
    return call_id


def _inspect_message_no_haap_metadata(msg: Any) -> None:
    """Enforce §51.3: nothing HAAP-related is permitted inside `Message.metadata`."""
    if not isinstance(msg, Mapping):
        raise A2ACallRecordError(
            "0x0051",
            "0x0051 CallRecordNotFound: params.message must be a JSON object",
        )
    if "metadata" not in msg or msg["metadata"] is None:
        return
    msg_meta = msg["metadata"]
    if not isinstance(msg_meta, Mapping):
        raise A2ACallRecordError(
            "0x0051",
            "0x0051 CallRecordNotFound: params.message.metadata must be a JSON object",
        )
    for key in msg_meta:
        norm = unicodedata.normalize("NFKC", key).casefold()
        if (
            key == HAAP_A2A_CALL_RECORD_EXTENSION_URI
            or norm.startswith("https://spec.hawcx.com/haap/")
            or norm in {"call_id", "hawcx", "haap"}
        ):
            raise A2ACallRecordError(
                "0x0058",
                "0x0058 E_AUTHORITY_CLAIM: HAAP call-record metadata is forbidden inside "
                "Message.metadata (CS §51.3)",
            )


def extract_a2a_call_id(
    envelope: Mapping[str, Any], *, require_chain: bool = False
) -> str | None:
    """Extract and validate `call_id` from a JSON-RPC 2.0 A2A request envelope (§51.3, §51.6).

    - Requires `jsonrpc == "2.0"` and `params` as a JSON object (`dict`/`Mapping`).
    - Refuses any HAAP extension smuggled inside `params.message.metadata` (`0x0058`).
    - When `params.metadata[HAAP_A2A_CALL_RECORD_EXTENSION_URI]` is present, requires
      an exact 1-key mapping `{"call_id": "<32-lowercase-hex>"}` (`0x0051`).
    - When `require_chain=True` and no valid `call_id` is present, fails closed with
      `A2ACallRecordError("0x0054", ...)` (`0x0054 CallRecordRequired`).
    """
    if type(require_chain) is not bool:
        raise TypeError(f"require_chain must be bool; got {type(require_chain).__name__}")
    if not isinstance(envelope, Mapping) or isinstance(envelope, (str, bytes, bytearray)):
        raise A2ACallRecordError(
            "0x0051",
            "0x0051 CallRecordNotFound: A2A envelope must be a JSON object",
        )
    _reject_prototype_keys(envelope)

    if envelope.get("jsonrpc") != "2.0":
        raise A2ACallRecordError(
            "0x0051",
            "0x0051 CallRecordNotFound: JSON-RPC envelope requires jsonrpc == '2.0'",
        )

    params = envelope.get("params")
    if not isinstance(params, Mapping):
        raise A2ACallRecordError(
            "0x0051",
            "0x0051 CallRecordNotFound: JSON-RPC envelope requires a params object",
        )

    if "message" in params and params["message"] is not None:
        _inspect_message_no_haap_metadata(params["message"])

    method = envelope.get("method")
    has_meta = "metadata" in params and params["metadata"] is not None
    if has_meta:
        raw_meta = params["metadata"]
        if not isinstance(raw_meta, Mapping):
            raise A2ACallRecordError(
                "0x0051",
                "0x0051 CallRecordNotFound: params.metadata must be a JSON object",
            )
        if HAAP_A2A_CALL_RECORD_EXTENSION_URI in raw_meta:
            if isinstance(method, str) and method in A2A_PERMITTED_METHODS and (
                method not in A2A_METADATA_CAPABLE_METHODS
            ):
                raise A2ACallRecordError(
                    "0x0051",
                    f"0x0051 CallRecordNotFound: method {method!r} does not carry "
                    "request-level metadata (CS §51.3)",
                )
            ext_entry = raw_meta[HAAP_A2A_CALL_RECORD_EXTENSION_URI]
            if not isinstance(ext_entry, Mapping) or set(ext_entry.keys()) != {"call_id"}:
                raise A2ACallRecordError(
                    "0x0051",
                    "0x0051 CallRecordNotFound: call-record extension entry must be an exact "
                    '1-key object {"call_id": "<32-lowercase-hex>"}',
                )
            return validate_a2a_call_id(ext_entry["call_id"])

    if require_chain:
        raise A2ACallRecordError(
            "0x0054",
            "0x0054 CallRecordRequired: callable class has require_chain=true and no active "
            "call_id",
        )
    return None


def current_a2a_call_id() -> str | None:
    """Return the active callee `call_id` bound in the current async/thread context, or `None`."""
    active = _ACTIVE_A2A_CALL_ID.get()
    if active is None:
        return None
    return validate_a2a_call_id(active)


@contextmanager
def a2a_call_context(call_id: str | None) -> Iterator[str | None]:
    """Bind a validated callee `call_id` in a `contextvars.ContextVar` for downstream hops."""
    validated = validate_a2a_call_id(call_id) if call_id is not None else None
    token = _ACTIVE_A2A_CALL_ID.set(validated)
    try:
        yield validated
    finally:
        _ACTIVE_A2A_CALL_ID.reset(token)


def validate_callee_class(callee_class: Any) -> str:
    """Validate `callee_class` (`1..=128` safe ASCII chars, no `/`, `..`, `%`, or controls)."""
    if type(callee_class) is not str:
        raise TypeError(f"callee_class must be str; got {type(callee_class).__name__}")
    if (
        not callee_class
        or len(callee_class) > MAX_CALLEE_CLASS_LEN
        or callee_class != callee_class.strip()
        or callee_class in (".", "..")
        or ".." in callee_class
        or callee_class.startswith(".")
        or callee_class.endswith(".")
    ):
        raise InvalidIdentifierError(f"invalid A2A callee_class {callee_class!r}")
    for ch in callee_class:
        if not (
            ("a" <= ch <= "z")
            or ("A" <= ch <= "Z")
            or ("0" <= ch <= "9")
            or ch in ("-", "_", ".")
        ):
            raise InvalidIdentifierError(f"invalid A2A callee_class {callee_class!r}")
    return callee_class


def _validate_ip_literal(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_loopback: bool,
) -> None:
    if isinstance(ip_obj, ipaddress.IPv4Address):
        if (
            ip_obj.is_unspecified
            or ip_obj.packed[0] == 0
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj == ipaddress.IPv4Address("255.255.255.255")
        ):
            raise InvalidIdentifierError(
                f"invalid trust_zone_origin: forbidden IPv4 address {ip_obj}"
            )
        if ip_obj.is_loopback and not allow_loopback:
            raise InvalidIdentifierError(
                "invalid trust_zone_origin: loopback IPv4 requires allow_http_loopback=True"
            )
        return

    # IPv6 structural checks (I1: ::, fe80::/10, fd00:ec2::254, ::ffff:..., IPv4-compatible):
    if (
        ip_obj.is_unspecified
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj == _IMDSV6_ADDR
        or ip_obj.ipv4_mapped is not None
    ):
        raise InvalidIdentifierError(
            f"invalid trust_zone_origin: forbidden IPv6 address {ip_obj}"
        )
    # Screen deprecated IPv4-compatible IPv6 (`::w.x.y.z` where top 96 bits are 0, != ::1):
    int_val = int(ip_obj)
    if int_val > 1 and (int_val >> 32) == 0:
        raise InvalidIdentifierError(
            f"invalid trust_zone_origin: forbidden IPv4-compatible IPv6 address {ip_obj}"
        )
    if ip_obj.is_loopback and not allow_loopback:
        raise InvalidIdentifierError(
            "invalid trust_zone_origin: loopback IPv6 requires allow_http_loopback=True"
        )


def validate_trust_zone_origin(
    trust_zone_origin: Any, *, allow_http_loopback: bool = False
) -> str:
    """Validate `trust_zone_origin` structurally against Guardrail I1 / SSRF rules."""
    if type(allow_http_loopback) is not bool:
        raise TypeError("allow_http_loopback must be bool")
    if type(trust_zone_origin) is not str:
        raise TypeError(
            f"trust_zone_origin must be str; got {type(trust_zone_origin).__name__}"
        )
    if (
        not trust_zone_origin
        or len(trust_zone_origin) > 2048
        or trust_zone_origin != trust_zone_origin.strip()
        or _has_control_or_bidi(trust_zone_origin)
        or any(ch.isspace() for ch in trust_zone_origin)
        or any(ch in trust_zone_origin for ch in ("\\", "@", "?", "#", "%"))
    ):
        raise InvalidIdentifierError(
            "invalid trust_zone_origin: empty, whitespace/control-padded, or forbidden delimiters"
        )

    parts = urllib.parse.urlsplit(trust_zone_origin)
    scheme = parts.scheme.lower()
    if scheme not in ("https", "http"):
        raise InvalidIdentifierError(
            "invalid trust_zone_origin: scheme must be https (or loopback http)"
        )
    if parts.username is not None or parts.password is not None:
        raise InvalidIdentifierError("invalid trust_zone_origin: embedded credentials forbidden")
    if parts.query or parts.fragment:
        raise InvalidIdentifierError("invalid trust_zone_origin: query and fragment forbidden")
    if parts.path not in ("", "/"):
        raise InvalidIdentifierError(
            "invalid trust_zone_origin: non-root path forbidden where origin is expected"
        )

    raw_host = parts.hostname
    if not raw_host:
        raise InvalidIdentifierError("invalid trust_zone_origin: missing host")
    host_lower = raw_host.lower()
    if host_lower in _CLOUD_METADATA_HOSTS:
        raise InvalidIdentifierError(
            f"invalid trust_zone_origin: cloud metadata host {host_lower!r} forbidden"
        )
    if host_lower.startswith(".") or host_lower.endswith(".") or ".." in host_lower:
        raise InvalidIdentifierError("invalid trust_zone_origin: leading/trailing/double dots")

    # Validate explicit port (reject port == 0 or empty `:`)
    try:
        port = parts.port
    except ValueError as exc:
        raise InvalidIdentifierError(f"invalid trust_zone_origin port: {exc}") from exc
    if port is not None and (port <= 0 or port > 65535):
        raise InvalidIdentifierError("invalid trust_zone_origin: port must be in 1..65535")
    if parts.netloc.endswith(":"):
        raise InvalidIdentifierError("invalid trust_zone_origin: trailing colon without port")

    ip_literal: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        ip_literal = ipaddress.ip_address(host_lower)
    except ValueError:
        if "%" in raw_host or ":" in raw_host:
            raise InvalidIdentifierError(
                "invalid trust_zone_origin: malformed host literal"
            ) from None

    if ip_literal is not None:
        _validate_ip_literal(ip_literal, allow_loopback=allow_http_loopback)
        formatted_host = (
            f"[{ip_literal}]"
            if isinstance(ip_literal, ipaddress.IPv6Address)
            else str(ip_literal)
        )
    else:
        if scheme == "http":
            raise InvalidIdentifierError(
                "invalid trust_zone_origin: plain http is permitted only on 127.0.0.1 or [::1] "
                "when allow_http_loopback=True"
            )
        if not all(
            ("a" <= c <= "z") or ("0" <= c <= "9") or c in ("-", ".")
            for c in host_lower
        ):
            raise InvalidIdentifierError("invalid trust_zone_origin: invalid DNS hostname")
        # Names that resolve to loopback, and inet_aton-style numeric IPv4 forms
        # (`2130706433`, `0177.0.0.1`, `0x7f.1`, `127.1`) that ipaddress rejects but
        # getaddrinfo accepts: a TLD is never all-digits or 0x-hex.
        last_label = host_lower.rsplit(".", 1)[-1]
        if (
            host_lower == "localhost"
            or host_lower.endswith(".localhost")
            or last_label.isdigit()
            or last_label.startswith("0x")
        ):
            raise InvalidIdentifierError(
                "invalid trust_zone_origin: loopback name or non-canonical numeric IPv4 host"
            )
        formatted_host = host_lower

    if scheme == "http":
        if not allow_http_loopback or ip_literal is None or not ip_literal.is_loopback:
            raise InvalidIdentifierError(
                "invalid trust_zone_origin: http:// requires allow_http_loopback=True on "
                "127.0.0.1 or [::1]"
            )

    if port is not None:
        return f"{scheme}://{formatted_host}:{port}"
    return f"{scheme}://{formatted_host}"


def resolve_a2a_door_url(
    trust_zone_origin: str,
    callee_class: str,
    *,
    allow_http_loopback: bool = False,
) -> str:
    """Resolve `{trust_zone_origin}/a2a/{callee_class}` strictly (ADR-0115 D-115-1, D-115-11)."""
    origin = validate_trust_zone_origin(
        trust_zone_origin, allow_http_loopback=allow_http_loopback
    )
    clean_callee = validate_callee_class(callee_class)
    return f"{origin}{A2A_DOOR_PATH_PREFIX}{clean_callee}"


def _strip_caller_haap_extension(params: Mapping[str, Any] | None) -> dict[str, Any]:
    """Deep-copy A2A request `params` while stripping caller-supplied HAAP call-record keys."""
    if params is None:
        return {}
    if not isinstance(params, Mapping):
        raise A2ACallRecordError(
            "0x0051",
            "0x0051 CallRecordNotFound: A2A params must be a mapping",
        )
    _reject_prototype_keys(params)
    copied: dict[str, Any] = json.loads(json.dumps(dict(params)))
    meta = copied.get("metadata")
    if isinstance(meta, dict):
        meta.pop(HAAP_A2A_CALL_RECORD_EXTENSION_URI, None)
        if not meta:
            copied.pop("metadata", None)
    msg = copied.get("message")
    if isinstance(msg, dict) and isinstance(msg.get("metadata"), dict):
        msg["metadata"].pop(HAAP_A2A_CALL_RECORD_EXTENSION_URI, None)
        if not msg["metadata"]:
            msg.pop("metadata", None)
    return copied


def _classify_a2a_response(tool_id: str, principal: str, resp: Any) -> Decision:
    """Classify an A2A door HTTP response fail-closed (Guardrail I3)."""
    raw_body = getattr(resp, "body", b"")
    if isinstance(raw_body, bytes):
        try:
            body_text = raw_body.decode("utf-8", "strict")
        except UnicodeDecodeError:
            return Decision(
                tool=tool_id,
                principal=principal,
                allowed=False,
                reason="invalid UTF-8 in A2A response body",
                http_status=None,
                body="",
                request_id=getattr(resp, "request_id", "") or "",
            )
    elif isinstance(raw_body, str):
        body_text = raw_body
    else:
        return Decision(
            tool=tool_id,
            principal=principal,
            allowed=False,
            reason="missing A2A response body",
            http_status=None,
            body="",
            request_id=getattr(resp, "request_id", "") or "",
        )

    status = getattr(resp, "http_status", None)
    request_id = getattr(resp, "request_id", "") or ""
    if not (type(status) is int and not isinstance(status, bool)):
        return Decision(
            tool=tool_id,
            principal=principal,
            allowed=False,
            reason=f"invalid response http_status: {status!r}",
            http_status=None,
            body=body_text,
            request_id=request_id,
        )

    doc: Any = None
    if body_text.strip():
        try:
            doc = json.loads(body_text)
        except ValueError:
            doc = None

    if isinstance(doc, dict):
        try:
            _reject_prototype_keys(doc)
        except A2ACallRecordError as exc:
            return Decision(
                tool=tool_id,
                principal=principal,
                allowed=False,
                reason=str(exc),
                reason_code=exc.reason_code,
                http_status=status,
                body=body_text,
                request_id=request_id,
            )

        err = doc.get("error")
        if err is not None:
            if isinstance(err, dict):
                code = err.get("code")
                data = err.get("data")
                reason_code = (
                    str(data["hawcx_reason_code"])
                    if isinstance(data, dict) and data.get("hawcx_reason_code")
                    else None
                )
                if type(code) is int and code in HAWCX_REJECT_CODES:
                    return Decision(
                        tool=tool_id,
                        principal=principal,
                        allowed=False,
                        reason=str(err.get("message") or "rejected by the HAAP A2A door"),
                        reason_code=reason_code,
                        http_status=status,
                        body=body_text,
                        request_id=request_id,
                    )
                return Decision(
                    tool=tool_id,
                    principal=principal,
                    allowed=False,
                    reason=str(err.get("message") or f"downstream A2A JSON-RPC error {code}"),
                    reason_code=reason_code,
                    http_status=status,
                    body=body_text,
                    request_id=request_id,
                )
            return Decision(
                tool=tool_id,
                principal=principal,
                allowed=False,
                reason=str(err),
                http_status=status,
                body=body_text,
                request_id=request_id,
            )

        if "decision" in doc and (
            doc.get("decision") != "allow" or doc.get("reject_code") is not None
        ):
            return Decision(
                tool=tool_id,
                principal=principal,
                allowed=False,
                reason="contradictory or non-allow A2A decision envelope",
                http_status=status,
                body=body_text,
                request_id=request_id,
            )
        if doc.get("reject_code") is not None:
            return Decision(
                tool=tool_id,
                principal=principal,
                allowed=False,
                reason="contradictory A2A response carries reject_code",
                http_status=status,
                body=body_text,
                request_id=request_id,
            )

    if not (200 <= status < 300):
        return Decision(
            tool=tool_id,
            principal=principal,
            allowed=False,
            reason=f"A2A door returned HTTP {status}",
            http_status=status,
            body=body_text,
            request_id=request_id,
        )

    if not isinstance(doc, dict) or doc.get("jsonrpc") != "2.0" or "result" not in doc:
        return Decision(
            tool=tool_id,
            principal=principal,
            allowed=False,
            reason="unclassifiable A2A response body: expected JSON-RPC 2.0 result object",
            http_status=status,
            body=body_text,
            request_id=request_id,
        )

    return Decision(
        tool=tool_id,
        principal=principal,
        allowed=True,
        http_status=status,
        body=body_text,
        request_id=request_id,
    )


@dataclass
class A2ACaller:
    """Trust Zone A2A Door client routed strictly via `HawcxAgent.invoke` (§34.1.4, §51.2–§51.4)."""

    trust_zone_origin: str
    agent: Any = None
    allow_http_loopback: bool = False
    require_chain: bool = False
    provider: str = A2A_PROVIDER
    _seq: int = 0

    def __post_init__(self) -> None:
        if type(self.allow_http_loopback) is not bool:
            raise TypeError("allow_http_loopback must be bool")
        if type(self.require_chain) is not bool:
            raise TypeError("require_chain must be bool")
        self.trust_zone_origin = validate_trust_zone_origin(
            self.trust_zone_origin, allow_http_loopback=self.allow_http_loopback
        )
        if (
            type(self.provider) is not str
            or not self.provider
            or self.provider != self.provider.strip()
        ):
            raise ValueError("provider must be a non-empty clean string")

    @staticmethod
    def validate_method(method: Any) -> tuple[str, str]:
        if type(method) is not str or method not in A2A_PERMITTED_METHODS:
            raise A2AMethodNotPermittedError(method)
        return method, A2A_PERMITTED_METHODS[method]

    def envelope(
        self,
        *,
        method: str,
        params: Mapping[str, Any] | None = None,
        request_id: int | str | None = None,
    ) -> dict[str, Any]:
        clean_method, _ = self.validate_method(method)
        clean_params = _strip_caller_haap_extension(params)
        if request_id is None:
            self._seq += 1
            req_id: int | str = self._seq
        elif type(request_id) is int or (type(request_id) is str and request_id):
            req_id = request_id
        else:
            raise ValueError("request_id must be an int or non-empty str")
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": clean_method,
            "params": clean_params,
        }

    def invoke_kwargs(
        self,
        *,
        callee_class: str,
        method: str,
        principal: str,
        params: Mapping[str, Any] | None = None,
        call_id: str | None = None,
        tool_id: str | None = None,
        request_id: int | str | None = None,
    ) -> dict[str, Any]:
        clean_callee = validate_callee_class(callee_class)
        clean_method, action_str = self.validate_method(method)
        if (
            type(principal) is not str
            or not principal
            or principal != principal.strip()
            or _has_control_or_bidi(principal)
        ):
            raise HawcxError("A2ACaller requires a non-empty clean principal string")

        resolved_call_id = (
            validate_a2a_call_id(call_id)
            if call_id is not None
            else current_a2a_call_id()
        )
        if resolved_call_id is None and self.require_chain:
            raise A2ACallRecordError(
                "0x0054",
                "0x0054 CallRecordRequired: callable class has require_chain=true and no active "
                "call_id",
            )

        door_url = resolve_a2a_door_url(
            self.trust_zone_origin,
            clean_callee,
            allow_http_loopback=self.allow_http_loopback,
        )
        env_doc = self.envelope(method=clean_method, params=params, request_id=request_id)
        body_bytes = canonical_json(env_doc)
        if len(body_bytes) > A2A_MAX_REQUEST_BODY_BYTES:
            raise A2AError(
                "0x004F",
                f"A2A request body size {len(body_bytes)} exceeds 1 MiB cap "
                f"({A2A_MAX_REQUEST_BODY_BYTES} bytes, D-115-14)",
            )

        headers: dict[str, str] = {
            "Accept": "application/json",
            A2A_EXTENSIONS_HEADER: HAAP_A2A_CALL_RECORD_EXTENSION_URI,
        }
        if resolved_call_id is not None:
            headers[A2A_CALL_ID_HEADER] = resolved_call_id

        effective_tool_id = (
            tool_id if tool_id is not None else f"a2a.{clean_callee}.{action_str}"
        )
        if (
            type(effective_tool_id) is not str
            or not effective_tool_id
            or _has_control_or_bidi(effective_tool_id)
        ):
            raise InvalidIdentifierError("invalid tool_id for A2A call")

        return {
            "target_rs_url": door_url,
            "http_method": "POST",
            "headers": headers,
            "tool": effective_tool_id,
            "action": [action_str],
            "resource": f"agent-class/{clean_callee}",
            "acting_for_user": principal,
            "body": body_bytes,
            "tool_arguments": dict(env_doc["params"]),
            "content_type": "application/json",
            "transport": TokenTransport.HTTP_HEADER,
            "provider": self.provider,
        }

    def call(
        self,
        *,
        callee_class: str,
        method: str,
        principal: str,
        params: Mapping[str, Any] | None = None,
        call_id: str | None = None,
        tool_id: str | None = None,
        request_id: int | str | None = None,
    ) -> Decision:
        """Execute one A2A 1.0 method call through `HawcxAgent.invoke` and classify the verdict."""
        if self.agent is None:
            raise HawcxError("A2ACaller.call requires a connected HawcxAgent")
        kwargs = self.invoke_kwargs(
            callee_class=callee_class,
            method=method,
            principal=principal,
            params=params,
            call_id=call_id,
            tool_id=tool_id,
            request_id=request_id,
        )
        effective_tool = str(kwargs["tool"])
        try:
            resp = self.agent.invoke(**kwargs)
        except RequestRejected as exc:
            return Decision(
                tool=effective_tool,
                principal=principal,
                allowed=False,
                reason=exc.reason,
                request_id=getattr(exc, "request_id", ""),
            )
        return _classify_a2a_response(effective_tool, principal, resp)


def build_callee_agent_card(
    *,
    name: str,
    description: str,
    trust_zone_origin: str,
    callee_class: str,
    version: str = "1.0.0",
    skills: Sequence[Mapping[str, Any]] = (),
    require_call_record_extension: bool = True,
    allow_http_loopback: bool = False,
) -> dict[str, Any]:
    """Build a HAAP §51.3 / A2A 1.0 Callee Agent Card targeting `{origin}/a2a/{callee_class}`."""
    if type(require_call_record_extension) is not bool:
        raise TypeError("require_call_record_extension must be bool")
    for field_label, field_val in (
        ("name", name),
        ("description", description),
        ("version", version),
    ):
        if (
            type(field_val) is not str
            or not field_val
            or field_val != field_val.strip()
            or _has_control_or_bidi(field_val)
        ):
            raise InvalidIdentifierError(
                f"Agent Card {field_label} must be a non-empty clean string"
            )

    door_url = resolve_a2a_door_url(
        trust_zone_origin, callee_class, allow_http_loopback=allow_http_loopback
    )
    if not isinstance(skills, Sequence) or isinstance(skills, (str, bytes, bytearray)):
        raise TypeError("skills must be a sequence of mappings")
    validated_skills: list[dict[str, Any]] = []
    for entry in skills:
        if not isinstance(entry, Mapping):
            raise TypeError("each skill entry in skills must be a mapping")
        _reject_prototype_keys(entry)
        validated_skills.append(json.loads(json.dumps(dict(entry))))

    return {
        "protocolVersion": "1.0",
        "name": name,
        "description": description,
        "version": version,
        "url": door_url,
        "capabilities": {
            "streaming": False,
            "pushNotifications": False,
            "stateTransitionHistory": False,
            "extensions": [
                {
                    "uri": HAAP_A2A_CALL_RECORD_EXTENSION_URI,
                    "description": "HAAP §51.3 Authorizer-minted CallRecord identifier",
                    "required": require_call_record_extension,
                }
            ],
        },
        "defaultInputModes": ["text/plain", "application/json"],
        "defaultOutputModes": ["text/plain", "application/json"],
        "skills": validated_skills,
    }
