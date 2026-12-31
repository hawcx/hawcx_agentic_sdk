"""RFC 8785 (JCS) encoding of a tool call's arguments (CS §39.7)."""

from __future__ import annotations

import json
import re
from typing import Any

__all__ = ["canonical_json"]


def canonical_json(tool_arguments: Any) -> bytes:
    """Return the canonical JSON bytes of ``tool_arguments``.

    On the ``ext_authz`` route, and wherever per-call PoP is required, a request
    body must be exactly these bytes, or the Assembler refuses the call::

        args = {"query": "agents"}
        agent.invoke(..., tool_arguments=args, body=canonical_json(args))

    A JSON-RPC request that carries the arguments must be canonical too;
    :class:`~hawcx_haap.mcp_caller.Caller` builds it.

    Raises ``ValueError`` or ``TypeError`` for a value JSON cannot carry (NaN,
    infinity, a lone surrogate, a non-JSON type).
    """
    # The round trip gives the value the Assembler parses from the IPC frame:
    # tuples become lists and non-string keys become strings.
    value = json.loads(json.dumps(tool_arguments, allow_nan=False))
    return _encode(value).encode("utf-8")


def _encode(value: Any) -> str:
    if isinstance(value, dict):
        # RFC 8785 §3.2.3 orders keys by UTF-16 code unit, not by code point.
        keys = sorted(value, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(f"{_encode(k)}:{_encode(value[k])}" for k in keys) + "}"
    if isinstance(value, list):
        return "[" + ",".join(map(_encode, value)) + "]"
    if isinstance(value, int) and not -(2**63) <= value < 2**64:
        # The Assembler reads an integer beyond 64 bits as a double.
        value = float(value)
    if isinstance(value, float):
        return _encode_float(value)
    return json.dumps(value, ensure_ascii=False)


def _encode_float(value: float) -> str:
    """ECMAScript ``Number::toString``, which RFC 8785 §3.2.2.3 requires."""
    if value == 0:
        return "0"  # also -0.0
    sign = "-" if value < 0 else ""
    # repr() already gives the shortest digits; only the layout differs.
    mantissa, _, exponent = repr(abs(value)).partition("e")
    whole, _, fraction = mantissa.partition(".")
    point = len(whole) + int(exponent or 0)
    digits = whole + fraction
    point -= len(digits) - len(digits.lstrip("0"))
    digits = digits.strip("0")
    if 0 < point <= 21:
        text = digits.ljust(point, "0")
        text = text[:point] + ("." + text[point:] if text[point:] else "")
    elif -6 < point <= 0:
        text = "0." + "0" * -point + digits
    else:
        text = re.sub(r"^(.)(.+)", r"\1.\2", digits) + f"e{point - 1:+d}"
    return sign + text
