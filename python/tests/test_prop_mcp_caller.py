"""Property tests for the tool a ``Caller`` seals into an MCP call's token.

The RSV forwards an MCP ``tools/call`` only if the token's sealed ``tool``
equals the request's ``params.name`` (ADR-0103 D-103-7, §45.7.2), and refuses
``0x002B mismatch:tool`` otherwise. ADR-0106 D-106-9 item 1 makes the agent
side of that hold by construction: the sealed ``tool`` IS the MCP wire name,
and the caller's ``tool_id`` label is never sealed.

Example tests in ``test_mcp_caller.py`` pin the 2026-12-01 demo shape
(``o365.groups.read`` / ``list-groups``). These assert it for arbitrary pairs,
including pairs where the label and the name are equal, prefixes of each other,
or unicode, so the invariant cannot depend on what the two strings look like.
"""

from __future__ import annotations

import json
import string

from hypothesis import given, settings
from hypothesis import strategies as st

from hawcx_haap import Caller, McpTool
from hawcx_haap.ipc import ToolCallRequest

# Anything a caller could hand the dataclass. `invoke_kwargs` does not validate
# the name, so the invariant must hold for every string.
_any_text = st.text(min_size=1, max_size=64)

# The MCP method grammar D-106-9 item 3 gives (1..128 bytes of
# `A-Z a-z 0-9 _ . -`), i.e. names the SDK's own wire serializer must carry.
_mcp_name = st.text(
    alphabet=string.ascii_letters + string.digits + "_.-", min_size=1, max_size=128
)


def _tool(tool_id: str, name: str) -> McpTool:
    return McpTool(
        tool_id=tool_id,
        url="https://gw.example.invalid/mcp",
        name=name,
        actions=("read",),
        resource="groups",
    )


@settings(max_examples=300, deadline=None)
@given(tool_id=_any_text, name=_any_text)
def test_sealed_tool_equals_mcp_tool_name_equals_params_name(tool_id: str, name: str) -> None:
    kwargs = Caller().invoke_kwargs(_tool(tool_id, name), "alice@example.invalid")
    envelope = json.loads(kwargs["body"])

    assert kwargs["tool"] == kwargs["mcp_tool_name"] == envelope["params"]["name"] == name
    assert envelope["method"] == "tools/call"
    if tool_id != name:
        # The caller's label never reaches the sealed tool.
        assert kwargs["tool"] != tool_id


@settings(max_examples=300, deadline=None)
@given(tool_id=_any_text, name=_mcp_name)
def test_the_serialized_wire_request_keeps_the_invariant(tool_id: str, name: str) -> None:
    """Through ``ToolCallRequest.to_wire()``, i.e. what the Assembler receives."""
    kwargs = Caller(provider="microsoft-graph").invoke_kwargs(
        _tool(tool_id, name), "alice@example.invalid"
    )
    body = kwargs.pop("body")
    wire = ToolCallRequest(
        request_id="prop-1", plaintext_request_body=body, **kwargs
    ).to_wire()

    assert wire["tool"] == wire["mcp_tool_name"] == json.loads(body)["params"]["name"] == name
