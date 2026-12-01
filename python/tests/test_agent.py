"""Tests for HawcxAgent against a mock Assembler."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from hawcx_haap import HawcxAgent, TokenTransport
from hawcx_haap.agent import default_endpoint_for
from hawcx_haap.errors import HawcxError, RequestRejected


def test_default_endpoint_for_unix(monkeypatch: pytest.MonkeyPatch) -> None:
    if sys.platform == "win32":
        pytest.skip("Unix path convention test")
    endpoint = default_endpoint_for("research-u1", ipc_dir=Path("/var/run/haap"))
    assert endpoint == "/var/run/haap/research-u1/agent-assembler-0.sock"


def test_default_endpoint_for_unix_custom_index() -> None:
    if sys.platform == "win32":
        pytest.skip("Unix path convention test")
    endpoint = default_endpoint_for(
        "research-u1", index=3, ipc_dir=Path("/var/run/haap")
    )
    assert endpoint == "/var/run/haap/research-u1/agent-assembler-3.sock"


def test_default_endpoint_for_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    endpoint = default_endpoint_for("research-u1", index=2)
    assert endpoint == r"\\.\pipe\haap-research-u1-agent-assembler-2"


def test_agent_invoke_echo(mock_assembler, mock_assembler_endpoint: str) -> None:
    with HawcxAgent.connect(mock_assembler_endpoint, principal_allowlist=["alice", "bob"]) as agent:
        resp = agent.invoke(
            acting_for_user=None,
            target_rs_url="https://api.example.com/echo",
            http_method="POST",
            headers={"Content-Type": "application/json"},
            tool="echo",
            action=["query"],
            body=b"ping",
            transport=TokenTransport.HTTP_HEADER,
        )
    assert resp.http_status == 200
    assert resp.body == b"ping"
    assert mock_assembler.received_request is not None
    assert mock_assembler.received_request["tool"] == "echo"
    assert mock_assembler.received_request["transport"] == "http_header"
    assert mock_assembler.received_request["headers"]["Content-Type"] == "application/json"


def test_agent_invoke_rejection(mock_assembler, mock_assembler_endpoint: str) -> None:
    mock_assembler.reject_with("intent verification failed")
    with HawcxAgent.connect(mock_assembler_endpoint, principal_allowlist=["alice", "bob"]) as agent:
        with pytest.raises(RequestRejected) as ei:
            agent.invoke(
                target_rs_url="https://api.example.com/forbidden",
                tool="forbidden",
                acting_for_user=None,
            )
    assert "intent verification" in ei.value.reason


def test_agent_invoke_with_request_id_override(
    mock_assembler, mock_assembler_endpoint: str
) -> None:
    with HawcxAgent.connect(mock_assembler_endpoint, principal_allowlist=["alice", "bob"]) as agent:
        resp = agent.invoke(
            acting_for_user=None,
            target_rs_url="https://api.example.com/",
            tool="x",
            request_id="custom-req-42",
        )
    assert resp.request_id == "custom-req-42"
    assert mock_assembler.received_request["request_id"] == "custom-req-42"


def test_agent_close_idempotent(mock_assembler_endpoint: str) -> None:
    agent = HawcxAgent.connect(mock_assembler_endpoint, principal_allowlist=["alice", "bob"])
    agent.close()
    agent.close()  # second call must not raise


# ── Runtime principal switching (Q10 / Q13) ──────────────────────────────


def test_invoke_without_acting_for_user_raises_type_error(
    mock_assembler, mock_assembler_endpoint: str
) -> None:
    """Ask 2: omitting the required acting_for_user kwarg is a TypeError.

    The silent default is gone — a caller must consciously pass a principal or
    an explicit ``None``. This removes the wrong-human default when one instance
    is shared across employees.
    """
    import pytest

    with HawcxAgent.connect(mock_assembler_endpoint, principal_allowlist=["alice", "bob"]) as agent:
        with pytest.raises(TypeError):
            agent.invoke(  # type: ignore[call-arg]
                target_rs_url="https://api.example.com/echo",
                tool="echo",
                action=["query"],
                body=b"x",
            )
    assert mock_assembler.received_request is None


def test_invoke_with_explicit_none_omits_field(
    mock_assembler, mock_assembler_endpoint: str
) -> None:
    """Explicit ``None`` reproduces the pre-field wire bytes: no acting_for_user key."""
    with HawcxAgent.connect(mock_assembler_endpoint, principal_allowlist=["alice", "bob"]) as agent:
        agent.invoke(
            target_rs_url="https://api.example.com/echo",
            tool="echo",
            action=["query"],
            body=b"x",
            acting_for_user=None,
        )
    assert mock_assembler.received_request is not None
    assert "acting_for_user" not in mock_assembler.received_request


def test_invoke_with_acting_for_user_sets_wire_field(
    mock_assembler, mock_assembler_endpoint: str
) -> None:
    """``acting_for_user="alice"`` must appear as a top-level wire field.

    Per CS v6.9.0 line 163, this is the input the Assembler projects into
    ``scope_json.user_principal_id``. The SDK's job is to put it on the
    wire under the agreed key; the Assembler's job is to put it in
    scope_json. We test only the SDK half here.
    """
    with HawcxAgent.connect(mock_assembler_endpoint, principal_allowlist=["alice", "bob"]) as agent:
        agent.invoke(
            target_rs_url="https://api.example.com/echo",
            tool="read",
            acting_for_user="alice",
            body=b"hi",
        )
    assert mock_assembler.received_request is not None
    assert mock_assembler.received_request.get("acting_for_user") == "alice"
    # Wire shape sanity: acting_for_user is a top-level peer of `tool`
    # and `constraints`, NOT nested inside `constraints`. This is the
    # contract the Assembler reads against.
    assert "acting_for_user" not in (
        mock_assembler.received_request.get("constraints") or {}
    )


def test_invoke_for_is_equivalent_to_invoke_with_acting_for_user(
    mock_assembler, mock_assembler_endpoint: str
) -> None:
    """``invoke_for("bob", ...)`` == ``invoke(acting_for_user="bob", ...)``."""
    with HawcxAgent.connect(mock_assembler_endpoint, principal_allowlist=["alice", "bob"]) as agent:
        agent.invoke_for(
            "bob",
            target_rs_url="https://api.example.com/echo",
            tool="read",
            body=b"hi",
        )
    assert mock_assembler.received_request is not None
    assert mock_assembler.received_request.get("acting_for_user") == "bob"


def test_invoke_for_forwards_the_downstream_mcp_tool_name(
    mock_assembler, mock_assembler_endpoint: str
) -> None:
    """invoke_for must carry mcp_tool_name, or it silently fail-closes.

    On the mcp_meta flight the Assembler rebuilds params.name from
    mcp_tool_name, falling back to `tool` — the dotted TBAC id, which
    matches no key in the gateway routing map. So a sugar method that
    drops the field does not degrade gracefully: every call it makes is
    denied UNMAPPED_TOOL at the gateway. invoke() already forwards it;
    this pins that invoke_for does too.
    """
    with HawcxAgent.connect(mock_assembler_endpoint, principal_allowlist=["bob"]) as agent:
        agent.invoke_for(
            "bob",
            target_rs_url="https://api.example.com/echo",
            tool="list-groups",
            mcp_tool_name="list-groups",
            body=b"hi",
        )
    assert mock_assembler.received_request is not None
    assert mock_assembler.received_request.get("mcp_tool_name") == "list-groups"
    # ADR-0103 D-103-7 / ADR-0106 D-106-9: the sealed `tool` is the same wire
    # name; the two fields still travel separately on the wire.
    assert mock_assembler.received_request.get("tool") == "list-groups"


def test_invoke_refuses_tool_that_differs_from_mcp_tool_name(
    mock_assembler, mock_assembler_endpoint: str
) -> None:
    """A console id as `tool` beside a different wire name is refused locally.

    The gateway would refuse it 0x002B `mismatch:tool` on every attempt
    (ADR-0103 D-103-7); refusing before any IPC bytes are written gives the
    caller an actionable reason instead. Both entry points are covered.
    """
    with HawcxAgent.connect(mock_assembler_endpoint, principal_allowlist=["bob"]) as agent:
        with pytest.raises(HawcxError, match="D-103-7"):
            agent.invoke(
                target_rs_url="https://api.example.com/echo",
                tool="o365.groups.read",
                mcp_tool_name="list-groups",
                body=b"hi",
                acting_for_user=None,
            )
        with pytest.raises(HawcxError, match="D-103-7"):
            agent.invoke_for(
                "bob",
                target_rs_url="https://api.example.com/echo",
                tool="o365.groups.read",
                mcp_tool_name="list-groups",
                body=b"hi",
            )
    assert mock_assembler.received_request is None


def test_invoke_for_rejects_empty_principal(mock_assembler_endpoint: str) -> None:
    """invoke_for must reject an empty user_principal_id at call time.

    A missing principal is most likely a caller bug — silently sending
    an empty acting_for_user="" would surface in scope_json as a
    perplexing empty-string principal that no Cedar policy expects.
    Raise loudly and direct the caller to plain invoke() for
    unprincipled calls.
    """
    with HawcxAgent.connect(mock_assembler_endpoint, principal_allowlist=["alice", "bob"]) as agent:
        with pytest.raises(ValueError) as ei:
            agent.invoke_for(
                "",
                target_rs_url="https://api.example.com/echo",
                tool="echo",
            )
    assert "user_principal_id" in str(ei.value)


def test_invoke_with_out_of_allowlist_principal_raises_before_ipc(
    mock_assembler_endpoint: str,
    mock_assembler: Any,
) -> None:
    """H-3: an out-of-allowlist principal must raise before IPC bytes fly.

    Tests that an LLM-derived (or attacker-controlled) principal string
    cannot silently switch the effective user — the SDK validates
    against the construction-time allowlist before forwarding to the
    Assembler.
    """
    from hawcx_haap import HawcxError

    with HawcxAgent.connect(
        mock_assembler_endpoint, principal_allowlist=["alice"]
    ) as agent:
        with pytest.raises(HawcxError) as ei:
            agent.invoke(
                target_rs_url="https://api.example.com/echo",
                http_method="POST",
                tool="read",
                acting_for_user="eve",  # not in allowlist
            )
    assert "principal_allowlist" in str(ei.value)
    # No request was forwarded to the mock.
    assert mock_assembler.received_request is None


def test_invoke_for_with_out_of_allowlist_principal_raises(
    mock_assembler_endpoint: str,
) -> None:
    from hawcx_haap import HawcxError

    with HawcxAgent.connect(
        mock_assembler_endpoint, principal_allowlist=["alice"]
    ) as agent:
        with pytest.raises(HawcxError) as ei:
            agent.invoke_for(
                "eve",
                target_rs_url="https://api.example.com/echo",
                http_method="POST",
                tool="read",
            )
    assert "principal_allowlist" in str(ei.value)


def test_connect_without_principal_allowlist_raises_type_error(
    mock_assembler_endpoint: str,
) -> None:
    """`principal_allowlist` is a required kwarg post-H-3.

    Static type checkers catch the obvious case, but a JS-style
    refactor that drops the kwarg must hit a runtime guard.
    """
    with pytest.raises(TypeError):
        HawcxAgent.connect(mock_assembler_endpoint)  # type: ignore[call-arg]


def test_empty_allowlist_forbids_any_acting_for_user(
    mock_assembler_endpoint: str,
    mock_assembler: Any,
) -> None:
    """`principal_allowlist=[]` opts out of runtime principal switching."""
    from hawcx_haap import HawcxError

    with HawcxAgent.connect(
        mock_assembler_endpoint, principal_allowlist=[]
    ) as agent:
        with pytest.raises(HawcxError):
            agent.invoke(
                target_rs_url="https://api.example.com/echo",
                http_method="POST",
                tool="read",
                acting_for_user="alice",
            )
        # Unprincipled call still works.
        agent.invoke(
            acting_for_user=None,
            target_rs_url="https://api.example.com/echo",
            http_method="POST",
            tool="read",
        )
    assert mock_assembler.received_request is not None
    assert "acting_for_user" not in mock_assembler.received_request


def test_tool_call_request_to_wire_omits_acting_for_user_when_none() -> None:
    """Unit-level wire-encoding contract: None → no field."""
    from hawcx_haap.ipc import ToolCallRequest

    req = ToolCallRequest(
        request_id="r",
        target_rs_url="https://x",
        http_method="POST",
        tool="t",
    )
    wire = req.to_wire()
    assert "acting_for_user" not in wire


def test_tool_call_request_to_wire_includes_acting_for_user_when_set() -> None:
    """Unit-level wire-encoding contract: str → top-level field."""
    from hawcx_haap.ipc import ToolCallRequest

    req = ToolCallRequest(
        request_id="r",
        target_rs_url="https://x",
        http_method="POST",
        tool="t",
        acting_for_user="carol",
    )
    wire = req.to_wire()
    assert wire["acting_for_user"] == "carol"


# ── Diagnosability: one default timeout, not two ─────────────────────────────
#
# `HawcxAgent.connect` / `connect_by_agent_id` / `enroll` used to hardcode
# their own `5.0` default, independent of `ipc._DEFAULT_IPC_TIMEOUT` (30s,
# chosen to cover the supervisor's agent-before-Assembler spawn race). That
# shadowed the 30s decision for every caller that takes the default --
# including `mcp_caller.get_agent`, the glue layer the supervisor's spawned
# agent actually goes through. These pin that there is now exactly ONE
# default, sourced from ipc.py, not two independently-hardcoded numbers that
# happen (or fail) to agree.


def test_connect_default_timeout_matches_ipc_shared_constant() -> None:
    from hawcx_haap import ipc

    assert HawcxAgent.connect.__kwdefaults__["timeout_secs"] is ipc._DEFAULT_IPC_TIMEOUT


def test_connect_by_agent_id_default_timeout_matches_ipc_shared_constant() -> None:
    from hawcx_haap import ipc

    assert (
        HawcxAgent.connect_by_agent_id.__kwdefaults__["timeout_secs"]
        is ipc._DEFAULT_IPC_TIMEOUT
    )


def test_enroll_connect_timeout_matches_ipc_shared_constant() -> None:
    from hawcx_haap import ipc

    assert (
        HawcxAgent.enroll.__kwdefaults__["connect_timeout_secs"] is ipc._DEFAULT_IPC_TIMEOUT
    )
