"""3-Part Shift-Left Test Matrix for `hawcx_haap.a2a` (CS v7.20.0 §51 / ADR-0115).

Covers:
  1. Positive Controls:
     - Canonical constants match Rust `haap-assembler::a2a` & `haap-rsv::a2a` 1:1.
     - `A2ACaller` resolves `{trust_zone_origin}/a2a/{callee_class}`, enforces the
       4-method table (`SendMessage`/`CancelTask` -> `send`, `GetTask`/`ListTasks`
       -> `read`), sets `TokenTransport.HTTP_HEADER` + `A2A-Extensions`, strips
       caller-supplied `HAAP_A2A_CALL_RECORD_EXTENSION_URI` from `metadata` and
       `message.metadata`, and attaches `X-Hawcx-Call-Id` from `a2a_call_context`.
     - `Caller.call(...)` in `mcp_caller.py` automatically quotes active
       `current_a2a_call_id()` onto `ToolCallRequest.headers["X-Hawcx-Call-Id"]`.
     - Concurrent asyncio tasks isolate `a2a_call_context` with zero bleed.
     - `build_callee_agent_card` emits a valid A2A 1.0 Agent Card, and an agent
       importing `hawcx_haap.a2a` bundles cleanly into a `.pyz` via `build_bundle`
       with zero native extensions.
  2. Negative Controls:
     - Disallowed methods (`SendStreamingMessage`, `SubscribeToTask`, push
       notifications, unknown methods) fail closed with `0x004F`.
     - Missing `call_id` under `require_chain=True` fails closed with `0x0054`.
     - Smuggled `HAAP_A2A_CALL_RECORD_EXTENSION_URI` inside `params.message.metadata`
       fails closed with `0x0058`.
     - Duplicate mixed-case / Unicode-confusable `X-Hawcx-Call-Id` headers and
       malformed `X-Hawcx-Call-Id` values in `ToolCallRequest` fail closed (`0x0051`).
     - Out-of-allowlist principals raise `HawcxError` before writing any IPC bytes.
     - Request bodies > 1,048,576 bytes, non-2xx HTTP, HTML/non-JSON 200, JSON-RPC
       errors, and contradictory envelopes fail closed (`DENY`).
     - `I1` SSRF/URL validation rejects plain HTTP (unless loopback opt-in),
       credentials, non-origin paths, query/fragment, control chars, `0.0.0.0`,
       `169.254.169.254`, `::`, `fe80::1`, `fd00:ec2::254`, `::ffff:169.254.169.254`,
       IPv4-compatible IPv6, and cloud metadata hostnames.
  3. Hostile / Randomized Inputs:
     - Empty, whitespace-padded, uppercase hex, non-hex, NUL/CRLF/bidi, wrong JSON
       types, Python `bool` (`True`/`False`), prototype-pollution keys, and
       seeded randomized fuzzing across `validate_a2a_call_id`, `extract_a2a_call_id`,
       `validate_trust_zone_origin`, `validate_callee_class`, and `_validate_headers_i2`.
"""

from __future__ import annotations

import asyncio
import json
import random
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import hawcx_haap
import pytest
from hawcx_haap import (
    A2A_CALL_ID_HEADER,
    A2A_DOOR_PATH_PREFIX,
    A2A_EXTENSIONS_HEADER,
    A2A_MAX_REQUEST_BODY_BYTES,
    A2A_PARENT_CALL_RECORD_HEADER,
    A2A_PERMITTED_METHODS,
    A2A_PROVIDER,
    HAAP_A2A_CALL_RECORD_EXTENSION_URI,
    A2ACaller,
    A2ACallRecordError,
    A2AError,
    A2AMethodNotPermittedError,
    Caller,
    HawcxAgent,
    HawcxError,
    McpTool,
    TokenTransport,
    ToolCallRequest,
    ToolCallResponse,
    a2a_call_context,
    build_callee_agent_card,
    current_a2a_call_id,
    extract_a2a_call_id,
    resolve_a2a_door_url,
    validate_a2a_call_id,
    validate_callee_class,
    validate_trust_zone_origin,
)
from hawcx_haap.bundle import build_bundle
from hawcx_haap.errors import InvalidIdentifierError, RequestRejected
from hawcx_haap.source_bundle import build_source_bundle

VALID_CALL_ID = "0123456789abcdef0123456789abcdef"
VALID_CALL_ID_2 = "fedcba9876543210fedcba9876543210"
TZ_ORIGIN = "https://tz.enterprise.example.com:8443"
OK_A2A_BODY = json.dumps(
    {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "id": "task-001",
            "status": {"state": "completed"},
            "metadata": {
                HAAP_A2A_CALL_RECORD_EXTENSION_URI: {"call_id": VALID_CALL_ID}
            },
        },
    }
).encode("utf-8")


class _RecordingAssemblerClient:
    def __init__(self, responder: Any = None) -> None:
        self.requests: list[ToolCallRequest] = []
        self._responder = responder or (
            lambda req: ToolCallResponse(
                request_id=req.request_id,
                http_status=200,
                headers={"Content-Type": "application/json"},
                body=OK_A2A_BODY,
            )
        )

    def invoke(self, req: ToolCallRequest) -> ToolCallResponse:
        # Force full wire validation just like real AssemblerClient._invoke_once:
        _ = req.to_wire()
        self.requests.append(req)
        return self._responder(req)

    def close(self) -> None:
        return None


# ── 1. Positive Controls ─────────────────────────────────────────────────────


def test_canonical_constants_match_rust_assembler_and_rsv() -> None:
    assert (
        HAAP_A2A_CALL_RECORD_EXTENSION_URI
        == "https://spec.hawcx.com/haap/a2a/call-record/v1"
    )
    assert A2A_EXTENSIONS_HEADER == "A2A-Extensions"
    assert A2A_CALL_ID_HEADER == "X-Hawcx-Call-Id"
    assert A2A_PARENT_CALL_RECORD_HEADER == "X-Hawcx-Parent-Call-Record"
    assert A2A_DOOR_PATH_PREFIX == "/a2a/"
    assert A2A_MAX_REQUEST_BODY_BYTES == 1_048_576
    assert A2A_PROVIDER == "a2a"
    assert A2A_PERMITTED_METHODS == {
        "SendMessage": "send",
        "CancelTask": "send",
        "GetTask": "read",
        "ListTasks": "read",
    }


def test_a2a_caller_routes_via_trust_zone_strips_forged_ext_and_quotes_call_id() -> None:
    client = _RecordingAssemblerClient()
    agent = HawcxAgent(client, frozenset({"riya@hawcx.com"}))  # type: ignore[arg-type]
    caller = A2ACaller(trust_zone_origin=TZ_ORIGIN, agent=agent, require_chain=True)

    with a2a_call_context(VALID_CALL_ID) as bound:
        assert bound == VALID_CALL_ID
        assert current_a2a_call_id() == VALID_CALL_ID

        decision = caller.call(
            callee_class="bdr-sales-callee",
            method="SendMessage",
            principal="riya@hawcx.com",
            params={
                "message": {
                    "role": "user",
                    "parts": [{"kind": "text", "text": "check United Oil"}],
                    "metadata": {
                        HAAP_A2A_CALL_RECORD_EXTENSION_URI: {"call_id": "f" * 32},
                        "app_note": "kept",
                    },
                },
                "metadata": {
                    HAAP_A2A_CALL_RECORD_EXTENSION_URI: {"call_id": "e" * 32},
                    "trace": "t-1",
                },
            },
        )
        assert decision.allowed is True
        assert decision.http_status == 200

        # Also exercise read method (`GetTask` -> `read`):
        read_dec = caller.call(
            callee_class="bdr-sales-callee",
            method="GetTask",
            principal="riya@hawcx.com",
            params={"id": "task-001"},
        )
        assert read_dec.allowed is True

    # Context token cleanly reset after `with`:
    assert current_a2a_call_id() is None
    assert len(client.requests) == 2

    send_req = client.requests[0]
    assert send_req.target_rs_url == f"{TZ_ORIGIN}/a2a/bdr-sales-callee"
    assert send_req.transport is TokenTransport.HTTP_HEADER
    assert send_req.provider == "a2a"
    assert send_req.action == ["send"]
    assert send_req.resource == "agent-class/bdr-sales-callee"
    assert send_req.headers[A2A_EXTENSIONS_HEADER] == HAAP_A2A_CALL_RECORD_EXTENSION_URI
    assert send_req.headers[A2A_CALL_ID_HEADER] == VALID_CALL_ID

    assert send_req.plaintext_request_body is not None
    sent_json = json.loads(send_req.plaintext_request_body.decode("utf-8"))
    assert HAAP_A2A_CALL_RECORD_EXTENSION_URI not in sent_json["params"].get("metadata", {})
    assert sent_json["params"]["metadata"] == {"trace": "t-1"}
    assert (
        HAAP_A2A_CALL_RECORD_EXTENSION_URI
        not in sent_json["params"]["message"].get("metadata", {})
    )
    assert sent_json["params"]["message"]["metadata"] == {"app_note": "kept"}

    read_req = client.requests[1]
    assert read_req.action == ["read"]
    assert read_req.headers[A2A_CALL_ID_HEADER] == VALID_CALL_ID


def test_mcp_caller_automatically_attaches_active_a2a_call_id_header() -> None:
    client = _RecordingAssemblerClient(
        responder=lambda req: ToolCallResponse(
            request_id=req.request_id,
            http_status=200,
            headers={},
            body=b'{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}',
        )
    )
    agent = HawcxAgent(client, frozenset({"riya@hawcx.com"}))  # type: ignore[arg-type]
    mcp = Caller(agent=agent, provider="salesforce")
    tool = McpTool(
        tool_id="salesforce.record.read",
        url="https://rsv.enterprise.example.com/mcp",
        name="soqlQuery",
        actions=("read",),
        resource="record",
    )

    # Outside A2A context: no X-Hawcx-Call-Id header emitted:
    dec_plain = mcp.call(tool, "riya@hawcx.com", {"query": "SELECT Id FROM Lead"})
    assert dec_plain.allowed is True
    assert A2A_CALL_ID_HEADER not in client.requests[0].headers

    # Inside A2A context: X-Hawcx-Call-Id automatically attached for scope_json.call_id:
    with a2a_call_context(VALID_CALL_ID):
        dec_a2a = mcp.call(tool, "riya@hawcx.com", {"query": "SELECT Id FROM Lead"})
        assert dec_a2a.allowed is True
        assert client.requests[1].headers[A2A_CALL_ID_HEADER] == VALID_CALL_ID

    # Explicit override kwarg also works and validates:
    dec_explicit = mcp.call(
        tool, "riya@hawcx.com", {"query": "SELECT Id FROM Lead"}, call_id=VALID_CALL_ID_2
    )
    assert dec_explicit.allowed is True
    assert client.requests[2].headers[A2A_CALL_ID_HEADER] == VALID_CALL_ID_2


def test_async_concurrent_tasks_isolate_a2a_call_context() -> None:
    async def _worker(cid: str, delay: float) -> tuple[str | None, str | None]:
        before = current_a2a_call_id()
        with a2a_call_context(cid):
            await asyncio.sleep(delay)
            inside = current_a2a_call_id()
        after = current_a2a_call_id()
        assert after is None
        return before, inside

    async def _drive() -> None:
        r1, r2 = await asyncio.gather(
            _worker(VALID_CALL_ID, 0.02),
            _worker(VALID_CALL_ID_2, 0.005),
        )
        assert r1 == (None, VALID_CALL_ID)
        assert r2 == (None, VALID_CALL_ID_2)

    asyncio.run(_drive())


def test_build_callee_agent_card_and_hawcx_bundle_zero_native_extensions(
    tmp_path: Path,
) -> None:
    card = build_callee_agent_card(
        name="BDR Hygiene Callee",
        description="Enterprise Salesforce hygiene specialist",
        trust_zone_origin=TZ_ORIGIN,
        callee_class="bdr_hygiene.v1",
        version="1.2.0",
        skills=[{"id": "crm_hygiene", "name": "CRM Hygiene"}],
    )
    assert card["protocolVersion"] == "1.0"
    assert card["url"] == f"{TZ_ORIGIN}/a2a/bdr_hygiene.v1"
    assert card["capabilities"]["streaming"] is False
    assert card["capabilities"]["pushNotifications"] is False
    assert card["capabilities"]["stateTransitionHistory"] is False
    assert card["capabilities"]["extensions"] == [
        {
            "uri": HAAP_A2A_CALL_RECORD_EXTENSION_URI,
            "description": "HAAP §51.3 Authorizer-minted CallRecord identifier",
            "required": True,
        }
    ]
    assert card["defaultInputModes"] == ["text/plain", "application/json"]
    assert card["defaultOutputModes"] == ["text/plain", "application/json"]
    assert card["skills"] == [{"id": "crm_hygiene", "name": "CRM Hygiene"}]

    # Prove hawcx_haap.a2a bundles cleanly into a .pyz and runs under `python -S`:
    proj = tmp_path / "a2a_bundle_proj"
    proj.mkdir()
    shutil.copytree(
        Path(hawcx_haap.__file__).parent,
        proj / "hawcx_haap",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    (proj / "__main__.py").write_text(
        "from hawcx_haap import build_callee_agent_card, extract_a2a_call_id\n"
        "c = build_callee_agent_card(\n"
        "    name='BundledA2A',\n"
        "    description='Pure Python A2A callee',\n"
        "    trust_zone_origin='https://tz.acme.example',\n"
        "    callee_class='bundled-callee',\n"
        ")\n"
        "cid = extract_a2a_call_id({\n"
        "    'jsonrpc': '2.0',\n"
        "    'method': 'SendMessage',\n"
        "    'params': {'metadata': {\n"
        "        'https://spec.hawcx.com/haap/a2a/call-record/v1': "
        "{'call_id': '" + VALID_CALL_ID + "'}\n"
        "    }},\n"
        "}, require_chain=True)\n"
        "assert cid == '" + VALID_CALL_ID + "' and c['url'].endswith('/a2a/bundled-callee')\n"
        "print('BUNDLE-A2A-OK')\n",
        encoding="utf-8",
    )
    pyz = tmp_path / "a2a-agent.pyz"
    digest = build_bundle(proj, pyz)
    assert digest.startswith("sha256:")
    proc = subprocess.run(
        [sys.executable, "-S", str(pyz)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "BUNDLE-A2A-OK"

    # Also prove CAA offline source_bundle includes hawcx_haap/a2a.py and runs under `python -I`:
    src_zip = tmp_path / "a2a_source.zip"
    with zipfile.ZipFile(src_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "__main__.py",
            "from hawcx_haap.a2a import A2ACaller, HAAP_A2A_CALL_RECORD_EXTENSION_URI\n"
            "assert HAAP_A2A_CALL_RECORD_EXTENSION_URI.endswith('/call-record/v1')\n"
            "print('SOURCE-BUNDLE-A2A-OK')\n",
        )
    src_pyz = tmp_path / "a2a-source.pyz"
    src_res = build_source_bundle(src_zip, src_pyz)
    assert src_res.workload_digest.startswith("sha256:")
    src_proc = subprocess.run(
        [sys.executable, "-I", str(src_pyz)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert src_proc.returncode == 0, src_proc.stderr
    assert src_proc.stdout.strip() == "SOURCE-BUNDLE-A2A-OK"


# ── 2. Negative Controls ─────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "bad_method",
    [
        "SendStreamingMessage",
        "SubscribeToTask",
        "SetTaskPushNotificationConfig",
        "GetTaskPushNotificationConfig",
        "ListTaskPushNotificationConfig",
        "DeleteTaskPushNotificationConfig",
        "message/stream",
        "sendmessage",
        "SendMessage ",
        "",
        None,
        123,
    ],
)
def test_disallowed_a2a_methods_fail_closed_with_0x004f(bad_method: Any) -> None:
    caller = A2ACaller(trust_zone_origin=TZ_ORIGIN)
    with pytest.raises(A2AMethodNotPermittedError) as ei:
        caller.invoke_kwargs(
            callee_class="callee-1",
            method=bad_method,
            principal="riya@hawcx.com",
        )
    assert ei.value.reason_code == "0x004F"


def test_extract_call_id_enforces_0x0054_0x0058_and_0x0051() -> None:
    # 1. Missing call_id with require_chain=False -> None; with require_chain=True -> 0x0054:
    no_ext = {"jsonrpc": "2.0", "method": "SendMessage", "params": {"message": {}}}
    assert extract_a2a_call_id(no_ext, require_chain=False) is None
    with pytest.raises(A2ACallRecordError) as e_req:
        extract_a2a_call_id(no_ext, require_chain=True)
    assert e_req.value.reason_code == "0x0054"

    # 2. Smuggled HAAP extension inside params.message.metadata -> 0x0058:
    smuggled = {
        "jsonrpc": "2.0",
        "method": "SendMessage",
        "params": {
            "message": {
                "metadata": {
                    HAAP_A2A_CALL_RECORD_EXTENSION_URI: {"call_id": VALID_CALL_ID}
                }
            }
        },
    }
    with pytest.raises(A2ACallRecordError) as e_smug:
        extract_a2a_call_id(smuggled, require_chain=False)
    assert e_smug.value.reason_code == "0x0058"

    # 3. Extra unknown keys, bad hex, wrong method metadata, or non-object -> 0x0051:
    for bad_env in (
        {"jsonrpc": "1.0", "params": {}},
        {"jsonrpc": "2.0", "params": []},
        {
            "jsonrpc": "2.0",
            "method": "SendMessage",
            "params": {
                "metadata": {
                    HAAP_A2A_CALL_RECORD_EXTENSION_URI: {
                        "call_id": VALID_CALL_ID,
                        "extra": 1,
                    }
                }
            },
        },
        {
            "jsonrpc": "2.0",
            "method": "SendMessage",
            "params": {"metadata": {HAAP_A2A_CALL_RECORD_EXTENSION_URI: {}}},
        },
        {
            "jsonrpc": "2.0",
            "method": "GetTask",
            "params": {
                "metadata": {HAAP_A2A_CALL_RECORD_EXTENSION_URI: {"call_id": VALID_CALL_ID}}
            },
        },
    ):
        with pytest.raises(A2ACallRecordError) as e_bad:
            extract_a2a_call_id(bad_env, require_chain=True)  # type: ignore[arg-type]
        assert e_bad.value.reason_code == "0x0051"


def test_ipc_screens_duplicate_and_malformed_x_hawcx_call_id_headers() -> None:
    # Duplicate mixed-case X-Hawcx-Call-Id rejected with 0x0051:
    req_dup = ToolCallRequest(
        request_id="r-dup",
        target_rs_url=f"{TZ_ORIGIN}/a2a/c1",
        http_method="POST",
        headers={
            "X-Hawcx-Call-Id": VALID_CALL_ID,
            "x-hawcx-call-id": VALID_CALL_ID_2,
        },
    )
    with pytest.raises(A2ACallRecordError) as e1:
        req_dup.to_wire()
    assert e1.value.reason_code == "0x0051"

    # Unicode-confusable header key (`\uff29` fullwidth I) rejected with 0x0051:
    req_confusable = ToolCallRequest(
        request_id="r-conf",
        target_rs_url=f"{TZ_ORIGIN}/a2a/c1",
        http_method="POST",
        headers={"X-Hawcx-Call-\uff29d": VALID_CALL_ID},
    )
    with pytest.raises(A2ACallRecordError) as e2:
        req_confusable.to_wire()
    assert e2.value.reason_code == "0x0051"

    # Malformed non-32-lowercase-hex X-Hawcx-Call-Id value rejected with 0x0051:
    for bad_val in ("", "short", VALID_CALL_ID.upper(), f" {VALID_CALL_ID[:31]}", "g" * 32):
        req_bad = ToolCallRequest(
            request_id="r-bad",
            target_rs_url=f"{TZ_ORIGIN}/a2a/c1",
            http_method="POST",
            headers={"X-Hawcx-Call-Id": bad_val},
        )
        with pytest.raises(A2ACallRecordError) as e3:
            req_bad.to_wire()
        assert e3.value.reason_code == "0x0051"


def test_principal_allowlist_body_cap_and_fail_closed_response_classification() -> None:
    client = _RecordingAssemblerClient()
    agent = HawcxAgent(client, frozenset({"riya@hawcx.com"}))  # type: ignore[arg-type]
    caller = A2ACaller(trust_zone_origin=TZ_ORIGIN, agent=agent)

    # 1. Principal outside principal_allowlist fails BEFORE any IPC frame:
    with pytest.raises(HawcxError):
        caller.call(
            callee_class="callee-1",
            method="GetTask",
            principal="intruder@hawcx.com",
            params={"id": "t-1"},
        )
    assert client.requests == []

    # 2. > 1 MiB body cap fails closed BEFORE any IPC frame:
    huge_text = "x" * (A2A_MAX_REQUEST_BODY_BYTES + 64)
    with pytest.raises(A2AError):
        caller.call(
            callee_class="callee-1",
            method="SendMessage",
            principal="riya@hawcx.com",
            params={"message": {"parts": [{"kind": "text", "text": huge_text}]}},
        )
    assert client.requests == []

    # 3. Require chain on A2ACaller without active call_id raises 0x0054:
    strict_caller = A2ACaller(trust_zone_origin=TZ_ORIGIN, agent=agent, require_chain=True)
    with pytest.raises(A2ACallRecordError) as e_chain:
        strict_caller.call(
            callee_class="callee-1",
            method="SendMessage",
            principal="riya@hawcx.com",
            params={"message": {}},
        )
    assert e_chain.value.reason_code == "0x0054"

    # 4. Assembler RequestRejected and hostile/error HTTP responses all classify as DENY:
    reject_agent = HawcxAgent(
        _RecordingAssemblerClient(
            responder=lambda _r: (_ for _ in ()).throw(
                RequestRejected("r-rej", "0x0057 A2AConnectionForbidden")
            )
        ),  # type: ignore[arg-type]
        frozenset({"riya@hawcx.com"}),
    )
    rej_dec = A2ACaller(trust_zone_origin=TZ_ORIGIN, agent=reject_agent).call(
        callee_class="callee-1", method="GetTask", principal="riya@hawcx.com"
    )
    assert rej_dec.allowed is False
    assert "0x0057" in (rej_dec.reason or "")

    for status, raw_body, expected_code in (
        (500, b'{"jsonrpc":"2.0","id":1,"result":{}}', None),
        (403, b'{"error":"forbidden"}', None),
        (200, b"<html>gateway error</html>", None),
        (200, b"", None),
        (200, b'[{"jsonrpc":"2.0","id":1,"result":{}}]', None),
        (
            200,
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "error": {
                        "code": -32000,
                        "message": "A2AMethodNotPermitted",
                        "data": {"hawcx_reason_code": "0x004F"},
                    },
                }
            ).encode(),
            "0x004F",
        ),
        (
            200,
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "decision": "allow",
                    "reject_code": "0x0051",
                    "result": {},
                }
            ).encode(),
            None,
        ),
    ):
        bad_client = _RecordingAssemblerClient(
            responder=lambda r, s=status, b=raw_body: ToolCallResponse(
                request_id=r.request_id, http_status=s, headers={}, body=b
            )
        )
        bad_caller = A2ACaller(
            trust_zone_origin=TZ_ORIGIN,
            agent=HawcxAgent(bad_client, frozenset({"riya@hawcx.com"})),  # type: ignore[arg-type]
        )
        dec = bad_caller.call(
            callee_class="callee-1", method="GetTask", principal="riya@hawcx.com"
        )
        assert dec.allowed is False
        if expected_code is not None:
            assert dec.reason_code == expected_code


# ── 3. Hostile / SSRF / Seeded Property Inputs ───────────────────────────────


def test_i1_trust_zone_origin_and_i4_callee_class_structural_guards() -> None:
    assert validate_trust_zone_origin("https://tz.acme.example:8443") == (
        "https://tz.acme.example:8443"
    )
    assert (
        validate_trust_zone_origin("http://127.0.0.1:18080", allow_http_loopback=True)
        == "http://127.0.0.1:18080"
    )
    assert (
        validate_trust_zone_origin("http://[::1]:18080", allow_http_loopback=True)
        == "http://[::1]:18080"
    )
    assert (
        resolve_a2a_door_url("https://tz.acme.example/", "bdr-agent_1")
        == "https://tz.acme.example/a2a/bdr-agent_1"
    )

    for bad_origin in (
        "",
        " https://tz.acme.example",
        "https://tz.acme.example\r\n",
        "http://tz.acme.example",
        "http://127.0.0.1:18080",
        "http://localhost:18080",
        "https://user:pass@tz.acme.example",
        "https://tz.acme.example/a2a",
        "https://tz.acme.example?x=1",
        "https://tz.acme.example#frag",
        "https://tz.acme.example:0",
        "https://.tz.acme.example",
        "https://tz..acme.example",
        "https://0.0.0.0:8443",
        "https://169.254.169.254",
        "https://[::]",
        "https://[fe80::1]",
        "https://[fd00:ec2::254]",
        "https://[::ffff:169.254.169.254]",
        "https://[::169.254.169.254]",
        "https://metadata.google.internal",
        "https://metadata.goog",
        "https://instance-data",
    ):
        with pytest.raises(InvalidIdentifierError):
            validate_trust_zone_origin(bad_origin, allow_http_loopback=False)

    for bad_callee in (
        "",
        ".",
        "..",
        "a..b",
        ".hidden",
        "trailing.",
        "a/b",
        "a\\b",
        "a%2fb",
        " space",
        "callee\x00",
        "x" * 129,
    ):
        with pytest.raises(InvalidIdentifierError):
            validate_callee_class(bad_callee)


def test_hostile_call_ids_bool_traps_prototype_keys_and_seeded_fuzz() -> None:
    for bad_cid in (
        "",
        "0" * 31,
        "0" * 33,
        VALID_CALL_ID.upper(),
        f" {VALID_CALL_ID[:31]}",
        f"{VALID_CALL_ID[:31]}\n",
        f"{VALID_CALL_ID[:31]}\x00",
        "\u202e" + VALID_CALL_ID[:31],
        None,
        True,
        False,
        12345,
        [VALID_CALL_ID],
        {"call_id": VALID_CALL_ID},
    ):
        with pytest.raises(A2ACallRecordError) as ei:
            validate_a2a_call_id(bad_cid)
        assert ei.value.reason_code == "0x0051"

    # Python bool-vs-int trap (I3: isinstance(True, int) is True):
    with pytest.raises(TypeError):
        extract_a2a_call_id({"jsonrpc": "2.0", "params": {}}, require_chain=1)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        A2ACaller(trust_zone_origin=TZ_ORIGIN, require_chain=1)  # type: ignore[arg-type]

    # Prototype-pollution keys rejected:
    for proto_key in ("__proto__", "constructor", "prototype", "hasOwnProperty"):
        with pytest.raises(A2ACallRecordError):
            extract_a2a_call_id(
                {"jsonrpc": "2.0", "params": {proto_key: {}}}, require_chain=False
            )

    # Deterministic seeded fuzz across 200 random call_id candidates:
    rng = random.Random(20261130)
    alphabet = "0123456789abcdefABCDEFxyz \t\r\n\x00/%"
    for _ in range(200):
        length = rng.choice([0, 1, 16, 31, 32, 33, 64])
        candidate = "".join(rng.choice(alphabet) for _ in range(length))
        is_exact_hex = len(candidate) == 32 and all(
            c in "0123456789abcdef" for c in candidate
        )
        if is_exact_hex:
            assert validate_a2a_call_id(candidate) == candidate
        else:
            with pytest.raises(A2ACallRecordError):
                validate_a2a_call_id(candidate)


@pytest.mark.parametrize(
    "origin",
    [
        "https://localhost", "https://LOCALHOST:8443", "https://foo.localhost",
        "https://0177.0.0.1", "https://2130706433", "https://0x7f.0.0.1",
        "https://0x7f000001", "https://127.1", "https://1.2.3", "https://a.0x10",
        "https://[::ffff:169.254.169.254]", "https://[::ffff:7f00:1]",
        "https://169.254.169.254",
    ],
)
def test_sdk01_ssrf_origin_forms_rejected(origin: str) -> None:
    with pytest.raises(InvalidIdentifierError):
        validate_trust_zone_origin(origin)
    with pytest.raises(InvalidIdentifierError):
        validate_trust_zone_origin(origin, allow_http_loopback=True)


def test_sdk01_ssrf_legit_hosts_still_accepted() -> None:
    assert validate_trust_zone_origin("https://tz.acme.example") == "https://tz.acme.example"
    assert validate_trust_zone_origin("https://tz1.example:8443") == "https://tz1.example:8443"
    assert validate_trust_zone_origin("https://10.0.0.5") == "https://10.0.0.5"


def test_the_body_is_the_canonical_json_rpc_request() -> None:
    """CS §39.7: a JSON-RPC body is accepted only as its canonical bytes."""
    kwargs = A2ACaller(TZ_ORIGIN).invoke_kwargs(
        callee_class="bdr-sales-callee",
        method="SendMessage",
        principal="riya@hawcx.com",
        params={"message": {"text": "Zoë", "messageId": "m-1"}},
    )
    assert kwargs["body"] == (
        '{"id":1,"jsonrpc":"2.0","method":"SendMessage","params":'
        '{"message":{"messageId":"m-1","text":"Zoë"}}}'
    ).encode()
