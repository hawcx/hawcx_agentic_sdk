"""Request bodies are the RFC 8785 (JCS) form of ``tool_arguments`` (CS §39.7)."""

from __future__ import annotations

import importlib.util
import json
import re
import socket
import textwrap
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, create_autospec

import hawcx_haap
import pytest
from hawcx_haap import HawcxAgent, canonical_json
from hypothesis import given, settings
from hypothesis import strategies as st

ROOT = Path(__file__).resolve().parents[1]
# `canonical` comes from canon-json, the Assembler's encoder, with exact float parsing.
VECTORS = json.loads((ROOT / "tests/fixtures/jcs_vectors.json").read_text("utf-8"))


@pytest.mark.parametrize("vector", VECTORS, ids=lambda v: v["name"])
def test_known_answers(vector: dict[str, str]) -> None:
    assert canonical_json(json.loads(vector["input"])) == vector["canonical"].encode()


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (2**53 + 1, b"9007199254740993"),
        (2**64 - 1, b"18446744073709551615"),
        (2**64, b"18446744073709552000"),
        (-(2**63), b"-9223372036854775808"),
        (-(2**63) - 1, b"-9223372036854776000"),
        ({"t": (1, 2), 3: "int key"}, b'{"3":"int key","t":[1,2]}'),
    ],
)
def test_python_only_values_match_what_the_assembler_parses(value: Any, expected: bytes) -> None:
    assert canonical_json(value) == expected


@pytest.mark.parametrize(
    "value",
    [float("nan"), float("inf"), {"a": [float("-inf")]}, {"\ud800": 1}, "\udfff", b"x", {1, 2}],
    ids=repr,
)
def test_values_json_cannot_carry_are_refused(value: Any) -> None:
    with pytest.raises((ValueError, TypeError)):
        canonical_json(value)


_json = st.recursive(
    st.none()
    | st.booleans()
    | st.integers(-(2**63), 2**64 - 1)
    | st.floats(-1e15, 1e15)  # beyond this a float reads back as another integer
    | st.text(st.characters(exclude_categories=["Cs"])),
    lambda inner: st.lists(inner) | st.dictionaries(st.text(), inner),
    max_leaves=20,
)


@settings(max_examples=500, deadline=None)
@given(st.dictionaries(st.text(), st.integers() | st.text()))
def test_key_order_never_changes_the_bytes(value: dict[str, Any]) -> None:
    try:
        expected = canonical_json(value)
    except ValueError:  # a lone surrogate, or an integer beyond a double
        return
    assert canonical_json(dict(reversed(value.items()))) == expected


@settings(max_examples=500, deadline=None)
@given(_json)
def test_encoding_keeps_the_value_and_is_stable(value: Any) -> None:
    try:
        encoded = canonical_json(value)
    except ValueError:  # a lone surrogate in a key
        return
    assert json.loads(encoded) == value
    assert canonical_json(json.loads(encoded)) == encoded


# ── The published examples ───────────────────────────────────────────────────


def _recording_agent(monkeypatch: pytest.MonkeyPatch) -> MagicMock:
    # autospec: an example that omits a required argument fails here too.
    agent = create_autospec(HawcxAgent, instance=True)
    agent.__enter__.return_value = agent
    agent.invoke.return_value = SimpleNamespace(http_status=200, headers={}, body=b"ok")
    for name in ("connect", "connect_by_agent_id"):
        monkeypatch.setattr(HawcxAgent, name, lambda *a, **k: agent)
    return agent


def _load_example(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(f"example_{name}", ROOT / f"examples/{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run_readme(agent: MagicMock) -> None:
    readme = (ROOT / "README.md").read_text("utf-8")
    exec(readme.split("## Quickstart", 1)[1].split("```python\n", 1)[1].split("```", 1)[0], {})


def _run_docstring(agent: MagicMock) -> None:
    match = re.search(r"Quick start::\n\n(.*?)\n\nPer CS", hawcx_haap.__doc__ or "", re.S)
    assert match is not None
    exec(textwrap.dedent(match[1]), {})


def _run_minimal(agent: MagicMock) -> None:
    assert _load_example("minimal").main() == 0


def _run_chat_demo(agent: MagicMock) -> None:
    ours, theirs = socket.socketpair()
    with ours, theirs:
        _load_example("chat_demo_agent").run_gated_tool_calls(ours, agent, "hi")


@pytest.mark.parametrize("run", [_run_readme, _run_docstring, _run_minimal, _run_chat_demo])
def test_published_examples_send_the_canonical_body(
    run: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HAAP_AGENT_ID", "research-u1")
    agent = _recording_agent(monkeypatch)
    run(agent)
    call = agent.invoke.call_args.kwargs
    assert call["tool_arguments"]
    # Every example uses one string argument, so its JCS form is this literal.
    ((key, value),) = call["tool_arguments"].items()
    assert call["body"] == f'{{"{key}":"{value}"}}'.encode()
