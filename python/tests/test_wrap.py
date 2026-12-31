"""`hawcx wrap` generator + CLI. Auto-wrap plan U1."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
import textwrap

import pytest

from hawcx_haap import wrap as wrap_module
from hawcx_haap.template import TemplateError, load_template
from hawcx_haap.wrap import (
    GenerationError,
    class_name_for,
    generate_config,
    generate_module,
)

UKG_O365 = {
    "template": "hawcx/agent-template/v1",
    "name": "o365-group-assistant",
    "version": "0.1.0",
    "framework": {"kind": "langchain", "min": "0.3"},
    "tools": [
        {"id": "o365.group.add_member", "actions": ["write"], "risk": "write_internal"},
        {"id": "o365.mail.read", "actions": ["read"], "risk": "read_internal"},
    ],
    "constraints": {"o365.group.add_member": {"resource_prefix": "group:ukg-poc-"}},
    "suggested_levels": {
        "L0": {"tools": ["o365.mail.read"]},
        "L1": {"tools": ["o365.mail.read", "o365.group.add_member"]},
    },
}


def _string_literals(source: str) -> set[str]:
    """Every string constant in the generated module, docstrings EXCLUDED.

    A `grep` for leaked template data matches the generator's own prose about
    what it excludes — measured, that is exactly what happened first. Comparing
    AST string constants while skipping docstrings tests the code, not the
    commentary.
    """
    tree = ast.parse(source)
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            d = ast.get_docstring(node, clean=False)
            if d is not None:
                docstrings.add(d)
    return {
        n.value for n in ast.walk(tree)
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value not in docstrings
    }


def test_generated_source_is_pure_ascii():
    """Generated modules get read back by tools that may not pass an encoding,
    and the platform default is cp1252 on Windows. A single em-dash in the banner
    turned into byte 0x97 there and Python refused to import its own output:
    "SyntaxError: (unicode error) 'utf-8' codec can't decode byte 0x97". Passed
    on ubuntu and macOS; caught only by the Windows matrix.
    """
    src = generate_module(UKG_O365)
    assert src.isascii(), {c: hex(ord(c)) for c in src if ord(c) > 127}
    # The property that actually broke: encodable in the legacy Windows codepage
    # and byte-identical afterwards.
    assert src.encode('cp1252').decode('cp1252') == src


def test_generator_refuses_to_emit_non_ascii():
    """The guard, not just the current output — otherwise the next smart quote
    someone pastes into a docstring reintroduces the bug."""
    doc = {**UKG_O365, "name": "o365-group-assistant"}
    original = wrap_module._BANNER
    try:
        wrap_module._BANNER = "# generated \u2014 dash"
        with pytest.raises(GenerationError, match="non-ASCII"):
            generate_module(doc)
    finally:
        wrap_module._BANNER = original


def test_generated_module_is_valid_python_and_deterministic():
    a = generate_module(UKG_O365)
    b = generate_module(UKG_O365)
    ast.parse(a)
    assert a == b, "regeneration must be byte-identical (no timestamp by default)"


def test_stamp_time_is_opt_in():
    assert "Generated at" not in generate_module(UKG_O365)
    assert "Generated at" in generate_module(UKG_O365, stamp_time=True)


def test_suggestions_never_reach_generated_code():
    """Plan §1: generate from tools[].{id,actions} ONLY.

    `constraints` and `suggested_levels` are suggestions. Compiled into a shipped
    artifact they would start behaving like controls, which is the exact
    confusion the authority fence exists to prevent.
    """
    literals = _string_literals(generate_module(UKG_O365))
    for leaked in ("group:ukg-poc-", "resource_prefix", "L0", "L1", "write_internal",
                   "read_internal"):
        assert leaked not in literals, f"{leaked!r} leaked into generated code"
    # ...while the two things it IS allowed to carry are present.
    assert "o365.group.add_member" in literals
    assert "write" in literals


def test_risk_is_not_emitted_even_though_the_schema_requires_it():
    """`risk` is required by the schema but is not in the generator's projection.
    Worth its own test: it is the field most likely to be added 'for context'."""
    assert "read_internal" not in _string_literals(generate_module(UKG_O365))


@pytest.mark.parametrize("tool_id,expected", [
    ("o365.mail.read", "O365MailReadTool"),
    ("o365.group.add_member", "O365GroupAddMemberTool"),
    ("salesforce.opportunity.update", "SalesforceOpportunityUpdateTool"),
    ("a.b", "ABTool"),
    ("9lives.cat.read", "Tool9livesCatReadTool"),   # ids may start with a digit
])
def test_class_names(tool_id, expected):
    assert class_name_for(tool_id) == expected


def test_colliding_class_names_fail_closed():
    """`a.b_c` and `a.b.c` both normalise to `ABCTool`. Emitting one class for two
    tool ids would make the second tool's calls carry the first tool's identity."""
    doc = {**UKG_O365, "tools": [
        {"id": "a.b_c", "actions": ["read"], "risk": "read_internal"},
        {"id": "a.b.c", "actions": ["read"], "risk": "read_internal"},
    ], "constraints": {}}
    with pytest.raises(GenerationError, match="both generate class"):
        generate_module(doc)


def test_generated_tools_are_importable_and_wired(tmp_path):
    mod = tmp_path / "gen.py"
    mod.write_text(generate_module(UKG_O365), encoding="utf-8")
    sys.path.insert(0, str(tmp_path))
    try:
        import importlib
        gen = importlib.import_module("gen")
        assert set(gen.TOOLS) == {"o365.group.add_member", "o365.mail.read"}
        assert gen.TOOLS["o365.mail.read"].ACTIONS == ("read",)

        # endpoint is required — fail closed rather than reaching the Assembler
        # with an empty target.
        with pytest.raises(ValueError, match="endpoint is required"):
            gen.TOOLS["o365.mail.read"](object(), "")
        # the base class is abstract
        with pytest.raises(ValueError, match="abstract"):
            gen._HawcxGeneratedTool(object(), "https://x")

        # build_tools fails closed in BOTH directions
        with pytest.raises(ValueError, match="no endpoint supplied"):
            gen.build_tools(object(), {"o365.mail.read": "https://x"})
        with pytest.raises(ValueError, match="undeclared tool"):
            gen.build_tools(object(), {
                "o365.mail.read": "https://x",
                "o365.group.add_member": "https://y",
                "o365.calendar.write": "https://z",
            })
    finally:
        sys.path.remove(str(tmp_path))
        sys.modules.pop("gen", None)


def test_invoke_is_called_with_the_template_identity(tmp_path):
    """The point of the whole generator: tool identity and actions on the wire
    come from the template, and no credential is handled here."""
    mod = tmp_path / "gen2.py"
    mod.write_text(generate_module(UKG_O365), encoding="utf-8")
    sys.path.insert(0, str(tmp_path))
    try:
        import importlib
        gen = importlib.import_module("gen2")

        seen = {}

        class FakeAgent:
            def invoke(self, **kw):
                seen.update(kw)
                return "ok"

        tool = gen.TOOLS["o365.group.add_member"](FakeAgent(), "https://graph/x", provider="graph")
        assert tool(groupId="g", userId="u") == "ok"
        assert seen["tool"] == "o365.group.add_member"
        assert seen["action"] == ("write",)
        assert seen["target_rs_url"] == "https://graph/x"
        assert seen["tool_arguments"] == {"groupId": "g", "userId": "u"}
        assert "headers" not in seen or not seen.get("headers")

        # CS §39.7: the body is the canonical arguments; only a GET or a DELETE
        # may have none.
        tool(userId="Zoë", groupId="g")
        assert seen["body"] == '{"groupId":"g","userId":"Zoë"}'.encode()
        assert seen["content_type"] == "application/json"
        tool()
        assert (seen["body"], seen["tool_arguments"]) == (b"{}", {})
        for method in ("get", "DELETE"):
            gen.TOOLS["o365.mail.read"](FakeAgent(), "https://graph/x", method=method)(top=1)
            assert (seen["body"], seen["content_type"]) == (None, None)
            assert seen["tool_arguments"] == {"top": 1}
    finally:
        sys.path.remove(str(tmp_path))
        sys.modules.pop("gen2", None)


# ── CLI ──────────────────────────────────────────────────────────────────────

def _cli(*args, stdin=None):
    return subprocess.run(
        [sys.executable, "-m", "hawcx_haap.cli", *args],
        capture_output=True, text=True, input=stdin,
    )


def test_cli_validate_accepts_and_rejects(tmp_path):
    good = tmp_path / "good.json"
    good.write_text(json.dumps(UKG_O365))
    assert _cli("validate", str(good)).returncode == 0

    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({**UKG_O365, "granted_scopes": ["everything"]}))
    r = _cli("validate", str(bad))
    assert r.returncode == 1
    assert "E_AUTHORITY_CLAIM" in r.stderr
    # The fence must be EXPLAINED, not just coded — a bare error code invites
    # someone to "fix" it by stripping the key in their own tooling.
    assert "rejected rather than stripped" in r.stderr


def test_cli_wrap_refuses_to_clobber(tmp_path):
    t = tmp_path / "t.json"
    t.write_text(json.dumps(UKG_O365))
    out = tmp_path / "out.py"
    assert _cli("wrap", str(t), "-o", str(out)).returncode == 0
    edited = out.read_text() + "\n# a developer edited this\n"
    out.write_text(edited)
    r = _cli("wrap", str(t), "-o", str(out))
    assert r.returncode == 1 and "--force" in r.stderr
    assert out.read_text() == edited, "must not overwrite without --force"
    assert _cli("wrap", str(t), "-o", str(out), "--force").returncode == 0
    assert "a developer edited this" not in out.read_text()


def test_cli_registers_submit():
    """U1 deliberately shipped WITHOUT `submit`, because the console endpoint it
    pushes to did not exist and a subcommand failing at the network would read as
    an outage rather than an unbuilt feature. U2 built both halves, so it is
    registered now. Kept as a test rather than deleted: the pairing between this
    subcommand and a reachable endpoint is the thing worth pinning.
    """
    r = _cli("submit", "--help")
    assert r.returncode == 0
    assert "--org" in r.stdout
    # The flag's meaning is load-bearing and easy to misread as a destination.
    assert "derived server-side" in r.stdout or "cannot be set" in r.stdout


def test_yaml_path_needs_no_pyyaml_for_json():
    """`dependencies = []` is deliberate. A JSON template must work with zero
    extras installed, which is why the yaml import is lazy."""
    doc = load_template(json.dumps(UKG_O365), path_hint="j.json")
    assert doc["name"] == "o365-group-assistant"


def test_yaml_template_loads_when_pyyaml_present():
    yaml = pytest.importorskip("yaml")  # noqa: F841
    doc = load_template(textwrap.dedent("""
        template: hawcx/agent-template/v1
        name: sf-lead
        version: 0.1.0
        framework: {kind: langchain}
        tools:
          - id: salesforce.lead.read
            actions: [read]
            risk: read_internal
    """), path_hint="t.yaml")
    assert doc["tools"][0]["id"] == "salesforce.lead.read"


def test_unsafe_yaml_tag_is_refused():
    """Templates arrive from developers and, post-submit, from other orgs.
    `yaml.load` would construct arbitrary Python objects; the canonical fuzz
    corpus has an `unsafe_tag` category for exactly this."""
    pytest.importorskip("yaml")
    with pytest.raises(TemplateError):
        load_template(
            "template: hawcx/agent-template/v1\n"
            "name: !!python/object/apply:os.system ['echo pwned']\n",
            path_hint="evil.yaml",
        )


# ── `hawcx init`: the customer-owned config (issue #88) ──────────────────────

def test_config_is_pure_ascii_and_valid_python():
    """Same cp1252 trap as the generated module: this file is written and
    re-read by tools that may not pass an encoding."""
    src = generate_config(UKG_O365)
    assert src.isascii()
    ast.parse(src)
    assert src == generate_config(UKG_O365), "must be deterministic"


def test_config_carries_no_authority_and_no_suggestions():
    """`generate_config` is handed the same narrow `(id, actions)` projection as
    the module generator, so `constraints` and `suggested_levels` cannot reach
    it. Pinned because a suggestion compiled into shipped config starts
    behaving like a control."""
    literals = _string_literals(generate_config(UKG_O365))
    assert "group:ukg-poc-" not in literals
    assert not any("resource_prefix" in s for s in literals)
    assert not any("L1" == s for s in literals)


def test_config_declares_no_default_principal_allowlist():
    """The load-bearing requirement of #88: `principal_allowlist` is the
    fail-closed gate on `acting_for_user` and must not acquire a default. It is
    emitted as FILL_ME, never as `[]` — `[]` is a real answer ("forbid runtime
    principal switching") and must be something a human chose."""
    src = generate_config(UKG_O365)
    assert "PRINCIPAL_ALLOWLIST: list[str] = FILL_ME" in src
    assert "PRINCIPAL_ALLOWLIST: list[str] = []" not in src


def test_config_placeholders_fail_loudly_naming_every_one(tmp_path):
    """A placeholder must not look configured. Importing an untouched config
    raises, and names EVERY unfilled value — fixing one per traceback is the
    same round-trip tax `hawcx validate` avoids."""
    (tmp_path / "config.py").write_text(generate_config(UKG_O365), encoding="utf-8")
    sys.path.insert(0, str(tmp_path))
    try:
        import importlib
        with pytest.raises(ValueError) as exc:
            importlib.import_module("config")
        msg = str(exc.value)
        # 2 module-level values + 3 fields x 2 tools.
        assert "8 unfilled config value(s)" in msg
        assert "PRINCIPAL_ALLOWLIST" in msg and "PROVIDER" in msg
        # Paths, not an opaque "something in TOOLS".
        assert "TOOLS['o365.mail.read'].url" in msg
        assert "TOOLS['o365.group.add_member'].resource" in msg
    finally:
        sys.path.remove(str(tmp_path))
        sys.modules.pop("config", None)


def test_filled_config_drives_a_caller(tmp_path):
    """The point of the file: what it declares is what reaches `invoke()`. The
    actions come from the template; the endpoint and the MCP name (which is
    also the sealed tool) from the tenant."""
    src = (
        generate_config(UKG_O365)
        .replace("PROVIDER: str | None = FILL_ME", 'PROVIDER: str | None = "microsoft"')
        .replace(
            "PRINCIPAL_ALLOWLIST: list[str] = FILL_ME",
            'PRINCIPAL_ALLOWLIST: list[str] = ["alice@example.com"]',
        )
        .replace("url=FILL_ME,", 'url="https://mcp.example.com/o365",')
        .replace("name=FILL_ME,", 'name="add_member",')
        .replace("resource=FILL_ME,", 'resource="mailbox",')
    )
    (tmp_path / "config2.py").write_text(src, encoding="utf-8")
    sys.path.insert(0, str(tmp_path))
    try:
        import importlib
        cfg = importlib.import_module("config2")
        assert set(cfg.TOOLS) == {"o365.group.add_member", "o365.mail.read"}
        assert cfg.TOOLS["o365.mail.read"].actions == ("read",)

        from hawcx_haap import Caller
        kwargs = Caller(provider=cfg.PROVIDER).invoke_kwargs(
            cfg.TOOLS["o365.group.add_member"], cfg.PRINCIPAL_ALLOWLIST[0]
        )
        # The sealed tool is the MCP wire name the tenant filled in, not the
        # template's tool id (ADR-0103 D-103-7, ADR-0106 D-106-9 item 1).
        assert kwargs["tool"] == "add_member"
        assert kwargs["mcp_tool_name"] == "add_member"
        assert kwargs["action"] == ["write"]
        assert kwargs["target_rs_url"] == "https://mcp.example.com/o365"
        assert kwargs["provider"] == "microsoft"
        assert kwargs["acting_for_user"] == "alice@example.com"
    finally:
        sys.path.remove(str(tmp_path))
        sys.modules.pop("config2", None)


def test_require_filled_reports_paths_and_accepts_empty_allowlist():
    """`[]` is a filled value, not a missing one — the SDK honours an empty
    allowlist as "forbid runtime principal switching entirely", so
    `require_filled` must not treat it as unset."""
    from hawcx_haap import FILL_ME, McpTool, require_filled

    require_filled(PRINCIPAL_ALLOWLIST=[], PROVIDER=None, TOOLS={})

    with pytest.raises(ValueError, match=r"TOOLS\['a\.b'\]\.url"):
        require_filled(TOOLS={"a.b": McpTool(tool_id="a.b", url=FILL_ME, name="x")})
    with pytest.raises(ValueError, match=r"ALLOWLIST\[1\]"):
        require_filled(ALLOWLIST=["alice", FILL_ME])


def test_cli_init_writes_both_and_never_clobbers_the_config(tmp_path):
    """The two outputs have OPPOSITE ownership, and that is why this is `init`
    rather than `wrap --config`: `--force` regenerates the @generated module
    and must not reach the hand-edited config."""
    t = tmp_path / "t.json"
    t.write_text(json.dumps(UKG_O365))
    d = tmp_path / "agent"

    assert _cli("init", str(t), "-d", str(d)).returncode == 0
    tools, config = d / "hawcx_tools.py", d / "config.py"
    assert "@generated" in tools.read_text()
    assert "THIS FILE IS YOURS" in config.read_text()

    edited = config.read_text() + "\n# a real deployment value\n"
    config.write_text(edited)

    # Without --force the generated module is protected too, same as `wrap`.
    r = _cli("init", str(t), "-d", str(d))
    assert r.returncode == 1 and "--force" in r.stderr

    # WITH --force the module is regenerated and the config is still untouched.
    r = _cli("init", str(t), "-d", str(d), "--force")
    assert r.returncode == 0
    assert config.read_text() == edited, "--force must never reach config.py"
    assert "KEPT" in r.stdout


def test_cli_init_help_states_the_fail_closed_posture():
    """A developer reading `--help` must learn that --force spares the config
    and that the allowlist has no default — both are easy to assume otherwise.
    """
    r = _cli("init", "--help")
    assert r.returncode == 0
    assert "--force does not touch it" in r.stdout
    assert "no" in r.stdout and "default" in r.stdout
