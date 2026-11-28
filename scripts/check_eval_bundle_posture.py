#!/usr/bin/env python3
"""Pure-stdlib HAAP_PRODUCTION_MODE posture & local-eval bundle validator (M5-008).

Implements the 4-state bounded orthogonal FSM contract:
    init --(parse_prod_helm)--> helm_prod_verified
         --(parse_dockerfiles)--> images_verified
         --(parse_eval_bundle)--> verified_ok

Uses ONLY the Python 3.10+ standard library (zero `import yaml`) so both
`.github/workflows/ci.yml`'s zero-dependency `runtime-packaging` job and all 12
`{ubuntu,macos,windows} x Python {3.10..3.13}` `python` matrix jobs execute it
unconditionally without skips.
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

VALID_STATES: frozenset[str] = frozenset(
    {"init", "helm_prod_verified", "images_verified", "verified_ok"}
)

FSM_TRANSITIONS: dict[tuple[str, str], str] = {
    ("init", "parse_prod_helm"): "helm_prod_verified",
    ("helm_prod_verified", "parse_dockerfiles"): "images_verified",
    ("images_verified", "parse_eval_bundle"): "verified_ok",
}

REQUIRED_EMPTY_ENV_KEYS: tuple[str, ...] = (
    "HAWCX_ORG_ID",
    "HAWCX_IK_C",
    "HAAP_BOOTSTRAP_OTRC",
    "HAAP_CAA_K_ADMIN_SESSION_HEX",
    "HAAP_AUDIENCE_HASH",
    "HAAP_RSV_AUTH_TOKEN",
)

OPTIONAL_EMPTY_SECRET_KEYS: tuple[str, ...] = (
    "HAAP_CAA_PRINCIPAL_ID",
    "HAAP_SEALER_PASSPHRASE",
)

ALLOWED_IMAGE_MODE_VALUES: frozenset[str] = frozenset({"true", "1"})

VALID_DOCKERFILE_VERBS: frozenset[str] = frozenset(
    {
        "ADD",
        "ARG",
        "CMD",
        "COPY",
        "ENTRYPOINT",
        "ENV",
        "EXPOSE",
        "FROM",
        "HEALTHCHECK",
        "LABEL",
        "MAINTAINER",
        "ONBUILD",
        "RUN",
        "SHELL",
        "STOPSIGNAL",
        "USER",
        "VOLUME",
        "WORKDIR",
    }
)

UNICODE_LINE_SEPARATORS: frozenset[str] = frozenset({"\u2028", "\u2029"})

STALE_BUNDLE_PLACEHOLDERS: tuple[str, ...] = (
    "tbd v0.2",
    "tbd with v0.2",
    "(future work)",
    "(deferred to v0.2)",
    "hx_agentic_sdk",
)

BIDI_AND_FORMAT_CHARS: frozenset[str] = frozenset(
    {
        "\u200b",
        "\u200c",
        "\u200d",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2060",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
        "\ufeff",
        "\u061c",
    }
)

PROD_UID_MIN = 100_000
PROD_UID_MAX_EXCLUSIVE = 200_000
EXPECTED_COMPOSE_PROD_ENTRY = "HAAP_PRODUCTION_MODE=${HAAP_PRODUCTION_MODE:-false}"
EXPECTED_SLACK_PLACEHOLDER = "Bearer xoxb-REPLACE_ME"


def require_strict_int(
    value: object, field_name: str, error_prefix: str = "E_PROD_HELM_MODE"
) -> int:
    """Validate that `value` is a strict Python `int` and NOT a `bool`."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(
            f"{error_prefix}: {field_name} must be strict int (not bool), got {value!r}"
        )
    return value


def _read_and_sanitize_text(
    repo_root: Path, rel_path: str, error_prefix: str
) -> str:
    """Read UTF-8 text fail-closed, rejecting empty files, control chars, bare CR, and bidi."""
    if not isinstance(repo_root, Path) or not repo_root.is_dir():
        raise ValueError(
            f"{error_prefix}: repo_root must be an existing directory Path, got {repo_root!r}"
        )
    target = repo_root / rel_path
    if not target.is_file():
        raise ValueError(f"{error_prefix}: missing required file {rel_path}")
    raw_bytes = target.read_bytes()
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(
            f"{error_prefix}: {rel_path} contains invalid UTF-8 bytes: {exc}"
        ) from exc

    if not raw_text or not raw_text.strip():
        raise ValueError(f"{error_prefix}: {rel_path} is empty or whitespace-only")

    text_len = len(raw_text)
    for idx, ch in enumerate(raw_text):
        if ch == "\r":
            if idx + 1 >= text_len or raw_text[idx + 1] != "\n":
                raise ValueError(
                    f"{error_prefix}: {rel_path} contains bare CR control char at offset {idx}"
                )
            continue
        if ch in UNICODE_LINE_SEPARATORS:
            raise ValueError(
                f"{error_prefix}: {rel_path} contains forbidden Unicode line/paragraph separator "
                f"U+{ord(ch):04X} at offset {idx}"
            )
        if ch in BIDI_AND_FORMAT_CHARS:
            raise ValueError(
                f"{error_prefix}: {rel_path} contains forbidden Unicode format/bidi char "
                f"U+{ord(ch):04X} at offset {idx}"
            )
        code = ord(ch)
        if (
            (code < 0x20 and ch not in ("\n", "\t"))
            or code == 0x7F
            or (0x80 <= code <= 0x9F)
        ):
            raise ValueError(
                f"{error_prefix}: {rel_path} contains forbidden control char "
                f"0x{code:02X} at offset {idx}"
            )

    return raw_text.replace("\r\n", "\n")


def _strip_yaml_inline_comment(
    line: str, rel_path: str, line_no: int, error_prefix: str
) -> str:
    """Strip YAML full-line or whitespace-preceded `#` comments outside quotes."""
    in_single = False
    in_double = False
    idx = 0
    length = len(line)
    while idx < length:
        ch = line[idx]
        if in_double:
            if ch == "\\":
                idx += 2
                continue
            if ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                if idx + 1 < length and line[idx + 1] == "'":
                    idx += 2
                    continue
                in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == "#" and (idx == 0 or line[idx - 1] in (" ", "\t")):
                line = line[:idx]
                break
        idx += 1

    if in_single or in_double:
        raise ValueError(
            f"{error_prefix}: {rel_path}:{line_no} contains unclosed string quote"
        )
    return line.rstrip(" \t")


def _check_no_yaml_anchors_or_merges(
    cleaned_line: str, rel_path: str, line_no: int, error_prefix: str
) -> None:
    """Reject unquoted YAML anchor (`&`), alias (`*`), and merge (`<<`) tokens."""
    in_single = False
    in_double = False
    idx = 0
    length = len(cleaned_line)
    while idx < length:
        ch = cleaned_line[idx]
        if in_double:
            if ch == "\\":
                idx += 2
                continue
            if ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                if idx + 1 < length and cleaned_line[idx + 1] == "'":
                    idx += 2
                    continue
                in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif cleaned_line[idx : idx + 2] == "<<":
                raise ValueError(
                    f"{error_prefix}: {rel_path}:{line_no} uses forbidden YAML merge key '<<'"
                )
            elif ch in ("&", "*"):
                raise ValueError(
                    f"{error_prefix}: {rel_path}:{line_no} uses forbidden YAML anchor/alias "
                    f"token {ch!r}"
                )
        idx += 1


def _verify_helm_values_file(repo_root: Path, rel_path: str) -> None:
    """Verify keeperEnv.HAAP_PRODUCTION_MODE == '\"true\"' and UID invariants."""
    text = _read_and_sanitize_text(repo_root, rel_path, "E_PROD_HELM_MODE")
    seen_top_keys: set[str] = set()
    current_top_key: str | None = None
    keeper_indent: int | None = None
    keeper_entries: list[tuple[int, str, str]] = []
    parsed_uids: dict[str, int] = {}

    for line_no, raw_line in enumerate(text.split("\n"), start=1):
        leading_ws = raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]
        if "\t" in leading_ws:
            raise ValueError(
                f"E_PROD_HELM_MODE: {rel_path}:{line_no} uses forbidden tab indentation"
            )
        cleaned = _strip_yaml_inline_comment(
            raw_line, rel_path, line_no, "E_PROD_HELM_MODE"
        )
        if not cleaned.strip():
            continue
        _check_no_yaml_anchors_or_merges(
            cleaned, rel_path, line_no, "E_PROD_HELM_MODE"
        )

        indent = len(cleaned) - len(cleaned.lstrip(" "))
        stripped = cleaned.strip()

        if indent == 0:
            key, sep, rest = stripped.partition(":")
            if not sep or not key.strip():
                raise ValueError(
                    f"E_PROD_HELM_MODE: {rel_path}:{line_no} malformed top-level YAML entry"
                )
            top_key = key.strip()
            top_val = rest.strip()
            if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", top_key):
                raise ValueError(
                    f"E_PROD_HELM_MODE: {rel_path}:{line_no} invalid top-level key {top_key!r}"
                )
            if top_key in seen_top_keys:
                raise ValueError(
                    f"E_PROD_HELM_MODE: {rel_path}:{line_no} duplicate top-level key {top_key!r}"
                )
            seen_top_keys.add(top_key)

            if top_key == "HAAP_PRODUCTION_MODE":
                raise ValueError(
                    f"E_PROD_HELM_MODE: {rel_path}:{line_no} HAAP_PRODUCTION_MODE must be nested "
                    "under keeperEnv"
                )
            if top_key == "keeperEnv" and top_val != "":
                raise ValueError(
                    f"E_PROD_HELM_MODE: {rel_path}:{line_no} keeperEnv must be a block mapping, "
                    f"got inline {top_val!r}"
                )
            if top_key in ("credUid", "llmUid"):
                if top_val.lower() in ("true", "false"):
                    require_strict_int(
                        top_val.lower() == "true", top_key, "E_PROD_HELM_MODE"
                    )
                if not re.fullmatch(r"0|-?[1-9]\d*", top_val):
                    raise ValueError(
                        f"E_PROD_HELM_MODE: {rel_path}:{line_no} {top_key} must be a canonical "
                        f"base-10 integer, got {top_val!r}"
                    )
                uid_val = require_strict_int(int(top_val), top_key, "E_PROD_HELM_MODE")
                if not (PROD_UID_MIN <= uid_val < PROD_UID_MAX_EXCLUSIVE):
                    raise ValueError(
                        f"E_PROD_HELM_MODE: {rel_path}:{line_no} {top_key}={uid_val} outside "
                        f"reserved band {PROD_UID_MIN}..{PROD_UID_MAX_EXCLUSIVE - 1}"
                    )
                parsed_uids[top_key] = uid_val
            current_top_key = top_key
            continue

        if current_top_key == "keeperEnv":
            if keeper_indent is None:
                keeper_indent = indent
            elif indent != keeper_indent:
                raise ValueError(
                    f"E_PROD_HELM_MODE: {rel_path}:{line_no} inconsistent indentation in keeperEnv"
                )
            if stripped.startswith("-"):
                raise ValueError(
                    f"E_PROD_HELM_MODE: {rel_path}:{line_no} keeperEnv must map keys, "
                    "not list items"
                )
            child_key, sep, child_rest = stripped.partition(":")
            child_key_name = child_key.strip()
            if not sep or not child_key_name:
                raise ValueError(
                    f"E_PROD_HELM_MODE: {rel_path}:{line_no} malformed keeperEnv entry {stripped!r}"
                )
            if not re.fullmatch(r"[A-Z][A-Z0-9_]*", child_key_name):
                raise ValueError(
                    f"E_PROD_HELM_MODE: {rel_path}:{line_no} invalid keeperEnv key "
                    f"{child_key_name!r}"
                )
            keeper_entries.append((line_no, child_key_name, child_rest.strip()))

    for required_uid in ("credUid", "llmUid"):
        if required_uid not in parsed_uids:
            raise ValueError(
                f"E_PROD_HELM_MODE: {rel_path} missing required {required_uid}"
            )
    if parsed_uids["credUid"] == parsed_uids["llmUid"]:
        raise ValueError(
            f"E_PROD_HELM_MODE: {rel_path} credUid and llmUid must be distinct principals"
        )

    if "keeperEnv" not in seen_top_keys or not keeper_entries:
        raise ValueError(f"E_PROD_HELM_MODE: {rel_path} missing or empty keeperEnv block")

    seen_keeper_keys: set[str] = set()
    prod_entries: list[tuple[int, str]] = []
    for ln, k, v in keeper_entries:
        if k == "HAAP_PRODUCTION_MODE":
            prod_entries.append((ln, v))
        if k in seen_keeper_keys:
            raise ValueError(
                f"E_PROD_HELM_MODE: {rel_path}:{ln} duplicate key {k!r} in keeperEnv"
            )
        seen_keeper_keys.add(k)

    if not prod_entries:
        raise ValueError(
            f"E_PROD_HELM_MODE: {rel_path} missing active keeperEnv.HAAP_PRODUCTION_MODE"
        )
    prod_ln, prod_val = prod_entries[0]
    if prod_val != '"true"':
        raise ValueError(
            f"E_PROD_HELM_MODE: {rel_path}:{prod_ln} keeperEnv.HAAP_PRODUCTION_MODE "
            f'must be exact quoted \'"true"\', got {prod_val!r}'
        )


def _verify_validate_manifest_py(repo_root: Path) -> None:
    """Parse deploy/agent-pod/ci/validate_manifest.py via AST for REQUIRED_PREFLIGHT_KEYS."""
    rel_path = "deploy/agent-pod/ci/validate_manifest.py"
    source = _read_and_sanitize_text(repo_root, rel_path, "E_PROD_HELM_MODE")
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        raise ValueError(
            f"E_PROD_HELM_MODE: {rel_path} failed AST parse: {exc}"
        ) from exc

    preflight_keys: set[str] | None = None
    for node in tree.body:
        value_node: ast.expr | None = None
        if isinstance(node, ast.Assign):
            if any(
                isinstance(t, ast.Name) and t.id == "REQUIRED_PREFLIGHT_KEYS"
                for t in node.targets
            ):
                value_node = node.value
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "REQUIRED_PREFLIGHT_KEYS"
        ):
            value_node = node.value

        if value_node is None:
            continue

        elts: list[ast.expr] | None = None
        if isinstance(value_node, ast.Set):
            elts = value_node.elts
        elif (
            isinstance(value_node, ast.Call)
            and isinstance(value_node.func, ast.Name)
            and value_node.func.id in ("frozenset", "set")
            and len(value_node.args) == 1
            and isinstance(value_node.args[0], (ast.Set, ast.Tuple, ast.List))
        ):
            elts = value_node.args[0].elts

        if elts is None:
            raise ValueError(
                f"E_PROD_HELM_MODE: {rel_path} REQUIRED_PREFLIGHT_KEYS must be a set literal"
            )
        extracted: set[str] = set()
        for elt in elts:
            if not isinstance(elt, ast.Constant) or not isinstance(elt.value, str):
                raise ValueError(
                    f"E_PROD_HELM_MODE: {rel_path} REQUIRED_PREFLIGHT_KEYS contains non-string item"
                )
            extracted.add(elt.value)
        preflight_keys = extracted

    if preflight_keys is None or "HAAP_PRODUCTION_MODE" not in preflight_keys:
        raise ValueError(
            f"E_PROD_HELM_MODE: {rel_path} REQUIRED_PREFLIGHT_KEYS must include "
            "'HAAP_PRODUCTION_MODE'"
        )


def _iter_dockerfile_instructions(
    text: str, rel_path: str = "<dockerfile>"
) -> tuple[str, list[tuple[int, str]]]:
    """Parse Dockerfile parser directives (`# syntax=`, `# escape=`) and join continuations."""
    for idx, ch in enumerate(text):
        if ch.isspace() and ch not in (" ", "\t", "\n"):
            raise ValueError(
                f"E_IMAGE_DOWNGRADE: {rel_path} contains forbidden non-ASCII whitespace "
                f"U+{ord(ch):04X} at offset {idx}"
            )

    escape_char = "\\"
    in_directives = True
    seen_directives: set[str] = set()
    instructions: list[tuple[int, str]] = []
    buf: list[str] = []
    start_ln = 1

    for ln, raw_line in enumerate(text.split("\n"), start=1):
        stripped = raw_line.strip()
        if in_directives:
            if not stripped:
                in_directives = False
                continue
            if stripped.startswith("#"):
                dir_match = re.match(
                    r"^#\s*([A-Za-z][A-Za-z0-9_-]*)\s*=\s*(.*?)\s*$", stripped
                )
                if dir_match is not None:
                    dir_name = dir_match.group(1).lower()
                    dir_val = dir_match.group(2)
                    if dir_name in ("escape", "syntax"):
                        if dir_name in seen_directives:
                            raise ValueError(
                                f"E_IMAGE_DOWNGRADE: {rel_path}:{ln} duplicate Dockerfile "
                                f"parser directive {dir_name!r}"
                            )
                        seen_directives.add(dir_name)
                        if dir_name == "escape":
                            if dir_val not in ("\\", "`"):
                                raise ValueError(
                                    f"E_IMAGE_DOWNGRADE: {rel_path}:{ln} unsupported Dockerfile "
                                    f"escape directive {dir_val!r}"
                                )
                            escape_char = dir_val
                        continue
                in_directives = False
            else:
                in_directives = False

        if stripped.startswith("#"):
            if re.match(r"^#\s*escape\s*=", stripped, flags=re.IGNORECASE):
                raise ValueError(
                    f"E_IMAGE_DOWNGRADE: {rel_path}:{ln} misplaced # escape= directive "
                    "after header"
                )
            continue
        if not stripped:
            continue
        if not buf:
            start_ln = ln
        rstripped = raw_line.rstrip(" \t")
        trailing_escapes = len(rstripped) - len(rstripped.rstrip(escape_char))
        if trailing_escapes == 1:
            buf.append(rstripped[:-1])
        else:
            buf.append(rstripped)
            joined = "".join(buf).strip()
            if joined:
                instructions.append((start_ln, joined))
            buf = []

    if buf:
        raise ValueError(
            f"E_IMAGE_DOWNGRADE: {rel_path}:{start_ln} unterminated line continuation at EOF"
        )
    return escape_char, instructions


def _split_dockerfile_words(
    rest: str, escape_char: str, rel_path: str, inst_ln: int, verb: str
) -> list[str]:
    """Tokenize Dockerfile ENV/ARG operands honoring custom `escape_char` and `${...}`."""
    tokens: list[str] = []
    cur: list[str] = []
    has_word = False
    in_single = False
    in_double = False
    brace_depth = 0
    idx = 0
    length = len(rest)

    while idx < length:
        ch = rest[idx]
        if in_single:
            if ch == "'":
                in_single = False
            else:
                cur.append(ch)
            idx += 1
            continue

        if in_double:
            if ch == escape_char:
                if idx + 1 >= length:
                    raise ValueError(
                        f"E_IMAGE_DOWNGRADE: {rel_path}:{inst_ln} malformed {verb} quoting: "
                        f"trailing {escape_char!r}"
                    )
                cur.append(rest[idx + 1])
                idx += 2
                continue
            if ch == '"':
                in_double = False
            else:
                cur.append(ch)
            idx += 1
            continue

        if brace_depth == 0 and ch.isspace():
            if has_word:
                tokens.append("".join(cur))
                cur = []
                has_word = False
            idx += 1
            continue

        has_word = True
        if ch == "'":
            in_single = True
            idx += 1
        elif ch == '"':
            in_double = True
            idx += 1
        elif ch == escape_char:
            if idx + 1 >= length:
                raise ValueError(
                    f"E_IMAGE_DOWNGRADE: {rel_path}:{inst_ln} malformed {verb} escaping: "
                    f"trailing {escape_char!r}"
                )
            cur.append(rest[idx + 1])
            idx += 2
        elif ch == "$" and idx + 1 < length and rest[idx + 1] == "{":
            brace_depth += 1
            cur.append("${")
            idx += 2
        elif ch == "}" and brace_depth > 0:
            brace_depth -= 1
            cur.append("}")
            idx += 1
        else:
            cur.append(ch)
            idx += 1

    if in_single or in_double or brace_depth > 0:
        raise ValueError(
            f"E_IMAGE_DOWNGRADE: {rel_path}:{inst_ln} malformed {verb} quoting: "
            "unclosed quote or brace"
        )
    if has_word:
        tokens.append("".join(cur))
    return tokens


def _verify_dockerfile(repo_root: Path, rel_path: str) -> None:
    """Ensure ENV/ARG (including ONBUILD) never set non-allowlisted HAAP_PRODUCTION_MODE."""
    text = _read_and_sanitize_text(repo_root, rel_path, "E_IMAGE_DOWNGRADE")
    escape_char, instructions = _iter_dockerfile_instructions(text, rel_path)
    for inst_ln, inst in instructions:
        first_raw = inst.split(None, 1)[0]
        if first_raw.upper() == "ONBUILD" and len(inst.split(None, 1)) < 2:
            raise ValueError(
                f"E_IMAGE_DOWNGRADE: {rel_path}:{inst_ln} empty ONBUILD instruction"
            )
        unwrapped = re.sub(r"^(?:ONBUILD\s+)+", "", inst, flags=re.IGNORECASE).strip()
        first_tok = unwrapped.split(None, 1)[0]
        verb_upper = first_tok.upper()
        if verb_upper not in VALID_DOCKERFILE_VERBS or (
            first_raw.upper() == "ONBUILD"
            and verb_upper in ("ONBUILD", "FROM", "MAINTAINER")
        ):
            raise ValueError(
                f"E_IMAGE_DOWNGRADE: {rel_path}:{inst_ln} unknown or malformed "
                f"Dockerfile instruction {first_tok!r}"
            )
        if verb_upper not in ("ENV", "ARG"):
            continue
        verb = verb_upper
        rest = unwrapped[len(first_tok) :].strip()
        if not rest:
            raise ValueError(
                f"E_IMAGE_DOWNGRADE: {rel_path}:{inst_ln} empty {verb} instruction"
            )
        tokens = _split_dockerfile_words(rest, escape_char, rel_path, inst_ln, verb)
        if not tokens:
            continue

        pairs: list[tuple[str, str]] = []
        if "=" not in tokens[0]:
            if verb == "ENV":
                if len(tokens) < 2:
                    raise ValueError(
                        f"E_IMAGE_DOWNGRADE: {rel_path}:{inst_ln} malformed ENV instruction "
                        f"missing value for {tokens[0]!r}"
                    )
                pairs.append((tokens[0], " ".join(tokens[1:])))
            else:
                for tok in tokens:
                    k, sep, v = tok.partition("=")
                    pairs.append((k, v if sep else ""))
        else:
            for tok in tokens:
                k, sep, v = tok.partition("=")
                if sep:
                    pairs.append((k, v))
                elif verb == "ARG":
                    pairs.append((tok, ""))
                else:
                    raise ValueError(
                        f"E_IMAGE_DOWNGRADE: {rel_path}:{inst_ln} malformed ENV token {tok!r}"
                    )

        for key, val in pairs:
            if "$" in key:
                raise ValueError(
                    f"E_IMAGE_DOWNGRADE: {rel_path}:{inst_ln} {verb} uses variable expansion "
                    f"in key {key!r}"
                )
            if key.strip().upper() == "HAAP_PRODUCTION_MODE":
                normalized = val.lower()
                if (
                    key != key.strip()
                    or "$" in val
                    or normalized not in ALLOWED_IMAGE_MODE_VALUES
                ):
                    raise ValueError(
                        f"E_IMAGE_DOWNGRADE: {rel_path}:{inst_ln} {verb} sets non-allowlisted "
                        f"HAAP_PRODUCTION_MODE={val!r}"
                    )


def _verify_compose_structure(compose_text: str, rel_path: str) -> None:
    """Verify local-eval compose project name and service HAAP_PRODUCTION_MODE defaults."""
    raw_lines = compose_text.split("\n")
    if raw_lines[0].strip() != "# HAAP local evaluation bundle.":
        raise ValueError(
            f"E_EVAL_BUNDLE_CONTRACT: {rel_path}:1 must preserve "
            "'# HAAP local evaluation bundle.'"
        )

    seen_top_keys: set[str] = set()
    compose_name: str | None = None
    top_section: str | None = None
    current_service: str | None = None
    in_service_env = False
    current_env_count = 0
    service_indent: int | None = None
    subsection_indent: int | None = None
    seen_service_subsections: set[str] = set()
    service_prod_entries: dict[str, list[str]] = {}

    for line_no, raw_line in enumerate(raw_lines, start=1):
        leading_ws = raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]
        if "\t" in leading_ws:
            raise ValueError(
                f"E_EVAL_BUNDLE_CONTRACT: {rel_path}:{line_no} uses forbidden tab indentation"
            )
        cleaned = _strip_yaml_inline_comment(
            raw_line, rel_path, line_no, "E_EVAL_BUNDLE_CONTRACT"
        )
        if not cleaned.strip():
            continue
        _check_no_yaml_anchors_or_merges(
            cleaned, rel_path, line_no, "E_EVAL_BUNDLE_CONTRACT"
        )

        indent = len(cleaned) - len(cleaned.lstrip(" "))
        stripped = cleaned.strip()

        if indent == 0:
            if in_service_env and current_env_count == 0:
                raise ValueError(
                    f"E_EVAL_BUNDLE_CONTRACT: {rel_path}:{line_no} empty environment block "
                    f"in service {current_service!r}"
                )
            key, sep, rest = stripped.partition(":")
            top_name = key.strip()
            if not sep or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", top_name):
                raise ValueError(
                    f"E_EVAL_BUNDLE_CONTRACT: {rel_path}:{line_no} malformed top-level entry"
                )
            if top_name in seen_top_keys:
                raise ValueError(
                    f"E_EVAL_BUNDLE_CONTRACT: {rel_path}:{line_no} duplicate top-level key "
                    f"{top_name!r}"
                )
            seen_top_keys.add(top_name)
            top_section = top_name
            current_service = None
            in_service_env = False
            current_env_count = 0
            subsection_indent = None
            seen_service_subsections = set()

            if top_section == "name":
                compose_name = rest.strip().strip("\"'")
            elif top_section == "services":
                if rest.strip():
                    raise ValueError(
                        f"E_EVAL_BUNDLE_CONTRACT: {rel_path}:{line_no} services must be a "
                        f"block mapping, got inline {rest.strip()!r}"
                    )
            elif "HAAP_PRODUCTION_MODE" in cleaned.upper():
                raise ValueError(
                    f"E_EVAL_BUNDLE_CONTRACT: {rel_path}:{line_no} forbidden "
                    f"HAAP_PRODUCTION_MODE in top-level {top_section!r} block"
                )
            continue

        if top_section != "services":
            if "HAAP_PRODUCTION_MODE" in cleaned.upper():
                raise ValueError(
                    f"E_EVAL_BUNDLE_CONTRACT: {rel_path}:{line_no} forbidden "
                    f"HAAP_PRODUCTION_MODE in top-level {top_section!r} block"
                )
            continue

        if service_indent is None:
            service_indent = indent
        elif indent < service_indent:
            raise ValueError(
                f"E_EVAL_BUNDLE_CONTRACT: {rel_path}:{line_no} invalid indentation under services"
            )

        if indent == service_indent:
            if in_service_env and current_env_count == 0:
                raise ValueError(
                    f"E_EVAL_BUNDLE_CONTRACT: {rel_path}:{line_no} empty environment block "
                    f"in service {current_service!r}"
                )
            svc_key, sep, svc_rest = stripped.partition(":")
            svc_name = svc_key.strip()
            if (
                not sep
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", svc_name)
                or svc_rest.strip()
            ):
                raise ValueError(
                    f"E_EVAL_BUNDLE_CONTRACT: {rel_path}:{line_no} malformed service header"
                )
            if svc_name in service_prod_entries:
                raise ValueError(
                    f"E_EVAL_BUNDLE_CONTRACT: {rel_path}:{line_no} duplicate service "
                    f"{svc_name!r}"
                )
            current_service = svc_name
            service_prod_entries[current_service] = []
            seen_service_subsections = set()
            in_service_env = False
            current_env_count = 0
            subsection_indent = None
            continue

        if current_service is None:
            raise ValueError(
                f"E_EVAL_BUNDLE_CONTRACT: {rel_path}:{line_no} unexpected line "
                "before service header"
            )

        if subsection_indent is None:
            if stripped.startswith("-"):
                raise ValueError(
                    f"E_EVAL_BUNDLE_CONTRACT: {rel_path}:{line_no} malformed subsection "
                    f"in service {current_service!r}"
                )
            subsection_indent = indent
        elif indent < subsection_indent:
            raise ValueError(
                f"E_EVAL_BUNDLE_CONTRACT: {rel_path}:{line_no} inconsistent indentation "
                f"in service {current_service!r}"
            )

        if indent == subsection_indent and not stripped.startswith("-"):
            if in_service_env and current_env_count == 0:
                raise ValueError(
                    f"E_EVAL_BUNDLE_CONTRACT: {rel_path}:{line_no} empty environment block "
                    f"in service {current_service!r}"
                )
            sub_key, sep, sub_rest = stripped.partition(":")
            sub_name = sub_key.strip()
            if not sep or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", sub_name):
                raise ValueError(
                    f"E_EVAL_BUNDLE_CONTRACT: {rel_path}:{line_no} malformed subsection key "
                    f"{sub_name!r} in service {current_service!r}"
                )
            if sub_name in seen_service_subsections:
                raise ValueError(
                    f"E_EVAL_BUNDLE_CONTRACT: {rel_path}:{line_no} duplicate subsection "
                    f"{sub_name!r} in service {current_service!r}"
                )
            seen_service_subsections.add(sub_name)
            if sub_name == "environment":
                if sub_rest.strip():
                    raise ValueError(
                        f"E_EVAL_BUNDLE_CONTRACT: {rel_path}:{line_no} service "
                        f"{current_service!r} environment must be a block list, "
                        f"got inline {sub_rest.strip()!r}"
                    )
                in_service_env = True
                current_env_count = 0
            else:
                in_service_env = False
                current_env_count = 0
            continue

        if in_service_env:
            if not stripped.startswith("-"):
                raise ValueError(
                    f"E_EVAL_BUNDLE_CONTRACT: {rel_path}:{line_no} service {current_service!r} "
                    f"environment entry must be a '- KEY=VALUE' list item, got {stripped!r}"
                )
            entry = stripped[1:].strip()
            if len(entry) >= 2 and entry[0] == entry[-1] and entry[0] in ('"', "'"):
                entry = entry[1:-1]
            env_key, eq_sep, _ = entry.partition("=")
            if not eq_sep or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", env_key):
                raise ValueError(
                    f"E_EVAL_BUNDLE_CONTRACT: {rel_path}:{line_no} service {current_service!r} "
                    f"environment item must be KEY=VALUE, got {entry!r}"
                )
            current_env_count += 1
            if env_key.upper() == "HAAP_PRODUCTION_MODE":
                service_prod_entries[current_service].append(entry)

    if in_service_env and current_env_count == 0:
        raise ValueError(
            f"E_EVAL_BUNDLE_CONTRACT: {rel_path} empty environment block "
            f"in service {current_service!r}"
        )

    if compose_name != "hawcx-haap-eval":
        raise ValueError(
            f"E_EVAL_BUNDLE_CONTRACT: {rel_path} must preserve 'name: hawcx-haap-eval', "
            f"got {compose_name!r}"
        )

    for required_svc in ("caa-admin-auth", "caa"):
        if required_svc not in service_prod_entries:
            raise ValueError(
                f"E_EVAL_BUNDLE_CONTRACT: {rel_path} missing service {required_svc!r}"
            )
        entries = service_prod_entries[required_svc]
        if len(entries) != 1 or entries[0] != EXPECTED_COMPOSE_PROD_ENTRY:
            raise ValueError(
                f"E_EVAL_BUNDLE_CONTRACT: {rel_path} service {required_svc!r} must set single "
                f"{EXPECTED_COMPOSE_PROD_ENTRY!r}, got {entries!r}"
            )

    for svc_name, entries in service_prod_entries.items():
        if len(entries) > 1:
            raise ValueError(
                f"E_EVAL_BUNDLE_CONTRACT: {rel_path} service {svc_name!r} defines duplicate "
                "HAAP_PRODUCTION_MODE entries"
            )
        for entry in entries:
            if entry != EXPECTED_COMPOSE_PROD_ENTRY:
                raise ValueError(
                    f"E_EVAL_BUNDLE_CONTRACT: {rel_path} service {svc_name!r} overrides "
                    f"HAAP_PRODUCTION_MODE with {entry!r}"
                )


def _verify_dotenv_example(env_text: str, rel_path: str) -> None:
    """Verify .env.example keeps HAAP_PRODUCTION_MODE=false and INF-11 secrets empty."""
    env_map: dict[str, str] = {}
    for line_no, raw_line in enumerate(env_text.split("\n"), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not re.match(r"^[A-Z][A-Z0-9_]*=", raw_line):
            raise ValueError(
                f"E_EVAL_BUNDLE_CONTRACT: {rel_path}:{line_no} malformed env assignment "
                f"{raw_line!r}"
            )
        key, _, raw_val = raw_line.partition("=")
        if key in env_map:
            raise ValueError(
                f"E_EVAL_BUNDLE_CONTRACT: {rel_path}:{line_no} duplicate env key {key!r}"
            )
        env_map[key] = raw_val

    if env_map.get("HAAP_PRODUCTION_MODE") != "false":
        raise ValueError(
            f"E_EVAL_BUNDLE_CONTRACT: {rel_path} must set exact HAAP_PRODUCTION_MODE=false, "
            f"got {env_map.get('HAAP_PRODUCTION_MODE')!r}"
        )

    for secret_key in REQUIRED_EMPTY_ENV_KEYS:
        if secret_key not in env_map:
            raise ValueError(
                f"E_EVAL_BUNDLE_CONTRACT: {rel_path} missing required placeholder key "
                f"{secret_key!r}"
            )
        if env_map[secret_key] != "":
            raise ValueError(
                f"E_EVAL_BUNDLE_CONTRACT: {rel_path} secret/placeholder key {secret_key!r} "
                f"must remain strictly empty (INF-11), got {env_map[secret_key]!r}"
            )

    for opt_key in OPTIONAL_EMPTY_SECRET_KEYS:
        if opt_key in env_map and env_map[opt_key] != "":
            raise ValueError(
                f"E_EVAL_BUNDLE_CONTRACT: {rel_path} optional placeholder key {opt_key!r} "
                f"must remain empty, got {env_map[opt_key]!r}"
            )

    slack_auth = env_map.get("HAAP_RSV_PROXY_DOWNSTREAM_AUTH_SLACK_COM", "")
    if slack_auth not in ("", EXPECTED_SLACK_PLACEHOLDER):
        raise ValueError(
            f"E_EVAL_BUNDLE_CONTRACT: {rel_path} HAAP_RSV_PROXY_DOWNSTREAM_AUTH_SLACK_COM "
            f"must stay empty or {EXPECTED_SLACK_PLACEHOLDER!r}, got {slack_auth!r}"
        )


def _verify_eval_bundle(repo_root: Path) -> None:
    """Verify local-eval warnings, links, defaults, and secret hygiene in docker/bundle/."""
    compose_rel = "docker/bundle/docker-compose.yml"
    env_rel = "docker/bundle/.env.example"
    readme_rel = "docker/bundle/README.md"

    compose_text = _read_and_sanitize_text(
        repo_root, compose_rel, "E_EVAL_BUNDLE_CONTRACT"
    )
    env_text = _read_and_sanitize_text(repo_root, env_rel, "E_EVAL_BUNDLE_CONTRACT")
    readme_text = _read_and_sanitize_text(
        repo_root, readme_rel, "E_EVAL_BUNDLE_CONTRACT"
    )

    for rel_path, content in (
        (compose_rel, compose_text),
        (env_rel, env_text),
        (readme_rel, readme_text),
    ):
        lowered = content.lower()
        for stale in STALE_BUNDLE_PLACEHOLDERS:
            if stale in lowered:
                raise ValueError(
                    f"E_EVAL_BUNDLE_CONTRACT: {rel_path} contains stale placeholder {stale!r}"
                )
        if "local evaluation only" not in lowered or "not for production" not in lowered:
            raise ValueError(
                f"E_EVAL_BUNDLE_CONTRACT: {rel_path} missing mandatory "
                "'LOCAL EVALUATION ONLY' / 'NOT FOR PRODUCTION' warning banner"
            )
        if "deploy/agent-pod/values.yaml" not in content:
            raise ValueError(
                f"E_EVAL_BUNDLE_CONTRACT: {rel_path} missing 'deploy/agent-pod/values.yaml' "
                "production cross-reference"
            )
        if re.search(r'HAAP_PRODUCTION_MODE\s*[:=]\s*"true"', content) is None:
            raise ValueError(
                f"E_EVAL_BUNDLE_CONTRACT: {rel_path} must document production "
                'HAAP_PRODUCTION_MODE: "true" enforcement'
            )

    _verify_compose_structure(compose_text, compose_rel)
    _verify_dotenv_example(env_text, env_rel)


def step_posture_fsm(state: str, event: str, repo_root: Path) -> str:
    """Execute one guarded transition of the 4-state posture verification FSM."""
    if state not in VALID_STATES:
        raise ValueError(f"E_FSM_TRANSITION: unknown current state {state!r}")
    next_state = FSM_TRANSITIONS.get((state, event))
    if next_state is None:
        raise ValueError(
            f"E_FSM_TRANSITION: disallowed transition ({state!r}, {event!r})"
        )

    if event == "parse_prod_helm":
        _verify_helm_values_file(repo_root, "deploy/agent-pod/values.yaml")
        _verify_helm_values_file(
            repo_root, "deploy/agent-pod/ci/test-values-critical.yaml"
        )
        _verify_validate_manifest_py(repo_root)
    elif event == "parse_dockerfiles":
        _verify_dockerfile(repo_root, "Dockerfile.fast")
        _verify_dockerfile(repo_root, "Dockerfile")
    elif event == "parse_eval_bundle":
        _verify_eval_bundle(repo_root)

    return next_state


def validate_production_mode_posture(repo_root: Path) -> str:
    """Validate HAAP_PRODUCTION_MODE posture across Helm, Dockerfiles, and docker/bundle."""
    state = "init"
    state = step_posture_fsm(state, "parse_prod_helm", repo_root)
    state = step_posture_fsm(state, "parse_dockerfiles", repo_root)
    state = step_posture_fsm(state, "parse_eval_bundle", repo_root)
    return state


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) > 1:
        print(
            "usage: check_eval_bundle_posture.py [<repo_root>]",
            file=sys.stderr,
        )
        return 2
    root = (
        Path(args[0]).resolve()
        if len(args) == 1
        else Path(__file__).resolve().parents[1]
    )
    terminal = validate_production_mode_posture(root)
    print(f"OK: {root} -> {terminal}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
