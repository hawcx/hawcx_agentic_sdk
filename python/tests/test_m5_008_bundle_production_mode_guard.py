"""M5-008 HAAP_PRODUCTION_MODE posture, Dockerfile, and local-eval bundle guard tests.

Pure-Python 3.10+ stdlib + pytest only (zero `import yaml`) so all 12 CI matrix
cells (`{ubuntu,macos,windows} x Python {3.10..3.13}`) execute every test with
zero skips. Covers 100% of TASK.md §2A (4-state FSM) and §2B Rows 1-3.
"""

from __future__ import annotations

import importlib.util
import json
import random
import shutil
import sys
import types
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
POSTURE_MODULE_PATH = REPO_ROOT / "scripts" / "check_eval_bundle_posture.py"
VALIDATE_MANIFEST_PATH = REPO_ROOT / "deploy" / "agent-pod" / "ci" / "validate_manifest.py"

POSTURE_FILES: tuple[str, ...] = (
    "deploy/agent-pod/values.yaml",
    "deploy/agent-pod/ci/test-values-critical.yaml",
    "deploy/agent-pod/ci/validate_manifest.py",
    "Dockerfile.fast",
    "Dockerfile",
    "docker/bundle/docker-compose.yml",
    "docker/bundle/.env.example",
    "docker/bundle/README.md",
)


def _load_posture_module() -> Any:
    spec = importlib.util.spec_from_file_location(
        "check_eval_bundle_posture", POSTURE_MODULE_PATH
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


POSTURE = _load_posture_module()


def _copy_repo_posture_tree(dest: Path) -> Path:
    for rel in POSTURE_FILES:
        src = REPO_ROOT / rel
        out = dest / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, out)
    return dest


def _load_validate_manifest_with_json_yaml_stub() -> Any:
    """Load deploy/agent-pod/ci/validate_manifest.py using a stdlib JSON->YAML stub."""
    fake_yaml = types.ModuleType("yaml")

    def _safe_load_all(stream: Any) -> list[dict[str, Any]]:
        raw = stream.read()
        stream.close()
        loaded = json.loads(raw)
        return loaded if isinstance(loaded, list) else [loaded]

    fake_yaml.safe_load_all = _safe_load_all  # type: ignore[attr-defined]
    with patch.dict(sys.modules, {"yaml": fake_yaml}):
        spec = importlib.util.spec_from_file_location(
            "validate_manifest_under_test", VALIDATE_MANIFEST_PATH
        )
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod


def _make_valid_rendered_manifest_docs() -> list[dict[str, Any]]:
    keeper_env = [
        {"name": "HAAP_PRODUCTION_MODE", "value": "true"},
        {"name": "HAAP_REQUIRED_ISOLATION_POSTURE", "value": "standard"},
        {"name": "HAAP_AGENT_EXPECTED_UID", "value": "100001"},
        {"name": "HAAP_SHARED_INFRA_UIDS", "value": "65532"},
        {"name": "HAAP_AGENT_NS_ISOLATION", "value": "pid,mnt,ipc"},
        {"name": "HAAP_TQS_PEER_AUTHENTICATOR_UID", "value": "100000"},
        {"name": "HAAP_TQS_PEER_JIT_UID", "value": "100000"},
    ]
    return [
        {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "haap-agent-example"},
            "spec": {"clusterIP": "None"},
        },
        {
            "apiVersion": "apps/v1",
            "kind": "StatefulSet",
            "metadata": {"name": "haap-agent-example"},
            "spec": {
                "replicas": 1,
                "serviceName": "haap-agent-example",
                "template": {
                    "metadata": {
                        "labels": {
                            "app.kubernetes.io/name": "haap-agent",
                            "app.kubernetes.io/instance": "haap-agent-example",
                        }
                    },
                    "spec": {
                        "hostPID": False,
                        "hostIPC": False,
                        "hostNetwork": False,
                        "shareProcessNamespace": False,
                        "automountServiceAccountToken": False,
                        "containers": [
                            {
                                "name": "keeper",
                                "securityContext": {"runAsUser": 100000},
                                "env": keeper_env,
                                "volumeMounts": [
                                    {"name": "haap-ipc"},
                                    {"name": "haap-keeper-internal"},
                                ],
                            },
                            {
                                "name": "agent",
                                "securityContext": {"runAsUser": 100001},
                                "volumeMounts": [{"name": "haap-ipc"}],
                            },
                        ],
                        "volumes": [
                            {"name": "haap-ipc", "emptyDir": {"medium": "Memory"}},
                            {
                                "name": "haap-keeper-internal",
                                "emptyDir": {"medium": "Memory"},
                            },
                        ],
                    }
                },
            },
        },
        {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "haap-agent-example"},
            "spec": {
                "podSelector": {
                    "matchLabels": {
                        "app.kubernetes.io/name": "haap-agent",
                        "app.kubernetes.io/instance": "haap-agent-example",
                    }
                },
                "policyTypes": ["Ingress", "Egress"],
                "egress": [
                    {
                        "to": [
                            {
                                "namespaceSelector": {
                                    "matchLabels": {"kubernetes.io/metadata.name": "kube-system"}
                                },
                                "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
                            }
                        ],
                        "ports": [{"port": 53}],
                    },
                    {
                        "to": [{"ipBlock": {"cidr": "203.0.113.10/32"}}],
                        "ports": [{"port": 443}],
                    },
                ],
            },
        },
    ]


def test_prod_helm_chart_enforces_production_mode_true(tmp_path: Path) -> None:
    """Matrix Row 1: Production K8s chart & validate_manifest.py enforce HAAP_PRODUCTION_MODE."""
    # Positive controls: full 4-state FSM reachability + exact line anchors.
    s1 = POSTURE.step_posture_fsm("init", "parse_prod_helm", REPO_ROOT)
    assert s1 == "helm_prod_verified"
    s2 = POSTURE.step_posture_fsm(s1, "parse_dockerfiles", REPO_ROOT)
    assert s2 == "images_verified"
    s3 = POSTURE.step_posture_fsm(s2, "parse_eval_bundle", REPO_ROOT)
    assert s3 == "verified_ok"
    assert POSTURE.validate_production_mode_posture(REPO_ROOT) == "verified_ok"
    assert POSTURE.main([str(REPO_ROOT)]) == 0

    values_lines = (
        (REPO_ROOT / "deploy/agent-pod/values.yaml")
        .read_text(encoding="utf-8")
        .splitlines()
    )
    assert values_lines[34] == '  HAAP_PRODUCTION_MODE: "true"'

    crit_lines = (
        (REPO_ROOT / "deploy/agent-pod/ci/test-values-critical.yaml")
        .read_text(encoding="utf-8")
        .splitlines()
    )
    assert crit_lines[9] == '  HAAP_PRODUCTION_MODE: "true"'

    # Positive + negative control on deploy/agent-pod/ci/validate_manifest.py itself.
    vm_mod = _load_validate_manifest_with_json_yaml_stub()
    assert "HAAP_PRODUCTION_MODE" in vm_mod.REQUIRED_PREFLIGHT_KEYS
    good_manifest = tmp_path / "good_manifest.json"
    good_manifest.write_text(
        json.dumps(_make_valid_rendered_manifest_docs()), encoding="utf-8"
    )
    vm_mod.main(str(good_manifest))

    bad_docs = _make_valid_rendered_manifest_docs()
    bad_docs[1]["spec"]["template"]["spec"]["containers"][0]["env"] = [
        e
        for e in bad_docs[1]["spec"]["template"]["spec"]["containers"][0]["env"]
        if e["name"] != "HAAP_PRODUCTION_MODE"
    ]
    bad_manifest = tmp_path / "bad_manifest_missing_prod_mode.json"
    bad_manifest.write_text(json.dumps(bad_docs), encoding="utf-8")
    with pytest.raises(SystemExit) as exc_info:
        vm_mod.main(str(bad_manifest))
    assert exc_info.value.code == 1

    # Negative controls on FSM illegal state/event pairs (zero dead ends / bypasses).
    for bad_state, bad_event in (
        ("init", "parse_dockerfiles"),
        ("init", "parse_eval_bundle"),
        ("helm_prod_verified", "parse_prod_helm"),
        ("helm_prod_verified", "parse_eval_bundle"),
        ("images_verified", "parse_prod_helm"),
        ("verified_ok", "parse_prod_helm"),
        ("unknown_state", "parse_prod_helm"),
    ):
        with pytest.raises(ValueError, match=r"^E_FSM_TRANSITION:"):
            POSTURE.step_posture_fsm(bad_state, bad_event, REPO_ROOT)

    # Strict bool-is-not-int guard (`isinstance(True, int)` is True in Python).
    assert POSTURE.require_strict_int(100000, "credUid") == 100000
    for non_strict_int in (True, False, "100000", None, 100000.0, [100000]):
        with pytest.raises(ValueError, match=r"^E_PROD_HELM_MODE:.*strict int"):
            POSTURE.require_strict_int(non_strict_int, "credUid")

    # Negative & unexpected/hostile input controls on values.yaml & validate_manifest.py.
    orig_values = (REPO_ROOT / "deploy/agent-pod/values.yaml").read_text(
        encoding="utf-8"
    )
    negative_values_mutations: tuple[tuple[str, str], ...] = (
        (
            orig_values.replace(
                '  HAAP_PRODUCTION_MODE: "true"', '  HAAP_PRODUCTION_MODE: "false"'
            ),
            "HAAP_PRODUCTION_MODE",
        ),
        (
            orig_values.replace(
                '  HAAP_PRODUCTION_MODE: "true"', '  HAAP_PRODUCTION_MODE: "0"'
            ),
            "HAAP_PRODUCTION_MODE",
        ),
        (
            orig_values.replace(
                '  HAAP_PRODUCTION_MODE: "true"', "  HAAP_PRODUCTION_MODE: false"
            ),
            "HAAP_PRODUCTION_MODE",
        ),
        (
            orig_values.replace(
                '  HAAP_PRODUCTION_MODE: "true"', "  HAAP_PRODUCTION_MODE: true"
            ),
            "HAAP_PRODUCTION_MODE",
        ),
        (
            orig_values.replace(
                '  HAAP_PRODUCTION_MODE: "true"', '  HAAP_PRODUCTION_MODE: ""'
            ),
            "HAAP_PRODUCTION_MODE",
        ),
        (
            orig_values.replace(
                '  HAAP_PRODUCTION_MODE: "true"',
                '  # HAAP_PRODUCTION_MODE: "true"',
            ),
            "missing active keeperEnv.HAAP_PRODUCTION_MODE",
        ),
        (
            orig_values.replace(
                '  HAAP_PRODUCTION_MODE: "true"',
                '  HAAP_PRODUCTION_MODE: "true"\n  HAAP_PRODUCTION_MODE: "false"',
            ),
            "duplicate key",
        ),
        (
            orig_values.replace(
                '  HAAP_PRODUCTION_MODE: "true"',
                '  HAAP_PRODUCTION_MODE: "false" # HAAP_PRODUCTION_MODE: "true"',
            ),
            "HAAP_PRODUCTION_MODE",
        ),
        (
            orig_values.replace("credUid: 100000", "credUid: true"),
            "strict int",
        ),
        ("", "empty or whitespace-only"),
        ("   \n\t\n  ", "empty or whitespace-only"),
        (orig_values + "\x00", "control char"),
        (orig_values + "\u202e", "bidi char"),
        (
            orig_values.replace(
                '  HAAP_PRODUCTION_MODE: "true"',
                '  HAAP_PRODUCTION_MODE: "true"\r  HAAP_PRODUCTION_MODE: "false"',
            ),
            "bare CR",
        ),
        # CHAL-M5C1-01: C1 NEL (\x85) and Unicode LS/PS (\u2028, \u2029) comment-newline smuggle.
        (
            orig_values.replace(
                '  HAAP_PRODUCTION_MODE: "true"',
                '  HAAP_PRODUCTION_MODE: "true" # ok\x85  HAAP_PRODUCTION_MODE: "false"',
            ),
            "control char",
        ),
        (
            orig_values.replace(
                '  HAAP_PRODUCTION_MODE: "true"',
                '  HAAP_PRODUCTION_MODE: "true" # ok\u2028  HAAP_PRODUCTION_MODE: "false"',
            ),
            "separator",
        ),
        (
            orig_values.replace(
                '  HAAP_PRODUCTION_MODE: "true"',
                '  HAAP_PRODUCTION_MODE: "true" # ok\u2029  HAAP_PRODUCTION_MODE: "false"',
            ),
            "separator",
        ),
        # CHAL-M5C1-01: YAML 1.1 octal / zero-padded / hex UID differentials.
        (
            orig_values.replace("credUid: 100000", "credUid: 0177777"),
            "credUid",
        ),
        (
            orig_values.replace("llmUid: 100001", "llmUid: 0100001"),
            "llmUid",
        ),
        (
            orig_values.replace("credUid: 100000", "credUid: 0x186a0"),
            "credUid",
        ),
        # CHAL-M5C1-01: Mixed space-then-tab leading indentation.
        (
            orig_values.replace(
                '  HAAP_PRODUCTION_MODE: "true"',
                '  \tHAAP_PRODUCTION_MODE: "true"',
            ),
            "tab indentation",
        ),
        # CHAL-M5C1-01: keeperEnv merge key, lowercase/quoted key, and YAML anchor/alias tokens.
        (
            'extraKeeper: &k_alias\n  HAAP_PRODUCTION_MODE: "false"\n'
            + orig_values.replace(
                '  HAAP_PRODUCTION_MODE: "true"',
                '  HAAP_PRODUCTION_MODE: "true"\n  <<: *k_alias',
            ),
            "E_PROD_HELM_MODE",
        ),
        (
            orig_values.replace(
                '  HAAP_PRODUCTION_MODE: "true"',
                '  HAAP_PRODUCTION_MODE: "true"\n  haap_production_mode: "false"',
            ),
            "keeperEnv",
        ),
        (
            orig_values.replace(
                '  HAAP_PRODUCTION_MODE: "true"',
                '  HAAP_PRODUCTION_MODE: "true"\n  "HAAP_PRODUCTION_MODE": "false"',
            ),
            "keeperEnv",
        ),
        (
            orig_values.replace(
                '  HAAP_PRODUCTION_MODE: "true"',
                '  HAAP_PRODUCTION_MODE: &mode_anchor "true"',
            ),
            "anchor",
        ),
        (
            orig_values.replace(
                '  HAAP_PRODUCTION_MODE: "true"',
                '  HAAP_PRODUCTION_MODE: "true"\n  HAAP_EXTRA_KEY: *missing_anchor',
            ),
            "anchor",
        ),
    )

    for idx, (mutated_text, expected_reason) in enumerate(negative_values_mutations):
        fx = _copy_repo_posture_tree(tmp_path / f"helm_neg_{idx}")
        (fx / "deploy/agent-pod/values.yaml").write_bytes(
            mutated_text.encode("utf-8")
        )
        with pytest.raises(ValueError, match=r"^E_PROD_HELM_MODE:") as err_ctx:
            POSTURE.validate_production_mode_posture(fx)
        assert expected_reason in str(err_ctx.value)

    # Windows checkout CRLF compatibility + inline trailing comment positive control.
    crlf_fx = _copy_repo_posture_tree(tmp_path / "helm_crlf_ok")
    crlf_values = orig_values.replace(
        '  HAAP_PRODUCTION_MODE: "true"',
        '  HAAP_PRODUCTION_MODE: "true"  # enforced in prod',
    ).replace("\n", "\r\n")
    (crlf_fx / "deploy/agent-pod/values.yaml").write_bytes(
        crlf_values.encode("utf-8")
    )
    assert POSTURE.validate_production_mode_posture(crlf_fx) == "verified_ok"

    # Negative control: validate_manifest.py missing "HAAP_PRODUCTION_MODE".
    vm_fx = _copy_repo_posture_tree(tmp_path / "helm_vm_missing_key")
    orig_vm = (REPO_ROOT / "deploy/agent-pod/ci/validate_manifest.py").read_text(
        encoding="utf-8"
    )
    (vm_fx / "deploy/agent-pod/ci/validate_manifest.py").write_text(
        orig_vm.replace('    "HAAP_PRODUCTION_MODE",\n', ""),
        encoding="utf-8",
    )
    with pytest.raises(
        ValueError, match=r"^E_PROD_HELM_MODE:.*REQUIRED_PREFLIGHT_KEYS"
    ):
        POSTURE.validate_production_mode_posture(vm_fx)


def test_dockerfiles_never_bake_non_production_mode(tmp_path: Path) -> None:
    """Matrix Row 2: Dockerfile.fast and Dockerfile never bake non-prod HAAP_PRODUCTION_MODE."""
    state_after = POSTURE.step_posture_fsm(
        "helm_prod_verified", "parse_dockerfiles", REPO_ROOT
    )
    assert state_after == "images_verified"

    orig_fast = (REPO_ROOT / "Dockerfile.fast").read_text(encoding="utf-8")
    orig_dev = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")

    # Commented-out ENV directive is a comment, NOT an active instruction.
    comment_fx = _copy_repo_posture_tree(tmp_path / "df_comment_only")
    (comment_fx / "Dockerfile.fast").write_text(
        orig_fast + "\n# ENV HAAP_PRODUCTION_MODE=false\n",
        encoding="utf-8",
    )
    assert (
        POSTURE.step_posture_fsm(
            "helm_prod_verified", "parse_dockerfiles", comment_fx
        )
        == "images_verified"
    )

    # Positive controls: allowlisted "true" / 'true' / true / 1 / "1",
    # blank continuation, double-backslash LABEL, and escape=` with Windows path.
    dockerfile_positive_controls: tuple[str, ...] = (
        orig_fast + '\nENV HAAP_PRODUCTION_MODE="true"\n',
        orig_fast + "\nENV HAAP_PRODUCTION_MODE='true'\n",
        orig_fast + "\nENV HAAP_PRODUCTION_MODE=true\n",
        orig_fast + "\nENV HAAP_PRODUCTION_MODE=1\n",
        orig_fast + '\nENV HAAP_PRODUCTION_MODE="1"\n',
        orig_fast + "\nONBUILD ENV HAAP_PRODUCTION_MODE=true\n",
        orig_fast + '\nENV FOO=1 \\\n\n  HAAP_PRODUCTION_MODE="true"\n',
        orig_fast + '\nLABEL a=bar\\\\\nENV HAAP_PRODUCTION_MODE="true"\n',
        (
            "# syntax=docker/dockerfile:1.7\n"
            "# escape=`\n"
            "FROM scratch\n"
            'ENV INSTALL_DIR="C:\\Program Files\\Hawcx\\" `\n'
            '  HAAP_PRODUCTION_MODE="true"\n'
        ),
    )
    for pos_idx, pos_content in enumerate(dockerfile_positive_controls):
        pos_fx = _copy_repo_posture_tree(tmp_path / f"df_pos_{pos_idx}")
        (pos_fx / "Dockerfile.fast").write_text(pos_content, encoding="utf-8")
        assert POSTURE.validate_production_mode_posture(pos_fx) == "verified_ok"

    dockerfile_attacks: tuple[tuple[str, str, str], ...] = (
        ("Dockerfile.fast", orig_fast + "\nENV HAAP_PRODUCTION_MODE=false\n", "ENV"),
        ("Dockerfile.fast", orig_fast + '\nENV HAAP_PRODUCTION_MODE="0"\n', "ENV"),
        (
            "Dockerfile",
            orig_dev + "\nENV A=1 HAAP_PRODUCTION_MODE=off\n",
            "ENV",
        ),
        ("Dockerfile", orig_dev + "\nARG HAAP_PRODUCTION_MODE=false\n", "ARG"),
        ("Dockerfile.fast", orig_fast + '\nENV HAAP_PRODUCTION_MODE=""\n', "ENV"),
        ("Dockerfile.fast", orig_fast + "\nENV HAAP_PRODUCTION_MODE no\n", "ENV"),
        (
            "Dockerfile.fast",
            orig_fast + "\nENV \\\n  HAAP_PRODUCTION_MODE=false\n",
            "ENV",
        ),
        (
            "Dockerfile.fast",
            (
                orig_fast
                + "\nENV \\\n# comment mid-continuation\n  HAAP_PRODUCTION_MODE=FaLsE\n"
            ).replace("\n", "\r\n"),
            "ENV",
        ),
        (
            "Dockerfile.fast",
            orig_fast + '\n\tENV\tHAAP_PRODUCTION_MODE="off"\t\n',
            "ENV",
        ),
        ("Dockerfile.fast", orig_fast + "\x00", "control char"),
        ("Dockerfile", orig_dev + "\u202e", "bidi char"),
        # CHAL-M5C1-02: # escape=` after # syntax=..., line 1, Windows \, and bad escape=@.
        (
            "Dockerfile.fast",
            "# syntax=docker/dockerfile:1.7\n# escape=`\nFROM scratch\n"
            "ENV `\n  HAAP_PRODUCTION_MODE=false\n",
            "ENV",
        ),
        (
            "Dockerfile.fast",
            "# escape=`\nFROM scratch\nENV `\n  HAAP_PRODUCTION_MODE=false\n",
            "ENV",
        ),
        (
            "Dockerfile.fast",
            "# escape=`\nFROM scratch\n"
            'ENV INSTALL_DIR="C:\\Program Files\\Hawcx\\" `\n'
            "  HAAP_PRODUCTION_MODE=false\n",
            "ENV",
        ),
        ("Dockerfile.fast", "# escape=@\nFROM scratch\n", "escape"),
        ("Dockerfile.fast", "# escape=\nFROM scratch\n", "escape"),
        # CHAL-M5C1-02: ONBUILD ENV / ONBUILD ARG / repeated mixed-case ONBUILD.
        (
            "Dockerfile.fast",
            orig_fast + "\nONBUILD ENV HAAP_PRODUCTION_MODE=0\n",
            "ENV",
        ),
        (
            "Dockerfile",
            orig_dev + "\nONBUILD ARG HAAP_PRODUCTION_MODE=false\n",
            "ARG",
        ),
        (
            "Dockerfile.fast",
            orig_fast + "\nonbuild ONBUILD env HAAP_PRODUCTION_MODE=false\n",
            "ENV",
        ),
        # CHAL-M5C1-02: Non-allowlist & variable-expanded values.
        (
            "Dockerfile.fast",
            orig_fast + "\nENV HAAP_PRODUCTION_MODE=${UNSET_VAR:-false}\n",
            "ENV",
        ),
        (
            "Dockerfile.fast",
            orig_fast + "\nENV HAAP_PRODUCTION_MODE=${UNSET_VAR:-true}\n",
            "ENV",
        ),
        (
            "Dockerfile.fast",
            orig_fast + "\nENV HAAP_PRODUCTION_MODE=$MODE\n",
            "ENV",
        ),
        (
            "Dockerfile.fast",
            orig_fast + "\nENV HAAP_PRODUCTION_MODE=disabled\n",
            "ENV",
        ),
        (
            "Dockerfile",
            orig_dev + "\nARG HAAP_PRODUCTION_MODE\n",
            "ARG",
        ),
        # CHAL-M5C1-04: BuildKit 1.7 directive boundaries, blank continuations,
        # triple/double trailing backslashes, quoted escape, NBSP, & padded " true ".
        (
            "Dockerfile.fast",
            "# syntax=docker/dockerfile:1.7\n\n# escape=`\nFROM scratch\n"
            "ENV FOO=1 A=\\\n  HAAP_PRODUCTION_MODE=false\n",
            "escape",
        ),
        (
            "Dockerfile.fast",
            "# syntax=docker/dockerfile:1.7\n# author=hawcx\n# escape=`\n"
            "FROM scratch\nENV FOO=1 A=\\\n  HAAP_PRODUCTION_MODE=false\n",
            "escape",
        ),
        (
            "Dockerfile.fast",
            "# syntax=docker/dockerfile:1.7\n# check=skip=all\n# escape=`\n"
            "FROM scratch\nENV FOO=1 A=\\\n  HAAP_PRODUCTION_MODE=false\n",
            "escape",
        ),
        (
            "Dockerfile",
            '# syntax=docker/dockerfile:1.7\n# escape="`"\nFROM scratch\nENV FOO=1\n',
            "escape",
        ),
        (
            "Dockerfile.fast",
            "FROM scratch\nENV FOO=1 \\\n\n  HAAP_PRODUCTION_MODE=false\n",
            "ENV",
        ),
        (
            "Dockerfile.fast",
            "FROM scratch\nLABEL a=bar\\\\\\\nENV HAAP_PRODUCTION_MODE=false\n",
            "ENV",
        ),
        (
            "Dockerfile.fast",
            "FROM scratch\nENV FOO=bar\\\\\\\n  HAAP_PRODUCTION_MODE=false\n",
            "ENV",
        ),
        (
            "Dockerfile.fast",
            "FROM scratch\nENV FOO=bar\\\\\n  HAAP_PRODUCTION_MODE=false\n",
            "HAAP_PRODUCTION_MODE=false",
        ),
        (
            "Dockerfile.fast",
            'FROM scratch\nENV HAAP_PRODUCTION_MODE=" true "\n',
            "ENV",
        ),
        (
            "Dockerfile",
            'FROM scratch\nARG HAAP_PRODUCTION_MODE=" true "\n',
            "ARG",
        ),
        (
            "Dockerfile.fast",
            "FROM scratch\nENV FOO=1\u00a0HAAP_PRODUCTION_MODE=false\n",
            "whitespace",
        ),
    )

    for idx, (rel_df, content, expected_sub) in enumerate(dockerfile_attacks):
        fx = _copy_repo_posture_tree(tmp_path / f"df_neg_{idx}")
        (fx / rel_df).write_bytes(content.encode("utf-8"))
        with pytest.raises(ValueError, match=r"^E_IMAGE_DOWNGRADE:") as err_ctx:
            POSTURE.validate_production_mode_posture(fx)
        assert expected_sub in str(err_ctx.value)


def test_eval_bundle_boundary_secret_hygiene_and_fuzz(tmp_path: Path) -> None:
    """Matrix Row 3: Local-eval bundle defaults, INF-11 secrets, banners, and seeded fuzz."""
    assert POSTURE.validate_production_mode_posture(REPO_ROOT) == "verified_ok"

    orig_compose = (REPO_ROOT / "docker/bundle/docker-compose.yml").read_text(
        encoding="utf-8"
    )
    orig_env = (REPO_ROOT / "docker/bundle/.env.example").read_text(encoding="utf-8")
    orig_readme = (REPO_ROOT / "docker/bundle/README.md").read_text(encoding="utf-8")

    bundle_attacks: list[tuple[str, str, str]] = [
        # Populated secret / placeholder keys in .env.example (INF-11 + smoke-test.sh).
        (
            "docker/bundle/.env.example",
            orig_env.replace("HAWCX_IK_C=", "HAWCX_IK_C=deadbeef"),
            "HAWCX_IK_C",
        ),
        (
            "docker/bundle/.env.example",
            orig_env.replace("HAWCX_IK_C=", 'HAWCX_IK_C="  tok  "'),
            "HAWCX_IK_C",
        ),
        (
            "docker/bundle/.env.example",
            orig_env.replace("HAWCX_ORG_ID=", "HAWCX_ORG_ID=acme-prod"),
            "HAWCX_ORG_ID",
        ),
        (
            "docker/bundle/.env.example",
            orig_env.replace("HAAP_RSV_AUTH_TOKEN=", "HAAP_RSV_AUTH_TOKEN=   "),
            "HAAP_RSV_AUTH_TOKEN",
        ),
        (
            "docker/bundle/.env.example",
            orig_env.replace("HAAP_BOOTSTRAP_OTRC=\n", ""),
            "HAAP_BOOTSTRAP_OTRC",
        ),
        # Breaking local-eval HAAP_PRODUCTION_MODE=false default or duplicating key.
        (
            "docker/bundle/.env.example",
            orig_env.replace(
                "HAAP_PRODUCTION_MODE=false", "HAAP_PRODUCTION_MODE=true"
            ),
            "HAAP_PRODUCTION_MODE=false",
        ),
        (
            "docker/bundle/.env.example",
            orig_env + "\nHAAP_PRODUCTION_MODE=false\n",
            "duplicate env key",
        ),
        (
            "docker/bundle/docker-compose.yml",
            orig_compose.replace(
                "- HAAP_PRODUCTION_MODE=${HAAP_PRODUCTION_MODE:-false}",
                "- HAAP_PRODUCTION_MODE=true",
                1,
            ),
            "caa-admin-auth",
        ),
        (
            "docker/bundle/docker-compose.yml",
            orig_compose.replace("name: hawcx-haap-eval", "name: hawcx-prod"),
            "hawcx-haap-eval",
        ),
        # Missing warning banner or deploy/agent-pod/values.yaml pointer.
        (
            "docker/bundle/README.md",
            orig_readme.replace("Local Evaluation Only", "Sandbox Stack").replace(
                "local evaluation only", "sandbox stack"
            ),
            "warning banner",
        ),
        (
            "docker/bundle/docker-compose.yml",
            orig_compose.replace("deploy/agent-pod/values.yaml", "some/other/file.yaml"),
            "deploy/agent-pod/values.yaml",
        ),
        # Reintroduced stale placeholders & repo URL typo.
        (
            "docker/bundle/docker-compose.yml",
            orig_compose + "\n# See docs (TBD v0.2)\n",
            "tbd v0.2",
        ),
        (
            "docker/bundle/README.md",
            orig_readme + "\n- Guide — TBD with v0.2\n",
            "tbd with v0.2",
        ),
        (
            "docker/bundle/README.md",
            orig_readme + "\nHelm chart (future work)\n",
            "(future work)",
        ),
        (
            "docker/bundle/README.md",
            orig_readme + "\nhttps://github.com/hawcx/hx_agentic_sdk.git\n",
            "hx_agentic_sdk",
        ),
        # Control / NUL / bidi injection in bundle files.
        ("docker/bundle/.env.example", orig_env + "\x00", "control char"),
        ("docker/bundle/docker-compose.yml", orig_compose + "\u202e", "bidi char"),
        ("docker/bundle/README.md", orig_readme + "\u2066", "bidi char"),
        # CHAL-M5C1-01/03: Mixed space-then-tab indentation in docker-compose.yml.
        (
            "docker/bundle/docker-compose.yml",
            orig_compose.replace(
                "      - HAAP_PRODUCTION_MODE=${HAAP_PRODUCTION_MODE:-false}",
                "      \t- HAAP_PRODUCTION_MODE=${HAAP_PRODUCTION_MODE:-false}",
                1,
            ),
            "tab indentation",
        ),
        # CHAL-M5C1-03: Inline flow mapping, sequence, and alias on environment: (rsv & caa).
        (
            "docker/bundle/docker-compose.yml",
            orig_compose.replace(
                '    command: ["--transport", "tcp"]\n    environment:\n'
                "      - HAAP_RSV_LISTEN=0.0.0.0:8443",
                '    command: ["--transport", "tcp"]\n'
                '    environment: { HAAP_PRODUCTION_MODE: "true",'
                ' HAAP_RSV_LISTEN: "0.0.0.0:8443" }\n'
                "    x_unused:\n      - HAAP_RSV_LISTEN=0.0.0.0:8443",
            ),
            "environment",
        ),
        (
            "docker/bundle/docker-compose.yml",
            orig_compose.replace(
                '    entrypoint: ["/usr/local/bin/haap-customer-admin-agent"]\n    environment:\n'
                "      - HAWCX_ORG_ID=${HAWCX_ORG_ID}",
                '    entrypoint: ["/usr/local/bin/haap-customer-admin-agent"]\n'
                '    environment: { HAAP_PRODUCTION_MODE: "true" }\n'
                "    x_unused:\n      - HAWCX_ORG_ID=${HAWCX_ORG_ID}",
            ),
            "environment",
        ),
        (
            "docker/bundle/docker-compose.yml",
            orig_compose.replace(
                '    command: ["--transport", "tcp"]\n    environment:\n'
                "      - HAAP_RSV_LISTEN=0.0.0.0:8443",
                '    command: ["--transport", "tcp"]\n'
                "    environment: [HAAP_PRODUCTION_MODE=true]\n"
                "    x_unused:\n      - HAAP_RSV_LISTEN=0.0.0.0:8443",
            ),
            "environment",
        ),
        (
            "docker/bundle/docker-compose.yml",
            orig_compose.replace(
                "name: hawcx-haap-eval",
                "name: hawcx-haap-eval\nx-bad: &bad_env\n  - HAAP_PRODUCTION_MODE=true",
            ).replace(
                '    command: ["--transport", "tcp"]\n    environment:\n'
                "      - HAAP_RSV_LISTEN=0.0.0.0:8443",
                '    command: ["--transport", "tcp"]\n'
                "    environment: *bad_env\n"
                "    x_unused:\n      - HAAP_RSV_LISTEN=0.0.0.0:8443",
            ),
            "E_EVAL_BUNDLE_CONTRACT",
        ),
        # CHAL-M5C1-03: Top-level x-* anchor + <<: *bad_env merge, and x-* HAAP_PRODUCTION_MODE.
        (
            "docker/bundle/docker-compose.yml",
            orig_compose.replace(
                "name: hawcx-haap-eval",
                'name: hawcx-haap-eval\nx-bad: &bad_env\n  HAAP_PRODUCTION_MODE: "true"',
            ).replace(
                '    command: ["--transport", "tcp"]\n    environment:\n'
                "      - HAAP_RSV_LISTEN=0.0.0.0:8443",
                '    command: ["--transport", "tcp"]\n    environment:\n'
                "      <<: *bad_env\n"
                '      HAAP_RSV_LISTEN: "0.0.0.0:8443"\n'
                "    x_unused:",
            ),
            "E_EVAL_BUNDLE_CONTRACT",
        ),
        (
            "docker/bundle/docker-compose.yml",
            orig_compose.replace(
                "name: hawcx-haap-eval",
                'name: hawcx-haap-eval\nx-ext:\n  HAAP_PRODUCTION_MODE: "true"',
            ),
            "HAAP_PRODUCTION_MODE",
        ),
        # CHAL-M5C1-03: Duplicate service header, duplicate services: block, duplicate environment:.
        (
            "docker/bundle/docker-compose.yml",
            orig_compose.replace(
                "\nnetworks:\n",
                "\n  caa:\n    image: redis:7-alpine\n"
                "    environment:\n      - FOO=bar\n\nnetworks:\n",
            ),
            "duplicate service",
        ),
        (
            "docker/bundle/docker-compose.yml",
            orig_compose + "\nservices:\n  extra:\n    image: redis:7-alpine\n",
            "duplicate top-level",
        ),
        (
            "docker/bundle/docker-compose.yml",
            orig_compose.replace(
                "    volumes:\n"
                "      - ./slack-mcp-routing.json:/etc/hawcx/slack-mcp-routing.json:ro",
                "    environment:\n      - HAAP_RSV_LISTEN=0.0.0.0:8443\n"
                "    volumes:\n"
                "      - ./slack-mcp-routing.json:/etc/hawcx/slack-mcp-routing.json:ro",
            ),
            "duplicate subsection",
        ),
    ]

    for idx, (rel_path, bad_content, expected_sub) in enumerate(bundle_attacks):
        fx = _copy_repo_posture_tree(tmp_path / f"bundle_neg_{idx}")
        (fx / rel_path).write_bytes(bad_content.encode("utf-8"))
        with pytest.raises(ValueError, match=r"^E_EVAL_BUNDLE_CONTRACT:") as err_ctx:
            POSTURE.validate_production_mode_posture(fx)
        assert expected_sub in str(err_ctx.value)

    # Deterministic 60-iteration seeded hostile input fuzzing (`random.Random(20261128)`).
    rng = random.Random(20261128)
    hostile_tokens = (
        "\x00",
        "\x07",
        "\x1b",
        "\x7f",
        "\u202e",
        "\u2066",
        "\ufeff",
        "\r",
    )
    stale_tokens = (
        "TBD v0.2",
        "TBD with v0.2",
        "(future work)",
        "(deferred to v0.2)",
        "https://github.com/hawcx/hx_agentic_sdk.git",
    )
    secret_keys = list(POSTURE.REQUIRED_EMPTY_ENV_KEYS)

    fuzz_base = _copy_repo_posture_tree(tmp_path / "fuzz_work")
    rejected_count = 0
    for iteration in range(60):
        _copy_repo_posture_tree(fuzz_base)
        variant = iteration % 6
        if variant == 0:
            chosen_key = rng.choice(secret_keys)
            rand_secret = "".join(
                rng.choice("abcdef0123456789 \t") for _ in range(rng.randint(1, 24))
            )
            (fuzz_base / "docker/bundle/.env.example").write_text(
                orig_env.replace(f"{chosen_key}=", f"{chosen_key}={rand_secret}"),
                encoding="utf-8",
            )
            expected_prefix = "E_EVAL_BUNDLE_CONTRACT:"
        elif variant == 1:
            target_rel = rng.choice(
                (
                    "docker/bundle/docker-compose.yml",
                    "docker/bundle/.env.example",
                    "docker/bundle/README.md",
                )
            )
            base_txt = (REPO_ROOT / target_rel).read_text(encoding="utf-8")
            injected = base_txt + "\n# " + rng.choice(stale_tokens) + "\n"
            (fuzz_base / target_rel).write_text(injected, encoding="utf-8")
            expected_prefix = "E_EVAL_BUNDLE_CONTRACT:"
        elif variant == 2:
            target_rel = rng.choice(POSTURE_FILES)
            base_txt = (REPO_ROOT / target_rel).read_text(encoding="utf-8")
            pos = rng.randint(0, max(0, len(base_txt) - 1))
            bad_ch = rng.choice(hostile_tokens)
            mutated = base_txt[:pos] + bad_ch + base_txt[pos:] + "x"
            (fuzz_base / target_rel).write_bytes(mutated.encode("utf-8"))
            expected_prefix = (
                "E_PROD_HELM_MODE:"
                if target_rel.startswith("deploy/")
                else (
                    "E_IMAGE_DOWNGRADE:"
                    if "Dockerfile" in target_rel
                    else "E_EVAL_BUNDLE_CONTRACT:"
                )
            )
        elif variant == 3:
            bad_mode = rng.choice(("false", "0", "no", "off", ""))
            df_rel = rng.choice(("Dockerfile.fast", "Dockerfile"))
            verb = rng.choice(("ENV", "ARG"))
            df_txt = (REPO_ROOT / df_rel).read_text(encoding="utf-8")
            (fuzz_base / df_rel).write_text(
                f'{df_txt}\n{verb} \\\n  HAAP_PRODUCTION_MODE="{bad_mode}"\n',
                encoding="utf-8",
            )
            expected_prefix = "E_IMAGE_DOWNGRADE:"
        elif variant == 4:
            bad_helm_val = rng.choice(('"false"', '"0"', "false", "true", '""', '"1"'))
            orig_v = (REPO_ROOT / "deploy/agent-pod/values.yaml").read_text(
                encoding="utf-8"
            )
            (fuzz_base / "deploy/agent-pod/values.yaml").write_text(
                orig_v.replace(
                    '  HAAP_PRODUCTION_MODE: "true"',
                    f"  HAAP_PRODUCTION_MODE: {bad_helm_val}",
                ),
                encoding="utf-8",
            )
            expected_prefix = "E_PROD_HELM_MODE:"
        else:
            rand_line = "".join(
                rng.choice("abcdefghijklmnopqrstuvwxyz= ") for _ in range(16)
            ).strip() or "export BAD=1"
            (fuzz_base / "docker/bundle/.env.example").write_text(
                orig_env + f"\n{rand_line}\n",
                encoding="utf-8",
            )
            expected_prefix = "E_EVAL_BUNDLE_CONTRACT:"

        with pytest.raises(ValueError) as fuzz_err:
            POSTURE.validate_production_mode_posture(fuzz_base)
        assert str(fuzz_err.value).startswith(expected_prefix)
        rejected_count += 1

    assert rejected_count == 60
