"""Packaging regressions; native release probes execute the actual downloaded crate."""
import importlib.util
import io
import random
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from typing import Any
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def _load_script_module(mod_name: str, filename: str) -> Any:
    mod_spec = importlib.util.spec_from_file_location(
        mod_name, Path(__file__).with_name(filename)
    )
    assert mod_spec is not None and mod_spec.loader is not None
    loaded = importlib.util.module_from_spec(mod_spec)
    mod_spec.loader.exec_module(loaded)
    return loaded


bundle = _load_script_module('bundle', 'check-runtime-bundle.py')
archive = _load_script_module('archive', 'check-runtime-archive.py')
posture = _load_script_module('posture', 'check_eval_bundle_posture.py')

POSTURE_FILES = (
    'deploy/agent-pod/values.yaml',
    'deploy/agent-pod/ci/test-values-critical.yaml',
    'deploy/agent-pod/ci/validate_manifest.py',
    'Dockerfile.fast',
    'Dockerfile',
    'docker/bundle/docker-compose.yml',
    'docker/bundle/.env.example',
    'docker/bundle/README.md',
)


def _stage_posture_tree(dest: Path) -> Path:
    for rel in POSTURE_FILES:
        out = dest / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, out)
    return dest


class RuntimeBundleTests(unittest.TestCase):
    def test_channels_share_pin_targets_and_multicall(self) -> None:
        versions = []
        targets = []
        for name in ('release.yml', 'release-node.yml', 'release-python.yml'):
            content = (ROOT / '.github/workflows' / name).read_text()
            versions.append(re.findall(r'HAWCX_MANAGER_VERSION: "([^"]+)"', content))
            targets.append(set(re.findall(r'target: ([a-z0-9_-]+)', content)))
            self.assertNotIn('cargo install haap-unseal-orch', content)
            self.assertIn('python scripts/check-runtime-bundle.py', content)
        self.assertEqual(versions, [['0.11.8']] * 3)
        self.assertEqual(targets[0], targets[1])
        self.assertEqual(targets[1], targets[2])

    def test_packaged_bytes_not_just_names(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'hawcx-manager').write_bytes(b'real runtime')
            for suffix in ('.whl', '.tgz'):
                for corrupt in (False, True):
                    file = root / ('package' + suffix)
                    contents = {
                        'package/hawcx-manager': b'real runtime',
                        'package/haap-unseal-orch': b'stale' if corrupt else b'real runtime',
                    }
                    if suffix == '.whl':
                        with zipfile.ZipFile(file, 'w') as out:
                            for name, data in contents.items():
                                out.writestr(name, data)
                    else:
                        with tarfile.open(file, 'w:gz') as out:
                            for name, data in contents.items():
                                member = tarfile.TarInfo(name)
                                member.size = len(data)
                                out.addfile(member, io.BytesIO(data))
                    if corrupt:
                        with self.assertRaises(ValueError):
                            archive.verify(file, root, 'package/')
                    else:
                        archive.verify(file, root, 'package/')

    def test_artifacts_and_dispatch_fail_loudly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manager = Path(tmp) / 'hawcx-manager'
            orch = Path(tmp) / 'haap-unseal-orch'
            manager.write_bytes(b'runtime')
            with self.assertRaises(FileNotFoundError):
                bundle.verify(tmp, '0.11.8', True)
            orch.write_bytes(b'stale')
            with self.assertRaises(ValueError):
                bundle.verify(tmp, '0.11.8', True)
            orch.write_bytes(manager.read_bytes())
            bundle.verify(tmp, '0.11.8', True)
            version = subprocess.CompletedProcess([], 0, 'hawcx-manager 0.11.8\n', '')
            for result in (subprocess.CompletedProcess([], 0, 'USAGE', ''),
                           subprocess.CompletedProcess([], 127, '', 'linker failure'),
                           subprocess.CompletedProcess([], 0, 'haap.audit.security', '')):
                with patch.object(bundle.subprocess, 'run', side_effect=[version, result]):
                    with self.assertRaises(ValueError):
                        bundle.verify(tmp, '0.11.8')
            with patch.object(bundle.subprocess, 'run', side_effect=[version,
                    subprocess.CompletedProcess([], 1, '', 'haap.audit.security config refused')]):
                bundle.verify(tmp, '0.11.8')
            with patch.object(bundle.subprocess, 'run', return_value=version):
                with self.assertRaises(ValueError):
                    bundle.verify(tmp, '0.8.8')

    def test_prod_helm_chart_enforces_production_mode_true(self) -> None:
        self.assertEqual(
            posture.step_posture_fsm('init', 'parse_prod_helm', ROOT),
            'helm_prod_verified',
        )
        self.assertEqual(posture.validate_production_mode_posture(ROOT), 'verified_ok')
        values_lines = (
            (ROOT / 'deploy/agent-pod/values.yaml').read_text(encoding='utf-8').splitlines()
        )
        self.assertEqual(values_lines[34], '  HAAP_PRODUCTION_MODE: "true"')
        self.assertEqual(posture.require_strict_int(100000, 'credUid'), 100000)
        for bad_int in (True, False, '100000', None):
            with self.assertRaisesRegex(ValueError, r'^E_PROD_HELM_MODE:.*strict int'):
                posture.require_strict_int(bad_int, 'credUid')

        orig_vals = (ROOT / 'deploy/agent-pod/values.yaml').read_text(encoding='utf-8')
        orig_vm = (ROOT / 'deploy/agent-pod/ci/validate_manifest.py').read_text(
            encoding='utf-8'
        )
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for idx, mutated in enumerate(
                (
                    orig_vals.replace(
                        '  HAAP_PRODUCTION_MODE: "true"', '  HAAP_PRODUCTION_MODE: "false"'
                    ),
                    orig_vals.replace(
                        '  HAAP_PRODUCTION_MODE: "true"', '  HAAP_PRODUCTION_MODE: "0"'
                    ),
                    orig_vals.replace(
                        '  HAAP_PRODUCTION_MODE: "true"', '  HAAP_PRODUCTION_MODE: false'
                    ),
                    orig_vals.replace(
                        '  HAAP_PRODUCTION_MODE: "true"', '  HAAP_PRODUCTION_MODE: true'
                    ),
                    orig_vals.replace(
                        '  HAAP_PRODUCTION_MODE: "true"', '  HAAP_PRODUCTION_MODE: ""'
                    ),
                    orig_vals.replace(
                        '  HAAP_PRODUCTION_MODE: "true"',
                        '  # HAAP_PRODUCTION_MODE: "true"',
                    ),
                    orig_vals.replace(
                        '  HAAP_PRODUCTION_MODE: "true"',
                        '  HAAP_PRODUCTION_MODE: "true"\n  HAAP_PRODUCTION_MODE: "false"',
                    ),
                    '',
                    '  \n\t\n ',
                    orig_vals + '\x00',
                    orig_vals + '\u202e',
                    # CHAL-M5C1-01: C1 NEL (\x85) and Unicode LS/PS (\u2028, \u2029) smuggle
                    orig_vals.replace(
                        '  HAAP_PRODUCTION_MODE: "true"',
                        '  HAAP_PRODUCTION_MODE: "true" # ok\x85  HAAP_PRODUCTION_MODE: "false"',
                    ),
                    orig_vals.replace(
                        '  HAAP_PRODUCTION_MODE: "true"',
                        '  HAAP_PRODUCTION_MODE: "true" # ok\u2028  HAAP_PRODUCTION_MODE: "false"',
                    ),
                    orig_vals.replace(
                        '  HAAP_PRODUCTION_MODE: "true"',
                        '  HAAP_PRODUCTION_MODE: "true" # ok\u2029  HAAP_PRODUCTION_MODE: "false"',
                    ),
                    # CHAL-M5C1-01: YAML 1.1 octal / zero-padded / hex UID differentials
                    orig_vals.replace('credUid: 100000', 'credUid: 0177777'),
                    orig_vals.replace('llmUid: 100001', 'llmUid: 0100001'),
                    orig_vals.replace('credUid: 100000', 'credUid: 0x186a0'),
                    # CHAL-M5C1-01: Mixed space-then-tab indentation
                    orig_vals.replace(
                        '  HAAP_PRODUCTION_MODE: "true"',
                        '  \tHAAP_PRODUCTION_MODE: "true"',
                    ),
                    # CHAL-M5C1-01: Merge key, lowercase child key, and YAML anchor/alias tokens
                    'extraKeeper: &k_alias\n  HAAP_PRODUCTION_MODE: "false"\n'
                    + orig_vals.replace(
                        '  HAAP_PRODUCTION_MODE: "true"',
                        '  HAAP_PRODUCTION_MODE: "true"\n  <<: *k_alias',
                    ),
                    orig_vals.replace(
                        '  HAAP_PRODUCTION_MODE: "true"',
                        '  HAAP_PRODUCTION_MODE: "true"\n  haap_production_mode: "false"',
                    ),
                    orig_vals.replace(
                        '  HAAP_PRODUCTION_MODE: "true"',
                        '  HAAP_PRODUCTION_MODE: &mode_anchor "true"\n'
                        '  HAAP_EXTRA_MODE: *mode_anchor',
                    ),
                )
            ):
                fx = _stage_posture_tree(base / f'helm_{idx}')
                (fx / 'deploy/agent-pod/values.yaml').write_bytes(mutated.encode('utf-8'))
                with self.assertRaisesRegex(ValueError, r'^E_PROD_HELM_MODE:'):
                    posture.validate_production_mode_posture(fx)

            vm_fx = _stage_posture_tree(base / 'helm_vm')
            (vm_fx / 'deploy/agent-pod/ci/validate_manifest.py').write_text(
                orig_vm.replace('    "HAAP_PRODUCTION_MODE",\n', ''),
                encoding='utf-8',
            )
            with self.assertRaisesRegex(ValueError, r'^E_PROD_HELM_MODE:'):
                posture.validate_production_mode_posture(vm_fx)

    def test_dockerfiles_never_bake_non_production_mode(self) -> None:
        self.assertEqual(
            posture.step_posture_fsm('helm_prod_verified', 'parse_dockerfiles', ROOT),
            'images_verified',
        )
        orig_fast = (ROOT / 'Dockerfile.fast').read_text(encoding='utf-8')
        orig_dev = (ROOT / 'Dockerfile').read_text(encoding='utf-8')
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            # Positive controls: explicit allowlisted "true" / 'true' / true / 1 / "1",
            # blank continuation, double-backslash LABEL, and Windows path under escape=`
            for pos_idx, pos_df in enumerate(
                (
                    orig_fast + '\nENV HAAP_PRODUCTION_MODE="true"\n',
                    orig_fast + "\nENV HAAP_PRODUCTION_MODE='true'\n",
                    orig_fast + '\nENV HAAP_PRODUCTION_MODE=true\n',
                    orig_fast + '\nENV HAAP_PRODUCTION_MODE=1\n',
                    orig_fast + '\nENV HAAP_PRODUCTION_MODE="1"\n',
                    orig_fast + '\nENV FOO=1 \\\n\n  HAAP_PRODUCTION_MODE="true"\n',
                    orig_fast + '\nLABEL a=bar\\\\\nENV HAAP_PRODUCTION_MODE="true"\n',
                    (
                        '# syntax=docker/dockerfile:1.7\n'
                        '# escape=`\n'
                        'FROM scratch\n'
                        'ENV INSTALL_DIR="C:\\Program Files\\Hawcx\\" `\n'
                        '  HAAP_PRODUCTION_MODE="true"\n'
                    ),
                )
            ):
                pos_fx = _stage_posture_tree(base / f'df_pos_{pos_idx}')
                (pos_fx / 'Dockerfile.fast').write_text(pos_df, encoding='utf-8')
                self.assertEqual(
                    posture.validate_production_mode_posture(pos_fx), 'verified_ok'
                )

            for idx, (rel_df, content) in enumerate(
                (
                    ('Dockerfile.fast', orig_fast + '\nENV HAAP_PRODUCTION_MODE=false\n'),
                    ('Dockerfile.fast', orig_fast + '\nENV HAAP_PRODUCTION_MODE="0"\n'),
                    ('Dockerfile', orig_dev + '\nENV A=1 HAAP_PRODUCTION_MODE=off\n'),
                    ('Dockerfile', orig_dev + '\nARG HAAP_PRODUCTION_MODE=false\n'),
                    ('Dockerfile.fast', orig_fast + '\nENV HAAP_PRODUCTION_MODE=""\n'),
                    (
                        'Dockerfile.fast',
                        orig_fast + '\nENV \\\n  HAAP_PRODUCTION_MODE=FaLsE\n',
                    ),
                    ('Dockerfile.fast', orig_fast + '\x00'),
                    ('Dockerfile', orig_dev + '\u202e'),
                    # CHAL-M5C1-02: # escape=` after # syntax=..., on line 1, and invalid escape=@
                    (
                        'Dockerfile.fast',
                        '# syntax=docker/dockerfile:1.7\n# escape=`\nFROM scratch\n'
                        'ENV `\n  HAAP_PRODUCTION_MODE=false\n',
                    ),
                    (
                        'Dockerfile.fast',
                        '# escape=`\nFROM scratch\nENV `\n  HAAP_PRODUCTION_MODE=false\n',
                    ),
                    (
                        'Dockerfile.fast',
                        '# escape=`\nFROM scratch\n'
                        'ENV INSTALL_DIR="C:\\Program Files\\Hawcx\\" `\n'
                        '  HAAP_PRODUCTION_MODE=false\n',
                    ),
                    ('Dockerfile.fast', '# escape=@\nFROM scratch\n'),
                    # CHAL-M5C1-02: ONBUILD ENV / ONBUILD ARG / repeated mixed-case ONBUILD
                    ('Dockerfile.fast', orig_fast + '\nONBUILD ENV HAAP_PRODUCTION_MODE=0\n'),
                    ('Dockerfile', orig_dev + '\nONBUILD ARG HAAP_PRODUCTION_MODE=false\n'),
                    (
                        'Dockerfile.fast',
                        orig_fast + '\nonbuild ONBUILD env HAAP_PRODUCTION_MODE=false\n',
                    ),
                    # CHAL-M5C1-02: Variable-expanded and non-allowlisted values
                    (
                        'Dockerfile.fast',
                        orig_fast + '\nENV HAAP_PRODUCTION_MODE=${UNSET_VAR:-false}\n',
                    ),
                    ('Dockerfile.fast', orig_fast + '\nENV HAAP_PRODUCTION_MODE=$MODE\n'),
                    ('Dockerfile.fast', orig_fast + '\nENV HAAP_PRODUCTION_MODE=disabled\n'),
                    ('Dockerfile', orig_dev + '\nARG HAAP_PRODUCTION_MODE\n'),
                    # CHAL-M5C1-04: BuildKit 1.7 directive boundaries, blank continuations,
                    # triple/double trailing backslashes, quoted escape, NBSP, & padded " true "
                    (
                        'Dockerfile.fast',
                        '# syntax=docker/dockerfile:1.7\n\n# escape=`\nFROM scratch\n'
                        'ENV FOO=1 A=\\\n  HAAP_PRODUCTION_MODE=false\n',
                    ),
                    (
                        'Dockerfile.fast',
                        '# syntax=docker/dockerfile:1.7\n# author=hawcx\n# escape=`\n'
                        'FROM scratch\nENV FOO=1 A=\\\n  HAAP_PRODUCTION_MODE=false\n',
                    ),
                    (
                        'Dockerfile.fast',
                        '# syntax=docker/dockerfile:1.7\n# check=skip=all\n# escape=`\n'
                        'FROM scratch\nENV FOO=1 A=\\\n  HAAP_PRODUCTION_MODE=false\n',
                    ),
                    (
                        'Dockerfile',
                        '# syntax=docker/dockerfile:1.7\n# escape="`"\nFROM scratch\n'
                        'ENV FOO=1\n',
                    ),
                    (
                        'Dockerfile.fast',
                        'FROM scratch\nENV FOO=1 \\\n\n  HAAP_PRODUCTION_MODE=false\n',
                    ),
                    (
                        'Dockerfile.fast',
                        'FROM scratch\nLABEL a=bar\\\\\\\nENV HAAP_PRODUCTION_MODE=false\n',
                    ),
                    (
                        'Dockerfile.fast',
                        'FROM scratch\nENV FOO=bar\\\\\\\n  HAAP_PRODUCTION_MODE=false\n',
                    ),
                    (
                        'Dockerfile.fast',
                        'FROM scratch\nENV FOO=bar\\\\\n  HAAP_PRODUCTION_MODE=false\n',
                    ),
                    (
                        'Dockerfile.fast',
                        'FROM scratch\nENV HAAP_PRODUCTION_MODE=" true "\n',
                    ),
                    (
                        'Dockerfile',
                        'FROM scratch\nARG HAAP_PRODUCTION_MODE=" true "\n',
                    ),
                    (
                        'Dockerfile.fast',
                        'FROM scratch\nENV FOO=1\u00a0HAAP_PRODUCTION_MODE=false\n',
                    ),
                )
            ):
                fx = _stage_posture_tree(base / f'df_{idx}')
                (fx / rel_df).write_bytes(content.encode('utf-8'))
                with self.assertRaisesRegex(ValueError, r'^E_IMAGE_DOWNGRADE:'):
                    posture.validate_production_mode_posture(fx)

    def test_eval_bundle_boundary_secret_hygiene_and_fuzz(self) -> None:
        self.assertEqual(posture.validate_production_mode_posture(ROOT), 'verified_ok')
        orig_compose = (ROOT / 'docker/bundle/docker-compose.yml').read_text(encoding='utf-8')
        orig_env = (ROOT / 'docker/bundle/.env.example').read_text(encoding='utf-8')
        orig_readme = (ROOT / 'docker/bundle/README.md').read_text(encoding='utf-8')

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for idx, (rel_path, bad_text) in enumerate(
                (
                    (
                        'docker/bundle/.env.example',
                        orig_env.replace('HAWCX_IK_C=', 'HAWCX_IK_C="  tok  "'),
                    ),
                    (
                        'docker/bundle/.env.example',
                        orig_env.replace(
                            'HAAP_PRODUCTION_MODE=false', 'HAAP_PRODUCTION_MODE=true'
                        ),
                    ),
                    (
                        'docker/bundle/.env.example',
                        orig_env + '\nHAAP_PRODUCTION_MODE=false\n',
                    ),
                    (
                        'docker/bundle/docker-compose.yml',
                        orig_compose + '\n# TBD v0.2\n',
                    ),
                    (
                        'docker/bundle/README.md',
                        orig_readme + '\n(future work)\n',
                    ),
                    (
                        'docker/bundle/README.md',
                        orig_readme + '\nhttps://github.com/hawcx/hx_agentic_sdk.git\n',
                    ),
                    # CHAL-M5C1-01/03: Mixed space-then-tab indentation in docker-compose.yml
                    (
                        'docker/bundle/docker-compose.yml',
                        orig_compose.replace(
                            '      - HAAP_PRODUCTION_MODE=${HAAP_PRODUCTION_MODE:-false}',
                            '      \t- HAAP_PRODUCTION_MODE=${HAAP_PRODUCTION_MODE:-false}',
                            1,
                        ),
                    ),
                    # CHAL-M5C1-03: Inline flow mapping, flow sequence, and alias on environment:
                    (
                        'docker/bundle/docker-compose.yml',
                        orig_compose.replace(
                            '    command: ["--transport", "tcp"]\n    environment:\n'
                            '      - HAAP_RSV_LISTEN=0.0.0.0:8443',
                            '    command: ["--transport", "tcp"]\n'
                            '    environment: { HAAP_PRODUCTION_MODE: "true",'
                            ' HAAP_RSV_LISTEN: "0.0.0.0:8443" }\n'
                            '    x_unused:\n      - HAAP_RSV_LISTEN=0.0.0.0:8443',
                        ),
                    ),
                    (
                        'docker/bundle/docker-compose.yml',
                        orig_compose.replace(
                            '    command: ["--transport", "tcp"]\n    environment:\n'
                            '      - HAAP_RSV_LISTEN=0.0.0.0:8443',
                            '    command: ["--transport", "tcp"]\n'
                            '    environment: [HAAP_PRODUCTION_MODE=true]\n'
                            '    x_unused:\n      - HAAP_RSV_LISTEN=0.0.0.0:8443',
                        ),
                    ),
                    (
                        'docker/bundle/docker-compose.yml',
                        orig_compose.replace(
                            'name: hawcx-haap-eval',
                            'name: hawcx-haap-eval\nx-bad: &bad_env\n'
                            '  - HAAP_PRODUCTION_MODE=true',
                        ).replace(
                            '    command: ["--transport", "tcp"]\n    environment:\n'
                            '      - HAAP_RSV_LISTEN=0.0.0.0:8443',
                            '    command: ["--transport", "tcp"]\n'
                            '    environment: *bad_env\n'
                            '    x_unused:\n      - HAAP_RSV_LISTEN=0.0.0.0:8443',
                        ),
                    ),
                    # CHAL-M5C1-03: Top-level x-* anchor + <<: *bad_env merge under environment:
                    (
                        'docker/bundle/docker-compose.yml',
                        orig_compose.replace(
                            'name: hawcx-haap-eval',
                            'name: hawcx-haap-eval\nx-bad: &bad_env\n'
                            '  HAAP_PRODUCTION_MODE: "true"',
                        ).replace(
                            '    command: ["--transport", "tcp"]\n    environment:\n'
                            '      - HAAP_RSV_LISTEN=0.0.0.0:8443',
                            '    command: ["--transport", "tcp"]\n    environment:\n'
                            '      <<: *bad_env\n'
                            '      HAAP_RSV_LISTEN: "0.0.0.0:8443"\n'
                            '    x_unused:',
                        ),
                    ),
                    # CHAL-M5C1-03: Duplicate caa:, duplicate services:, duplicate environment:
                    (
                        'docker/bundle/docker-compose.yml',
                        orig_compose.replace(
                            '\nnetworks:\n',
                            '\n  caa:\n    image: redis:7-alpine\n'
                            '    environment:\n      - FOO=bar\n\nnetworks:\n',
                        ),
                    ),
                    (
                        'docker/bundle/docker-compose.yml',
                        orig_compose
                        + '\nservices:\n  extra:\n    image: redis:7-alpine\n',
                    ),
                    (
                        'docker/bundle/docker-compose.yml',
                        orig_compose.replace(
                            '    volumes:\n'
                            '      - ./slack-mcp-routing.json:/etc/hawcx/slack-mcp-routing.json:ro',
                            '    environment:\n      - HAAP_RSV_LISTEN=0.0.0.0:8443\n'
                            '    volumes:\n'
                            '      - ./slack-mcp-routing.json:/etc/hawcx/slack-mcp-routing.json:ro',
                        ),
                    ),
                )
            ):
                fx = _stage_posture_tree(base / f'bundle_{idx}')
                (fx / rel_path).write_bytes(bad_text.encode('utf-8'))
                with self.assertRaisesRegex(ValueError, r'^E_EVAL_BUNDLE_CONTRACT:'):
                    posture.validate_production_mode_posture(fx)

            rng = random.Random(20261128)
            fuzz_dir = _stage_posture_tree(base / 'fuzz')
            rejected = 0
            for i in range(60):
                _stage_posture_tree(fuzz_dir)
                if i % 2 == 0:
                    key = rng.choice(posture.REQUIRED_EMPTY_ENV_KEYS)
                    (fuzz_dir / 'docker/bundle/.env.example').write_text(
                        orig_env.replace(f'{key}=', f'{key}=tok_{i}'),
                        encoding='utf-8',
                    )
                else:
                    bad_char = rng.choice(('\x00', '\u202e', '\x07', '\r'))
                    (fuzz_dir / 'docker/bundle/README.md').write_bytes(
                        (orig_readme + bad_char + 'z').encode('utf-8')
                    )
                with self.assertRaisesRegex(ValueError, r'^E_EVAL_BUNDLE_CONTRACT:'):
                    posture.validate_production_mode_posture(fuzz_dir)
                rejected += 1
            self.assertEqual(rejected, 60)


if __name__ == '__main__':
    unittest.main()
