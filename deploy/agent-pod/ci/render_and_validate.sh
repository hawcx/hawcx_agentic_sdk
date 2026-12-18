#!/usr/bin/env bash
# Lint + render + validate the haap-agent-pod chart. Real render, no mocks.
#
#   1. helm lint
#   2. helm template for the standard tier (chart defaults) AND the critical
#      tier (microvm posture) — covers the runtimeClassName branch.
#   3. kubeconform schema validation if available (CI installs it, pinned).
#   4. structural invariant validation (validate_manifest.py).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHART="$(dirname "$HERE")"
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT

echo "== helm lint =="
helm lint "$CHART" --values "$HERE/test-values-critical.yaml"

render() {
  local name="$1"; shift
  echo "== helm template ($name) =="
  helm template "$name" "$CHART" "$@" >"$OUT/$name.yaml"
  if command -v kubeconform >/dev/null 2>&1; then
    echo "== kubeconform ($name) =="
    kubeconform -strict -summary "$OUT/$name.yaml"
  else
    echo "kubeconform not found — skipping schema validation (structural checks still run)"
  fi
  echo "== structural validation ($name) =="
  python3 "$HERE/validate_manifest.py" "$OUT/$name.yaml"
}

render standard --values "$HERE/test-values-standard.yaml"   # chart defaults (runc)
render critical --values "$HERE/test-values-critical.yaml"

echo "== negative renders (must all FAIL) =="
for bad in '[]' '[{}]' '[{"cidr":"0.0.0.0/0","port":443}]' '[{"cidr":"::/0","port":443}]' \
  '[{"cidr":"","port":443}]' '[{"cidr":"abc","port":443}]' '[{"cidr":"10.0.0.0/8\n","port":443}]' \
  '[{"cidr":"10.0.0.1/32","port":0}]' '[{"cidr":"10.0.0.1/32","port":65536}]' '[{"cidr":"10.0.0.1/32","port":"443"}]'; do
  if helm template neg "$CHART" -f "$HERE/test-values-standard.yaml" --set-json "networkPolicy.egress=$bad" >/dev/null 2>&1; then
    echo "FAIL: render accepted networkPolicy.egress=$bad"; exit 1
  fi
done
echo "== validator mutants (must all FAIL) =="
python3 "$HERE/test_validate_manifest.py" "$OUT/standard.yaml"

echo "ALL OK"
