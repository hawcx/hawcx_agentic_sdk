#!/usr/bin/env python3
"""Each mutant of a good rendered manifest must make validate_manifest.py exit non-zero."""
import copy, subprocess, sys, tempfile, os
import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]


def np(ds):
    return next(d for d in ds if d["kind"] == "NetworkPolicy")


def drop_np(ds): ds.remove(np(ds))
def no_egress_type(ds): np(ds)["spec"]["policyTypes"] = ["Ingress"]
def add_ingress(ds): np(ds)["spec"]["ingress"] = [{}]
def empty_to(ds): np(ds)["spec"]["egress"].append({})
def bad_selector(ds): np(ds)["spec"]["podSelector"]["matchLabels"]["app.kubernetes.io/instance"] = "other"
def extra_ns(ds): np(ds)["spec"]["egress"].append({"to": [{"namespaceSelector": {"matchLabels": {"a": "b"}}}], "ports": [{"port": 1}]})
def slash0(ds): np(ds)["spec"]["egress"][1]["to"][0]["ipBlock"]["cidr"] = "0.0.0.0/0"
def init(ds): next(d for d in ds if d["kind"] == "StatefulSet")["spec"]["template"]["spec"]["initContainers"] = [{"name": "x"}]


bad = 0
for mut in (drop_np, no_egress_type, add_ingress, empty_to, bad_selector, extra_ns, slash0, init):
    m = copy.deepcopy(docs)
    mut(m)
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
        yaml.safe_dump_all(m, f)
    r = subprocess.run([sys.executable, os.path.join(HERE, "validate_manifest.py"), f.name], capture_output=True)
    os.unlink(f.name)
    if r.returncode == 0:
        print(f"FAIL: mutant {mut.__name__} was accepted"); bad += 1
sys.exit(1 if bad else 0)
