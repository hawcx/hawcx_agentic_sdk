#!/usr/bin/env python3
"""Structural validator for a rendered haap-agent-pod manifest.

Asserts the HST-1 invariants that must hold for EVERY rendered agent pod,
independent of Kubernetes schema validation (kubeconform covers schema). Reads
one rendered manifest file (argv[1]) produced by `helm template`.

The REQUIRED preflight keys mirror the orchestrator's
`provisioning::manifest::REQUIRED_PREFLIGHT_KEYS` — the two are the shared
fail-closed contract (HST-1 PR #82).
"""
import sys
import yaml

REQUIRED_PREFLIGHT_KEYS = {
    "HAAP_PRODUCTION_MODE",
    "HAAP_REQUIRED_ISOLATION_POSTURE",
    "HAAP_AGENT_EXPECTED_UID",
    "HAAP_SHARED_INFRA_UIDS",
    "HAAP_AGENT_NS_ISOLATION",
    "HAAP_TQS_PEER_AUTHENTICATOR_UID",
    "HAAP_TQS_PEER_JIT_UID",
}
UID_BAND = range(100_000, 200_000)  # 100000-199999 inclusive


def fail(msg):
    print(f"FAIL: {msg}")
    sys.exit(1)


def main(path):
    docs = [d for d in yaml.safe_load_all(open(path)) if d]
    stsl = [d for d in docs if d.get("kind") == "StatefulSet"]
    if len(stsl) != 1:
        fail(f"expected exactly one StatefulSet, got {len(stsl)} (kinds: {[d.get('kind') for d in docs]})")
    sts = stsl[0]
    sts_spec = sts["spec"]

    # StatefulSet-of-1: exactly one agent replica, stable identity.
    if sts_spec.get("replicas") != 1:
        fail(f"StatefulSet replicas must be 1, got {sts_spec.get('replicas')!r}")

    # A StatefulSet requires a governing headless Service (clusterIP: None)
    # matching spec.serviceName — that's what gives the pod stable identity.
    svc_name = sts_spec.get("serviceName")
    if not svc_name:
        fail("StatefulSet must set spec.serviceName")
    svcs = [d for d in docs if d.get("kind") == "Service" and d.get("metadata", {}).get("name") == svc_name]
    if len(svcs) != 1:
        fail(f"expected exactly one Service named {svc_name!r} (serviceName), got {len(svcs)}")
    if svcs[0]["spec"].get("clusterIP") != "None":
        fail(f"Service {svc_name!r} must be headless (clusterIP: None)")

    # No PVC / volumeClaimTemplates — sealed key material must stay ephemeral
    # tmpfs, never persistent. A PVC here would survive UID reuse / pod death,
    # which the isolation model deliberately refuses.
    if sts_spec.get("volumeClaimTemplates"):
        fail("StatefulSet must not use volumeClaimTemplates (IPC/seal state must stay tmpfs, never persistent)")

    spec = sts_spec["template"]["spec"]

    # No host namespaces — a shared host ns erases the per-agent boundary.
    for ns in ("hostPID", "hostIPC", "hostNetwork"):
        if spec.get(ns, False):
            fail(f"{ns} must be false/absent, got {spec.get(ns)!r}")
    if spec.get("shareProcessNamespace", False):
        fail("shareProcessNamespace must be false (keeper/agent separate pid ns)")
    if spec.get("automountServiceAccountToken", True):
        fail("automountServiceAccountToken must be false")

    containers = {c["name"]: c for c in spec["containers"]}
    if set(containers) != {"keeper", "agent"}:
        fail(f"expected containers {{keeper, agent}}, got {set(containers)}")

    cred = containers["keeper"]["securityContext"]["runAsUser"]
    llm = containers["agent"]["securityContext"]["runAsUser"]
    for role, uid in (("keeper/cred", cred), ("agent/llm", llm)):
        if uid not in UID_BAND:
            fail(f"{role} runAsUser {uid} outside reserved band 100000-199999")
    if cred == llm:
        fail(f"keeper and agent share UID {cred} — must be two distinct principals")

    # keeper env carries every required preflight key.
    keeper_env = {e["name"]: e for e in containers["keeper"].get("env", [])}
    missing = REQUIRED_PREFLIGHT_KEYS - keeper_env.keys()
    if missing:
        fail(f"keeper missing required preflight keys: {sorted(missing)}")

    # posture ⟺ runtimeClassName (step 6: no drift).
    posture = keeper_env["HAAP_REQUIRED_ISOLATION_POSTURE"]["value"]
    rtc = spec.get("runtimeClassName")
    if (posture == "microvm") != bool(rtc):
        fail(f"posture {posture!r} and runtimeClassName {rtc!r} disagree")

    # HAAP_AGENT_EXPECTED_UID must be the agent's (llm) UID, peers the keeper's.
    if keeper_env["HAAP_AGENT_EXPECTED_UID"]["value"] != str(llm):
        fail("HAAP_AGENT_EXPECTED_UID != agent runAsUser")
    for k in ("HAAP_TQS_PEER_AUTHENTICATOR_UID", "HAAP_TQS_PEER_JIT_UID"):
        if keeper_env[k]["value"] != str(cred):
            fail(f"{k} != keeper runAsUser")

    # The agent container must mount ONLY the shared assembler IPC volume,
    # never the keeper-internal socket dir.
    agent_mounts = {m["name"] for m in containers["agent"].get("volumeMounts", [])}
    if agent_mounts != {"haap-ipc"}:
        fail(f"agent must mount only haap-ipc, got {agent_mounts}")

    # IPC volumes are tmpfs (emptyDir medium: Memory).
    vols = {v["name"]: v for v in spec["volumes"]}
    for name in ("haap-ipc", "haap-keeper-internal"):
        med = vols.get(name, {}).get("emptyDir", {}).get("medium")
        if med != "Memory":
            fail(f"volume {name} must be emptyDir medium=Memory, got {med!r}")

    # SBX-01: NetworkPolicy is default-deny (ADR-0137 D-137-16 item 6: pod granularity).
    if spec.get("initContainers"):
        fail("no initContainers expected (a root NET_ADMIN netlock is ruled out by ADR-0137)")
    nps = [d for d in docs if d.get("kind") == "NetworkPolicy"]
    if len(nps) != 1:
        fail(f"expected exactly one NetworkPolicy, got {len(nps)} (SBX-01)")
    np_spec = nps[0]["spec"]
    if set(np_spec.get("policyTypes", [])) != {"Ingress", "Egress"}:
        fail("NetworkPolicy must declare both Ingress and Egress policyTypes (default deny)")
    if np_spec.get("ingress"):
        fail("NetworkPolicy must have no ingress rules (agent pod exposes no service)")
    sel = np_spec.get("podSelector", {}).get("matchLabels", {})
    if sel.get("app.kubernetes.io/instance") != sts["metadata"]["name"]:
        fail("NetworkPolicy podSelector must select this agent instance")
    pod_labels = sts["spec"]["template"]["metadata"]["labels"]
    want = {k: pod_labels.get(k) for k in ("app.kubernetes.io/name", "app.kubernetes.io/instance")}
    if np_spec["podSelector"].get("matchLabels") != want or None in want.values():
        fail("NetworkPolicy podSelector must equal the pod's name+instance labels")
    egress = np_spec.get("egress") or []
    if len(egress) < 2:
        fail("NetworkPolicy needs the kube-dns rule plus at least one ipBlock rule")
    dns_rules = 0
    for rule in egress:
        peers = rule.get("to")
        if not peers:
            fail("NetworkPolicy egress rule with empty/absent `to` allows all destinations")
        for peer in peers:
            if "ipBlock" in peer:
                cidr = peer["ipBlock"].get("cidr", "")
                if cidr.endswith("/0") or "except" in peer["ipBlock"]:
                    fail(f"NetworkPolicy ipBlock {cidr!r} is a /0 or uses except")
                if "namespaceSelector" in peer or "podSelector" in peer:
                    fail("ipBlock peer must not also carry selectors")
                if not rule.get("ports"):
                    fail("ipBlock egress rule must restrict ports")
            else:
                ns = peer.get("namespaceSelector", {}).get("matchLabels")
                pd = peer.get("podSelector", {}).get("matchLabels")
                if ns != {"kubernetes.io/metadata.name": "kube-system"} or pd != {"k8s-app": "kube-dns"}:
                    fail(f"only the kube-dns selector peer is allowed, got {peer!r}")
                dns_rules += 1
    if dns_rules != 1:
        fail(f"expected exactly one kube-dns rule, got {dns_rules}")

    print(f"OK: {path} — posture={posture} cred={cred} llm={llm} rtc={rtc!r}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: validate_manifest.py <rendered.yaml>")
    main(sys.argv[1])
