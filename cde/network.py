"""Render the OBS card namespaces and NetworkPolicies, or compare a read-only cluster export to them."""
import argparse
import json
import sys

APP = "app.kubernetes.io/name"
NS = "kubernetes.io/metadata.name"
CHECKOUT = "obs-checkout-cde"
CARDS = "obs-cards-cde"


def rule(direction, namespace, app, port, *, label=APP, protocols=("TCP",)):
    # Both selectors must be on ONE peer. Separate peers would allow either selector alone.
    peer = {"namespaceSelector": {"matchLabels": {NS: namespace}}, "podSelector": {"matchLabels": {label: app}}}
    return {direction: [peer], "ports": [{"port": port, "protocol": p} for p in protocols]}


def policy(ns, name, app=None, ingress=(), egress=()):
    spec = {"podSelector": {"matchLabels": {APP: app}} if app else {}, "policyTypes": ["Ingress", "Egress"]}
    if ingress:
        spec["ingress"] = list(ingress)
    if egress:
        spec["egress"] = list(egress)
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": name, "namespace": ns}, "spec": spec}


def resources():
    for ns in (CHECKOUT, CARDS):
        yield {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns, "labels": {
            "pod-security.kubernetes.io/enforce": "restricted", "pod-security.kubernetes.io/audit": "restricted"}}}
        yield policy(ns, "default-deny")

    dns = rule("to", "kube-system", "kube-dns", 53, label="k8s-app", protocols=("TCP", "UDP"))
    vault = rule("to", "obs-secrets", "vault", 8200)
    # The edge listener forwards TLS transparently. Only Checkout opens the buyer's TLS stream.
    yield policy(CHECKOUT, "checkout", "checkout", [
        rule("from", "obs-edge", "checkout-tls-passthrough", 8109),
        rule("from", "obs-merchant", "acquiring", 9109),
        rule("from", "obs-card-ops", "card-host", 9109),
    ], [
        dns, vault, rule("to", CHECKOUT, "checkout-postgres", 5432),
        rule("to", "obs-merchant", "acquiring", 9108),
        rule("to", "obs-card-ops", "card-host", 9443),
        rule("to", "obs-card-ops", "three-d-secure", 9443),
    ])
    # Only the public metadata gateway and dedicated bank workloads. PAN enrollment is closed.
    yield policy(CARDS, "cards", "cards", [
        rule("from", "obs-edge", "gateway", 8080),
        rule("from", "obs-card-ops", "issuer", 8080),
        rule("from", "obs-card-ops", "retention-reviewer", 8080),
        rule("from", "obs-card-ops", "retention-eraser", 8080),
    ], [
        dns, vault, rule("to", CARDS, "cards-postgres", 5432),
        rule("to", "obs-core", "access", 9094), rule("to", "obs-core", "auth", 9090),
        rule("to", "obs-core", "account", 9090), rule("to", "obs-card-ops", "issuer", 443),
        rule("to", "obs-audit", "kafka", 9093),
    ])
    for ns, app in ((CARDS, "cards"), (CHECKOUT, "checkout")):
        yield policy(ns, "database", app + "-postgres", [rule("from", ns, app, 5432)])


def verify(items):
    """Compare every policy in both namespaces. Extra allow policies are additive in Kubernetes."""
    def policies(objects):
        result = {}
        for obj in objects:
            if obj.get("kind") != "NetworkPolicy":
                continue
            meta = obj["metadata"]
            key = meta.get("namespace"), meta["name"]
            if key[0] in (CARDS, CHECKOUT):
                if key in result or obj["apiVersion"] != "networking.k8s.io/v1":
                    raise ValueError("Duplicate or unsupported network policy")
                result[key] = obj["spec"]
        return result

    expected, found = policies(resources()), policies(items)
    mismatch = sorted("/".join(k) for k in expected.keys() | found.keys() if expected.get(k) != found.get(k))
    if mismatch:
        raise ValueError("Missing, unexpected or changed policy: " + ", ".join(mismatch))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("render", "verify"))
    args = parser.parse_args()
    if args.command == "render":
        print(json.dumps({"apiVersion": "v1", "kind": "List", "items": list(resources())}, indent=2))
    else:
        try:
            verify(json.load(sys.stdin)["items"])
        except (ValueError, TypeError, KeyError) as invalid:
            parser.error(str(invalid))
        print("Both CDE NetworkPolicy inventories match the reviewed configuration")
