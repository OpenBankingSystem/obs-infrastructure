import unittest
import network as n


class CardNetworkTest(unittest.TestCase):
    def setUp(self):
        self.all = list(n.resources())

    def test_only_restricted_namespaces_and_deny_by_default(self):
        for ns in (n.CHECKOUT, n.CARDS):
            namespace, = [r for r in self.all if r["kind"] == "Namespace" and r["metadata"]["name"] == ns]
            self.assertEqual(namespace["metadata"]["labels"]["pod-security.kubernetes.io/enforce"], "restricted")
            self.assertIn(n.policy(ns, "default-deny"), self.all)
        for r in self.all:
            if r["kind"] != "NetworkPolicy":
                continue
            spec = r["spec"]
            self.assertEqual(set(spec["policyTypes"]), {"Ingress", "Egress"})
            for rules, field in (("ingress", "from"), ("egress", "to")):
                for rule in spec.get(rules, []):
                    peer, = rule[field]
                    self.assertEqual(set(peer), {"namespaceSelector", "podSelector"})
                    self.assertTrue(peer["namespaceSelector"]["matchLabels"][n.NS])
                    self.assertTrue(peer["podSelector"]["matchLabels"])
                    self.assertTrue(rule["ports"])
                    for port in rule["ports"]:
                        self.assertNotIn(port["port"], (8119, 0))
                        self.assertNotIn("endPort", port)

    def peers(self, ns, name, direction):
        spec, = [r["spec"] for r in self.all if r["metadata"] == {"name": name, "namespace": ns}]
        key = "to" if direction == "egress" else "from"
        return {(peer["namespaceSelector"]["matchLabels"][n.NS], next(iter(peer["podSelector"]["matchLabels"].values())),
                 port["port"], port["protocol"]) for rule in spec.get(direction, []) for peer in rule[key] for port in rule["ports"]}

    def test_no_public_gateway_or_management_access_to_checkout(self):
        self.assertEqual(self.peers(n.CHECKOUT, "checkout", "ingress"), {
            ("obs-edge", "checkout-tls-passthrough", 8109, "TCP"), ("obs-merchant", "acquiring", 9109, "TCP"),
            ("obs-card-ops", "card-host", 9109, "TCP")})
        self.assertEqual(self.peers(n.CARDS, "cards", "ingress"), {
            ("obs-edge", "gateway", 8080, "TCP"), ("obs-card-ops", "issuer", 8080, "TCP"),
            ("obs-card-ops", "retention-reviewer", 8080, "TCP"), ("obs-card-ops", "retention-eraser", 8080, "TCP")})

    def test_separate_databases_and_no_cross_cde_or_internet_access(self):
        for ns, name, other in ((n.CARDS, "cards", n.CHECKOUT), (n.CHECKOUT, "checkout", n.CARDS)):
            self.assertEqual(self.peers(ns, "database", "ingress"), {(ns, name, 5432, "TCP")})
            self.assertFalse(self.peers(ns, "database", "egress"))
            egress = self.peers(ns, name, "egress")
            self.assertIn((ns, name + "-postgres", 5432, "TCP"), egress)
            self.assertFalse(any(peer[0] == other or peer[1] == "gateway" for peer in egress))
            self.assertEqual({p for p in egress if p[3] == "UDP"}, {("kube-system", "kube-dns", 53, "UDP")})

    def test_allow_all_extra_policies_changed_ports_or_missing_denies_fail_review(self):
        n.verify(self.all)
        extra = n.policy(n.CARDS, "new-policy", ingress=[{}])
        for altered in (self.all + [extra], [r for r in self.all if r["metadata"]["name"] != "default-deny"], []):
            with self.assertRaises(ValueError):
                n.verify(altered)
        app = next(r for r in self.all if r["metadata"]["name"] == "checkout")
        app["spec"]["ingress"][0]["ports"][0]["port"] = 8119
        with self.assertRaises(ValueError):
            n.verify(self.all)
