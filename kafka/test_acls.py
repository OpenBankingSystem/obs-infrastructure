import json
import pathlib
import tempfile
import unittest

import acls


class AclsTest(unittest.TestCase):
    topics = acls.load()

    def test_critical_topics_have_one_writer(self):
        self.assertEqual(self.topics["obs.payment.account-operations.v1"]["writers"], ["obs-payment-service"])
        self.assertEqual(self.topics["obs.account.day-balances.v1"]["writers"], [acls.BANK])
        self.assertEqual(set(self.topics["obs.audit.events.v1"]["readers"]), {"obs-audit-service"})

    def test_versions_are_expanded(self):
        self.assertIn("obs.onboarding.commands.auth.v2", self.topics)
        self.assertFalse([name for name in self.topics if "{" in name])

    def test_rendered_commands_name_exact_principals_and_topics(self):
        commands = acls.render(self.topics, "kafka:9093", "admin.properties", "CN=bank-connector")
        self.assertIn("kafka-acls.sh --bootstrap-server kafka:9093 --command-config admin.properties --add --allow-principal User:CN=obs-payment-service "
                      "--operation Write --topic obs.payment.account-operations.v1", commands)
        self.assertTrue([c for c in commands if "User:CN=bank-connector --operation Write --topic obs.account.day-balances.v1" in c])
        self.assertEqual(len(commands), len(set(commands)))
        self.assertFalse([c for c in commands if "*" in c or "All" in c or acls.BANK in c])

    def test_check_reports_unlisted_services_groups_and_missing_certificates(self):
        with tempfile.TemporaryDirectory() as folder:
            source = pathlib.Path(folder) / "obs-new-service/src/main/resources/application.yml"
            source.parent.mkdir(parents=True)
            source.write_text("spring:\n  kafka:\n    consumer:\n      group-id: ${NEW_GROUP:obs-new-v1}\n")
            problems = acls.check({"t": {"writers": ["obs-old-service"], "readers": {}}}, pathlib.Path(folder), {"services": {}})
        self.assertEqual(problems, ["obs-new-service uses Kafka but is not in topics.json", "obs-old-service is in topics.json but does not use Kafka",
                                    "obs-old-service has no workload certificate in vault/services.json", "obs-new-service: consumer group obs-new-v1 has no read access"])


if __name__ == "__main__":
    unittest.main()
