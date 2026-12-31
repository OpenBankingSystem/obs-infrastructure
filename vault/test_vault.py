"""Runs the real Vault server and agent in Docker, then starts a real OBS service with what the agent rendered."""
import json
import os
import pathlib
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.request

import obsvault

IMAGE = "hashicorp/vault:1.21"
HERE = pathlib.Path(__file__).resolve().parent
BANKING = HERE.parents[1]


def run(*command, **options):
    result = subprocess.run([str(part) for part in command], capture_output=True, text=True, **options)
    if result.returncode:
        raise AssertionError(f"{command[:4]} failed: {result.stdout[-800:]} {result.stderr[-1500:]}")
    return result.stdout


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class VaultTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = pathlib.Path(tempfile.mkdtemp(prefix="obs-vault-test-"))
        cls.containers = []
        cls.addClassCleanup(cls.clean)
        cls.inventory = obsvault.load()
        tls = cls.folder / "tls"
        tls.mkdir()
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1", "-noenc", "-days", "1", "-subj", "/CN=vault", "-addext",
            "subjectAltName=DNS:localhost,DNS:host.docker.internal", "-keyout", tls / "vault.key", "-out", tls / "vault.crt")
        (tls / "vault.key").chmod(0o644)
        cls.port = free_port()
        cls.vault = cls.container("vault", "-p", f"127.0.0.1:{cls.port}:8200", "-v", f"{tls}:/vault/tls:ro", "-v", f"{HERE / 'server.hcl'}:/vault/config/server.hcl:ro", "--tmpfs", "/vault/data",
                                  "-e", "SKIP_CHOWN=1", "-e", "SKIP_SETCAP=1", "--entrypoint", "vault", IMAGE, "server", "-config=/vault/config/server.hcl")
        os.environ.update(VAULT_ADDR=f"https://localhost:{cls.port}", VAULT_CACERT=str(tls / "vault.crt"), VAULT_TOKEN="")
        client = obsvault.Vault()
        deadline = time.monotonic() + 30
        while True:
            try:
                keys = client.call("PUT", "sys/init", {"secret_shares": 1, "secret_threshold": 1})
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.5)
        client.call("PUT", "sys/unseal", {"key": keys["keys_base64"][0]})
        client.token = os.environ["VAULT_TOKEN"] = keys["root_token"]
        while client.call("GET", "sys/health?standbyok=true&uninitcode=200&sealedcode=200").get("standby", True):
            time.sleep(0.3)
        cls.client = client
        obsvault.configure(client, cls.inventory)
        obsvault.create_secrets(client, cls.inventory)

    @classmethod
    def container(cls, name, *arguments):
        identifier = run("docker", "run", "-d", "--rm", "--name", f"obs-vault-test-{name}-{os.getpid()}", *arguments).strip()
        cls.containers.append(identifier)
        return identifier

    @classmethod
    def clean(cls):
        for identifier in cls.containers:
            subprocess.run(["docker", "rm", "-f", identifier], capture_output=True)
        shutil.rmtree(cls.folder, ignore_errors=True)

    def login(self, name):
        role = self.client.call("GET", f"auth/approle/role/obs-{name}/role-id")["data"]["role_id"]
        secret = self.client.call("POST", f"auth/approle/role/obs-{name}/secret-id", {})["data"]["secret_id"]
        return role, secret

    def render(self, name, directory=None):
        """Runs the agent once, exactly with the generated configuration."""
        out, credentials = self.folder / f"out-{name}", self.folder / f"cred-{name}"
        for folder in (out, credentials):
            shutil.rmtree(folder, ignore_errors=True)
            folder.mkdir()
        role, secret = self.login(name)
        (credentials / "role_id").write_text(role)
        (credentials / "secret_id").write_text(secret)
        (credentials / "agent.hcl").write_text(obsvault.agent(self.inventory, name, f"https://host.docker.internal:{self.port}", str(out), "/run/vault", None, "/run/tls/vault.crt"))
        run("docker", "run", "--rm", "--add-host", "host.docker.internal:host-gateway", "-v", f"{out}:{out}", "-v", f"{credentials}:/run/vault", "-v", f"{self.folder / 'tls'}:/run/tls:ro",
            "--entrypoint", "vault", IMAGE, "agent", "-config=/run/vault/agent.hcl", "-exit-after-auth", timeout=60)
        self.assertFalse((credentials / "secret_id").exists(), "the one-time secret ID must be removed")
        return out, dict(line.split("=", 1) for line in (out / "service.env").read_text().splitlines() if line)

    def test_every_service_gets_its_variables(self):
        for name, service in self.inventory["services"].items():
            if name not in {"payment", "auth", "onboarding", "backoffice", "rule", "esign", "cards", "checkout", "audit"}:
                continue
            with self.subTest(service=name):
                out, env = self.render(name)
                expected = {variable for entries in service["identities"].values() for entry in entries for variable in obsvault.tls_variables(entry)}
                expected |= {variable for variable, kind in service["secrets"].items() if kind not in {"external", "external-file", "jwt"}}
                self.assertLessEqual(expected, set(env))
                self.assertTrue(all(env[variable] for variable in expected))
                self.assertFalse([variable for variable in env if "<no value>" in env[variable]])
                if name == "auth":
                    self.assertIn("PRIVATE KEY", pathlib.Path(env["AUTH_JWT_PRIVATE_KEY"]).read_text())
                    self.assertTrue(env["AUTH_JWT_KEY_ID"])
        self.assertEqual(self.render("rule")[1]["RULE_ONBOARDING_KEY"], self.render("onboarding")[1]["RULE_ONBOARDING_KEY"])

    def test_certificates_carry_one_identity_and_verify_to_the_root(self):
        out, env = self.render("payment")
        for identity in self.inventory["services"]["payment"]["identities"]:
            certificate = out / f"{identity}.crt"
            text = run("openssl", "x509", "-in", certificate, "-noout", "-text")
            self.assertIn(f"URI:spiffe://obs.bank/{identity}", text)
            self.assertEqual(text.count("URI:spiffe://"), 1)
            self.assertIn("secp384r1", text)
            # Kafka and gRPC clients read PKCS#8 only; the subject is the Kafka principal in kafka/topics.json.
            self.assertTrue((out / f"{identity}.key").read_text().startswith("-----BEGIN PRIVATE KEY-----"))
            self.assertEqual(run("openssl", "x509", "-in", certificate, "-noout", "-subject", "-nameopt", "RFC2253").strip(), "subject=CN=obs-payment-service")
            run("openssl", "verify", "-CAfile", out / "ca.crt", "-untrusted", certificate, certificate)
            self.assertEqual(run("openssl", "x509", "-in", certificate, "-noout", "-pubkey"), run("openssl", "pkey", "-in", out / f"{identity}.key", "-pubout"))
        self.assertNotEqual(env["PAYMENT_TLS_CERTIFICATE"], env["PAYMENT_ESIGN_TLS_CERTIFICATE"])

    def test_shared_service_cannot_issue_a_cde_certificate_or_read_cde_keys(self):
        role, secret = self.login("gateway")
        login = self.client.call("POST", "auth/approle/login", {"role_id": role, "secret_id": secret})
        client = obsvault.Vault()
        client.token = login["auth"]["client_token"]
        for name in ("checkout", "cards"):
            host = f"{name}.obs-{name}-cde.svc.cluster.local"
            out, _ = self.render(name)
            run("openssl", "verify", "-verify_hostname", host, "-CAfile", out / "ca.crt", "-untrusted", out / f"{name}.crt", out / f"{name}.crt")
            with self.assertRaisesRegex(SystemExit, "Vault refused"):
                client.call("GET", f"obs/data/services/{name}")
            for foreign in (host, name, "localhost", f"*.obs-{name}-cde.svc.cluster.local"):
                with self.subTest(foreign=foreign), self.assertRaisesRegex(SystemExit, "Vault refused"):
                    client.call("POST", "obs-pki/issue/gateway", {"common_name": "gateway", "alt_names": foreign})
        with self.assertRaisesRegex(SystemExit, "Vault refused"):
            client.call("POST", "obs-pki/issue/gateway", {"common_name": "gateway", "uri_sans": "spiffe://obs.bank/checkout"})

    def test_a_service_reaches_nothing_of_another_service(self):
        role, secret = self.login("compliance")
        login = self.client.call("POST", "auth/approle/login", {"role_id": role, "secret_id": secret})
        stranger = obsvault.Vault()
        stranger.token = login["auth"]["client_token"]
        self.assertTrue(stranger.call("GET", "obs/data/services/compliance")["data"]["data"])
        for method, path, body in (("GET", "obs/data/services/payment", None), ("GET", "obs/data/shared/onboarding-auth", None), ("LIST", "obs/metadata/services", None),
                                   ("POST", "obs-pki/issue/payment", {"common_name": "localhost"}), ("POST", "obs/data/services/compliance", {"data": {}}),
                                   ("POST", "obs-pki/issue/compliance", {"common_name": "localhost", "uri_sans": "spiffe://obs.bank/payment"})):
            with self.subTest(path=path), self.assertRaisesRegex(SystemExit, "Vault refused"):
                stranger.call(method, path, body)
        with self.assertRaisesRegex(SystemExit, "Vault refused"):
            self.client.call("POST", "auth/approle/login", {"role_id": role, "secret_id": secret})

    def test_repeating_the_setup_changes_no_secret(self):
        def stored():
            # Compared without printing: a failure must not put secrets into a build log.
            found = {name: self.client.call("GET", f"obs/data/services/{name}", missing=True) for name in self.inventory["services"]}
            return {name: value and value["data"] for name, value in found.items()}

        before = stored()
        root = self.client.call("GET", "obs-pki-root/cert/ca")["data"]["certificate"]
        obsvault.configure(self.client, self.inventory)
        obsvault.create_secrets(self.client, self.inventory)
        self.assertTrue(before == stored(), "a stored secret changed")
        self.assertEqual(root, self.client.call("GET", "obs-pki-root/cert/ca")["data"]["certificate"])
        self.client.call("DELETE", "obs/data/services/settings")
        with self.assertRaisesRegex(SystemExit, "was deleted"):
            obsvault.create_secrets(self.client, self.inventory)
        self.client.call("POST", "obs/undelete/services/settings", {"versions": [1]})

    def test_a_real_service_starts_with_rendered_secrets(self):
        jar = BANKING / "obs-compliance-service/app/target/obs-compliance-app-0.1.0-SNAPSHOT.jar"
        if not jar.is_file():
            self.skipTest("Package obs-compliance-service first")
        out, env = self.render("compliance")
        database, http, grpc = free_port(), free_port(), free_port()
        self.container("postgres", "-p", f"127.0.0.1:{database}:5432", "-e", f"POSTGRES_PASSWORD={env['COMPLIANCE_DB_PASSWORD']}", "-e", "POSTGRES_USER=obs_compliance", "postgres:18-alpine")
        java = pathlib.Path(os.environ["JAVA_HOME"]) / "bin/java"
        with (self.folder / "service.log").open("w") as log:
            process = subprocess.Popen([HERE / "run-with-secrets.sh", out / "service.env", java, "-Djdk.tls.namedGroups=X25519MLKEM768", "-jar", jar], stdout=log, stderr=log,
                                       env={"PATH": os.environ["PATH"], "COMPLIANCE_DB_URL": f"jdbc:postgresql://localhost:{database}/obs_compliance", "COMPLIANCE_DB_USERNAME": "obs_compliance",
                                            "COMPLIANCE_HTTP_PORT": str(http), "COMPLIANCE_GRPC_PORT": str(grpc), "COMPLIANCE_AUDIT_RELAY_ENABLED": "false", "SPRING_DATASOURCE_HIKARI_INITIALIZATION_FAIL_TIMEOUT": "30000"})
        try:
            deadline = time.monotonic() + 60
            while True:
                self.assertIsNone(process.poll(), (self.folder / "service.log").read_text()[-1500:])
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{http}/actuator/health/readiness", timeout=2) as response:
                        if response.status == 200:
                            break
                except OSError:
                    pass
                self.assertLess(time.monotonic(), deadline, "service did not become ready")
                time.sleep(0.5)
            # The certificate from Vault really serves mTLS.
            served = subprocess.run(["openssl", "s_client", "-connect", f"127.0.0.1:{grpc}", "-alpn", "h2", "-tls1_3", "-CAfile", out / "ca.crt", "-cert", out / "compliance.crt", "-cert_chain",
                                     out / "compliance.crt", "-key", out / "compliance.key", "-verify_return_error", "-verify_hostname", "compliance"], input=b"", capture_output=True, timeout=15)
            self.assertIn(b"Verify return code: 0 (ok)", served.stdout, served.stderr[-500:])
        finally:
            process.terminate()
            process.wait(20)

    def test_the_wrapper_never_evaluates_values(self):
        file = self.folder / "tricky.env"
        file.write_text("A_KEY=$(touch /tmp/never) `id` 'x' \"y\"=z\nB_KEY=2")
        output = run(HERE / "run-with-secrets.sh", file, "sh", "-c", 'printf "%s|%s" "$A_KEY" "$B_KEY"')
        self.assertEqual(output, "$(touch /tmp/never) `id` 'x' \"y\"=z|2")


if __name__ == "__main__":
    unittest.main()
