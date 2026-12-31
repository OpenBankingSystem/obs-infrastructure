import datetime
import io
import json
import pathlib
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

import dependencies
import images
import leaks
import repositories



def git(folder, *arguments):
    return subprocess.run(["git", "-C", str(folder), "-c", "user.name=test", "-c", "user.email=test@example.invalid", *arguments], check=True, capture_output=True, text=True).stdout.strip()


class PinsTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = pathlib.Path(temporary.name).resolve()
        self.source = f"file://{self.folder}/published/"
        self.library = self.folder / "published/obs-tls.git"
        self.library.mkdir(parents=True)
        git(self.library, "init", "--quiet", "--initial-branch=main")
        self.first = self.release("reviewed")
        patch = mock.patch.object(repositories, "PINS", self.folder / "pins.json")
        patch.start()
        self.addCleanup(patch.stop)
        repositories.PINS.write_text("{}")

    def release(self, text):
        (self.library / "code").write_text(text)
        git(self.library, "add", ".")
        git(self.library, "commit", "--quiet", "-m", text)
        return git(self.library, "rev-parse", "HEAD")

    def build(self, name):
        target = self.folder / name
        target.mkdir()
        repositories.clone("obs-payment-service", ["obs-tls"], target, self.source)
        return (target / "obs-tls/code").read_text()

    def test_a_build_uses_the_reviewed_commit_after_the_branch_has_moved(self):
        self.assertTrue(repositories.pin(["obs-tls"], self.source))
        self.release("not reviewed")
        self.assertEqual(self.build("one"), "reviewed")
        repositories.pin(["obs-tls"], self.source)
        self.assertEqual(self.build("two"), "not reviewed")

    def test_unpinned_unpublished_and_shortened_commits_are_refused(self):
        with self.assertRaisesRegex(SystemExit, "no recorded commit for obs-tls"):
            self.build("unpinned")
        self.assertFalse(repositories.pin(["obs-messaging"], self.source))
        self.assertEqual(json.loads(repositories.PINS.read_text()), {})
        for wrong in ("main", self.first[:12]):
            repositories.PINS.write_text(json.dumps({"obs-tls": wrong}))
            with self.assertRaisesRegex(SystemExit, "full commit"):
                repositories.pins()

    def test_generated_settings(self):
        for name in ("obs-payment-service", "obs-backofice-ui", "digital-banking-office"):
            (self.folder / name).mkdir()
        (self.folder / "obs-payment-service/pom.xml").touch()
        (self.folder / "obs-backofice-ui/package.json").touch()
        repositories.PINS.write_text(json.dumps({"obs-infrastructure": self.first}))
        repositories.workflows({"obs-payment-service": []}, self.folder)
        workflow = (self.folder / "obs-payment-service/.github/workflows/verify.yml").read_text()
        self.assertIn(f"service.yml@{self.first}", workflow)
        self.assertIn(f"infrastructure: {self.first}", workflow)
        self.assertNotIn("main\n", workflow.replace("branches: [main]", ""))
        self.assertIn("ua.obs:*", (self.folder / "obs-payment-service/.github/dependabot.yml").read_text())
        self.assertIn("package-ecosystem: npm", (self.folder / "obs-backofice-ui/.github/dependabot.yml").read_text())
        self.assertIn("interface.yml@", (self.folder / "obs-backofice-ui/.github/workflows/verify.yml").read_text())

    def test_every_action_and_declared_repository_is_exact(self):
        root = repositories.HERE.parent
        for file in (root / ".github/workflows").glob("*.yml"):
            for line in file.read_text().splitlines():
                if "uses:" in line:
                    self.assertRegex(line, r"@[0-9a-f]{40} # v", file.name)
        declared = repositories.load()
        self.assertEqual({sibling for siblings in declared.values() for sibling in siblings} - set(declared), set())


class DependenciesTest(unittest.TestCase):
    LOG4J = ("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1")

    def scan(self, *, severity="CRITICAL", shipped=True, accepted=(), found=("GHSA-1",), withdrawn=None):
        details = {"aliases": ["CVE-1"], "database_specific": {"severity": severity}, "withdrawn": withdrawn}
        with tempfile.NamedTemporaryFile("w", suffix=".json") as file, mock.patch.object(dependencies, "EXCEPTIONS", pathlib.Path(file.name)), \
                mock.patch.object(dependencies, "packages", return_value={(*self.LOG4J, shipped)}), \
                mock.patch.object(dependencies, "vulnerable", return_value={self.LOG4J: list(found)} if found else {}), \
                mock.patch.object(dependencies, "request", return_value=details), mock.patch("builtins.print"):
            json.dump(list(accepted), file)
            file.flush()
            return dependencies.scan(["obs-payment-service"], True)

    def test_serious_and_unrated_vulnerabilities_of_shipped_packages_fail(self):
        self.assertFalse(self.scan())
        self.assertFalse(self.scan(severity="HIGH"))
        self.assertFalse(self.scan(severity=""))
        self.assertTrue(self.scan(severity="MODERATE"))
        self.assertTrue(self.scan(shipped=False))
        self.assertTrue(self.scan(found=()))
        self.assertTrue(self.scan(withdrawn="2026-01-01"))

    def test_an_exception_covers_one_package_and_ends(self):
        def exception(until, package=self.LOG4J[1], reason="Not reachable"):
            return {"id": "CVE-1", "package": package, "reason": reason, "until": str(until)}
        today = datetime.date.today()
        self.assertTrue(self.scan(accepted=[exception(today)]))
        self.assertFalse(self.scan(accepted=[exception(today - datetime.timedelta(1))]))
        self.assertFalse(self.scan(accepted=[exception(today, "org.example:other")]))
        for wrong in (exception(today + datetime.timedelta(400)), exception(today, reason=" ")):
            with self.assertRaises(SystemExit):
                self.scan(accepted=[wrong])

    def test_maven_output(self):
        text = """
The following files have been resolved:
   ua.obs:obs-tls:jar:0.1.0-SNAPSHOT:compile -- module obs.tls
   org.apache.kafka:kafka-clients:jar:4.1.2:compile
   io.netty:netty-transport-native-epoll:jar:linux-x86_64:4.2.1.Final:runtime -- module x
"""
        self.assertEqual(dependencies.parse_maven(text), {("Maven", "org.apache.kafka:kafka-clients", "4.1.2", True),
                                                          ("Maven", "io.netty:netty-transport-native-epoll", "4.2.1.Final", True)})

    def test_lock_file(self):
        with tempfile.TemporaryDirectory() as folder:
            lock = pathlib.Path(folder) / "package-lock.json"
            lock.write_text(json.dumps({"packages": {"": {"name": "app", "version": "1"}, "node_modules/react": {"version": "19.0.0"},
                                                     "node_modules/vite": {"version": "6.0.0", "dev": True}, "node_modules/a/node_modules/@b/c": {"version": "1.0.0"},
                                                     "node_modules/copy": {"name": "vite", "version": "6.0.0"}}}))
            self.assertEqual(dependencies.npm(lock), {("npm", "react", "19.0.0", True), ("npm", "@b/c", "1.0.0", True), ("npm", "vite", "6.0.0", True)})

    def test_no_answer_is_not_a_pass(self):
        with mock.patch.object(dependencies.urllib.request, "urlopen", side_effect=dependencies.urllib.error.URLError("down")), mock.patch.object(dependencies.time, "sleep"):
            with self.assertRaisesRegex(SystemExit, "unavailable"):
                dependencies.request("querybatch", {})
        with tempfile.TemporaryDirectory() as folder, self.assertRaisesRegex(SystemExit, "nothing was checked"):
            dependencies.packages(pathlib.Path(folder))
        with mock.patch.object(dependencies, "request", return_value={"results": []}), self.assertRaisesRegex(SystemExit, "incomplete"):
            dependencies.vulnerable({self.LOG4J})

    def test_every_page_of_the_answer_is_read(self):
        pages = [{"results": [{"vulns": [{"id": "A"}], "next_page_token": "2"}]}, {"results": [{"vulns": [{"id": "B"}]}]}]
        with mock.patch.object(dependencies, "request", side_effect=pages):
            self.assertEqual(dependencies.vulnerable({self.LOG4J}), {self.LOG4J: ["A", "B"]})


class ImagesTest(unittest.TestCase):
    PINNED = "@sha256:" + "a" * 64

    def test_unpinned_and_root_images_are_refused(self):
        good = f"FROM node:22{self.PINNED} AS build\nRUN true\nFROM --platform=linux/amd64 nginx{self.PINNED}\nCOPY --from=build /a /b\nUSER 101:101\n"
        self.assertEqual(images.problems(good), [])
        self.assertEqual(images.problems(f"FROM a{self.PINNED} AS build\nFROM build\nUSER 1\n"), [])
        self.assertEqual(len(images.problems(good.replace("node:22" + self.PINNED, "node:22"))), 1)
        for user in ("", "USER 0", "USER root", "USER 0:0", "USER nginx"):
            self.assertEqual(len(images.problems(good.replace("USER 101:101", user))), 1, user)
        self.assertEqual(len(images.problems(f"FROM a{self.PINNED} AS build\nUSER 1\nFROM b{self.PINNED}\n")), 1, "an earlier stage does not count")

    def test_every_repository_here_passes(self):
        names = [name for name in [*repositories.load(), *repositories.interfaces()] if (repositories.BANKING / name).is_dir()]
        if names:
            self.assertTrue(images.main(names))


class LeaksTest(unittest.TestCase):
    KEY = b"-----BEGIN " + b"PRIVATE KEY-----\n" + b"A" * 64 + b"\n-----END PRIVATE KEY-----\n"

    def scan(self, name, data):
        with tempfile.TemporaryDirectory() as folder:
            file = pathlib.Path(folder) / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(data)
            return [reason for _, reason in leaks.scan([pathlib.Path(folder)])]

    @staticmethod
    def archive(name, data):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
        return buffer.getvalue()

    def test_secrets_are_found_in_files_and_archives(self):
        self.assertEqual(self.scan("server.pem", self.KEY), ["private key"])
        self.assertEqual(self.scan("store.p12", b"x"), ["key store"])
        self.assertEqual(self.scan("backup.tgz", self.archive("stack/tls/a.key", self.KEY)), ["private key"])
        self.assertEqual(self.scan("backup.tgz", self.archive("inner.tgz", self.archive("a.key", self.KEY))), ["private key"])
        self.assertEqual(self.scan("backup.tgz", self.archive("stack/.local/settings.json", b"{}")), ["local settings"])
        self.assertEqual(self.scan("backup.tgz", self.archive("service/.env", b"A=1")), ["local settings"])

    def test_ordinary_files_pass_and_unreadable_archives_do_not(self):
        self.assertEqual(self.scan("Keys.java", b'"-----BEGIN PRIVATE KEY-----\\n" + encoded'), [])
        self.assertEqual(self.scan("backup.tgz", self.archive("service/.env.example", b"A=")), [])
        self.assertEqual(len(self.scan("backup.tgz", b"broken")), 1)
        with mock.patch.object(leaks, "LARGEST", 1000):
            self.assertEqual(self.scan("large.log", b"x" * 1001), ["too large to check"])
            self.assertEqual(self.scan("backup.tgz", self.archive("large.log", b"x" * 1001)), ["too large to check"])


if __name__ == "__main__":
    unittest.main()
