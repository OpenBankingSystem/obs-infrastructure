#!/usr/bin/env python3
"""Build every OBS repository the way the CI does: only with the sibling repositories it declares.

  verify [REPOSITORY...]   build and test clean copies on this computer (default: all)
  workflows                write the CI and dependency update settings into every repository
  siblings REPOSITORY      print the declared siblings
  pin [REPOSITORY...]      record the published commits that every build uses (default: all); review and commit the result
  clone REPOSITORY         fetch the siblings of a repository at exactly the recorded commits, into the current folder
"""
import argparse
import concurrent.futures
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
BANKING = HERE.parents[1]
MESSAGING = ["obs-tls", "obs-audit-service", "obs-messaging-contract", "obs-messaging"]
PINS = HERE / "pins.json"
ORGANIZATION = "https://github.com/OpenBankingSystem/"
COMMIT = re.compile(r"[0-9a-f]{40}")
SKIPPED = shutil.ignore_patterns("target", ".git", "node_modules", ".local", "__pycache__")


def load():
    declared = json.loads((HERE / "repositories.json").read_text())
    return {name: [sibling for item in items for sibling in (MESSAGING if item == "@messaging" else [item])] for name, items in declared.items()}


def interfaces():
    """Web interfaces and the npm script that checks their types."""
    return json.loads((HERE / "interfaces.json").read_text())


def pins():
    recorded = json.loads(PINS.read_text())
    if wrong := [name for name, commit in recorded.items() if not COMMIT.fullmatch(commit)]:
        raise SystemExit("A pin must be a full commit: " + ", ".join(wrong))
    return recorded


def pin(names, source=ORGANIZATION):
    recorded, missing = pins(), []
    for name in names:
        answer = subprocess.run(["git", "ls-remote", f"{source}{name}.git", "refs/heads/main"], capture_output=True, text=True,
                                env=dict(os.environ, GIT_TERMINAL_PROMPT="0"))
        commit = answer.stdout.split("\t")[0]
        if answer.returncode or not COMMIT.fullmatch(commit):
            missing.append(name)
        elif recorded.get(name) != commit:
            print(f"{name}: {source}{name}/compare/{recorded[name]}...{commit}" if name in recorded else f"{name}: {commit}")
            recorded[name] = commit
    PINS.write_text(json.dumps(dict(sorted(recorded.items())), indent=2) + "\n")
    if missing:
        print("Not published, so not pinned: " + ", ".join(missing))
    return not missing


def clone(name, siblings, folder, source=ORGANIZATION):
    """A branch can change between two builds of the same service; a commit cannot."""
    recorded = pins()
    if missing := [sibling for sibling in siblings if sibling not in recorded]:
        raise SystemExit(f"{name}: no recorded commit for {', '.join(missing)}. Publish them, then run: repositories.py pin")
    for sibling in siblings:
        target = folder / sibling
        for command in (["init", "--quiet", str(target)], ["-C", str(target), "fetch", "--quiet", "--depth", "1", f"{source}{sibling}.git", recorded[sibling]],
                        ["-C", str(target), "checkout", "--quiet", "--detach", "FETCH_HEAD"]):
            subprocess.run(["git", *command], check=True)
        actual = subprocess.run(["git", "-C", str(target), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        if actual != recorded[sibling]:
            raise SystemExit(f"{sibling}: expected {recorded[sibling]}, got {actual}")
        print(f"{sibling} {actual}")


def install(folder, name, environment, log):
    """Repositories without verify.sh are plain Maven projects; libraries must be installed for the others."""
    script = folder / name / "scripts/verify.sh"
    commands = [["bash", script]] if script.is_file() else [["mvn", "-B", "-ntp", "-f", folder / "obs-tls/pom.xml", "install", "-DskipTests"]] * (name != "obs-tls") + (
        [["mvn", "-B", "-ntp", "-f", folder / "obs-messaging-contract/pom.xml", "install", "-DskipTests"]] if name == "obs-messaging" else []) + [
        ["mvn", "-B", "-ntp", "-f", folder / name / "pom.xml", "verify"]]
    for command in commands:
        if subprocess.run([str(part) for part in command], cwd=folder / name, env=environment, stdout=log, stderr=log).returncode:
            return False
    return True


def verify(name, siblings, logs):
    started = time.monotonic()
    # Copies on the same volume are instant on APFS. The Maven cache is copied without OBS artifacts,
    # so an undeclared sibling cannot be found by accident.
    with tempfile.TemporaryDirectory(prefix=f"{name}-", dir=pathlib.Path.home() / ".cache") as temporary:
        folder = pathlib.Path(temporary)
        for repository in [name, *siblings]:
            shutil.copytree(BANKING / repository, folder / repository, ignore=SKIPPED)
        cache = folder / "m2"
        subprocess.run(["cp", *(["-Rc"] if platform.system() == "Darwin" else ["-a", "--reflink=auto"]), pathlib.Path.home() / ".m2/repository", cache], check=True)
        shutil.rmtree(cache / "ua/obs", ignore_errors=True)
        environment = dict(os.environ, MAVEN_ARGS=f"-Dmaven.repo.local={cache}")
        if platform.system() == "Darwin":
            # Docker Desktop listens on a user socket; Testcontainers mounts the one inside its virtual machine.
            environment.setdefault("TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE", "/var/run/docker.sock")
            environment.setdefault("DOCKER_HOST", subprocess.run(["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"], check=True, capture_output=True, text=True).stdout.strip())
        log_file = logs / f"{name}.log"
        with log_file.open("w") as log:
            passed = install(folder, name, environment, log)
    return name, passed, time.monotonic() - started, log_file


def verify_all(names, repositories, parallel):
    logs = pathlib.Path(tempfile.mkdtemp(prefix="obs-ci-logs-"))
    (pathlib.Path.home() / ".cache").mkdir(exist_ok=True)
    failed = []
    with concurrent.futures.ThreadPoolExecutor(parallel) as pool:
        for future in concurrent.futures.as_completed([pool.submit(verify, name, repositories[name], logs) for name in names]):
            name, passed, seconds, log = future.result()
            print(f"{'PASS' if passed else 'FAIL'} {name} {seconds:.0f}s{'' if passed else f'  {log}'}", flush=True)
            failed += [] if passed else [name]
    print(f"{len(names) - len(failed)} of {len(names)} repositories passed")
    return not failed


WORKFLOW = """# Generated by obs-infrastructure/ci/repositories.py. Change it there.
name: verify
on:
  push:
    branches: [main]
  pull_request:
  # New vulnerabilities are published for code that has not changed.
  schedule:
    - cron: "{minute} 3 * * 1"
permissions:
  contents: read
concurrency:
  group: verify-${{{{ github.ref }}}}
  cancel-in-progress: true
jobs:
  verify:
    uses: OpenBankingSystem/obs-infrastructure/.github/workflows/{workflow}.yml@{reference}
    with:
      repository: {name}
      infrastructure: {reference}
{inputs}"""

UPDATES = """# Generated by obs-infrastructure/ci/repositories.py. Change it there.
version: 2
updates:
"""
# A malicious release is usually noticed within days; security updates do not wait.
UPDATE = """  - package-ecosystem: {ecosystem}
    directory: /
    schedule:
      interval: weekly
    cooldown:
      default-days: 7
    open-pull-requests-limit: 5
    groups:
      minor-and-patch:
        update-types: [minor, patch]
"""
# Built from source at the commits in obs-infrastructure/ci/pins.json.
OWN = """    ignore:
      - dependency-name: "ua.obs:*"
"""


def updates(folder):
    found = [("maven", (folder / "pom.xml").is_file()), ("npm", (folder / "package.json").is_file()), ("docker", (folder / "Dockerfile").is_file())]
    # The generated workflow follows pins.json, so its version is not updated here.
    return UPDATES + "".join(UPDATE.format(ecosystem=ecosystem) + (OWN if ecosystem == "maven" else "") for ecosystem, present in found if present)


def workflows(repositories, banking=BANKING):
    reference = pins().get("obs-infrastructure", "main")
    if reference == "main":
        print("Warning: obs-infrastructure is not pinned, so workflows follow its main branch")
    settings = {name: ("service", f"      image: {str((banking / name / 'Dockerfile').is_file()).lower()}\n") for name in repositories}
    settings |= {name: ("interface", f"      types: {script}\n") for name, script in interfaces().items()}
    for number, (name, (workflow, inputs)) in enumerate(settings.items()):
        folder = banking / name / ".github"
        (folder / "workflows").mkdir(parents=True, exist_ok=True)
        (folder / "workflows/verify.yml").write_text(WORKFLOW.format(minute=number % 60, workflow=workflow, reference=reference, name=name, inputs=inputs))
        (folder / "dependabot.yml").write_text(updates(banking / name))
    print(f"Wrote {len(settings)} workflows")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("verify")
    run.add_argument("names", nargs="*")
    run.add_argument("--parallel", type=int, default=2)
    commands.add_parser("workflows")
    commands.add_parser("siblings").add_argument("name")
    commands.add_parser("clone").add_argument("name")
    commands.add_parser("pin").add_argument("names", nargs="*")
    arguments = parser.parse_args()
    repositories = load()
    if arguments.command == "workflows":
        workflows(repositories)
    elif arguments.command == "siblings":
        print(" ".join(repositories[arguments.name]))
    elif arguments.command == "clone":
        clone(arguments.name, repositories[arguments.name], pathlib.Path.cwd())
    elif arguments.command == "pin":
        publishable = ["obs-infrastructure", *repositories]
        if unknown := set(arguments.names) - set(publishable):
            raise SystemExit("Unknown repositories: " + ", ".join(sorted(unknown)))
        sys.exit(0 if pin(arguments.names or publishable) else 1)
    else:
        unknown = set(arguments.names) - set(repositories)
        if unknown:
            raise SystemExit("Unknown repositories: " + ", ".join(sorted(unknown)))
        sys.exit(0 if verify_all(arguments.names or list(repositories), repositories, arguments.parallel) else 1)


if __name__ == "__main__":
    main()
