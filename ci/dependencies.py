#!/usr/bin/env python3
"""Look for known vulnerabilities in what the OBS repositories ship, in the public OSV database (https://osv.dev).

  scan [REPOSITORY...]   fail on a high or critical vulnerability without a valid exception (default: all repositories)

Java: the resolved runtime dependencies, so the libraries of a service must be installed in the local Maven repository first.
Web interfaces: package-lock.json; build tools are reported but only shipped packages fail the check.
Only names and versions of public packages are sent. Operating system packages of the container images are not covered.
"""
import argparse
import concurrent.futures
import datetime
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
BANKING = HERE.parents[1]
API = "https://api.osv.dev/v1/"
EXCEPTIONS = HERE / "accepted-vulnerabilities.json"
LONGEST_EXCEPTION = datetime.timedelta(days=90)
FAILING = ("CRITICAL", "HIGH", "UNKNOWN")
LISTED = re.compile(r"^\s+([\w.-]+):([\w.-]+):[\w.-]+:(?:[\w.-]+:)?([\w.+-]+):(compile|runtime)\b")


def maven(folder, offline):
    with tempfile.TemporaryDirectory() as temporary:
        output = pathlib.Path(temporary) / "dependencies"
        # Modules of one service find each other only after compilation, unless somebody has installed them before.
        compiled = ["compile"] if "<modules>" in (folder / "pom.xml").read_text() else []
        command = ["mvn", "-B", "-ntp", "-q", *(["-o"] if offline else []), "-f", str(folder / "pom.xml"), *compiled, "dependency:list", "-DincludeScope=runtime",
                   f"-DoutputFile={output}", "-DappendOutput=true"]
        run = subprocess.run(command, capture_output=True, text=True)
        if run.returncode or not output.is_file():
            raise SystemExit(f"{folder.name}: Maven cannot list the dependencies\n{run.stdout[-1500:]}")
        return parse_maven(output.read_text())


def parse_maven(text):
    found = set()
    for line in text.splitlines():
        match = LISTED.match(re.sub(r"\x1b\[[0-9;]*m", "", line))
        # Our own libraries are private names to the database and are scanned through their dependencies.
        if match and match[1] != "ua.obs":
            found.add(("Maven", f"{match[1]}:{match[2]}", match[3], True))
    return found


def npm(lock):
    found = {}
    for path, package in json.loads(lock.read_text())["packages"].items():
        if "node_modules/" not in path or package.get("link") or "version" not in package:
            continue
        key = ("npm", package.get("name") or path.rpartition("node_modules/")[2], package["version"])
        found[key] = found.get(key, False) or not (package.get("dev") or package.get("devOptional"))
    return {(*key, shipped) for key, shipped in found.items()}


def packages(folder, offline=False):
    found = set()
    if (folder / "pom.xml").is_file():
        found |= maven(folder, offline)
    if (folder / "package-lock.json").is_file():
        found |= npm(folder / "package-lock.json")
    if not found:
        raise SystemExit(f"{folder.name}: no dependencies were found, so nothing was checked")
    return found


def request(path, body=None):
    """The check must not pass because the database did not answer."""
    for attempt in range(4):
        try:
            data = None if body is None else json.dumps(body).encode()
            call = urllib.request.Request(API + path, data, {"Content-Type": "application/json", "User-Agent": "dependency-check"})
            with urllib.request.urlopen(call, timeout=30) as answer:
                return json.load(answer)
        except (urllib.error.URLError, TimeoutError, ConnectionError) as failure:
            if isinstance(failure, urllib.error.HTTPError) and failure.code < 500 and failure.code != 429 or attempt == 3:
                raise SystemExit(f"The vulnerability database is unavailable: {failure}")
            time.sleep(2 ** attempt)


def vulnerable(names):
    """{(ecosystem, name, version): [identifiers]}"""
    names, found = sorted(names), {}
    for start in range(0, len(names), 500):
        pending = [(name, None) for name in names[start:start + 500]]
        while pending:
            queries = [{"package": {"ecosystem": name[0], "name": name[1]}, "version": name[2], **({"page_token": token} if token else {})} for name, token in pending]
            results = request("querybatch", {"queries": queries})["results"]
            if len(results) != len(pending):
                raise SystemExit("The vulnerability database gave an incomplete answer")
            following = []
            for (name, _), result in zip(pending, results):
                found.setdefault(name, []).extend(item["id"] for item in result.get("vulns", []))
                if result.get("next_page_token"):
                    following.append((name, result["next_page_token"]))
            pending = following
    return {name: identifiers for name, identifiers in found.items() if identifiers}


def severity(details):
    """Unrated advisories count as serious until somebody looks at them."""
    named = str((details.get("database_specific") or {}).get("severity", "")).upper()
    return {"MODERATE": "MEDIUM"}.get(named, named) if named in ("CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW") else "UNKNOWN"


def fixed(details, name):
    return sorted({event["fixed"] for affected in details.get("affected", []) if affected.get("package", {}).get("name") == name[1]
                   for ranges in affected.get("ranges", []) if ranges.get("type") != "GIT" for event in ranges.get("events", []) if "fixed" in event})


def exceptions(path, today):
    """{(identifier, package): reason}. An exception needs a reason and ends by itself."""
    valid = {}
    for item in json.loads(path.read_text()):
        until = datetime.date.fromisoformat(item["until"])
        if not str(item.get("reason", "")).strip() or until > today + LONGEST_EXCEPTION:
            raise SystemExit(f"{item['id']}: an exception needs a reason and at most {LONGEST_EXCEPTION.days} days")
        if until >= today:
            valid[item["id"], item["package"]] = item["reason"]
    return valid


def scan(repositories, offline):
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        used = dict(zip(repositories, pool.map(lambda name: packages(BANKING / name, offline), repositories)))
    accepted = exceptions(EXCEPTIONS, datetime.date.today())
    where, shipped = {}, set()
    for repository, found in used.items():
        for *name, ships in found:
            where.setdefault(tuple(name), []).append(repository)
            if ships:
                shipped.add(tuple(name))
    print(f"{len(where)} packages in {len(used)} repositories")
    findings = vulnerable(where)
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        identifiers = sorted({identifier for items in findings.values() for identifier in items})
        details = dict(zip(identifiers, pool.map(lambda identifier: request("vulns/" + identifier), identifiers)))
    failed = 0
    for name, items in sorted(findings.items()):
        for identifier in sorted(set(items)):
            if details[identifier].get("withdrawn"):
                continue
            level, names = severity(details[identifier]), {identifier, *details[identifier].get("aliases", [])}
            reason = next((accepted[known, name[1]] for known in names if (known, name[1]) in accepted), None)
            serious = level in FAILING and name in shipped and reason is None
            failed += serious
            note = f"accepted: {reason}" if reason else "" if name in shipped else "build tool"
            print(f"{'FAIL' if serious else 'note'} {level:8} {name[1]} {name[2]} {' '.join(sorted(names))} fixed in {', '.join(fixed(details[identifier], name)) or '-'}"
                  f" [{len(where[name])}: {', '.join(where[name][:4])}{'…' if len(where[name]) > 4 else ''}] {details[identifier].get('summary', '')[:90]} {note}".rstrip())
    print(f"{failed} serious vulnerabilities" if failed else "No serious known vulnerabilities")
    return not failed


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("scan")
    run.add_argument("names", nargs="*")
    run.add_argument("--offline", action="store_true", help="Maven uses only its local repository")
    arguments = parser.parse_args()
    declared = json.loads((HERE / "repositories.json").read_text())
    known = [*declared, *json.loads((HERE / "interfaces.json").read_text())]
    if unknown := set(arguments.names) - set(known):
        raise SystemExit("Unknown repositories: " + ", ".join(sorted(unknown)))
    sys.exit(0 if scan(arguments.names or known, arguments.offline) else 1)


if __name__ == "__main__":
    main()
