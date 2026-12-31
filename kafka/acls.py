#!/usr/bin/env python3
"""Kafka access of the OBS services, described in topics.json. Changes nothing by itself.

  check   compare topics.json with the services that use Kafka, the consumer groups they are configured with, and Vault
  render  print kafka-acls.sh commands for an administrator to review and run
"""
import argparse
import json
import pathlib
import re
import shlex
import sys

HERE = pathlib.Path(__file__).resolve().parent
BANK = "@bank"


def load():
    """Topic name -> writers and readers, with obs.x.{v1,v2} expanded."""
    topics = {}
    for name, access in json.loads((HERE / "topics.json").read_text())["topics"].items():
        prefix, _, versions = name.partition("{")
        for version in versions.rstrip("}").split(","):
            topics[prefix + version] = access
    return topics


def check(topics, repositories, vault):
    problems = []
    listed = {name for access in topics.values() for name in [*access["writers"], *access["readers"]]} - {BANK}
    using = {}
    for repository in repositories.glob("obs-*/"):
        for source in [*repository.glob("src/main/resources/application.yml"), *repository.glob("app/src/main/resources/application.yml")]:
            text = source.read_text()
            if re.search(r"^  kafka:$", text, re.M):
                using[repository.name] = text
    problems += [f"{name} uses Kafka but is not in topics.json" for name in sorted(using.keys() - listed)]
    problems += [f"{name} is in topics.json but does not use Kafka" for name in sorted(listed - using.keys())]
    certified = {service["repository"] for service in vault["services"].values() if service["identities"]}
    problems += [f"{name} has no workload certificate in vault/services.json" for name in sorted(listed - certified)]
    for name, text in using.items():
        granted = {group for access in topics.values() for group in access["readers"].get(name, [])}
        # Groups of the onboarding command protocol are fixed in obs-messaging-contract, not in the configuration.
        configured = set(re.findall(r"^\s+(?:group|group-id|consumer-group): *\$\{[A-Z_]+:([a-z0-9-]+)\}", text, re.M))
        problems += [f"{name}: consumer group {group} has no read access" for group in sorted(configured - granted)]
    return problems


def principal(name, bank):
    return f"User:{bank}" if name == BANK else f"User:CN={name}"


def render(topics, bootstrap, admin, bank):
    base = ["kafka-acls.sh", "--bootstrap-server", bootstrap, "--command-config", admin, "--add", "--allow-principal"]
    commands = {}
    for topic, access in topics.items():
        for writer in access["writers"]:
            commands[shlex.join([*base, principal(writer, bank), "--operation", "Write", "--topic", topic])] = None
        for reader, groups in access["readers"].items():
            commands[shlex.join([*base, principal(reader, bank), "--operation", "Read", "--topic", topic])] = None
            for group in groups:
                commands[shlex.join([*base, principal(reader, bank), "--operation", "Read", "--group", group])] = None
    return list(commands)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check").add_argument("--repositories", type=pathlib.Path, default=HERE.parents[1])
    generate = commands.add_parser("render")
    generate.add_argument("--bootstrap-server", required=True)
    generate.add_argument("--command-config", required=True, help="client settings of the Kafka administrator")
    generate.add_argument("--bank-principal", required=True, help="certificate subject of the bank connector, for example CN=bank-connector")
    arguments = parser.parse_args()
    topics = load()
    if arguments.command == "render":
        print("\n".join(render(topics, arguments.bootstrap_server, arguments.command_config, arguments.bank_principal)))
        return
    problems = check(topics, arguments.repositories, json.loads((HERE.parent / "vault/services.json").read_text()))
    print("\n".join(problems) or "Every service that uses Kafka has exactly the listed access and a certificate")
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
