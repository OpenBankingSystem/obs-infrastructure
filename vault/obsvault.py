#!/usr/bin/env python3
"""Configure Vault for the OBS services described in services.json. Needs only the Python standard library and openssl.

  check      compare services.json with the variables the services really read
  configure  create mounts, certificate authorities, roles, policies and AppRoles (safe to repeat)
  secrets    generate the missing secrets; existing values are never changed
  agent      write the Vault Agent configuration of one service

configure and secrets use VAULT_ADDR, VAULT_TOKEN and optionally VAULT_CACERT.
"""
import argparse
import base64
import json
import os
import pathlib
import re
import secrets
import ssl
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
KV, ROOT_CA, ISSUING_CA = "obs", "obs-pki-root", "obs-pki"
SENSITIVE = re.compile(r"(^|_)(PASSWORD|SECRET|TOKEN|KEY|CERTIFICATE|CA)(_|$)")


def load():
    return json.loads((HERE / "services.json").read_text())


def tls_variables(entry):
    """A prefix stands for PREFIX_CERTIFICATE, PREFIX_PRIVATE_KEY and PREFIX_CA; a list names them explicitly."""
    return entry if isinstance(entry, list) else [f"{entry}_CERTIFICATE", f"{entry}_PRIVATE_KEY", f"{entry}_CA"]


def check(inventory, repositories):
    problems = []
    for repository in sorted(repositories.glob("obs-*/")):
        used = set()
        for source in [*repository.glob("src/main/resources/application*.yml"), *repository.glob("app/src/main/resources/application*.yml")]:
            used |= {name for name in re.findall(r"\$\{([A-Z][A-Z0-9_]*)", source.read_text()) if SENSITIVE.search(name)}
        used -= set(inventory["notSecret"])
        known = set()
        services = [service for service in inventory["services"].values() if service["repository"] == repository.name]
        for service in services:
            for entries in service["identities"].values():
                for entry in entries:
                    known |= set(tls_variables(entry))
            for name, kind in service["secrets"].items():
                known |= {f"{name}_PRIVATE_KEY", f"{name}_PUBLIC_CERTIFICATE"} if kind == "jwt" else {name}
        problems += [f"{repository.name}: {name} is not in services.json" for name in sorted(used - known)]
        problems += [f"{repository.name}: {name} is in services.json but the service does not read it"
                     for name in sorted(known - used) if services and not name.endswith("_CA")]
    return problems


class Vault:
    def __init__(self):
        self.address = os.environ["VAULT_ADDR"].rstrip("/")
        self.token = os.environ["VAULT_TOKEN"]
        self.context = ssl.create_default_context(cafile=os.environ.get("VAULT_CACERT")) if self.address.startswith("https") else None

    def call(self, method, path, body=None, missing=False):
        request = urllib.request.Request(f"{self.address}/v1/{path}", method=method, headers={"X-Vault-Token": self.token},
                                         data=None if body is None else json.dumps(body).encode())
        try:
            with urllib.request.urlopen(request, context=self.context, timeout=30) as response:
                content = response.read()
                return json.loads(content) if content else {}
        except urllib.error.HTTPError as error:
            if missing and error.code == 404:
                return None
            # Vault's error list names paths and rules, never secret values.
            raise SystemExit(f"Vault refused {method} {path}: {error.code} {error.read().decode()[:300]}") from None


def dns_names(name, service):
    """Only the service's own names. A shared suffix would authorize sibling services."""
    names = [name, service["repository"]]
    namespace = service.get("namespace")
    if namespace:
        if not re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", namespace):
            raise ValueError("Invalid service namespace")
        names.append(f"{name}.{namespace}.svc.cluster.local")
    return names


def configure(vault, inventory):
    mounts = vault.call("GET", "sys/mounts")
    if f"{KV}/" not in mounts:
        vault.call("POST", f"sys/mounts/{KV}", {"type": "kv", "options": {"version": "2"}})
    for mount, ttl in ((ROOT_CA, "87600h"), (ISSUING_CA, "17520h")):
        if f"{mount}/" not in mounts:
            vault.call("POST", f"sys/mounts/{mount}", {"type": "pki", "config": {"max_lease_ttl": ttl}})
    if f"{ROOT_CA}/" not in mounts:
        vault.call("POST", f"{ROOT_CA}/root/generate/internal", {"common_name": "OBS Workload Root", "key_type": "ec", "key_bits": 384, "ttl": "87600h", "max_path_length": 1})
    if f"{ISSUING_CA}/" not in mounts:
        request = vault.call("POST", f"{ISSUING_CA}/intermediate/generate/internal", {"common_name": "OBS Workload Issuing CA", "key_type": "ec", "key_bits": 384})
        signed = vault.call("POST", f"{ROOT_CA}/root/sign-intermediate", {"csr": request["data"]["csr"], "ttl": "17520h", "max_path_length": 0,
                                                                         "exclude_cn_from_sans": True})
        vault.call("POST", f"{ISSUING_CA}/intermediate/set-signed", {"certificate": signed["data"]["certificate"]})
    if "approle/" not in vault.call("GET", "sys/auth"):
        vault.call("POST", "sys/auth/approle", {"type": "approle"})
    for name, service in inventory["services"].items():
        rules = [f'path "{KV}/data/services/{name}" {{ capabilities = ["read"] }}', f'path "{ROOT_CA}/cert/ca" {{ capabilities = ["read"] }}']
        rules += [f'path "{KV}/data/shared/{shared}" {{ capabilities = ["read"] }}' for shared in shared_names(service)]
        for identity in service["identities"]:
            # One role per identity: the certificate can carry this SPIFFE ID and these host names only.
            vault.call("POST", f"{ISSUING_CA}/roles/{identity}", {
                "allowed_uri_sans": [f"spiffe://{inventory['trustDomain']}/{identity}"], "allowed_domains": dns_names(name, service),
                "allow_bare_domains": True, "allow_subdomains": False, "allow_localhost": False, "allow_any_name": False,
                "allow_wildcard_certificates": False, "allow_ip_sans": False, "enforce_hostnames": True, "require_cn": True,
                "key_type": "ec", "key_bits": 384, "key_usage": ["DigitalSignature"], "server_flag": True, "client_flag": True, "ttl": inventory["certificateTtl"],
                "max_ttl": inventory["certificateTtl"], "no_store": False})
            rules.append(f'path "{ISSUING_CA}/issue/{identity}" {{ capabilities = ["update"] }}')
        vault.call("PUT", f"sys/policies/acl/obs-{name}", {"policy": "\n".join(rules)})
        vault.call("POST", f"auth/approle/role/obs-{name}", {"token_policies": [f"obs-{name}"], "token_ttl": "1h", "token_max_ttl": "24h", "token_no_default_policy": False,
                                                            "secret_id_num_uses": 1, "secret_id_ttl": "10m"})
    print(f"Configured {len(inventory['services'])} services")


def shared_names(service):
    return sorted({kind.split(":", 1)[1] for kind in service["secrets"].values() if kind.startswith("shared:")})


def create_secrets(vault, inventory):
    created, external = 0, []

    def merge(path, wanted):
        nonlocal created
        stored = vault.call("GET", f"{KV}/data/{path}", missing=True)
        # A deleted secret answers 404 as well, but its metadata remains: never replace it silently.
        if stored is None and vault.call("GET", f"{KV}/metadata/{path}", missing=True) is not None:
            raise SystemExit(f"{KV}/{path} was deleted. Restore it with 'vault kv undelete' or remove its metadata deliberately")
        values, version = (stored["data"]["data"], stored["data"]["metadata"]["version"]) if stored else ({}, 0)
        added = {name: make() for name, make in wanted.items() if name not in values}
        if added:
            vault.call("POST", f"{KV}/data/{path}", {"options": {"cas": version}, "data": {**values, **added}})
            created += len(added)
        return {**values, **added}

    for shared in sorted({shared for service in inventory["services"].values() for shared in shared_names(service)}):
        merge(f"shared/{shared}", {"value": key32})
    for name, service in inventory["services"].items():
        wanted = {}
        for variable, kind in service["secrets"].items():
            if kind == "password":
                wanted[variable] = lambda: secrets.token_hex(32)
            elif kind == "key32":
                wanted[variable] = key32
        values = merge(f"services/{name}", wanted) if wanted or any(kind != "password" for kind in service["secrets"].values()) else {}
        for variable, kind in service["secrets"].items():
            if kind == "jwt" and f"{variable}_PRIVATE_KEY" not in values:
                private, certificate, identifier = jwt_material()
                merge(f"services/{name}", {f"{variable}_PRIVATE_KEY": lambda: private, f"{variable}_PUBLIC_CERTIFICATE": lambda: certificate, f"{variable}_KEY_ID": lambda: identifier})
            elif kind.startswith("external") and variable not in values:
                external.append(f"{KV}/services/{name} {variable}")
    print(f"Created {created} secrets")
    for item in external:
        print(f"Set by hand when the integration is used: {item}")


def key32():
    return base64.b64encode(secrets.token_bytes(32)).decode()


def jwt_material():
    """Signing key of access tokens (ES384). It lives long and is replaced by a planned rotation, so PKI does not issue it."""
    with tempfile.TemporaryDirectory() as folder:
        private, certificate = pathlib.Path(folder) / "jwt.key", pathlib.Path(folder) / "jwt.crt"
        subprocess.run(["openssl", "req", "-x509", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1", "-noenc", "-sha384", "-days", "730", "-subj", "/CN=obs-access-token",
                        "-keyout", private, "-out", certificate], check=True, capture_output=True)
        return private.read_text(), certificate.read_text(), secrets.token_hex(16)


def agent(inventory, name, address, directory, credentials, on_change, ca):
    """Certificates go to files, everything else to one NAME=value file read by run-with-secrets.sh."""
    service = inventory["services"][name]
    directory = directory.rstrip("/")
    lines = []
    for variable, kind in service["secrets"].items():
        lookup = f'{{{{ with secret "{KV}/data/services/{name}" }}}}'
        if kind.startswith("shared:"):
            lines.append(f'{{{{ with secret "{KV}/data/shared/{kind[7:]}" }}}}{variable}={{{{ .Data.data.value }}}}{{{{ end }}}}')
        elif kind == "jwt":
            lines.append(f'{lookup}{{{{ .Data.data.{variable}_PRIVATE_KEY | writeToFile "{directory}/jwt.key" "" "" "0400" }}}}'
                         f'{{{{ .Data.data.{variable}_PUBLIC_CERTIFICATE | writeToFile "{directory}/jwt.crt" "" "" "0444" }}}}{variable}_KEY_ID={{{{ .Data.data.{variable}_KEY_ID }}}}{{{{ end }}}}')
            lines += [f"{variable}_PRIVATE_KEY={directory}/jwt.key", f"{variable}_PUBLIC_CERTIFICATE={directory}/jwt.crt"]
        elif kind == "external-file":
            file = f"{directory}/{variable.lower()}.pem"
            lines.append(f'{lookup}{{{{ if .Data.data.{variable} }}}}{{{{ .Data.data.{variable} | writeToFile "{file}" "" "" "0400" }}}}{variable}={file}{{{{ end }}}}{{{{ end }}}}')
        elif kind == "external":
            lines.append(f'{lookup}{{{{ if .Data.data.{variable} }}}}{variable}={{{{ .Data.data.{variable} }}}}{{{{ end }}}}{{{{ end }}}}')
        else:
            lines.append(f"{lookup}{variable}={{{{ .Data.data.{variable} }}}}{{{{ end }}}}")
    blocks = []
    hook = f'\n  exec {{ command = ["/bin/sh", "-c", {json.dumps(on_change)}] }}' if on_change else ""

    def template(contents, destination, mode, run=""):
        blocks.append(f'template {{\n  destination = "{destination}"\n  perms = "{mode}"\n  error_on_missing_key = false{run}\n  contents = <<EOT\n{contents}\nEOT\n}}')

    if service["identities"]:
        template(f'{{{{ with secret "{ROOT_CA}/cert/ca" }}}}{{{{ .Data.certificate }}}}{{{{ end }}}}', f"{directory}/ca.crt", "0444")
    for identity, entries in service["identities"].items():
        file = f"{directory}/{identity}"
        hosts = ",".join(dns_names(name, service))
        template(f'{{{{ with pkiCert "{ISSUING_CA}/issue/{identity}" "common_name={service["repository"]}" "alt_names={hosts}" '
                 f'"uri_sans=spiffe://{inventory["trustDomain"]}/{identity}" "ttl={inventory["certificateTtl"]}" "private_key_format=pkcs8" }}}}'
                 f'{{{{ .Cert }}}}{{{{ .CA }}}}{{{{ .Key | writeToFile "{file}.key" "" "" "0400" }}}}{{{{ end }}}}', f"{file}.crt", "0444", hook)
        for entry in entries:
            certificate, private, authority = tls_variables(entry)
            lines += [f"{certificate}={file}.crt", f"{private}={file}.key", f"{authority}={directory}/ca.crt"]
    template("\n".join(lines), f"{directory}/service.env", "0400", hook)
    trust = f'\n  ca_cert = "{ca}"' if ca else ""
    return "\n".join([f'# Generated by obsvault.py for {name}. Do not edit.', f'vault {{\n  address = "{address}"{trust}\n}}',
                      f'auto_auth {{\n  method "approle" {{\n    config = {{\n      role_id_file_path = "{credentials}/role_id"\n      secret_id_file_path = "{credentials}/secret_id"\n'
                      f'      remove_secret_id_file_after_reading = true\n    }}\n  }}\n}}',
                      'template_config {\n  exit_on_retry_failure = true\n  static_secret_render_interval = "5m"\n}', *blocks]) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check").add_argument("--repositories", type=pathlib.Path, default=HERE.parents[1])
    commands.add_parser("configure")
    commands.add_parser("secrets")
    generate = commands.add_parser("agent")
    generate.add_argument("service")
    generate.add_argument("--address", required=True)
    generate.add_argument("--ca", help="CA file that verifies Vault itself")
    generate.add_argument("--directory", default="/run/obs", help="memory-backed directory shared with the service")
    generate.add_argument("--credentials", default="/run/vault")
    generate.add_argument("--on-change", help="shell command after a rotation, for example one that restarts the service")
    arguments = parser.parse_args()
    inventory = load()
    if arguments.command == "check":
        problems = check(inventory, arguments.repositories)
        print("\n".join(problems) or "Every sensitive variable is in services.json")
        sys.exit(1 if problems else 0)
    if arguments.command == "agent":
        if arguments.service not in inventory["services"]:
            raise SystemExit("Unknown service. Known: " + ", ".join(inventory["services"]))
        print(agent(inventory, arguments.service, arguments.address, arguments.directory, arguments.credentials, arguments.on_change, arguments.ca), end="")
        return
    {"configure": configure, "secrets": create_secrets}[arguments.command](Vault(), inventory)


if __name__ == "__main__":
    main()
