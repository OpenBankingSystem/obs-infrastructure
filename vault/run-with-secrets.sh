#!/bin/sh
# Starts a service with the secrets Vault Agent rendered: run-with-secrets.sh /run/obs/service.env java -jar app.jar
# Values are read literally, never evaluated by the shell.
set -eu
file="$1"; shift
waited=0
until [ -s "$file" ]; do
  [ "$waited" -lt "${OBS_SECRETS_TIMEOUT:-60}" ] || { echo "Vault Agent did not render $file" >&2; exit 1; }
  waited=$((waited + 1)); sleep 1
done
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in
    [A-Z]*=*) name="${line%%=*}"; export "$name=${line#*=}" ;;
    "") ;;
    *) echo "Unexpected line in $file" >&2; exit 1 ;;
  esac
done < "$file"
exec "$@"
