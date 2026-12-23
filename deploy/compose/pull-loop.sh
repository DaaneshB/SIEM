#!/bin/sh
# Pull the VPS honeypot and IPS logs into the store, every SOC_PULL_INTERVAL
# seconds. Run by the `puller` service in docker-compose.yml.
#
# The key arrives as a compose secret, which is a bind mount carrying the
# host file's permissions; from a Windows host that is 0777 and ssh refuses
# it. It is copied to a 0600 file this process owns.
set -u
: "${SOC_PULL_HOST:?set SOC_PULL_HOST, e.g. socpull@198.51.100.10}"
INTERVAL="${SOC_PULL_INTERVAL:-300}"
PORT="${SOC_PULL_SSH_PORT:-2222}"
STATE="${SOC_PULL_STATE:-/var/lib/soc/pull-state.json}"

KEY="$(mktemp)"
install -m 0600 /run/secrets/vps_key "$KEY"
mkdir -p "$HOME/.ssh" && chmod 0700 "$HOME/.ssh"
if [ -s /run/secrets/vps_known_hosts ]; then
    # Pinned host key: no trust-on-first-use.
    install -m 0600 /run/secrets/vps_known_hosts "$HOME/.ssh/known_hosts"
fi

while :; do
    soc-ingest pull --host "$SOC_PULL_HOST" --ssh-port "$PORT" \
        --identity "$KEY" --state "$STATE" --source honeypot
    soc-ingest pull --host "$SOC_PULL_HOST" --ssh-port "$PORT" \
        --identity "$KEY" --state "$STATE" --source ips
    sleep "$INTERVAL"
done
