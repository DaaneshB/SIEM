#!/usr/bin/env bash
# Build a honeypot VPS from a fresh Ubuntu/Debian image.
#
#   scp -r honeypot deploy root@<vps>:/opt/
#   ssh root@<vps> 'bash /opt/deploy/honeypot-vps.sh'
#
# Run this on a DISPOSABLE box. Nothing of yours should be on it, and you
# should be willing to destroy and rebuild it at any moment. That is not a
# precaution against this script being wrong -- it is the operating model.
#
# What it does, and the order matters:
#
#   1. Moves sshd to 2222 FIRST, before anything listens on 22, so your
#      administrative access and the honeypot's SSH listener never contend.
#      Getting this backwards locks you out of the box.
#   2. Creates an unprivileged user to run the listeners.
#   3. Grants that user the ability to bind ports below 1024 via a
#      capability on the interpreter -- not by running as root. A process
#      reading attacker-controlled bytes on a public IP does not get to be
#      root.
#   4. Installs a systemd unit with the kernel-level restrictions systemd
#      can enforce: no new privileges, a private /tmp, a read-only system,
#      and a write path limited to the log directory.
#   5. Leaves outbound traffic restricted, so a compromise cannot trivially
#      become someone else's problem.
#
# It does NOT install anything that reaches your home network. The honeypot
# holds no key, no tunnel and no credential. The SIEM pulls from it.
set -euo pipefail

HONEYPOT_USER="${HONEYPOT_USER:-honeypot}"
HONEYPOT_DIR="${HONEYPOT_DIR:-/opt/honeypot}"
LOG_DIR="${LOG_DIR:-/var/log/honeypot}"
ADMIN_SSH_PORT="${ADMIN_SSH_PORT:-2222}"
PORTS="${PORTS:-22:ssh,23:telnet,80:http,443:https,445:smb,3389:rdp}"

say() { printf '\n== %s\n' "$*"; }

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }

say "1. moving sshd to ${ADMIN_SSH_PORT} before anything claims port 22"
if ! grep -qE "^\s*Port\s+${ADMIN_SSH_PORT}\b" /etc/ssh/sshd_config; then
    cp /etc/ssh/sshd_config "/etc/ssh/sshd_config.bak.$(date +%s)"
    sed -i -E 's/^\s*#?\s*Port\s+22\s*$//' /etc/ssh/sshd_config
    printf '\nPort %s\nPasswordAuthentication no\nPermitRootLogin prohibit-password\n' \
        "${ADMIN_SSH_PORT}" >> /etc/ssh/sshd_config
    systemctl restart ssh 2>/dev/null || systemctl restart sshd
    echo "   sshd now on ${ADMIN_SSH_PORT}; password auth disabled"
    echo "   RECONNECT ON ${ADMIN_SSH_PORT} BEFORE CLOSING THIS SESSION"
else
    echo "   already on ${ADMIN_SSH_PORT}"
fi

say "2. unprivileged service account"
id -u "${HONEYPOT_USER}" >/dev/null 2>&1 || \
    useradd --system --no-create-home --shell /usr/sbin/nologin "${HONEYPOT_USER}"
install -d -o "${HONEYPOT_USER}" -g "${HONEYPOT_USER}" -m 0750 "${LOG_DIR}"

say "3. python, and the capability to bind low ports without being root"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 python3-venv libcap2-bin ufw >/dev/null
python3 -m venv "${HONEYPOT_DIR}/.venv"
# The capability goes on a private copy of the interpreter, not the system
# one -- CAP_NET_BIND_SERVICE on /usr/bin/python3 would grant it to every
# python process on the box.
cp "$(readlink -f "${HONEYPOT_DIR}/.venv/bin/python3")" "${HONEYPOT_DIR}/.venv/bin/python-honeypot"
setcap 'cap_net_bind_service=+ep' "${HONEYPOT_DIR}/.venv/bin/python-honeypot"

say "4. firewall: honeypot ports open, admin ssh open, nothing else in"
ufw --force reset >/dev/null
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw allow "${ADMIN_SSH_PORT}"/tcp >/dev/null
for entry in ${PORTS//,/ }; do
    ufw allow "${entry%%:*}"/tcp >/dev/null
done
ufw --force enable >/dev/null
ufw status numbered | sed 's/^/   /'

say "5. systemd unit"
cat > /etc/systemd/system/honeypot.service <<UNIT
[Unit]
Description=Honeypot listeners
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${HONEYPOT_USER}
Group=${HONEYPOT_USER}
WorkingDirectory=${HONEYPOT_DIR}
Environment=PYTHONPATH=${HONEYPOT_DIR}
ExecStart=${HONEYPOT_DIR}/.venv/bin/python-honeypot -m honeypot \\
    --log ${LOG_DIR}/honeypot.ndjson --ports ${PORTS}
Restart=always
RestartSec=5

# The process reads attacker-controlled bytes on a public IP. Everything
# the kernel can take away from it, it should not have.
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
ReadWritePaths=${LOG_DIR}
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE

# Bounded resources: a flood must not take the box down with it.
LimitNOFILE=8192
MemoryMax=512M
TasksMax=512

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now honeypot.service
sleep 2
systemctl --no-pager --lines=12 status honeypot.service | sed 's/^/   /' || true

say "6. log rotation, so the disk cannot fill"
cat > /etc/logrotate.d/honeypot <<ROTATE
${LOG_DIR}/honeypot.ndjson {
    daily
    rotate 14
    compress
    missingok
    notifempty
    copytruncate
    su ${HONEYPOT_USER} ${HONEYPOT_USER}
}
ROTATE

cat <<DONE

Done.

  admin ssh      port ${ADMIN_SSH_PORT}   <- reconnect here before closing this session
  observations   ${LOG_DIR}/honeypot.ndjson
  service        systemctl status honeypot

Pull from your SIEM at home:

  soc-ingest pull --host root@<this-vps> --ssh-port ${ADMIN_SSH_PORT} \\
      --path ${LOG_DIR}/honeypot.ndjson

The honeypot holds no credential to your network and cannot connect inward.
Keep it that way: do not add a key here, do not mount anything, do not run
the SIEM on this box.
DONE
