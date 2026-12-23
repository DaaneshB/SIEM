#!/usr/bin/env bash
# Build a honeypot VPS from a fresh Ubuntu/Debian image.
#
#   scp -r honeypot deploy root@<vps>:/opt/
#   ssh root@<vps> 'bash /opt/deploy/honeypot-vps.sh'
#
# With the IPS in front (step 7), also copy a Linux ipsd binary and its rules:
#
#   docker build -t ipsd -f IPS/ipsd/Dockerfile IPS          # on your machine
#   docker create --name ipsd-x ipsd && docker cp ipsd-x:/usr/local/bin/ipsd ./ipsd
#   docker rm ipsd-x
#   ssh root@<vps> mkdir -p /opt/ipsd
#   scp ipsd IPS/Configurations/rules.json IPS/ipsd/deploy/ipsd.service root@<vps>:/opt/ipsd/
#
# Rerunnable: every step is idempotent and the services are restarted at the
# end of each run, so a redeploy picks up new code and unit changes.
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
#   3. Grants that user the ability to bind ports below 1024 via an ambient
#      capability in the unit -- not by running as root. A process reading
#      attacker-controlled bytes on a public IP does not get to be root.
#   4. Installs a systemd unit with the kernel-level restrictions systemd
#      can enforce: no new privileges, a private /tmp, a read-only system,
#      and a write path limited to the log directory.
#   5. Rejects every NEW outbound connection the service account makes, so
#      a compromise of the listener cannot trivially become someone else's
#      problem. Replies to inbound connections are unaffected; the rest of
#      the box (apt, NTP, DNS) can still reach out. See step 4b.
#
#   7. Installs ipsd in front of the listeners (alert mode), when a binary
#      was copied to ${IPSD_DIR}. Its log lands under /var/log/ipsd, where
#      `soc-ingest pull --source ips` reads it.
#   8. Creates `socpull`, the read-only account the SIEM pulls as: in the
#      log groups, no root, and `restrict` on its key (no forwarding, no pty).
#
# It does NOT install anything that reaches your home network. The honeypot
# holds no key, no tunnel and no credential. The SIEM pulls from it.
#
# Settings (environment):
#   ADMIN_CIDR     who may reach admin ssh, e.g. 198.51.100.7/32. Default:
#                  anyone (key-only). Strongly recommended.
#   INSTALL_IPSD   auto (default: if ${IPSD_DIR}/ipsd exists) | yes | no
#   IPSD_MODE      alert (default) | block
#   PULL_USER      socpull
set -euo pipefail

HONEYPOT_USER="${HONEYPOT_USER:-honeypot}"
HONEYPOT_DIR="${HONEYPOT_DIR:-/opt/honeypot}"
LOG_DIR="${LOG_DIR:-/var/log/honeypot}"
ADMIN_SSH_PORT="${ADMIN_SSH_PORT:-2222}"
PORTS="${PORTS:-22:ssh,23:telnet,80:http,443:https,445:smb,3389:rdp}"
ADMIN_CIDR="${ADMIN_CIDR:-}"
IPSD_DIR="${IPSD_DIR:-/opt/ipsd}"
INSTALL_IPSD="${INSTALL_IPSD:-auto}"
IPSD_MODE="${IPSD_MODE:-alert}"
PULL_USER="${PULL_USER:-socpull}"
# The address this script is being run from. Allowlisted in the IPS, so a
# block can never take out the session that deployed it.
# Empty when there is no SSH session: a provider console, or sudo, which
# drops SSH_CLIENT.
DEPLOY_PEER="${SSH_CLIENT:-}"
DEPLOY_PEER="${DEPLOY_PEER%% *}"

say() { printf '\n== %s\n' "$*"; }

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }

listening_on() { ss -Hltn "sport = :$1" 2>/dev/null | grep -q .; }

say "1. moving sshd to ${ADMIN_SSH_PORT} before anything claims port 22"
# Password auth is about to be disabled. Without a key already installed that
# is a lockout, so refuse rather than find out from the next login attempt.
if [ ! -s /root/.ssh/authorized_keys ]; then
    echo "   /root/.ssh/authorized_keys is empty or missing." >&2
    echo "   Install your public key first (ssh-copy-id root@<vps>), then rerun." >&2
    exit 1
fi
# Settings go in a drop-in that sorts first, not at the end of sshd_config.
# sshd keeps the FIRST value it reads for most keywords, and Debian/Ubuntu
# read sshd_config.d/*.conf from an Include at the top of the file -- so a
# cloud image's 50-cloud-init.conf saying "PasswordAuthentication yes" beat
# the line this script used to append, silently leaving passwords enabled.
DROPIN=/etc/ssh/sshd_config.d/00-honeypot-admin.conf
if grep -qE '^\s*Include\s+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config; then
    SSHD_TARGET="${DROPIN}"
    install -d -m 0755 /etc/ssh/sshd_config.d
else
    # Older image without the Include: the main file is the only place.
    SSHD_TARGET=/etc/ssh/sshd_config
fi
if ! grep -qsE "^\s*Port\s+${ADMIN_SSH_PORT}\b" "${SSHD_TARGET}"; then
    cp /etc/ssh/sshd_config "/etc/ssh/sshd_config.bak.$(date +%s)"
    # Port is cumulative, not first-wins: an explicit "Port 22" anywhere
    # would keep sshd on 22 alongside the new port.
    sed -i -E 's/^\s*Port\s+22\s*$//' /etc/ssh/sshd_config
    printf '\nPort %s\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin prohibit-password\n' \
        "${ADMIN_SSH_PORT}" >> "${SSHD_TARGET}"
fi
sshd -t || { echo "   sshd config invalid -- NOT restarting; fix it and rerun" >&2; exit 1; }
# Ubuntu 22.10+ starts sshd by socket activation: ssh.socket owns the
# listening port, and restarting ssh.service alone leaves it on 22. The
# socket unit is regenerated from sshd_config on daemon-reload.
if systemctl is-active --quiet ssh.socket 2>/dev/null; then
    systemctl daemon-reload
    systemctl restart ssh.socket
fi
systemctl restart ssh 2>/dev/null || systemctl restart sshd
sleep 1
if ! listening_on "${ADMIN_SSH_PORT}"; then
    echo "   sshd is NOT listening on ${ADMIN_SSH_PORT}. Stopping before anything" >&2
    echo "   takes port 22 -- your current session is still your way in." >&2
    exit 1
fi
if listening_on 22; then
    echo "   something still listens on 22 (sshd?); the honeypot could not bind it." >&2
    ss -Hltnp 'sport = :22' >&2 || true
    exit 1
fi
echo "   sshd on ${ADMIN_SSH_PORT}; password auth disabled; 22 is free"
echo "   RECONNECT ON ${ADMIN_SSH_PORT} IN A NEW WINDOW BEFORE CLOSING THIS ONE"

say "2. unprivileged service account"
id -u "${HONEYPOT_USER}" >/dev/null 2>&1 || \
    useradd --system --no-create-home --shell /usr/sbin/nologin "${HONEYPOT_USER}"
install -d -o "${HONEYPOT_USER}" -g "${HONEYPOT_USER}" -m 0750 "${LOG_DIR}"

say "3. python"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 python3-venv ufw >/dev/null
python3 -m venv "${HONEYPOT_DIR}/.venv"
# No file capability on a copied interpreter any more. The unit grants
# CAP_NET_BIND_SERVICE as an ambient capability, which reaches this process
# only. The copy it replaces was world-executable with the capability set,
# so any local user could bind low ports with it, and it was never refreshed
# when apt patched python.
if [ -e "${HONEYPOT_DIR}/.venv/bin/python-honeypot" ]; then
    rm -f "${HONEYPOT_DIR}/.venv/bin/python-honeypot"
    echo "   removed the old capability-bearing interpreter copy"
fi

say "4. firewall: honeypot ports open, admin ssh open, nothing else in"
ufw --force reset >/dev/null
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
if [ -n "${ADMIN_CIDR}" ]; then
    # 2222 is the first port scanners try after 22.
    ufw allow from "${ADMIN_CIDR}" to any port "${ADMIN_SSH_PORT}" proto tcp >/dev/null
    echo "   admin ssh limited to ${ADMIN_CIDR}"
else
    ufw allow "${ADMIN_SSH_PORT}"/tcp >/dev/null
    echo "   WARNING: admin ssh open to the internet (key-only). Set ADMIN_CIDR to limit it."
fi
for entry in ${PORTS//,/ }; do
    ufw allow "${entry%%:*}"/tcp >/dev/null
done

say "4b. egress: the service account may answer, never initiate"
# ufw has no per-user rules, so this goes in its raw rule files. conntrack
# state NEW means replies to an attacker's inbound connection still flow;
# what is refused is the listener opening a connection of its own -- a
# reverse shell, a scan, a download -- if it is ever compromised.
# The chain is named per address family: before6.rules has no
# ufw-before-output, and naming it there makes ip6tables-restore fail, which
# fails `ufw enable` and stops this script under set -e.
for pair in /etc/ufw/before.rules:ufw-before-output /etc/ufw/before6.rules:ufw6-before-output; do
    rules="${pair%%:*}"
    chain="${pair#*:}"
    EGRESS_RULE="-A ${chain} -m owner --uid-owner ${HONEYPOT_USER} -m conntrack --ctstate NEW -j REJECT"
    [ -f "${rules}" ] || continue
    if ! grep -qF -- "--uid-owner ${HONEYPOT_USER}" "${rules}"; then
        # Insert before the last COMMIT, which closes the *filter table.
        tac "${rules}" | awk -v rule="${EGRESS_RULE}" \
            '!done && /^COMMIT/ {print; print rule; print "# honeypot egress block (honeypot-vps.sh)"; done=1; next} {print}' \
            | tac > "${rules}.new"
        mv "${rules}.new" "${rules}"
    fi
done

ufw --force enable >/dev/null
ufw reload >/dev/null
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
# The package IS ${HONEYPOT_DIR} (scp -r honeypot /opt/), so the import root
# is its parent. PYTHONPATH=${HONEYPOT_DIR} made "import honeypot" fail and
# the unit crash-loop under Restart=always.
Environment=PYTHONPATH=$(dirname "${HONEYPOT_DIR}")
# Startup lines reach the journal when printed, not when a buffer fills.
Environment=PYTHONUNBUFFERED=1
ExecStart=${HONEYPOT_DIR}/.venv/bin/python3 -m honeypot \\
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
SystemCallFilter=@system-service
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
ProtectProc=invisible
# Group-readable logs, so the pull account (step 8) can read them.
UMask=0027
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
systemctl enable honeypot.service >/dev/null 2>&1
# restart, not `enable --now`: on a rerun the service is already running and
# `--now` would leave the old code and unit in place.
systemctl restart honeypot.service
sleep 2
systemctl --no-pager --lines=12 status honeypot.service | sed 's/^/   /' || true

say "6. log rotation, so the disk cannot fill"
# `create`, not `copytruncate`: the honeypot opens the log per write, so a
# moved file is never written to again, and copytruncate loses whatever lands
# between the copy and the truncate. `delaycompress` keeps yesterday's file at
# honeypot.ndjson.1, uncompressed, with its old inode -- which is what lets
# `soc-ingest pull` finish it from the stored offset after a rotation instead
# of losing the records written since the last pull.
#
# `maxsize` rotates early under a flood, but logrotate only looks when it
# runs, so the timer below runs it hourly. The service also refuses writes
# past HONEYPOT_MAX_LOG_BYTES (1 GiB) as a last line, and says so in the
# journal.
cat > /etc/logrotate.d/honeypot <<ROTATE
${LOG_DIR}/honeypot.ndjson {
    daily
    maxsize 200M
    rotate 14
    compress
    delaycompress
    missingok
    notifempty
    create 0640 ${HONEYPOT_USER} ${HONEYPOT_USER}
    su ${HONEYPOT_USER} ${HONEYPOT_USER}
}
ROTATE
mkdir -p /etc/systemd/system/logrotate.timer.d
cat > /etc/systemd/system/logrotate.timer.d/hourly.conf <<'TIMER'
[Timer]
OnCalendar=
OnCalendar=hourly
TIMER
systemctl daemon-reload
systemctl restart logrotate.timer 2>/dev/null || true
logrotate --debug /etc/logrotate.d/honeypot >/dev/null 2>&1 \
    || echo "   warning: logrotate rejected /etc/logrotate.d/honeypot; run logrotate -d on it"

say "7. ipsd in front of the listeners"
IPSD_BIN_SRC="${IPSD_DIR}/ipsd"
if [ "${INSTALL_IPSD}" = "no" ]; then
    echo "   skipped (INSTALL_IPSD=no)"
elif [ ! -f "${IPSD_BIN_SRC}" ] || [ ! -f "${IPSD_DIR}/rules.json" ]; then
    if [ "${INSTALL_IPSD}" = "yes" ]; then
        echo "   ${IPSD_BIN_SRC} or ${IPSD_DIR}/rules.json missing; see the header for how to build it" >&2
        exit 1
    fi
    echo "   skipped: no ${IPSD_BIN_SRC}. The honeypot runs without an IPS in front."
    echo "   See the top of this script for how to build and copy it."
else
    apt-get install -y -qq libpcap0.8 iptables ipset conntrack >/dev/null 2>&1 \
        || apt-get install -y -qq libpcap0.8t64 iptables ipset conntrack >/dev/null
    id -u ipsd >/dev/null 2>&1 || \
        useradd --system --no-create-home --shell /usr/sbin/nologin ipsd
    install -m 0755 "${IPSD_BIN_SRC}" /usr/local/bin/ipsd
    install -D -m 0644 "${IPSD_DIR}/rules.json" /etc/ipsd/rules.json
    if [ -f "${IPSD_DIR}/ipsd.service" ]; then
        install -m 0644 "${IPSD_DIR}/ipsd.service" /etc/systemd/system/ipsd.service
    fi
    [ -f /etc/systemd/system/ipsd.service ] || {
        echo "   ${IPSD_DIR}/ipsd.service missing (IPS/ipsd/deploy/ipsd.service)" >&2; exit 1; }
    # The operator's addresses are never blockable. ipsd refuses block mode
    # on a live interface without them.
    ALLOW="${ADMIN_CIDR}"
    if [ -n "${DEPLOY_PEER}" ]; then ALLOW="${ALLOW:+${ALLOW},}${DEPLOY_PEER}"; fi
    if [ "${IPSD_MODE}" = "block" ] && [ -z "${ALLOW}" ]; then
        echo "   IPSD_MODE=block needs ADMIN_CIDR (or running this over ssh)" >&2
        exit 1
    fi
    install -d -m 0755 /etc/systemd/system/ipsd.service.d
    cat > /etc/systemd/system/ipsd.service.d/10-honeypot.conf <<IPSDCONF
[Service]
Environment=IPS_MODE=${IPSD_MODE}
Environment=IPS_CONFIRM_BLOCK=1
Environment=IPS_FIREWALL=ipset
Environment=IPS_ALLOWED_IPS=${ALLOW}
# No push: nothing on this box listens for it, and the SIEM pulls instead.
Environment=IPS_SIEM_EMIT=0
Environment=IPS_LOG_FILE=/var/log/ipsd/ips_events.log
LogsDirectory=ipsd
LogsDirectoryMode=0750
UMask=0027
IPSDCONF
    cat > /etc/logrotate.d/ipsd <<'ROTATE'
/var/log/ipsd/ips_events.log {
    daily
    maxsize 200M
    rotate 14
    compress
    delaycompress
    missingok
    notifempty
    create 0640 ipsd ipsd
    su ipsd ipsd
}
ROTATE
    systemctl daemon-reload
    systemctl enable ipsd.service >/dev/null 2>&1
    systemctl restart ipsd.service
    sleep 2
    systemctl --no-pager --lines=8 status ipsd.service | sed 's/^/   /' || true
    echo "   ipsd: mode ${IPSD_MODE}, allowlist ${ALLOW:-<none>}, log /var/log/ipsd/ips_events.log"
fi

say "8. ${PULL_USER}: the read-only account the SIEM pulls as"
# The pull used to log in as root with an unrestricted key, to a box this
# design assumes will be compromised. This account can read the logs and
# nothing else: no root, no sudo, and `restrict` on its keys turns off port,
# agent and X11 forwarding and pty allocation.
id -u "${PULL_USER}" >/dev/null 2>&1 || \
    useradd --system --create-home --shell /bin/sh "${PULL_USER}"
usermod -a -G "${HONEYPOT_USER}" "${PULL_USER}"
if id -u ipsd >/dev/null 2>&1; then usermod -a -G ipsd "${PULL_USER}"; fi
PULL_HOME="$(getent passwd "${PULL_USER}" | cut -d: -f6)"
install -d -o "${PULL_USER}" -g "${PULL_USER}" -m 0700 "${PULL_HOME}/.ssh"
PULL_KEYS="${PULL_KEYS:-/root/.ssh/authorized_keys}"
# Every plain key, re-prefixed with `restrict`. A line that already carries
# options (from=, command=) is skipped: whoever wrote it wanted that key
# limited, so it is not reused here.
grep -E '^(ssh-|ecdsa-|sk-)' "${PULL_KEYS}" | sed 's/^/restrict /' \
    > "${PULL_HOME}/.ssh/authorized_keys.new" || true
if [ -s "${PULL_HOME}/.ssh/authorized_keys.new" ]; then
    install -o "${PULL_USER}" -g "${PULL_USER}" -m 0600 \
        "${PULL_HOME}/.ssh/authorized_keys.new" "${PULL_HOME}/.ssh/authorized_keys"
else
    echo "   WARNING: no plain key in ${PULL_KEYS}; none installed for ${PULL_USER}." >&2
    echo "   Set PULL_KEYS to a file holding the pull key and rerun." >&2
fi
rm -f "${PULL_HOME}/.ssh/authorized_keys.new"
echo "   ${PULL_USER} can read ${LOG_DIR}$(id -u ipsd >/dev/null 2>&1 && echo ' and /var/log/ipsd')"

cat <<DONE

Done.

  admin ssh      port ${ADMIN_SSH_PORT}   <- reconnect here before closing this session
  observations   ${LOG_DIR}/honeypot.ndjson
  service        systemctl status honeypot

Pull from your SIEM at home, as ${PULL_USER} (never root):

  soc-ingest pull --host ${PULL_USER}@<this-vps> --ssh-port ${ADMIN_SSH_PORT} \\
      --path ${LOG_DIR}/honeypot.ndjson
  soc-ingest pull --host ${PULL_USER}@<this-vps> --ssh-port ${ADMIN_SSH_PORT} \\
      --source ips

Pin this host key before the first pull (the pull trusts on first use):

$(for k in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$k" 2>/dev/null; done | sed 's/^/  /')

The honeypot holds no credential to your network and cannot connect inward.
Keep it that way: do not add a key here, do not mount anything, do not run
the SIEM on this box.
DONE
