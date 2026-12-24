#!/usr/bin/env bash
# Turn a fresh Ubuntu 24.04 VPS into the honeypot. Run it again at any time to
# change a setting or install new code; it ends in the same state.
#
# RUNBOOK.md, step 6b, has the commands to build ipsd, copy the files and run
# this. In short, as root on the VPS:
#
#   ADMIN_CIDR=198.51.100.7/32 PULL_KEY="$(cat pull_key.pub)" \
#       bash soc/deploy/honeypot-vps.sh
#
# Use a DISPOSABLE box: nothing of yours on it, and rebuilt without regret.
#
# What faces the internet, and as whom:
#
#   22, 23, 2323              Cowrie, user cowrie     (fake SSH and Telnet)
#   80, 443, 8080, 445, 3389  our listener, user honeypot
#   everything, read-only     ipsd, user ipsd         (watches, alerts)
#   62222                     the real SSH, from ADMIN_CIDR only
#
# What holds if Cowrie or the listener is taken over: it is an ordinary user,
# it cannot open any connection (not even to this machine), it can only fill
# its own disk, and nothing here knows a way to your network. ipsd opens a raw
# socket to see packets. In alert mode it can only receive on it and gives up
# the right to open another; in block mode it keeps that right, and packets
# sent through a raw socket pass by the firewall. The SIEM fetches the
# logs from outside, with a key that can only list and read log files.
#
# Settings. Those given once are kept in /etc/soc-vps/settings.
#   ADMIN_CIDR     required. Who may reach the real SSH, e.g.
#                  198.51.100.7/32. "any" leaves it open to everyone.
#   PULL_KEY       required. The public key the SIEM fetches logs with. Not
#                  your admin key.
#   ADMIN_SSH_PORT 62222
#   INSTALL_COWRIE yes | no (then our own listener answers on 22 and 23)
#   INSTALL_IPSD   yes | no
#   IPSD_MODE      alert | block (block needs ADMIN_CIDR other than "any")
#   DISK_GB        "honeypot:4 cowrie:8 ipsd:4". Only used when created.
#   CPU_PERCENT    50. Limit for all sensors together, 100 is one core. Some
#                  providers flag machines that are busy for long.
#   EGRESS_TARGET  1.1.1.1:443. Not kept. What the self-test calls to prove
#                  that root can reach the internet and the sensors cannot.
set -euo pipefail
umask 022

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SETTINGS=/etc/soc-vps/settings
# Your own way in. Used before sshd moves and again in the final rules.
allow_admin() {
    if [ "${ADMIN_CIDR}" = any ]; then
        ufw allow in "${ADMIN_SSH_PORT}/tcp" >/dev/null
    else
        ufw allow in from "${ADMIN_CIDR}" to any port "${ADMIN_SSH_PORT}" proto tcp >/dev/null
    fi
}
say() { printf '\n== %s\n' "$*"; }
note() { printf '   %s\n' "$*"; }
# Set while the sensors are stopped.
OFF=""
die() { printf '\nSTOPPED: %s\n%s' "$*" "${OFF}" >&2; exit 1; }

trap 'printf "STOPPED at line %s. Fix the cause and run this again.\n%s" "${LINENO}" "${OFF}" >&2' ERR

# ---------------------------------------------------------------------------
say "0. checks, before anything changes"
[ "$(id -u)" -eq 0 ] || die "run as root"
. /etc/os-release
[ "${ID}:${VERSION_ID}" = "ubuntu:24.04" ] || die "needs Ubuntu 24.04, this is ${PRETTY_NAME}"

# Its lines only set what the environment does not.
# shellcheck source=/dev/null
if [ -f "${SETTINGS}" ]; then . "${SETTINGS}"; fi
# Not set on the provider's console or under sudo.
: "${SSH_CLIENT:=}"
: "${ADMIN_CIDR:=}" "${PULL_KEY:=}" "${ADMIN_SSH_PORT:=62222}"
: "${INSTALL_COWRIE:=yes}" "${INSTALL_IPSD:=yes}" "${IPSD_MODE:=alert}"
: "${DISK_GB:=honeypot:4 cowrie:8 ipsd:4}" "${CPU_PERCENT:=50}"

if [ "${INSTALL_COWRIE}" = yes ]; then
    PORTS="80:http,443:https,8080:http,445:smb,3389:rdp"
else
    PORTS="22:ssh,23:telnet,2323:telnet,80:http,443:https,8080:http,445:smb,3389:rdp"
fi

[ -n "${ADMIN_CIDR}" ] || die "set ADMIN_CIDR to the address you connect from, e.g. ADMIN_CIDR=${SSH_CLIENT%% *}/32 (or ADMIN_CIDR=any)"
[[ "${ADMIN_SSH_PORT}" =~ ^[1-9][0-9]{1,4}$ && "${ADMIN_SSH_PORT}" -le 65535 && "${CPU_PERCENT}" =~ ^[0-9]{1,4}$ ]] \
    || die "ADMIN_SSH_PORT is a port number, CPU_PERCENT a number"
[[ " 22 23 2323 80 443 8080 445 3389 " != *" ${ADMIN_SSH_PORT} "* ]] || die "ADMIN_SSH_PORT ${ADMIN_SSH_PORT} is a honeypot port"
[[ "${INSTALL_COWRIE}${INSTALL_IPSD}" =~ ^(yes|no)(yes|no)$ ]] || die "INSTALL_* is yes or no"
[[ "${IPSD_MODE}" =~ ^(alert|block)$ ]] || die "IPSD_MODE is alert or block"
# One spelling from here on, the one ufw uses, so that rules can be compared.
ADMIN_CIDR="$(python3 - "${ADMIN_CIDR}" "${SSH_CLIENT%% *}" <<'PY'
import ipaddress, sys
cidr, peer = sys.argv[1:3]
if cidr != "any":
    try:
        network = ipaddress.ip_network(cidr)
    except ValueError as exc:
        sys.exit(f"   ADMIN_CIDR: {exc}")
    if peer and ipaddress.ip_address(peer) not in network:
        sys.exit(f"   you are connected from {peer}, which ADMIN_CIDR={cidr} would lock out")
    single = network.prefixlen == network.max_prefixlen
    # Everyone, however it was spelled.
    cidr = "any" if network.prefixlen == 0 else str(network.network_address if single else network)
print(cidr)
PY
)" || die "fix ADMIN_CIDR"
[ "${IPSD_MODE}" = alert ] || [ "${ADMIN_CIDR}" != any ] || die "IPSD_MODE=block needs a real ADMIN_CIDR"

# Some images bring firewall rules of their own. They come before ufw's, so
# one that turns port ${ADMIN_SSH_PORT} away would lock you out.
for tool in iptables ip6tables; do
    rules="$("${tool}" -S 2>/dev/null || true)"
    # Rules that turn packets away, directly or in a chain of their own.
    # ipsd's blocks, ufw's and fail2ban's chains are fine.
    refusing=""
    while true; do
        # Chains may lead to chains, so again until no new one turns up.
        found="$(sed -nE "s/^-A ([^ ]+) .*-j (DROP|REJECT${refusing:+|${refusing}})( .*)?\$/\1/p" <<<"${rules}" | grep -vE '^(ufw6?-|f2b-|INPUT$)' | sort -u | paste -sd'|' || true)"
        [ "${found}" != "${refusing}" ] || break
        refusing="${found}"
    done
    foreign="$(grep -E "^-A INPUT .*-j (DROP|REJECT${refusing:+|${refusing}})( |$)" <<<"${rules}" | grep -vE -- '--match-set|IPS Block' || true)"
    if grep -qx -- '-P INPUT DROP' <<<"${rules}" && ! grep -q -- '-j ufw6\?-' <<<"${rules}"; then
        die "this image's ${tool} turns away everything it has no rule for. Run '${tool} -P INPUT ACCEPT', remove the file that sets it, then run this again."
    fi
    [ -z "${foreign}" ] || die "this image has its own ${tool} rules, which would come before ufw's.
Remove these, and the file they are loaded from (often /etc/iptables/rules.v4
or rules.v6), then run this again. Only these: do not flush the whole chain.
$(sed "s/^-A/  ${tool} -D/" <<<"${foreign}")"
done
# The provider's console is the way back in when your address changes, and it
# asks for a password.
console_password=yes
[ "$(passwd -S root | cut -d' ' -f2)" = P ] || console_password=no
[ "${console_password}" = yes ] || note "WARNING: root has no password, so the provider's console will not let you in. Set one with: passwd root"
# iptables cannot see rules written for nftables directly. `inet ipsd` is ours.
if command -v nft >/dev/null && nft list ruleset 2>/dev/null \
    | grep -vE '^table ip6? (filter|nat|mangle|raw|security) ' | grep -E '^table ' | grep -qvE ' f2b-|^table inet ipsd '; then
    note "WARNING: this image has nftables rules of its own (nft list ruleset). If they turn port ${ADMIN_SSH_PORT} away, remove them first."
fi

# Password logins get switched off, so a key must be there already.
ssh-keygen -lf /root/.ssh/authorized_keys >/dev/null 2>&1 \
    || die "/root/.ssh/authorized_keys has no usable key: install your admin key first"
[[ "${PULL_KEY}" =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-[a-z0-9-]+)\ [A-Za-z0-9+/=]+(\ [^$'\n']*)?$ ]] \
    || die "set PULL_KEY to one public key line, made with: ssh-keygen -t ed25519 -f soc_pull"
! grep -qF "$(cut -d' ' -f2 <<<"${PULL_KEY}")" /root/.ssh/authorized_keys \
    || die "PULL_KEY is also an admin key of this server. Make a separate one."

for f in honeypot/__main__.py deploy/vps/soc-{logread,health,selftest} deploy/cowrie/{cowrie.cfg,cowrie.service,requirements.lock}; do
    [ -f "${SRC}/${f}" ] || die "${SRC}/${f} is missing: copy honeypot/ and deploy/ together"
done
if [ "${INSTALL_IPSD}" = yes ]; then
    for f in ipsd rules.json ipsd.service; do
        [ -f "${SRC}/ipsd/${f}" ] || die "${SRC}/ipsd/${f} is missing (see RUNBOOK step 6b), or set INSTALL_IPSD=no"
    done
fi

# Whoever holds 22 now must be sshd, which moves, or our own sensor.
holder="$(ss -Hltnp 'sport = :22' | grep -o '"[^"]*"' | sort -u | tr -d '"' | tr '\n' ' ' || true)"
for name in ${holder}; do
    case "${name}" in sshd|systemd|twistd|python3) ;; *) die "port 22 is used by ${name}" ;; esac
done
note "ok"

install -d -m 0755 /etc/soc-vps
for name in ADMIN_CIDR PULL_KEY ADMIN_SSH_PORT INSTALL_COWRIE INSTALL_IPSD IPSD_MODE DISK_GB CPU_PERCENT; do
    printf '[ -n "${%s:-}" ] || %s=%q\n' "${name}" "${name}" "${!name}"
done > "${SETTINGS}.new"
chmod 0600 "${SETTINGS}.new"
mv "${SETTINGS}.new" "${SETTINGS}"

# ---------------------------------------------------------------------------
say "1. packages"
export DEBIAN_FRONTEND=noninteractive
# A new image is still installing updates when you first log in; wait for it.
APT=(apt-get -o DPkg::Lock::Timeout=600 -qq)
for try in $(seq 40); do
    # The timeout above does not cover the lock that `update` takes.
    "${APT[@]}" update && break
    [ "${try}" -lt 40 ] || die "apt-get update keeps failing (above)"
    sleep 15
done
"${APT[@]}" install -y ufw logrotate unattended-upgrades iptables python3 python3-venv \
    libpcap0.8t64 nftables conntrack >/dev/null
# Security updates install themselves; the ones that need it restart the box.
cat > /etc/apt/apt.conf.d/52soc-vps <<'CONF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "09:30";
CONF
install -d /etc/systemd/journald.conf.d
# And not a second time into /var/log/syslog, which has no such limit.
printf '[Journal]\nSystemMaxUse=500M\nForwardToSyslog=no\n' > /etc/systemd/journald.conf.d/soc-vps.conf
systemctl restart systemd-journald
timedatectl set-timezone UTC

if [ "${INSTALL_IPSD}" = yes ]; then
    # Tried now, while the old sensors still run. Installed beside and renamed
    # in step 4: a running program cannot be overwritten.
    install -m 0755 "${SRC}/ipsd/ipsd" /usr/local/bin/ipsd.new
    [[ "$(/usr/local/bin/ipsd.new status --file /nonexistent 2>&1)" == "no health from ipsd"* ]] \
        || die "${SRC}/ipsd/ipsd does not start here or is too old (no \`status\`): build it again"
fi

# ---------------------------------------------------------------------------
say "2. the real SSH moves to ${ADMIN_SSH_PORT}"
if ufw status | grep -q '^Status: active'; then
    allow_admin
fi
grep -qE '^\s*Include\s+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config \
    || sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
# sshd adds up every Port line and keeps the FIRST value of everything else,
# so ours sorts first and all other Port and ListenAddress lines go.
OURS=/etc/ssh/sshd_config.d/00-honeypot-admin.conf
install -d -m 0755 /etc/ssh/sshd_config.d /run/sshd
for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
    if [ -f "$f" ] && [ "$f" != "${OURS}" ]; then
        sed -i -E 's/^(\s*(Port|ListenAddress)\s)/# moved by honeypot-vps.sh: \1/I' "$f"
    fi
done
[ ! -f "${OURS}" ] || cp -p "${OURS}" "${OURS}.before"
# Settings sshd rejects must not be there at its next restart.
# (The Port lines switched off above stay off, so without ours it is port 22.)
undo_sshd() { rm -f "${OURS}"; [ ! -f "${OURS}.before" ] || mv "${OURS}.before" "${OURS}"; }
cat > "${OURS}" <<CONF
# Written by honeypot-vps.sh on every run; edits here are lost.
Port ${ADMIN_SSH_PORT}
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
MaxStartups 10:30:60
CONF
sshd -t || { undo_sshd; die "the new sshd settings are invalid; sshd was not restarted.$([ -f "${OURS}" ] || echo " At its next start it uses port 22")"; }
effective="$(sshd -T)"
[ "$(grep -c '^port ' <<<"${effective}")" = 1 ] && grep -qx "port ${ADMIN_SSH_PORT}" <<<"${effective}" \
    && grep -qx 'passwordauthentication no' <<<"${effective}" \
    || { undo_sshd; die "another file in /etc/ssh overrides these settings; sshd was not restarted"; }
rm -f "${OURS}.before"
systemctl daemon-reload
# Ubuntu 24.04 lets systemd hold the port. Both units, so either way works.
if systemctl is-enabled --quiet ssh.socket 2>/dev/null; then systemctl restart ssh.socket; fi
systemctl restart ssh.service
sleep 1
ss -Hltn "sport = :${ADMIN_SSH_PORT}" | grep -q . \
    || die "sshd is not on ${ADMIN_SSH_PORT}. Keep this session open: it is your way in."
! ss -Hltnp 'sport = :22' | grep -qE '"(sshd|systemd)"' || die "sshd still holds port 22"
note "ok. Open a second window on port ${ADMIN_SSH_PORT} before you close this one."

# ---------------------------------------------------------------------------
say "3. accounts and log disks"
SENSORS=(honeypot)
[ "${INSTALL_COWRIE}" = no ] || SENSORS+=(cowrie)
[ "${INSTALL_IPSD}" = no ] || SENSORS+=(ipsd)
for user in honeypot cowrie ipsd; do
    id -u "${user}" >/dev/null 2>&1 \
        || useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "${user}"
done
# Root works in folders the sensors own below. A sensor that was taken over
# must not be running while it does.
OFF="The sensors and their health check stay off until a run completes.
"
# Nor may the health check, which would start it again; step 7 brings it back.
for unit in soc-health{,-clean}.{timer,service} {honeypot,cowrie,ipsd}.service; do
    systemctl stop "${unit}" 2>/dev/null || true
done
id -u socpull >/dev/null 2>&1 || useradd --system --user-group --create-home --shell /bin/sh socpull
usermod -G honeypot,cowrie,ipsd socpull

# Each sensor logs to a file system of its own, in one file of fixed size. A
# flood, or a sensor that was taken over, can fill that and nothing else.
install -d -m 0700 /var/lib/soc-disks
for entry in ${DISK_GB}; do
    name="${entry%%:*}"; size="${entry##*:}"
    [[ " ${SENSORS[*]} " == *" ${name} "* ]] || continue
    image="/var/lib/soc-disks/${name}.img"
    if [ ! -f "${image}" ]; then
        free="$(df --output=avail -BG /var/lib/soc-disks | tail -1 | tr -dc 0-9)"
        [ "${free}" -ge $((size + 5)) ] || die "${name} needs a ${size} GB log disk and only ${free} GB are free: set DISK_GB"
        # Allocated in full now, so the space is really there later.
        fallocate -l "${size}G" "${image}.new"
        mkfs.ext4 -q -F -m 0 "${image}.new"
        mv "${image}.new" "${image}"
    fi
    grep -qF "${image} " /etc/fstab \
        || echo "${image} /var/log/${name} ext4 loop,nodev,nosuid,noexec,nofail 0 2" >> /etc/fstab
    mkdir -p "/var/log/${name}"
    mountpoint -q "/var/log/${name}" || { systemctl daemon-reload; mount "/var/log/${name}"; }
    chown "${name}:${name}" "/var/log/${name}"
    chmod 0750 "/var/log/${name}"
done
note "$(df -h --output=target,size,used "${SENSORS[@]/#//var/log/}" | tail -n +2 | tr -s ' ' | tr '\n' ';')"

# ---------------------------------------------------------------------------
say "4. sensors"
cat > /etc/systemd/system/sensors.slice <<CONF
[Unit]
Description=All honeypot sensors together
[Slice]
CPUQuota=${CPU_PERCENT}%
CONF

install -d /opt/soc
rm -rf /opt/soc/honeypot.new
cp -r "${SRC}/honeypot" /opt/soc/honeypot.new
chown -R root:root /opt/soc/honeypot.new
chmod -R u=rwX,go=rX /opt/soc/honeypot.new
rm -rf /opt/soc/honeypot
mv /opt/soc/honeypot.new /opt/soc/honeypot

# Same lock-down as deploy/cowrie/cowrie.service; the reasons are there.
cat > /etc/systemd/system/honeypot.service <<UNIT
[Unit]
Description=Honeypot listeners (web, SMB, RDP)
After=network-online.target
Wants=network-online.target
RequiresMountsFor=/var/log/honeypot
StartLimitIntervalSec=0

[Service]
User=honeypot
Group=honeypot
Slice=sensors.slice
WorkingDirectory=/opt/soc
Environment=PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
ExecStart=/usr/bin/python3 -m honeypot --log /var/log/honeypot/honeypot.ndjson \\
    --status-file /var/log/honeypot/status.json --ports ${PORTS}
Restart=always
RestartSec=5
TimeoutStopSec=20
LogRateLimitIntervalSec=30
LogRateLimitBurst=200
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/log/honeypot
NoExecPaths=/var/log/honeypot /dev/shm
ProtectHome=yes
TemporaryFileSystem=/tmp:size=64M,mode=1777,noexec /var/tmp:size=64M,mode=1777,noexec
PrivateDevices=yes
ProtectClock=yes
ProtectHostname=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
ProtectProc=invisible
ProcSubset=pid
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_INET AF_INET6
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
SocketBindDeny=any
$(tr ',' '\n' <<<"${PORTS}" | sed 's/:.*//; s/^/SocketBindAllow=ipv4:tcp:/')
InaccessiblePaths=-/run/dbus -/run/systemd/resolve
UMask=0027
MemoryMax=512M
MemorySwapMax=0
TasksMax=512
LimitNOFILE=8192

[Install]
WantedBy=multi-user.target
UNIT

if [ "${INSTALL_COWRIE}" = yes ]; then
    # One folder per lock file. A half-finished install has no .complete.
    lock="${SRC}/deploy/cowrie/requirements.lock"
    version="$(sed -n 's/^cowrie==\([0-9.]*\).*/\1/p' "${lock}")-$(sha256sum "${lock}" | cut -c1-8)"
    venv="/opt/cowrie/${version}"
    if [ ! -f "${venv}/.complete" ]; then
        note "installing Cowrie ${version}"
        rm -rf "${venv}"
        install -d /opt/cowrie
        python3 -m venv "${venv}"
        # Ready-made packages with the expected hashes, or nothing: no code
        # runs during the install.
        "${venv}/bin/pip" install -q --disable-pip-version-check --no-cache-dir \
            --require-hashes --only-binary :all: -r "${lock}"
        # The service cannot write here, so the plugin list is made now.
        (cd / && "${venv}/bin/twistd" --help >/dev/null)
        touch "${venv}/.complete"
    fi
    ln -sfn "${version}" /opt/cowrie/current
    install -D -m 0644 "${SRC}/deploy/cowrie/cowrie.cfg" /etc/cowrie/cowrie.cfg
    install -m 0644 "${SRC}/deploy/cowrie/cowrie.service" /etc/systemd/system/cowrie.service
    # As cowrie, not as root: cowrie owns the folder above and could have put
    # a link here that makes root hand over something else.
    runuser -u cowrie -- sh -c 'umask 077; mkdir -p /var/log/cowrie/state/downloads' \
        || die "cannot create /var/log/cowrie/state"
elif [ -f /etc/systemd/system/cowrie.service ]; then
    systemctl disable --now cowrie.service >/dev/null 2>&1 || true
fi

if [ "${INSTALL_IPSD}" = yes ]; then
    mv /usr/local/bin/ipsd.new /usr/local/bin/ipsd
    install -D -m 0644 "${SRC}/ipsd/rules.json" /etc/ipsd/rules.json
    install -m 0644 "${SRC}/ipsd/ipsd.service" /etc/systemd/system/ipsd.service
    interface="$(ip -4 -o route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1)"
    [ -n "${interface}" ] || die "no default route, so no interface for ipsd to watch"
    allow="${ADMIN_CIDR#any}"
    peer="${SSH_CLIENT%% *}"
    allow="${allow}${allow:+${peer:+,}}${peer}"
    # Only blocking needs the right to change the firewall.
    caps="CAP_NET_RAW"
    # Only watching, it has no reason to send. ipsd itself makes its capture
    # socket receive-only (lockdown.rs); this is a second lock on the same door.
    send="SystemCallFilter=~sendto sendmsg sendmmsg"$'\n'"SystemCallErrorNumber=EPERM"
    if [ "${IPSD_MODE}" = block ]; then
        caps="CAP_NET_RAW CAP_NET_ADMIN"
        send="# blocking talks to the kernel through these calls"
    fi
    install -d /etc/systemd/system/ipsd.service.d
    cat > /etc/systemd/system/ipsd.service.d/10-honeypot.conf <<CONF
[Unit]
RequiresMountsFor=/var/log/ipsd
StartLimitIntervalSec=0
[Service]
Slice=sensors.slice
CPUWeight=200
Restart=always
Environment=IPS_INTERFACE=${interface}
Environment=IPS_MODE=${IPSD_MODE}
Environment=IPS_CONFIRM_BLOCK=1
Environment=IPS_FIREWALL=nftables
Environment=IPS_ALLOWED_IPS=${allow}
# Our listener speaks plain HTTP on 443, so here the web rules can read it.
Environment=IPS_EXTRA_PORTS=443:80
# Nothing here receives a push; the SIEM fetches the log.
Environment=IPS_SIEM_EMIT=0
Environment=IPS_LOG_FILE=/var/log/ipsd/ips_events.log
Environment=TZ=UTC
AmbientCapabilities=
AmbientCapabilities=${caps}
CapabilityBoundingSet=
CapabilityBoundingSet=${caps}
LogsDirectoryMode=0750
UMask=0027
${send}
SocketBindDeny=any
PrivateTmp=no
TemporaryFileSystem=/tmp:size=64M,mode=1777,noexec /var/tmp:size=64M,mode=1777,noexec
TimeoutStopSec=20
LogRateLimitIntervalSec=30
LogRateLimitBurst=200
NoExecPaths=/var/log/ipsd /dev/shm
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
InaccessiblePaths=-/run/dbus -/run/systemd/resolve
MemoryMax=512M
MemorySwapMax=0
TasksMax=128
CONF
elif [ -f /etc/systemd/system/ipsd.service ]; then
    systemctl disable --now ipsd.service >/dev/null 2>&1 || true
fi

# ---------------------------------------------------------------------------
say "5. log rotation, health check, log reader"
# Renamed, never compressed or copied: the collector follows files by inode.
# Every run gets its own name, so a flood can rotate many times a day. Every 5
# minutes, because ipsd stops writing alerts at 512 MB per file. Nothing
# is deleted here: soc-health does that after 30 days and reports it.
{
    for name in honeypot:honeypot.ndjson ipsd:ips_events.log; do
        user="${name%%:*}"
        [[ " ${SENSORS[*]} " == *" ${user} "* ]] || continue
        cat <<ROTATE
/var/log/${user}/${name##*:} {
    su ${user} ${user}
    daily
    maxsize 200M
    rotate 10000
    dateext
    dateformat -%Y%m%d-%s
    missingok
    notifempty
    create 0640 ${user} ${user}
}
ROTATE
    done
    cat <<'ROTATE'
/var/log/soc-health/health.ndjson {
    daily
    maxsize 50M
    rotate 10000
    dateext
    dateformat -%Y%m%d-%s
    missingok
    notifempty
    create 0640 root socpull
}
ROTATE
} > /etc/logrotate.d/soc-vps
# Earlier versions of this script wrote these; two owners of one log clash.
rm -f /etc/logrotate.d/honeypot /etc/logrotate.d/ipsd
logrotate --debug /etc/logrotate.d/soc-vps >/dev/null 2>&1 || die "logrotate rejects /etc/logrotate.d/soc-vps"
install -d /etc/systemd/system/logrotate.timer.d
printf '[Timer]\nOnCalendar=\nOnCalendar=*:0/5\nAccuracySec=10s\nRandomizedDelaySec=0\n' > /etc/systemd/system/logrotate.timer.d/often.conf
rm -f /etc/systemd/system/logrotate.timer.d/hourly.conf

install -m 0755 "${SRC}"/deploy/vps/soc-{logread,health,selftest} /usr/local/sbin/
install -d -o root -g socpull -m 2750 /var/log/soc-health
[ -e /var/log/soc-health/health.ndjson ] || install -o root -g socpull -m 0640 /dev/null /var/log/soc-health/health.ndjson
python3 - "${PORTS}" "${INSTALL_COWRIE}" "${INSTALL_IPSD}" "${ADMIN_SSH_PORT}" <<'PY'
import json, os, sys
ports, cowrie, ipsd, admin = sys.argv[1:]
stamp = r"[.-][0-9-]+"
sensors = [{
    "name": "honeypot", "user": "honeypot", "unit": "honeypot.service",
    "log_dir": "/var/log/honeypot", "rotated": r"honeypot\.ndjson" + stamp,
    "status_file": "/var/log/honeypot/status.json",
    "ports": [[int(p.split(":")[0]), p.split(":")[1]] for p in ports.split(",")]}]
if cowrie == "yes":
    logs, state = "/var/log/cowrie", "/var/log/cowrie/state"
    sensors.append({
        "name": "cowrie", "user": "cowrie", "unit": "cowrie.service",
        "log_dir": logs, "rotated": r"cowrie\.json" + stamp,
        "live": "cowrie.json", "split_above": 1 << 30,
        "ports": [[22, "ssh"], [23, "telnet"], [2323, "telnet"]],
        "captures": state + "/downloads",
        "clean": [{"dir": state + "/downloads", "match": r"[^/]+", "days": 7},
                  # Passwords that worked, in plain text.
                  {"dir": state, "match": r"auth_random\.json", "days": 0}]})
if ipsd == "yes":
    sensors.append({
        "name": "ipsd", "user": "ipsd", "unit": "ipsd.service", "ports": [],
        "status": ["/usr/local/bin/ipsd", "status", "--file",
                   "/var/log/ipsd/ips_events.log.health"],
        "log_dir": "/var/log/ipsd", "rotated": r"ips_events\.log" + stamp})
# A sensor that is switched off leaves its logs behind, passwords included.
# Without a unit, soc-health only lets them age, the last live one as well.
live = r"([.-][0-9-]+)?"
for name, log in (("cowrie", r"cowrie\.json"), ("ipsd", r"ips_events\.log")):
    folder = "/var/log/" + name
    if name not in [s["name"] for s in sensors] and os.path.ismount(folder):
        entry = {"name": name, "log_dir": folder, "rotated": log + live, "ports": []}
        if name == "cowrie":
            entry["clean"] = [
                {"dir": folder + "/state/downloads", "match": r"[^/]+", "days": 7},
                {"dir": folder + "/state", "match": r"auth_random\.json", "days": 0}]
        sensors.append(entry)
with open("/etc/soc-vps/health.json", "w", encoding="utf-8") as handle:
    json.dump({"sensors": sensors, "admin_port": int(admin), "pull_user": "socpull"},
              handle, indent=1)
PY
for job in "soc-health::*:0/5" "soc-health-clean:--clean:*-*-* 03:10"; do
    IFS=: read -r unit flag when <<<"${job}"
    cat > "/etc/systemd/system/${unit}.service" <<UNIT
[Unit]
Description=Honeypot health check ${flag}
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/soc-health ${flag}
UMask=0027
TimeoutStartSec=240
UNIT
    cat > "/etc/systemd/system/${unit}.timer" <<UNIT
[Unit]
Description=Honeypot health check ${flag}
[Timer]
OnCalendar=${when}
Persistent=true
[Install]
WantedBy=timers.target
UNIT
done

# The SIEM's key: one fixed command, no shell, no forwarding, no terminal.
# Root owns the file, so the account cannot widen its own key.
install -d -o root -g socpull -m 0750 /home/socpull/.ssh
printf 'restrict,command="/usr/local/sbin/soc-logread" %s\n' "${PULL_KEY}" > /home/socpull/.ssh/authorized_keys.new
chown root:socpull /home/socpull/.ssh/authorized_keys.new
chmod 0640 /home/socpull/.ssh/authorized_keys.new
mv /home/socpull/.ssh/authorized_keys.new /home/socpull/.ssh/authorized_keys

# ---------------------------------------------------------------------------
say "6. firewall"
# ufw cannot write rules per account, so those go into the files it loads
# first. The block is replaced as a whole on every run.
python3 - "${INSTALL_COWRIE}" <<'PY'
import re, sys
BEGIN, END = "# BEGIN honeypot-vps.sh", "# END honeypot-vps.sh"
for path, chain, mask in (("/etc/ufw/before.rules", "ufw-before", 32),
                          ("/etc/ufw/before6.rules", "ufw6-before", 64)):
    text = open(path, encoding="utf-8").read()
    text = re.sub(re.escape(BEGIN) + r".*?" + re.escape(END) + r"\n", "", text, flags=re.S)
    # What versions of this script before the block wrote.
    text = re.sub(r"^.*(--uid-owner honeypot|honeypot egress block).*\n", "", text, flags=re.M)
    rules = [BEGIN,
             "# The sensors may answer and never call: not the internet, not this",
             "# machine. Ahead of the rule that allows everything on loopback."]
    rules += [f"-A {chain}-output -m owner --uid-owner {user} "
              "-m conntrack ! --ctstate ESTABLISHED -j REJECT"
              for user in ("honeypot", "cowrie", "ipsd", "socpull")]
    if sys.argv[1] == "yes":
        rules += ["# Cowrie has no limit per address of its own.",
                  f"-A {chain}-input -p tcp --syn -m multiport --dports 22,23,2323 "
                  f"-m connlimit --connlimit-above 8 --connlimit-mask {mask} "
                  "-j REJECT --reject-with tcp-reset"]
    rules.append(END)
    marker = "# End required lines\n"
    if text.count(marker) != 1:
        sys.exit(f"   {path} is not the file Ubuntu ships")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text.replace(marker, marker + "\n" + "\n".join(rules) + "\n"))
PY
ufw default deny incoming >/dev/null
ufw default deny outgoing >/dev/null
ufw default deny routed >/dev/null
# Your own way in comes first and is never missing in between.
allow_admin
from="${ADMIN_CIDR/#any/Anywhere}"
# The first firewall this box loads knows nothing of the SSH session you are
# in, and would cut it off. Have the kernel follow it before that.
follow() {
    for tool in iptables ip6tables; do
        for chain in INPUT OUTPUT; do
            "${tool}" "$1" "${chain}" -m conntrack --ctstate ESTABLISHED -j ACCEPT 2>/dev/null || true
        done
    done
}
follow -I
for _ in 1 2 3; do printf '   .\n'; sleep 1; done
ufw --force enable >/dev/null
follow -D
# Everything else goes: rules the image came with, or from other settings.
# (Not `ufw reset`, which would also restore the file edited above.) From the
# last to the first, so the numbers stay right.
ufw status numbered | tac | sed -n 's/^\[ *\([0-9]*\)\] */\1 /p' | tr -s ' ' > /run/soc-ufw-rules
while read -r number rule; do
    case "${rule} " in
        "${ADMIN_SSH_PORT}/tcp ALLOW IN ${from} "* | "${ADMIN_SSH_PORT}/tcp (v6) ALLOW IN ${from} "*) ;;
        *) ufw --force delete "${number}" </dev/null >/dev/null ;;
    esac
done < /run/soc-ufw-rules
rm -f /run/soc-ufw-rules
ufw status | tr -s ' ' | grep -qF "${ADMIN_SSH_PORT}/tcp ALLOW ${from} " \
    || ufw status | tr -s ' ' | grep -qF "${ADMIN_SSH_PORT}/tcp ALLOW IN ${from} " \
    || { ufw allow in "${ADMIN_SSH_PORT}/tcp" >/dev/null
         die "the rule for your own access is missing. SSH was opened to every address so you are not locked out; report this"; }
bait="$(tr ',' '\n' <<<"${PORTS}" | cut -d: -f1)"
[ "${INSTALL_COWRIE}" = no ] || bait="22 23 2323 ${bait}"
for port in ${bait}; do ufw allow in "${port}/tcp" >/dev/null; done
# What the system itself needs: names, time, updates, its address.
for rule in 53 123/udp 80/tcp 443/tcp 67/udp 547/udp; do ufw allow out "${rule}" >/dev/null; done
ufw reload >/dev/null
iptables -C ufw-before-output -m owner --uid-owner cowrie -m conntrack ! --ctstate ESTABLISHED -j REJECT 2>/dev/null \
    || die "the firewall did not load the rules for the sensor accounts"
ufw status | sed 's/^/   /'

# ---------------------------------------------------------------------------
say "7. start and test"
systemctl daemon-reload
systemctl restart logrotate.timer
for user in "${SENSORS[@]}"; do
    systemctl enable "${user}.service" >/dev/null 2>&1
    systemctl restart "${user}.service"
done
# Bans outlive the ipsd that made them. Told only to watch, lift them.
if [ "${INSTALL_IPSD}" = no ] || [ "${IPSD_MODE}" != block ]; then
    if [ -x /usr/local/bin/ipsd ]; then
        /usr/local/bin/ipsd unblock --all >/dev/null \
            || note "WARNING: some bans may still be in force: ipsd list"
    fi
    nft delete table inet ipsd 2>/dev/null || true
fi
systemctl enable --now soc-health.timer soc-health-clean.timer >/dev/null 2>&1
note "waiting for the ports"
for _ in $(seq 30); do
    ready=yes
    for port in ${bait}; do ss -Hltn "sport = :${port}" | grep -q . || ready=no; done
    [ "${ready}" = no ] || break
    sleep 1
done
sleep 2
OFF=""
systemctl start soc-health.service || die "the health check does not run: journalctl -u soc-health"
/usr/local/sbin/soc-selftest || die "the self-test found problems (above). Do not leave the box running like this."

[ "${console_password}" = yes ] || cat <<'WARN'

WARNING: root has no password, so you cannot log in on the provider's console.
That is your only way back when your address changes. Run `passwd root` now;
SSH still refuses passwords.
WARN
cat <<DONE

Done. The honeypot is live.

  your access     ssh -p ${ADMIN_SSH_PORT} root@<vps>   (try it before closing this window)
  fetch the logs  soc-ingest collect --host socpull@<vps> --identity <pull key>
  test it all     soc-ingest check-vps --host socpull@<vps> --identity <pull key>

Connection dropped before this text? Run the script again.

This server's SSH fingerprints, to compare on the first connection:
$(for k in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$k"; done | sed 's/^/  /')
DONE
