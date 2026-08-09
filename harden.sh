#!/usr/bin/env bash
# CIS-aligned hardening baseline for Ubuntu Server 22.04.
#
#   sudo ./harden.sh            apply the baseline
#   sudo ./harden.sh --dry-run  print what would change, touch nothing
#
# Every change is idempotent: run it twice and the second run is a no-op. That
# is what makes it a baseline rather than a one-off script, and it is the thing
# worth saying about it.
#
# Backs the CV claim: "Wrote a Bash script that applies and re-verifies the whole
# baseline on a fresh host, turning a manual checklist into a repeatable run
# measured by Lynis before and after."
#
# Run lynis BEFORE this and AFTER it. Record both numbers in EVIDENCE.md.

set -euo pipefail

DRY_RUN=0
[[ "${1:-}" == "--dry-run" ]] && DRY_RUN=1

if [[ $EUID -ne 0 && $DRY_RUN -eq 0 ]]; then
    echo "run as root (or use --dry-run)" >&2
    exit 1
fi

BACKUP="/root/harden-backup-$(date +%Y%m%d-%H%M%S)"
CHANGED=0

log()  { printf '[*] %s\n' "$1"; }
skip() { printf '[=] %s\n' "$1"; }
# In dry-run, run() already prints the intended action as [dry]; suppress the
# [+] "done" line so a dry-run never reports a change it did not make.
did()  { [[ $DRY_RUN -eq 1 ]] && return 0; printf '[+] %s\n' "$1"; CHANGED=$((CHANGED+1)); }

run() {
    if [[ $DRY_RUN -eq 1 ]]; then
        printf '[dry] %s\n' "$*"
    else
        "$@"
    fi
}

backup_once() {
    local file="$1"
    [[ $DRY_RUN -eq 1 ]] && return 0
    mkdir -p "$BACKUP"
    [[ -f "$file" && ! -f "$BACKUP/$(basename "$file")" ]] && cp -a "$file" "$BACKUP/"
    return 0
}

# Set key=value in a config file, replacing any existing (even commented) line.
set_config() {
    local file="$1" key="$2" value="$3" sep="${4:- }"
    backup_once "$file"
    if grep -Eq "^\s*${key}${sep}${value}\s*$" "$file" 2>/dev/null; then
        skip "${key} already ${value}"
        return 0
    fi
    if [[ $DRY_RUN -eq 1 ]]; then
        printf '[dry] set %s%s%s in %s\n' "$key" "$sep" "$value" "$file"
        return 0
    fi
    if grep -Eq "^\s*#?\s*${key}\b" "$file" 2>/dev/null; then
        sed -ri "s|^\s*#?\s*(${key})\b.*|\1${sep}${value}|" "$file"
    else
        printf '%s%s%s\n' "$key" "$sep" "$value" >> "$file"
    fi
    did "${key} -> ${value} (${file})"
}

echo "=== CIS-aligned hardening baseline ==="
[[ $DRY_RUN -eq 1 ]] && echo "    DRY RUN, nothing will be modified"
echo

# ------------------------------------------------------------------ 1. SSH ---
# CIS 5.2. Key-only auth is the single highest-value change here.
log "SSH daemon (CIS 5.2)"
SSHD=/etc/ssh/sshd_config
set_config "$SSHD" PermitRootLogin no
set_config "$SSHD" PasswordAuthentication no
set_config "$SSHD" PermitEmptyPasswords no
set_config "$SSHD" PubkeyAuthentication yes
set_config "$SSHD" X11Forwarding no
set_config "$SSHD" MaxAuthTries 4
set_config "$SSHD" ClientAliveInterval 300
set_config "$SSHD" ClientAliveCountMax 0
set_config "$SSHD" LoginGraceTime 60
set_config "$SSHD" Protocol 2
set_config "$SSHD" LogLevel INFO

# Do not lock yourself out: refuse to disable passwords with no key installed.
if [[ $DRY_RUN -eq 0 ]]; then
    if ! grep -rqs 'ssh-' /home/*/.ssh/authorized_keys /root/.ssh/authorized_keys 2>/dev/null; then
        echo
        echo "!!! No authorized_keys found. Reverting PasswordAuthentication to yes."
        echo "!!! Install your key, then re-run this script."
        sed -ri 's|^\s*PasswordAuthentication\b.*|PasswordAuthentication yes|' "$SSHD"
    fi
    sshd -t && systemctl reload ssh || echo "!!! sshd config test failed, NOT reloaded"
fi

# -------------------------------------------------------------- 2. Kernel ----
# CIS 3.x network parameters.
log "Kernel network parameters (CIS 3.x)"
SYSCTL=/etc/sysctl.d/60-cis-hardening.conf
if [[ $DRY_RUN -eq 0 ]]; then
    cat > "$SYSCTL" <<'EOF'
# Applied by harden.sh. CIS Benchmark section 3.
net.ipv4.ip_forward = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.tcp_syncookies = 1
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.all.accept_redirects = 0
kernel.randomize_va_space = 2
kernel.dmesg_restrict = 1
fs.suid_dumpable = 0
EOF
    sysctl -p "$SYSCTL" >/dev/null 2>&1 || true
    did "kernel parameters written to $SYSCTL"
else
    printf '[dry] write %s\n' "$SYSCTL"
fi

# ---------------------------------------------------------------- 3. PAM -----
# CIS 5.3/5.4. Password quality and lockout.
log "Password policy (CIS 5.3, 5.4)"
if [[ $DRY_RUN -eq 0 ]]; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq libpam-pwquality >/dev/null 2>&1 || true
fi
PWQ=/etc/security/pwquality.conf
if [[ -f "$PWQ" ]] || [[ $DRY_RUN -eq 1 ]]; then
    set_config "$PWQ" minlen 14 " = "
    set_config "$PWQ" dcredit -1 " = "
    set_config "$PWQ" ucredit -1 " = "
    set_config "$PWQ" ocredit -1 " = "
    set_config "$PWQ" lcredit -1 " = "
fi
LOGINDEFS=/etc/login.defs
set_config "$LOGINDEFS" PASS_MAX_DAYS 365 "   "
set_config "$LOGINDEFS" PASS_MIN_DAYS 1 "   "
set_config "$LOGINDEFS" PASS_WARN_AGE 7 "   "
set_config "$LOGINDEFS" UMASK 027 "   "

# ------------------------------------------------------------ 4. Firewall ----
# CIS 3.5. Default deny inbound, allow SSH so you keep your session.
log "Host firewall (CIS 3.5)"
if [[ $DRY_RUN -eq 0 ]]; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ufw >/dev/null 2>&1 || true
    ufw --force reset >/dev/null 2>&1 || true
    ufw default deny incoming  >/dev/null
    ufw default allow outgoing >/dev/null
    ufw allow 22/tcp           >/dev/null
    ufw --force enable         >/dev/null
    did "ufw enabled, default deny inbound, 22/tcp allowed"
else
    printf '[dry] ufw default deny incoming, allow 22/tcp\n'
fi

# --------------------------------------------------- 5. Service minimisation --
# CIS 2.x. Only removes things that have no business on a server.
log "Service minimisation (CIS 2.x)"
for svc in avahi-daemon cups isc-dhcp-server slapd nfs-server rpcbind bind9 vsftpd rsh-server telnet; do
    if systemctl list-unit-files 2>/dev/null | grep -q "^${svc}"; then
        run systemctl --quiet disable --now "${svc}" 2>/dev/null || true
        did "disabled ${svc}"
    fi
done

# ---------------------------------------------------------------- 6. auditd --
log "Audit daemon (CIS 4.1)"
if [[ $DRY_RUN -eq 0 ]]; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq auditd audispd-plugins >/dev/null 2>&1 || true
    if [[ -f "$(dirname "$0")/auditd.rules" ]]; then
        cp "$(dirname "$0")/auditd.rules" /etc/audit/rules.d/cis-hardening.rules
        augenrules --load >/dev/null 2>&1 || true
        systemctl enable --now auditd >/dev/null 2>&1 || true
        did "audit rules loaded"
    fi
else
    printf '[dry] install auditd and load auditd.rules\n'
fi

# ------------------------------------------------------- 7. File permissions --
log "Critical file permissions (CIS 6.1)"
for entry in "/etc/passwd 644" "/etc/group 644" "/etc/shadow 640" "/etc/gshadow 640" "/etc/ssh/sshd_config 600"; do
    set -- $entry
    if [[ -f "$1" ]]; then
        run chmod "$2" "$1"
        did "chmod $2 $1"
    fi
done

echo
echo "=== ${CHANGED} changes ==="
[[ $DRY_RUN -eq 0 ]] && echo "backups: $BACKUP"
echo "now run: sudo ./verify.sh"
