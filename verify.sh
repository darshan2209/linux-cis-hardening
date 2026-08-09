#!/usr/bin/env bash
# Re-verify the hardening baseline on a host. Read-only: it checks, never changes.
#
#   sudo ./verify.sh
#
# This is the "re-verifies" half of the CV claim. harden.sh applies, verify.sh
# confirms, and running verify.sh on a fresh unhardened host shows everything
# failing, which is the before-picture. Capture both.
#
# Exit code is the number of failed checks, so it is usable in CI or a cron gate.

set -uo pipefail

PASS=0
FAIL=0

ok()   { printf '  \033[32mPASS\033[0m  %s\n' "$1"; PASS=$((PASS+1)); }
bad()  { printf '  \033[31mFAIL\033[0m  %s\n' "$1"; FAIL=$((FAIL+1)); }

check_sshd() {
    local key="$1" want="$2"
    local got
    got=$(sshd -T 2>/dev/null | grep -i "^${key} " | awk '{print $2}')
    if [[ "${got,,}" == "${want,,}" ]]; then
        ok "sshd ${key} = ${want}"
    else
        bad "sshd ${key} = ${got:-unset} (want ${want})"
    fi
}

check_sysctl() {
    local key="$1" want="$2"
    local got
    got=$(sysctl -n "$key" 2>/dev/null)
    if [[ "$got" == "$want" ]]; then
        ok "sysctl ${key} = ${want}"
    else
        bad "sysctl ${key} = ${got:-unset} (want ${want})"
    fi
}

echo "=== SSH (CIS 5.2) ==="
check_sshd permitrootlogin no
check_sshd passwordauthentication no
check_sshd permitemptypasswords no
check_sshd x11forwarding no
check_sshd maxauthtries 4

echo "=== Kernel (CIS 3.x) ==="
check_sysctl net.ipv4.ip_forward 0
check_sysctl net.ipv4.conf.all.accept_redirects 0
check_sysctl net.ipv4.conf.all.rp_filter 1
check_sysctl net.ipv4.tcp_syncookies 1
check_sysctl kernel.randomize_va_space 2

echo "=== Firewall (CIS 3.5) ==="
if ufw status 2>/dev/null | grep -q "Status: active"; then
    ok "ufw active"
else
    bad "ufw not active"
fi
if ufw status verbose 2>/dev/null | grep -q "deny (incoming)"; then
    ok "default deny incoming"
else
    bad "default incoming policy is not deny"
fi

echo "=== auditd (CIS 4.1) ==="
if systemctl is-active --quiet auditd; then
    ok "auditd running"
else
    bad "auditd not running"
fi
if auditctl -l 2>/dev/null | grep -q "privileged-exec"; then
    ok "privileged-exec audit rule loaded"
else
    bad "privileged-exec audit rule missing"
fi

echo "=== File permissions (CIS 6.1) ==="
check_perm() {
    local file="$1" want="$2"
    local got
    got=$(stat -c '%a' "$file" 2>/dev/null)
    if [[ "$got" == "$want" ]]; then ok "$file = $want"; else bad "$file = ${got:-missing} (want $want)"; fi
}
check_perm /etc/passwd 644
check_perm /etc/shadow 640
check_perm /etc/ssh/sshd_config 600

echo
echo "=== ${PASS} passed, ${FAIL} failed ==="
if command -v lynis >/dev/null 2>&1; then
    echo "for the hardening index, run:  sudo lynis audit system --quick"
    echo "record the 'Hardening index' line before and after harden.sh in EVIDENCE.md"
fi
exit "$FAIL"
