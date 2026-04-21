#!/bin/sh
# =============================================================================
#  NetBSD Hardening Audit Script — checks status WITHOUT making changes
#  Author : Salah Alaya
# =============================================================================

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

PASS=0; FAIL=0; WARN=0

pass() { printf "%b\n" "${GREEN}  [PASS] $1${NC}"; PASS=$((PASS+1)); }
fail() { printf "%b\n" "${RED}  [FAIL] $1${NC}"; FAIL=$((FAIL+1)); }
warn() { printf "%b\n" "${YELLOW}  [WARN] $1${NC}"; WARN=$((WARN+1)); }
section() { printf "\n%b\n" "${BOLD}${CYAN}▶ $1${NC}"; }

printf "%b\n" "${BOLD}NetBSD Server Hardening Audit${NC}"
printf "Host: %s | Date: %s\n\n" "$(hostname)" "$(date)"

# ── SSH ───────────────────────────────────────────────────────────────────────
section "SSH Configuration"
SSHD="/etc/ssh/sshd_config"
if [ -f "$SSHD" ]; then
  grep -q "^PermitRootLogin no"        "$SSHD" && pass "Root login disabled"              || fail "Root login NOT disabled"
  grep -q "^PermitEmptyPasswords no"   "$SSHD" && pass "Empty passwords blocked"           || fail "Empty passwords allowed"
  grep -q "^Protocol 2"                "$SSHD" && pass "SSH Protocol 2 enforced"           || warn "Protocol not explicitly set"
  grep -q "^MaxAuthTries [123]"        "$SSHD" && pass "MaxAuthTries <= 3"                 || warn "MaxAuthTries not restricted"
  grep -q "^X11Forwarding no"          "$SSHD" && pass "X11 Forwarding disabled"           || warn "X11 Forwarding enabled"
  grep -q "^IgnoreRhosts yes"          "$SSHD" && pass "Rhosts ignored"                    || warn "Rhosts not disabled"
  grep -q "^HostbasedAuthentication no" "$SSHD" && pass "Host-based auth disabled"         || warn "Host-based auth not explicitly disabled"
  SSH_PORT=$(grep "^Port " "$SSHD" | awk '{print $2}')
  [ -n "$SSH_PORT" ] && [ "$SSH_PORT" != "22" ] && pass "SSH on non-default port ($SSH_PORT)" || warn "SSH on default port 22"
else
  fail "sshd_config not found at $SSHD"
fi

# ── Firewall ──────────────────────────────────────────────────────────────────
section "Firewall (IPFilter)"
[ -f /etc/ipf.conf ]                              && pass "/etc/ipf.conf exists"           || fail "No /etc/ipf.conf found"
grep -q "^ipfilter=YES" /etc/rc.conf 2>/dev/null  && pass "ipfilter enabled in rc.conf"    || fail "ipfilter NOT enabled in rc.conf"
ipfstat > /dev/null 2>&1                          && pass "ipf is active and running"      || warn "ipf may not be loaded (run: ipfstat)"

# ── SSHGuard ──────────────────────────────────────────────────────────────────
section "SSHGuard (Brute-Force Protection)"
command -v sshguard > /dev/null 2>&1              && pass "sshguard is installed"          || fail "sshguard NOT installed"
grep -q "^sshguard=YES" /etc/rc.conf 2>/dev/null  && pass "sshguard enabled in rc.conf"    || fail "sshguard NOT enabled in rc.conf"
[ -f /etc/sshguard.conf ]                         && pass "sshguard.conf exists"           || warn "No /etc/sshguard.conf"

# ── Kernel / sysctl ───────────────────────────────────────────────────────────
section "Kernel Hardening (sysctl)"
check_sysctl() {
  local key="$1" expected="$2" label="$3"
  actual=$(sysctl -n "$key" 2>/dev/null)
  if [ "$actual" = "$expected" ]; then pass "$label ($key=$expected)"
  else fail "$label — got $key=$actual, expected $expected"; fi
}

check_sysctl "net.inet.ip.forwarding"      "0" "IP forwarding disabled"
check_sysctl "net.inet.tcp.syncookies"     "1" "SYN cookies enabled"
check_sysctl "net.inet.icmp.bmcastecho"    "0" "Broadcast ping disabled"
check_sysctl "net.inet.icmp.rediraccept"   "0" "ICMP redirects disabled"
check_sysctl "security.pax.aslr.enabled"   "1" "ASLR enabled"
check_sysctl "kern.sugid_coredump"         "0" "SUID coredumps disabled"

# ── Services ──────────────────────────────────────────────────────────────────
section "Disabled Services"
for svc in telnetd rshd rlogind inetd; do
  if grep -q "^${svc}=NO" /etc/rc.conf 2>/dev/null || ! grep -q "^${svc}=" /etc/rc.conf 2>/dev/null; then
    pass "$svc disabled or not configured"
  else
    fail "$svc is still enabled in rc.conf"
  fi
done

# ── Syslog ────────────────────────────────────────────────────────────────────
section "Syslog"
grep -q "auth.log" /etc/syslog.conf 2>/dev/null       && pass "auth.log configured"            || warn "No separate auth.log in syslog.conf"
[ -f /var/log/auth.log ]                               && pass "/var/log/auth.log exists"       || warn "/var/log/auth.log missing"
grep -q 'syslogd_flags="-ss"' /etc/rc.conf 2>/dev/null && pass "Remote syslog disabled (-ss)"  || warn "syslogd may accept remote logs"

# ── File Permissions ──────────────────────────────────────────────────────────
section "File Permissions"
MASTER_PERM=$(stat -f "%Lp" /etc/master.passwd 2>/dev/null)
[ "$MASTER_PERM" = "600" ]               && pass "/etc/master.passwd is 600"     || fail "/etc/master.passwd permissions: $MASTER_PERM (should be 600)"
PASSWD_PERM=$(stat -f "%Lp" /etc/passwd 2>/dev/null)
[ "$PASSWD_PERM" = "644" ]               && pass "/etc/passwd is 644"            || warn "/etc/passwd permissions: $PASSWD_PERM"
ROOT_PERM=$(stat -f "%Lp" /root 2>/dev/null)
[ "$ROOT_PERM" = "700" ]                 && pass "/root directory is 700"        || warn "/root permissions: $ROOT_PERM"

# ── Securelevel ───────────────────────────────────────────────────────────────
section "Securelevel"
SL=$(sysctl -n kern.securelevel 2>/dev/null)
if   [ "$SL" -ge 2 ] 2>/dev/null; then pass "Securelevel=$SL (high security)"
elif [ "$SL" -ge 1 ] 2>/dev/null; then pass "Securelevel=$SL (production level)"
else warn "Securelevel=$SL (insecure — set to 1 in /etc/rc.conf)"; fi

# ── Banner ────────────────────────────────────────────────────────────────────
section "Login Banner"
grep -q "AUTHORIZED\|WARNING\|prohibited" /etc/motd 2>/dev/null && pass "Warning banner in /etc/motd"   || warn "No warning in /etc/motd"
[ -f /etc/ssh/banner ]                                           && pass "SSH banner file exists"        || warn "No SSH banner file"

# ── Summary ───────────────────────────────────────────────────────────────────
TOTAL=$((PASS+FAIL+WARN))
PERCENT=$((PASS * 100 / TOTAL))

printf "\n%b\n" "${BOLD}══════════════════════════════════"
printf "%b\n" "  AUDIT SUMMARY"
printf "%b\n" "══════════════════════════════════${NC}"
printf "  %b  %b  %b\n" "${GREEN}PASS: $PASS${NC}" "${RED}FAIL: $FAIL${NC}" "${YELLOW}WARN: $WARN${NC}"
printf "  Score: %d/%d (%d%%)\n" "$PASS" "$TOTAL" "$PERCENT"
if [ "$FAIL" -eq 0 ]; then
  printf "\n  %b\n" "${GREEN}${BOLD}✔ Server is well hardened!${NC}"
else
  printf "\n  %b\n" "${RED}${BOLD}✘ Run harden.sh to fix failing checks.${NC}"
fi
printf "\n"
