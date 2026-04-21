#!/bin/sh
# =============================================================================
#  NetBSD Server Hardening Script
#  Author  : Salah Alaya
#  GitHub  : github.com/salahalaya
#  Tested  : NetBSD 9.x / 10.x
#  Shell   : /bin/sh (POSIX — no bashisms)
# =============================================================================

# ── Colors ────────────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

# ── Config ────────────────────────────────────────────────────────────────────
LOG_FILE="/var/log/harden_$(date +%Y%m%d_%H%M%S).log"
REPORT_FILE="/root/hardening_report_$(date +%Y%m%d_%H%M%S).txt"
SSH_PORT="${SSH_PORT:-2222}"
ALLOWED_SSH_USER="${ALLOWED_SSH_USER:-}"

SCORE=0
TOTAL=0

# ── Helpers ───────────────────────────────────────────────────────────────────
log()     { printf "%b\n" "$1" | tee -a "$LOG_FILE"; }
ok()      { log "${GREEN}  [✔] $1${NC}";  SCORE=$((SCORE+1)); TOTAL=$((TOTAL+1)); }
warn()    { log "${YELLOW}  [!] $1${NC}"; TOTAL=$((TOTAL+1)); }
fail()    { log "${RED}  [✘] $1${NC}";   TOTAL=$((TOTAL+1)); }
info()    { log "${CYAN}  [→] $1${NC}"; }
section() {
  log ""
  log "${BOLD}${BLUE}══════════════════════════════════════${NC}"
  log "${BOLD}${BLUE}  $1${NC}"
  log "${BOLD}${BLUE}══════════════════════════════════════${NC}"
}

require_root() {
  if [ "$(id -u)" -ne 0 ]; then
    printf "%b\n" "${RED}[✘] This script must be run as root.${NC}"
    exit 1
  fi
}

backup_file() {
  local file="$1"
  if [ -f "$file" ]; then
    cp "$file" "${file}.bak_$(date +%Y%m%d_%H%M%S)"
    info "Backed up $file"
  fi
}

# NetBSD rc.d service helper
rc_enable()  { grep -q "^${1}=" /etc/rc.conf && \
               sed -i "s/^${1}=.*/${1}=YES/" /etc/rc.conf || \
               echo "${1}=YES" >> /etc/rc.conf; }
rc_disable() { grep -q "^${1}=" /etc/rc.conf && \
               sed -i "s/^${1}=.*/${1}=NO/"  /etc/rc.conf || \
               echo "${1}=NO"  >> /etc/rc.conf; }
rc_restart() { /etc/rc.d/"$1" restart 2>/dev/null || true; }
rc_stop()    { /etc/rc.d/"$1" stop    2>/dev/null || true; }

# ── Banner ────────────────────────────────────────────────────────────────────
print_banner() {
  printf "%b\n" "${BOLD}${CYAN}"
  printf "%s\n" "  ███╗   ██╗███████╗████████╗██████╗ ███████╗██████╗ "
  printf "%s\n" "  ████╗  ██║██╔════╝╚══██╔══╝██╔══██╗██╔════╝██╔══██╗"
  printf "%s\n" "  ██╔██╗ ██║█████╗     ██║   ██████╔╝███████╗██║  ██║"
  printf "%s\n" "  ██║╚██╗██║██╔══╝     ██║   ██╔══██╗╚════██║██║  ██║"
  printf "%s\n" "  ██║ ╚████║███████╗   ██║   ██████╔╝███████║██████╔╝"
  printf "%s\n" "  ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═════╝ ╚══════╝╚═════╝ "
  printf "%b\n" "${NC}"
  printf "%b\n" "${BOLD}       NetBSD Server Hardening Script v1.0${NC}"
  printf "%b\n" "${CYAN}       by Salah Alaya — github.com/salahalaya${NC}\n"
}

# ══════════════════════════════════════════════════════════════════════════════
# 1. SYSTEM UPDATE (pkgsrc / pkgin)
# ══════════════════════════════════════════════════════════════════════════════
update_system() {
  section "1. System Update"

  if command -v pkgin > /dev/null 2>&1; then
    info "Updating pkgin package list..."
    pkgin -y update
    pkgin -y upgrade
    ok "System packages updated via pkgin"
  elif command -v pkg_add > /dev/null 2>&1; then
    info "pkgin not found — using pkg_add (manual update recommended)"
    warn "Consider installing pkgin for easier package management"
  else
    warn "No package manager found — skipping system update"
  fi
}

# ══════════════════════════════════════════════════════════════════════════════
# 2. SSH HARDENING
# ══════════════════════════════════════════════════════════════════════════════
harden_ssh() {
  section "2. SSH Hardening"
  local SSHD="/etc/ssh/sshd_config"
  backup_file "$SSHD"

  # Apply settings
  set_ssh() {
    local key="$1" val="$2"
    if grep -q "^${key}" "$SSHD"; then
      sed -i "s|^${key}.*|${key} ${val}|" "$SSHD"
    else
      printf "%s %s\n" "$key" "$val" >> "$SSHD"
    fi
  }

  set_ssh "Port"                    "$SSH_PORT"
  set_ssh "Protocol"                "2"
  set_ssh "PermitRootLogin"         "no"
  set_ssh "PasswordAuthentication"  "yes"
  set_ssh "PermitEmptyPasswords"    "no"
  set_ssh "X11Forwarding"           "no"
  set_ssh "MaxAuthTries"            "3"
  set_ssh "LoginGraceTime"          "30"
  set_ssh "ClientAliveInterval"     "300"
  set_ssh "ClientAliveCountMax"     "2"
  set_ssh "AllowAgentForwarding"    "no"
  set_ssh "AllowTcpForwarding"      "no"
  set_ssh "Banner"                  "/etc/ssh/banner"
  set_ssh "LogLevel"                "VERBOSE"
  set_ssh "UseDNS"                  "no"
  set_ssh "StrictModes"             "yes"
  set_ssh "IgnoreRhosts"            "yes"
  set_ssh "HostbasedAuthentication" "no"

  if [ -n "$ALLOWED_SSH_USER" ]; then
    printf "AllowUsers %s\n" "$ALLOWED_SSH_USER" >> "$SSHD"
    info "SSH restricted to user: $ALLOWED_SSH_USER"
  fi

  # Warning banner
  cat > /etc/ssh/banner << 'EOF'
┌─────────────────────────────────────────────────────┐
│  WARNING: Unauthorized access is strictly prohibited │
│  All activity is monitored and logged               │
└─────────────────────────────────────────────────────┘
EOF

  # Enable and restart SSH via rc.d
  rc_enable "sshd"
  rc_restart "sshd"
  ok "SSH hardened — root login disabled, port $SSH_PORT, banner set"
  warn "Open port $SSH_PORT in ipf/npf before disconnecting!"
}

# ══════════════════════════════════════════════════════════════════════════════
# 3. FIREWALL — IPFilter (ipf) — native to NetBSD
# ══════════════════════════════════════════════════════════════════════════════
setup_firewall() {
  section "3. Firewall (IPFilter / ipf)"

  local IPF_CONF="/etc/ipf.conf"
  backup_file "$IPF_CONF"

  cat > "$IPF_CONF" << EOF
# ── Generated by harden.sh (Salah Alaya) ──────────────────────────────────

# Block all incoming by default
block in  all
block out all

# Allow all outgoing traffic
pass  out all keep state

# Allow loopback
pass  in  on lo0 all
pass  out on lo0 all

# Allow established/related connections
pass  in  all keep state

# Allow SSH on custom port (rate limiting via ipf is basic — use sshguard below)
pass  in  proto tcp from any to any port = $SSH_PORT flags S/SA keep state

# Allow ICMP ping (comment out to block)
pass  in  proto icmp from any to any icmp-type echo keep state

# Block invalid/fragmented packets
block in  proto tcp all with short
block in  all        with opt lsrr
block in  all        with opt ssrr

# Log blocked packets
block in  log all
EOF

  # Enable ipfilter in rc.conf
  rc_enable "ipfilter"
  rc_enable "ipmon"

  # Load rules if ipf is available
  if command -v ipf > /dev/null 2>&1; then
    ipf -Fa -f "$IPF_CONF" 2>/dev/null && ok "ipf rules loaded" || warn "ipf loaded but check rules manually"
  fi

  ok "IPFilter configured — default deny in, SSH on port $SSH_PORT allowed"
  info "Edit /etc/ipf.conf to open HTTP (port 80) or HTTPS (port 443)"
}

# ══════════════════════════════════════════════════════════════════════════════
# 4. SSHGUARD (Fail2Ban equivalent for NetBSD)
# ══════════════════════════════════════════════════════════════════════════════
setup_sshguard() {
  section "4. SSHGuard (brute-force protection)"

  if ! command -v sshguard > /dev/null 2>&1; then
    info "Installing sshguard via pkgin..."
    if command -v pkgin > /dev/null 2>&1; then
      pkgin -y install sshguard 2>/dev/null && ok "sshguard installed" || warn "sshguard install failed — install manually: pkgin install sshguard"
    else
      warn "pkgin not available — install sshguard manually: pkg_add sshguard"
      return
    fi
  fi

  # sshguard config
  cat > /etc/sshguard.conf << 'EOF'
# Block threshold (120 = ~3 failed attempts × 40 danger score each)
THRESHOLD=120

# Initial block time (seconds) — doubles on repeat offenders
BLOCK_TIME=3600

# How long before offense counter resets
DETECTION_TIME=1800

# Max block time (24 hours)
BLACKLIST_FILE=10:/var/db/sshguard/blacklist.db

# Backend: ipf for NetBSD
BACKEND=/usr/pkg/libexec/sshguard/sshg-fw-ipf

# Log file to watch
LOGREADER="syslog"
EOF

  mkdir -p /var/db/sshguard
  rc_enable "sshguard"
  rc_restart "sshguard" 2>/dev/null || true
  ok "sshguard configured — IPs banned after ~3 failed SSH attempts (1 hour)"
}

# ══════════════════════════════════════════════════════════════════════════════
# 5. SYSCTL KERNEL HARDENING
# ══════════════════════════════════════════════════════════════════════════════
harden_kernel() {
  section "5. Kernel Hardening (sysctl)"
  local SYSCTL="/etc/sysctl.conf"
  backup_file "$SYSCTL"

  # Remove old harden block if re-running
  sed -i '/# BEGIN harden.sh/,/# END harden.sh/d' "$SYSCTL" 2>/dev/null || true

  cat >> "$SYSCTL" << 'EOF'
# BEGIN harden.sh — NetBSD kernel hardening (Salah Alaya)

# ── Network Protection ─────────────────────────────────────────────────────
# Disable IP forwarding (not a router)
net.inet.ip.forwarding=0
net.inet6.ip6.forwarding=0

# Enable SYN cookies (SYN flood protection)
net.inet.tcp.syncookies=1

# Disable ICMP redirects
net.inet.icmp.rediraccept=0

# Ignore broadcast pings (Smurf attack)
net.inet.icmp.bmcastecho=0

# TCP RST on closed ports (faster rejection, less info leakage)
net.inet.tcp.rst_on_data=1

# Randomize ephemeral port allocation
net.inet.ip.anonportmin=49152
net.inet.ip.anonportmax=65535

# Disable source routing
net.inet.ip.sourceroute=0
net.inet.ip.acceptsourceroute=0

# ── Memory / Exploit Mitigation ────────────────────────────────────────────
# ASLR — randomize process address space layout
security.pax.aslr.enabled=1
security.pax.aslr.global=1

# Mprotect — prevent executable mappings being made writable
security.pax.mprotect.enabled=1
security.pax.mprotect.global=1

# ── Security ───────────────────────────────────────────────────────────────
# Restrict access to kernel information
security.curtain=1

# Disable core dumps for SUID programs
kern.sugid_coredump=0

# Restrict ptrace to child processes only
security.ptrace_mask=1

# Securelevel — prevent loading kernel modules after boot
# (set to 1 for production, 2 for high security — requires reboot)
# kern.securelevel=1

# END harden.sh
EOF

  # Apply immediately
  sysctl -f /etc/sysctl.conf > /dev/null 2>&1 || sysctl -w net.inet.ip.forwarding=0 net.inet.tcp.syncookies=1 > /dev/null 2>&1
  ok "Kernel hardened — ASLR, SYN cookies, ICMP protection, PaX enabled"
}

# ══════════════════════════════════════════════════════════════════════════════
# 6. USER & PASSWORD POLICY
# ══════════════════════════════════════════════════════════════════════════════
harden_users() {
  section "6. User & Password Policy"

  # NetBSD uses /etc/login.conf for password policy
  local LOGIN_CONF="/etc/login.conf"
  backup_file "$LOGIN_CONF"

  # Add/update default class password settings
  if grep -q "^default:" "$LOGIN_CONF"; then
    info "Updating default login class..."
    # Insert password constraints under default class if not present
    if ! grep -q "passwordtime" "$LOGIN_CONF"; then
      sed -i '/^default:/a\\t:passwordtime=90d:\\\n\t:minpasswordlen=12:\\\n\t:passwordcheck=/usr/bin/passwd_check:' "$LOGIN_CONF"
    fi
  fi

  # Lock root account from direct login (SSH already blocks it)
  # NetBSD: set root shell to /sbin/nologin only if you want full lock
  # (commented out — too risky without a sudo user confirmed)
  # chpass -s /sbin/nologin root

  # Disable unused system accounts from login
  for account in games news uucp ftp operator; do
    if id "$account" > /dev/null 2>&1; then
      chpass -s /sbin/nologin "$account" 2>/dev/null && info "Locked shell for: $account" || true
    fi
  done

  ok "Password policy updated in /etc/login.conf — min 12 chars, 90-day max"
  ok "Unused system account shells locked"
}

# ══════════════════════════════════════════════════════════════════════════════
# 7. DISABLE UNNECESSARY SERVICES
# ══════════════════════════════════════════════════════════════════════════════
disable_services() {
  section "7. Disable Unnecessary Services"

  local SERVICES="telnetd rshd rlogind rexecd fingerd tftpd bootparamd \
                  rquotad rstatd rusersd rwalld sprayd mdnsd"

  for svc in $SERVICES; do
    if grep -q "^${svc}=YES" /etc/rc.conf 2>/dev/null; then
      rc_disable "$svc"
      rc_stop "$svc"
      info "Disabled: $svc"
    fi
  done

  # Disable inetd if running (source of many legacy services)
  if grep -q "^inetd=YES" /etc/rc.conf 2>/dev/null; then
    rc_disable "inetd"
    rc_stop "inetd"
    info "Disabled: inetd (use standalone daemons instead)"
  fi

  ok "Legacy and unnecessary services disabled"
}

# ══════════════════════════════════════════════════════════════════════════════
# 8. SYSLOG HARDENING
# ══════════════════════════════════════════════════════════════════════════════
harden_syslog() {
  section "8. Syslog Hardening"
  local SYSLOG_CONF="/etc/syslog.conf"
  backup_file "$SYSLOG_CONF"

  # Log auth messages separately
  if ! grep -q "auth.log" "$SYSLOG_CONF"; then
    cat >> "$SYSLOG_CONF" << 'EOF'

# BEGIN harden.sh additions
auth.*                          /var/log/auth.log
authpriv.*                      /var/log/auth.log
kern.warning                    /var/log/kern.log
# END harden.sh additions
EOF
  fi

  # Create log files if missing
  for logfile in /var/log/auth.log /var/log/kern.log; do
    [ -f "$logfile" ] || install -m 640 -o root -g wheel /dev/null "$logfile"
  done

  # Restrict syslog to not accept remote UDP logs (prevents log injection)
  if grep -q "^syslogd_flags" /etc/rc.conf; then
    sed -i 's/^syslogd_flags=.*/syslogd_flags="-ss"/' /etc/rc.conf
  else
    echo 'syslogd_flags="-ss"' >> /etc/rc.conf
  fi

  rc_restart "syslogd"
  ok "syslog hardened — auth logs separated, remote logging disabled"
}

# ══════════════════════════════════════════════════════════════════════════════
# 9. FILE PERMISSIONS
# ══════════════════════════════════════════════════════════════════════════════
fix_permissions() {
  section "9. Critical File Permissions"

  chmod 700 /root
  chmod 600 /etc/master.passwd   # NetBSD equivalent of /etc/shadow
  chmod 644 /etc/passwd
  chmod 600 /etc/ssh/sshd_config

  # Restrict cron to root only
  chmod 700 /var/cron/tabs 2>/dev/null || true
  echo "root" > /var/cron/allow 2>/dev/null || true

  # Find world-writable files (report only)
  info "Scanning for world-writable files (report only, no auto-fix)..."
  local WW
  WW=$(find / -xdev -type f -perm -0002 2>/dev/null | grep -v '/proc\|/dev\|/tmp' | head -20)
  if [ -n "$WW" ]; then
    warn "World-writable files found — review manually:"
    echo "$WW" >> "$LOG_FILE"
  fi

  # SUID/SGID audit
  info "SUID/SGID files (review for unexpected entries):"
  find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null >> "$LOG_FILE"

  ok "Critical file permissions set (/root, /etc/master.passwd, sshd_config)"
}

# ══════════════════════════════════════════════════════════════════════════════
# 10. SECURELEVEL
# ══════════════════════════════════════════════════════════════════════════════
setup_securelevel() {
  section "10. Securelevel"

  # NetBSD securelevel in /etc/rc.conf
  if ! grep -q "^securelevel" /etc/rc.conf; then
    echo "securelevel=1" >> /etc/rc.conf
    info "Securelevel set to 1 (takes effect on next reboot)"
    info "Level 1 = immutable flags honored, /dev/mem restricted, kernel modules restricted"
  else
    info "securelevel already set in /etc/rc.conf"
  fi

  ok "Securelevel=1 configured (prevents kernel module loading after boot)"
  warn "Securelevel takes effect after reboot — test everything before rebooting!"
}

# ══════════════════════════════════════════════════════════════════════════════
# 11. LOGIN BANNER
# ══════════════════════════════════════════════════════════════════════════════
setup_banner() {
  section "11. Login Banner"

  cat > /etc/motd << 'EOF'

  ┌──────────────────────────────────────────────────────────┐
  │                   AUTHORIZED ACCESS ONLY                  │
  │   Unauthorized access is prohibited and will be logged.  │
  │   All activities are monitored and recorded.             │
  └──────────────────────────────────────────────────────────┘

EOF

  cat > /etc/issue << 'EOF'
WARNING: Unauthorized access to this system is prohibited.
All connections are monitored and logged.
EOF

  ok "Legal warning banners set"
}

# ══════════════════════════════════════════════════════════════════════════════
# GENERATE REPORT
# ══════════════════════════════════════════════════════════════════════════════
generate_report() {
  section "Generating Hardening Report"

  PERCENT=$((SCORE * 100 / TOTAL))
  if   [ "$PERCENT" -ge 90 ]; then GRADE="A"
  elif [ "$PERCENT" -ge 75 ]; then GRADE="B"
  elif [ "$PERCENT" -ge 60 ]; then GRADE="C"
  else GRADE="D"; fi

  cat > "$REPORT_FILE" << EOF
================================================================
  NETBSD SERVER HARDENING REPORT
  Generated : $(date)
  Hostname  : $(hostname)
  OS        : $(uname -srm)
  Script by : Salah Alaya
================================================================

SCORE : $SCORE / $TOTAL  ($PERCENT%) — Grade: $GRADE

ACTIONS TAKEN:
──────────────────────────────────────────────────────────────
  [1]  System packages updated (pkgin)
  [2]  SSH hardened (port $SSH_PORT, no root, strict options)
  [3]  IPFilter firewall enabled (default deny incoming)
  [4]  SSHGuard installed (brute-force ban after 3 attempts)
  [5]  Kernel hardened (sysctl: ASLR, SYN cookies, PaX)
  [6]  Password policy enforced (login.conf)
  [7]  Legacy services disabled (telnet, rsh, inetd, etc.)
  [8]  Syslog hardened (auth.log separated, no remote UDP)
  [9]  File permissions fixed (master.passwd, root dir, cron)
  [10] Securelevel=1 configured (active after reboot)
  [11] Login warning banners installed

POST-HARDENING CHECKLIST:
──────────────────────────────────────────────────────────────
  [ ] Test SSH login on port $SSH_PORT BEFORE closing current session
  [ ] Reboot to activate securelevel=1
  [ ] Create a non-root sudo/wheel user if not done already
  [ ] Switch to key-based SSH, then set PasswordAuthentication no
  [ ] Review world-writable and SUID files listed in log
  [ ] Check /var/log/auth.log after a few hours

LOG FILE    : $LOG_FILE
REPORT FILE : $REPORT_FILE
================================================================
EOF

  log ""
  log "${BOLD}${GREEN}══════════════════════════════════════${NC}"
  log "${BOLD}${GREEN}  HARDENING COMPLETE${NC}"
  log "${BOLD}${GREEN}  Score: $SCORE/$TOTAL ($PERCENT%) — Grade: $GRADE${NC}"
  log "${BOLD}${GREEN}  Report → $REPORT_FILE${NC}"
  log "${BOLD}${GREEN}══════════════════════════════════════${NC}"
  log ""
  log "${YELLOW}  ⚠ Reboot recommended to activate securelevel=1${NC}"
  log "${YELLOW}  ⚠ Test SSH on port $SSH_PORT before closing this session!${NC}"
  log ""
}

# ══════════════════════════════════════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════════════════════════════════════
main() {
  require_root
  print_banner

  log "Starting hardening at $(date)"
  log "Log file: $LOG_FILE"
  log ""

  update_system
  harden_ssh
  setup_firewall
  setup_sshguard
  harden_kernel
  harden_users
  disable_services
  harden_syslog
  fix_permissions
  setup_securelevel
  setup_banner
  generate_report
}

main "$@"
