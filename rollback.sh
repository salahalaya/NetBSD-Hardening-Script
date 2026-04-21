#!/bin/sh
# =============================================================================
#  NetBSD Rollback Script — restores backed-up config files
#  Author : Salah Alaya
# =============================================================================

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'

[ "$(id -u)" -ne 0 ] && printf "%b\n" "${RED}Run as root.${NC}" && exit 1

printf "%b\n" "${YELLOW}Rolling back hardening changes...${NC}\n"

restore() {
  local file="$1"
  # Find most recent backup
  local backup
  backup=$(ls -t "${file}.bak_"* 2>/dev/null | head -1)
  if [ -n "$backup" ]; then
    cp "$backup" "$file"
    printf "%b\n" "${GREEN}  [✔] Restored: $file${NC}"
  else
    printf "%b\n" "${RED}  [✘] No backup found for: $file${NC}"
  fi
}

# Restore config files
restore /etc/ssh/sshd_config
restore /etc/login.conf
restore /etc/syslog.conf
restore /etc/ipf.conf
restore /etc/motd

# Remove sysctl hardening block
if grep -q "# BEGIN harden.sh" /etc/sysctl.conf; then
  sed -i '/# BEGIN harden.sh/,/# END harden.sh/d' /etc/sysctl.conf
  sysctl -f /etc/sysctl.conf > /dev/null 2>&1
  printf "%b\n" "${GREEN}  [✔] sysctl hardening block removed${NC}"
fi

# Restart SSH
/etc/rc.d/sshd restart 2>/dev/null && printf "%b\n" "${GREEN}  [✔] SSH restarted${NC}"

# Restart syslog
/etc/rc.d/syslogd restart 2>/dev/null && printf "%b\n" "${GREEN}  [✔] syslogd restarted${NC}"

# Reload ipf rules
if command -v ipf > /dev/null 2>&1 && [ -f /etc/ipf.conf ]; then
  ipf -Fa -f /etc/ipf.conf 2>/dev/null && printf "%b\n" "${GREEN}  [✔] ipf rules reloaded${NC}"
fi

printf "\n%b\n" "${YELLOW}Rollback complete.${NC}"
printf "%b\n" "${YELLOW}Note: securelevel change requires a reboot to take effect.${NC}"
