# 🔐 NetBSD Server Hardening Script

> Automatically secure a fresh NetBSD server — one script, 11 hardening steps, full report.

**Author:** Salah Alaya | **Tested on:** NetBSD 9.x, NetBSD 10.x

---

## 📋 What It Does

| # | Step | Details |
|---|------|---------|
| 1 | **System Update** | Updates packages via `pkgin` |
| 2 | **SSH Hardening** | No root login, custom port, strict options, banner |
| 3 | **IPFilter Firewall** | Default deny incoming, SSH allowed, bad packet blocking |
| 4 | **SSHGuard** | Bans IPs after 3 failed SSH attempts (1 hour) |
| 5 | **Kernel Hardening** | ASLR (PaX), SYN cookies, ICMP protection via sysctl |
| 6 | **Password Policy** | `/etc/login.conf` — min 12 chars, 90-day max age |
| 7 | **Disable Services** | Stops telnet, rsh, rlogin, inetd, finger, tftp |
| 8 | **Syslog Hardening** | Separate auth.log, no remote UDP syslog |
| 9 | **File Permissions** | Locks master.passwd, /root, cron access |
| 10 | **Securelevel** | Sets `kern.securelevel=1` (active after reboot) |
| 11 | **Login Banner** | Legal warning in /etc/motd and SSH banner |

---

## 🚀 Quick Start

```sh
# 1. Clone the repo
git clone https://github.com/salahalaya/NetBSD-Hardening-Script.git
cd netbsd-hardening

# 2. Make scripts executable
chmod +x harden.sh audit.sh rollback.sh

# 3. Preview current state (no changes made)
doas ./audit.sh
# or: su root -c "./audit.sh"

# 4. Run hardening
doas ./harden.sh

# 5. View the generated report
cat /root/hardening_report_*.txt
```

---

## ⚙️ Configuration

```sh
# Change SSH port (default: 2222)
export SSH_PORT=2222

# Restrict SSH to a specific user
export ALLOWED_SSH_USER=youruser

doas ./harden.sh
```

---

## 🔍 Audit Only (No Changes)

```sh
doas ./audit.sh
```

Example output:
```
▶ SSH Configuration
  [PASS] Root login disabled
  [PASS] SSH Protocol 2 enforced
  [WARN] SSH on default port 22

▶ Firewall (IPFilter)
  [PASS] /etc/ipf.conf exists
  [PASS] ipfilter enabled in rc.conf

▶ Kernel Hardening (sysctl)
  [PASS] ASLR enabled
  [PASS] SYN cookies enabled
  [FAIL] IP forwarding disabled — got 1, expected 0

  AUDIT SUMMARY
  PASS: 18  FAIL: 1  WARN: 2
  Score: 18/21 (85%)
```

---

## ↩️ Rollback

```sh
doas ./rollback.sh
```

All config files are automatically backed up before changes  
(e.g. `/etc/ssh/sshd_config.bak_20250801_143022`)

---

## ⚠️ Important Notes

1. **Always test SSH on the new port before closing your session:**
   ```sh
   ssh -p 2222 user@your-server
   ```

2. **Securelevel** (`kern.securelevel=1`) requires a **reboot** to activate. Once active, kernel modules cannot be loaded and immutable file flags are enforced.

3. **IPFilter** must be supported by your kernel. Verify:
   ```sh
   dmesg | grep ipfilter
   # or check: /etc/rc.conf for ipfilter=YES
   ```

4. **sshguard** is installed from pkgsrc — requires `pkgin` or `pkg_add`.

5. Tested on fresh installs. On existing servers, review each step first.

---

## 📁 Project Structure

```
netbsd-hardening/
├── harden.sh       # Main hardening script
├── audit.sh        # Check hardening status (read-only)
├── rollback.sh     # Restore original configs
└── README.md
```

---

## 📜 License

MIT — free to use, modify, and share.

---

## 👤 Author

**Salah Alaya**
- 📍 Tunis, Tunisia
- 📧 hello@salahalaya.tn
