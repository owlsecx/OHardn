from __future__ import annotations

import os
import re
import stat
from typing import Any, Dict, List, Optional, Tuple

from .config import CONFIG, cfg_list
from .finding_model import finding
from .safe_access import Skips, mode_str, rpath, run_cmd, which

# ═══════════════════════════════════════════════════════════════
# MODULE — SERVICES & TIMERS
# ═══════════════════════════════════════════════════════════════

# unit-name prefix → (severity, reason)
_RISKY_SERVICES: Dict[str, Tuple[str, str]] = {
    "telnet":        ("critical", "Telnet transmits credentials in cleartext."),
    "telnetd":       ("critical", "Telnet transmits credentials in cleartext."),
    "inetutils-telnetd": ("critical", "Telnet transmits credentials in cleartext."),
    "rsh":           ("critical", "rsh/rlogin use host-based trust and cleartext."),
    "rlogin":        ("critical", "rsh/rlogin use host-based trust and cleartext."),
    "rexec":         ("critical", "rexec sends cleartext passwords."),
    "tftp":          ("high",     "TFTP has no authentication."),
    "tftpd-hpa":     ("high",     "TFTP has no authentication."),
    "vsftpd":        ("medium",   "FTP is cleartext unless TLS is enforced."),
    "proftpd":       ("medium",   "FTP is cleartext unless TLS is enforced."),
    "pure-ftpd":     ("medium",   "FTP is cleartext unless TLS is enforced."),
    "xinetd":        ("medium",   "Super-server often hosts legacy insecure services."),
    "inetd":         ("medium",   "Super-server often hosts legacy insecure services."),
    "openbsd-inetd": ("medium",   "Super-server often hosts legacy insecure services."),
    "nis":           ("high",     "NIS exposes password maps to the network."),
    "ypserv":        ("high",     "NIS exposes password maps to the network."),
    "ypbind":        ("medium",   "NIS client — legacy, unencrypted directory service."),
    "talk":          ("low",      "talk/ntalk are obsolete."),
    "ntalk":         ("low",      "talk/ntalk are obsolete."),
    "rsync":         ("low",      "rsync daemon may expose modules without auth."),
    "snmpd":         ("medium",   "SNMP v1/v2c uses cleartext community strings."),
    "squid":         ("low",      "Open proxies are frequently abused."),
    "avahi-daemon":  ("low",      "mDNS/DNS-SD advertises services on the LAN."),
    "cups":          ("low",      "Printing service — unnecessary on servers."),
    "cups-browsed":  ("medium",   "cups-browsed has had remote RCE issues (CVE-2024-47176)."),
    "rpcbind":       ("low",      "RPC portmapper — only needed for NFS/NIS."),
    "nfs-server":    ("low",      "NFS server — ensure exports are restricted."),
    "smbd":          ("low",      "Samba file sharing — ensure it is intended."),
    "dovecot":       ("info",     "Mail service — confirm it is intended."),
    "slapd":         ("info",     "LDAP server — confirm it is intended."),
    "x11-common":    ("info",     "X11 on a server is usually unnecessary."),
    "vncserver":     ("medium",   "VNC is often weakly authenticated."),
    "x11vnc":        ("medium",   "VNC is often weakly authenticated."),
    "xrdp":          ("low",      "Remote desktop service exposed."),
    "debug-shell":   ("critical", "debug-shell gives an unauthenticated root shell on tty9."),
}

def list_enabled_units(skips: Skips) -> Optional[List[Tuple[str, str]]]:
    """Return [(unit, state)] for enabled units, or None if systemctl unavailable."""
    if not which("systemctl"):
        skips.add("services", "systemctl not found (non-systemd host) — service checks skipped")
        return None
    if CONFIG.get("root", "/") != "/":
        rc, out, e = run_cmd(["systemctl", "--root", CONFIG["root"], "list-unit-files",
                              "--no-legend", "--no-pager", "--state=enabled"])
    else:
        rc, out, e = run_cmd(["systemctl", "list-unit-files", "--no-legend", "--no-pager",
                              "--state=enabled,enabled-runtime,static,generated"])
    if rc == -2:
        skips.add("services", "systemctl timed out")
        return None
    if rc != 0 and not out.strip():
        skips.add("services", f"systemctl unusable ({(e or 'no output').strip()[:80]})")
        return None
    units: List[Tuple[str, str]] = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            units.append((parts[0], parts[1]))
    return units

def list_running_services() -> List[str]:
    rc, out, _ = run_cmd(["systemctl", "list-units", "--type=service", "--state=running",
                          "--no-legend", "--no-pager", "--plain"])
    if rc != 0:
        return []
    return [l.split()[0] for l in out.splitlines() if l.split()]

def audit_services(skips: Skips) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    meta: Dict[str, Any] = {"enabled": [], "timers": [], "running": []}
    units = list_enabled_units(skips)
    if units is None:
        # Fallback: legacy SysV / inetd configs
        for p in ("/etc/inetd.conf", "/etc/xinetd.d"):
            rp = rpath(p)
            if rp.exists():
                findings.append(finding(
                    "services", "SVC-INETD-CONF", "medium", f"Legacy super-server config present: {p}",
                    "inetd/xinetd frequently hosts telnet, rsh, tftp and similar services.",
                    "Remove the package if not used (apt purge openbsd-inetd xinetd).",
                    evidence=str(rp)))
        return findings, meta
    allow = set(cfg_list("service_allowlist"))
    unwanted = set(cfg_list("unwanted_services"))
    enabled = [u for u, s in units if s.startswith("enabled")]
    meta["enabled"] = enabled
    meta["timers"] = [u for u in enabled if u.endswith(".timer")]
    meta["running"] = list_running_services()
    flagged = 0
    for unit in enabled:
        base = re.sub(r"(@.*)?\.(service|socket|timer|path)$", "", unit)
        if unit in allow or base in allow:
            continue
        hit = _RISKY_SERVICES.get(base)
        if hit is None:
            for k, v in _RISKY_SERVICES.items():
                if base.startswith(k + "-") or base == k + "d":
                    hit = v; break
        if hit is None and base in unwanted:
            hit = ("low", "Listed in your 'unwanted_services' setting.")
        if hit is None:
            continue
        sev, why = hit
        if base in ("avahi-daemon", "cups", "cups-browsed") and base not in unwanted:
            sev = "info"
        flagged += 1
        findings.append(finding(
            "services", "SVC-" + base.upper(), sev, f"Enabled unit: {unit}", why,
            f"If not required: sudo systemctl disable --now {unit} "
            f"(or add '{base}' to service_allowlist in ~/OHardn/config.json).",
            evidence=f"systemctl list-unit-files → {unit} enabled"))
    # Timers informational
    if meta["timers"]:
        findings.append(finding(
            "services", "SVC-TIMERS", "info", f"{len(meta['timers'])} enabled systemd timer(s)",
            "Timers are scheduled jobs — review for unexpected persistence: "
            + ", ".join(meta["timers"][:12])))
    # Ctrl-Alt-Del
    cad = rpath("/etc/systemd/system/ctrl-alt-del.target")
    try:
        masked = cad.is_symlink() and os.readlink(cad) == "/dev/null"
    except OSError:
        masked = False
    if CONFIG.get("root", "/") == "/" and not masked:
        findings.append(finding(
            "services", "SVC-CTRL-ALT-DEL", "low", "ctrl-alt-del.target is not masked",
            "Anyone at the console can reboot the machine with Ctrl+Alt+Del.",
            "sudo systemctl mask ctrl-alt-del.target"))
    # Cron directories perms
    for d in ("/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly",
              "/etc/cron.monthly"):
        p = rpath(d)
        try:
            st = os.stat(p)
        except OSError:
            continue
        if st.st_mode & (stat.S_IWOTH | stat.S_IWGRP):
            findings.append(finding(
                "services", "SVC-CRON-" + d.split("/")[-1].upper().replace(".", "-"), "high",
                f"{d} is writable by group/others ({mode_str(st.st_mode)})",
                "Writable cron directories allow scheduling commands as root.",
                f"sudo chmod 700 {d} && sudo chown root:root {d}", evidence=d))
    if flagged == 0:
        findings.append(finding("services", "SVC-RISKY", "pass",
                                f"No risky services among {len(enabled)} enabled unit(s)"))
    return findings, meta
