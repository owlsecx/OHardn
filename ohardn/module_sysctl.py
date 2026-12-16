from __future__ import annotations

import os
import re
import socket
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .finding_model import finding, is_ignored
from .identity_constants import __version__
from .safe_access import Skips, read_text, rpath
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# MODULE — KERNEL / SYSCTL AUDIT
# ═══════════════════════════════════════════════════════════════

# Each rule: key → (comparison, recommended, severity, rationale, applies_if)
#   comparison: "eq"  value must equal recommended
#               "ge"  value must be >= recommended
#               "le"  value must be <= recommended
#               "in"  value must be one of recommended (comma list)
SYSCTL_RULES: List[Dict[str, Any]] = [
    # ── Network: IPv4 ────────────────────────────────────────
    {"key": "net.ipv4.ip_forward", "op": "eq", "rec": "0", "sev": "medium",
     "why": "IP forwarding turns the host into a router. Disable unless this is a "
            "gateway, VPN concentrator or container host that requires it.",
     "router_ok": True},
    {"key": "net.ipv4.conf.all.send_redirects", "op": "eq", "rec": "0", "sev": "medium",
     "why": "Hosts that are not routers should not send ICMP redirects."},
    {"key": "net.ipv4.conf.default.send_redirects", "op": "eq", "rec": "0", "sev": "medium",
     "why": "New interfaces inherit send_redirects from 'default'."},
    {"key": "net.ipv4.conf.all.accept_redirects", "op": "eq", "rec": "0", "sev": "medium",
     "why": "Accepting ICMP redirects allows an on-link attacker to alter routing (MITM)."},
    {"key": "net.ipv4.conf.default.accept_redirects", "op": "eq", "rec": "0", "sev": "medium",
     "why": "New interfaces inherit accept_redirects from 'default'."},
    {"key": "net.ipv4.conf.all.secure_redirects", "op": "eq", "rec": "0", "sev": "low",
     "why": "Secure redirects still trust gateways listed as default routers."},
    {"key": "net.ipv4.conf.default.secure_redirects", "op": "eq", "rec": "0", "sev": "low",
     "why": "New interfaces inherit secure_redirects from 'default'."},
    {"key": "net.ipv4.conf.all.accept_source_route", "op": "eq", "rec": "0", "sev": "high",
     "why": "Source-routed packets let a sender dictate the path and bypass filtering."},
    {"key": "net.ipv4.conf.default.accept_source_route", "op": "eq", "rec": "0", "sev": "high",
     "why": "New interfaces inherit accept_source_route from 'default'."},
    {"key": "net.ipv4.conf.all.rp_filter", "op": "in", "rec": "1,2", "sev": "medium",
     "why": "Reverse-path filtering drops spoofed source addresses (1 = strict, "
            "2 = loose; asymmetric routing setups may need 2)."},
    {"key": "net.ipv4.conf.default.rp_filter", "op": "in", "rec": "1,2", "sev": "medium",
     "why": "New interfaces inherit rp_filter from 'default'."},
    {"key": "net.ipv4.conf.all.log_martians", "op": "eq", "rec": "1", "sev": "low",
     "why": "Logging martian packets helps detect spoofing and misrouting."},
    {"key": "net.ipv4.conf.default.log_martians", "op": "eq", "rec": "1", "sev": "low",
     "why": "New interfaces inherit log_martians from 'default'."},
    {"key": "net.ipv4.tcp_syncookies", "op": "eq", "rec": "1", "sev": "medium",
     "why": "SYN cookies keep the host reachable during SYN-flood attacks."},
    {"key": "net.ipv4.icmp_echo_ignore_broadcasts", "op": "eq", "rec": "1", "sev": "low",
     "why": "Ignoring broadcast pings prevents Smurf amplification."},
    {"key": "net.ipv4.icmp_ignore_bogus_error_responses", "op": "eq", "rec": "1", "sev": "low",
     "why": "Avoids filling logs with bogus ICMP error responses."},
    {"key": "net.ipv4.tcp_rfc1337", "op": "eq", "rec": "1", "sev": "low",
     "why": "Protects against TIME-WAIT assassination (RFC 1337)."},
    {"key": "net.ipv4.tcp_timestamps", "op": "in", "rec": "0,1", "sev": "info",
     "why": "Informational: timestamps leak uptime on some kernels; modern kernels "
            "randomise offsets, so 1 is acceptable."},
    # ── Network: IPv6 ────────────────────────────────────────
    {"key": "net.ipv6.conf.all.forwarding", "op": "eq", "rec": "0", "sev": "medium",
     "why": "IPv6 forwarding turns the host into an IPv6 router.", "router_ok": True},
    {"key": "net.ipv6.conf.all.accept_redirects", "op": "eq", "rec": "0", "sev": "medium",
     "why": "IPv6 ICMP redirects can be abused for on-link MITM."},
    {"key": "net.ipv6.conf.default.accept_redirects", "op": "eq", "rec": "0", "sev": "medium",
     "why": "New interfaces inherit IPv6 accept_redirects from 'default'."},
    {"key": "net.ipv6.conf.all.accept_source_route", "op": "eq", "rec": "0", "sev": "high",
     "why": "IPv6 source routing (RH0) is deprecated and dangerous."},
    {"key": "net.ipv6.conf.default.accept_source_route", "op": "eq", "rec": "0", "sev": "high",
     "why": "New interfaces inherit IPv6 accept_source_route from 'default'."},
    {"key": "net.ipv6.conf.all.accept_ra", "op": "eq", "rec": "0", "sev": "low",
     "why": "Router advertisements can be spoofed; disable on statically "
            "configured servers (desktops on SLAAC networks may need 1).", "desktop_ok": True},
    # ── Kernel ───────────────────────────────────────────────
    {"key": "kernel.randomize_va_space", "op": "eq", "rec": "2", "sev": "high",
     "why": "Full ASLR (stack, mmap, VDSO and heap) makes memory corruption exploits harder."},
    {"key": "kernel.kptr_restrict", "op": "ge", "rec": "1", "sev": "medium",
     "why": "Hides kernel pointers in /proc from unprivileged users (KASLR bypass)."},
    {"key": "kernel.dmesg_restrict", "op": "eq", "rec": "1", "sev": "medium",
     "why": "Prevents unprivileged users from reading the kernel log (info leaks)."},
    {"key": "kernel.yama.ptrace_scope", "op": "ge", "rec": "1", "sev": "medium",
     "why": "Restricts ptrace to descendants, blocking credential theft from "
            "other processes of the same user."},
    {"key": "kernel.kexec_load_disabled", "op": "eq", "rec": "1", "sev": "low",
     "why": "Prevents replacing the running kernel via kexec."},
    {"key": "kernel.sysrq", "op": "le", "rec": "176", "sev": "low",
     "why": "Magic SysRq can reboot, kill processes or dump memory from the console. "
            "0 disables; 176 allows only sync/remount/reboot."},
    {"key": "kernel.unprivileged_bpf_disabled", "op": "ge", "rec": "1", "sev": "medium",
     "why": "Unprivileged eBPF has been a recurring source of kernel LPEs."},
    {"key": "net.core.bpf_jit_harden", "op": "eq", "rec": "2", "sev": "low",
     "why": "Hardens the BPF JIT against JIT-spraying."},
    {"key": "kernel.perf_event_paranoid", "op": "ge", "rec": "2", "sev": "low",
     "why": "Restricts perf events for unprivileged users (side-channels, LPE)."},
    {"key": "kernel.core_uses_pid", "op": "eq", "rec": "1", "sev": "info",
     "why": "Tag core dumps with PID for forensic clarity."},
    {"key": "fs.suid_dumpable", "op": "eq", "rec": "0", "sev": "medium",
     "why": "Core dumps of SUID processes can leak secrets (e.g. shadow hashes)."},
    {"key": "fs.protected_hardlinks", "op": "eq", "rec": "1", "sev": "medium",
     "why": "Blocks hardlink-based privilege escalation on world-writable dirs."},
    {"key": "fs.protected_symlinks", "op": "eq", "rec": "1", "sev": "medium",
     "why": "Blocks symlink race attacks in sticky world-writable directories."},
    {"key": "fs.protected_fifos", "op": "ge", "rec": "1", "sev": "low",
     "why": "Restricts O_CREAT opens of FIFOs in sticky directories."},
    {"key": "fs.protected_regular", "op": "ge", "rec": "1", "sev": "low",
     "why": "Restricts O_CREAT opens of regular files in sticky directories."},
    {"key": "kernel.unprivileged_userns_clone", "op": "eq", "rec": "0", "sev": "info",
     "why": "Unprivileged user namespaces broaden kernel attack surface; note that "
            "browsers / Flatpak / rootless containers rely on them.", "desktop_ok": True},
    {"key": "dev.tty.ldisc_autoload", "op": "eq", "rec": "0", "sev": "low",
     "why": "Prevents unprivileged loading of TTY line disciplines (historic LPEs)."},
    {"key": "vm.unprivileged_userfaultfd", "op": "eq", "rec": "0", "sev": "low",
     "why": "userfaultfd is a common primitive for kernel race exploitation."},
]

_SYSCTL_CONF_FILES = ["/etc/sysctl.conf"]
_SYSCTL_CONF_DIRS  = ["/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d",
                      "/usr/lib/sysctl.d", "/lib/sysctl.d"]

def sysctl_key_to_path(key: str) -> Path:
    return Path("/proc/sys") / key.replace(".", "/")

def read_sysctl_live(key: str) -> Optional[str]:
    """Return the live value from /proc/sys or None if absent/unreadable."""
    p = sysctl_key_to_path(key)
    txt = read_text(p, 4096)
    if txt is None:
        return None
    return " ".join(txt.split())

def _parse_sysctl_file(p: Path, out: Dict[str, Tuple[str, str]]) -> None:
    txt = read_text(p, 1024 * 1024)
    if txt is None:
        return
    for n, line in enumerate(txt.splitlines(), 1):
        s = line.strip()
        if not s or s[0] in "#;":
            continue
        if s.startswith("-"):
            s = s[1:].strip()
        if "=" not in s:
            continue
        k, v = s.split("=", 1)
        k = k.strip().replace("/", ".")
        v = " ".join(v.strip().split())
        if k:
            out[k] = (v, f"{p}:{n}")

def read_sysctl_persisted() -> Tuple[Dict[str, Tuple[str, str]], List[str]]:
    """Parse sysctl config in systemd-sysctl precedence order.

    Files with the same basename in earlier directories override later
    ones; /etc/sysctl.conf is applied last (highest precedence) as
    procps does.  Returns ({key: (value, origin)}, files_read).
    """
    by_name: Dict[str, Path] = {}
    for d in reversed(_SYSCTL_CONF_DIRS):
        dp = rpath(d)
        try:
            for f in sorted(dp.glob("*.conf")):
                by_name[f.name] = f
        except OSError:
            continue
    result: Dict[str, Tuple[str, str]] = {}
    files: List[str] = []
    for name in sorted(by_name):
        _parse_sysctl_file(by_name[name], result)
        files.append(str(by_name[name]))
    for f in _SYSCTL_CONF_FILES:
        fp = rpath(f)
        if fp.exists():
            _parse_sysctl_file(fp, result)
            files.append(str(fp))
    return result, files

def _sysctl_ok(op: str, rec: str, val: str) -> bool:
    try:
        if op == "eq":
            return val.strip() == rec
        if op == "in":
            return val.strip() in [x.strip() for x in rec.split(",")]
        iv, ir = int(val.split()[0]), int(rec)
        if op == "ge":
            return iv >= ir
        if op == "le":
            return iv <= ir
    except (ValueError, IndexError):
        return False
    return False

def _op_text(op: str, rec: str) -> str:
    return {"eq": f"= {rec}", "ge": f">= {rec}", "le": f"<= {rec}",
            "in": f"one of {rec}"}.get(op, rec)

def _looks_like_router() -> bool:
    """Heuristic: docker/libvirt/wireguard bridges suggest forwarding is intended."""
    try:
        ifaces = os.listdir("/sys/class/net")
    except OSError:
        return False
    return any(i.startswith(("docker", "br-", "virbr", "wg", "cni", "flannel",
                             "cali", "veth", "lxcbr", "tun", "tap"))
               for i in ifaces)

def audit_sysctl(skips: Skips) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    if not Path("/proc/sys").is_dir():
        skips.add("sysctl", "/proc/sys not available (non-Linux or restricted container)")
        return findings
    persisted, files = read_sysctl_persisted()
    router = _looks_like_router()
    missing = 0
    for rule in SYSCTL_RULES:
        key = rule["key"]
        cid = "SYS-" + key.replace(".", "-").upper()
        if is_ignored(cid):
            continue
        live = read_sysctl_live(key)
        exp = _op_text(rule["op"], rule["rec"])
        pv = persisted.get(key)
        if live is None:
            missing += 1
            continue
        good = _sysctl_ok(rule["op"], rule["rec"], live)
        rec_line = f"echo '{key} = {rule['rec'].split(',')[0]}' | sudo tee -a /etc/sysctl.d/60-ohardn.conf && sudo sysctl --system"
        if good:
            # live is fine — check whether it is persisted
            if pv is not None and not _sysctl_ok(rule["op"], rule["rec"], pv[0]):
                findings.append(finding(
                    "sysctl", cid + "-DRIFT", "low",
                    f"{key}: live value OK but config sets {pv[0]}",
                    "The running kernel is compliant, but the persisted configuration "
                    "will revert it to a weaker value on next boot / sysctl --system.",
                    f"Fix {pv[1]} → {key} = {rule['rec'].split(',')[0]}",
                    evidence=pv[1], expected=exp, actual=f"live={live} conf={pv[0]}"))
            else:
                findings.append(finding("sysctl", cid, "pass", f"{key} = {live}",
                                        rule["why"], expected=exp, actual=live))
            continue
        sev = rule["sev"]
        detail = rule["why"]
        if rule.get("router_ok") and router:
            sev = "info"
            detail += " (Container / VPN / bridge interfaces detected — forwarding may be intentional.)"
        if rule.get("desktop_ok") and sev not in ("info",):
            detail += " (May be required on desktops — review before changing.)"
        ev = f"/proc/sys/{key.replace('.', '/')}"
        if pv is not None:
            ev += f"; persisted in {pv[1]} as {pv[0]}"
        else:
            ev += "; not set in any sysctl config file"
        findings.append(finding(
            "sysctl", cid, sev, f"{key} = {live} (recommended {exp})", detail,
            rec_line, evidence=ev, expected=exp, actual=live))
    if missing:
        skips.add("sysctl", f"{missing} key(s) not present on this kernel (skipped)")
    if not files:
        findings.append(finding(
            "sysctl", "SYS-NO-PERSIST", "info", "No persisted sysctl configuration found",
            "No /etc/sysctl.conf or sysctl.d drop-ins were readable; hardening relies on "
            "kernel defaults and will not survive kernel / distro changes.",
            "Create /etc/sysctl.d/60-hardening.conf (see `OHardn --suggest`)."))
    # Core dump hint (limits.conf)
    lim = read_text(rpath("/etc/security/limits.conf"))
    if lim is not None and not re.search(r"^\s*\*\s+hard\s+core\s+0", lim, re.M):
        findings.append(finding(
            "sysctl", "SYS-CORE-LIMIT", "low", "Core dumps not hard-limited for all users",
            "limits.conf has no '* hard core 0'; core dumps may persist secrets to disk.",
            "Add '* hard core 0' to /etc/security/limits.conf (and fs.suid_dumpable = 0).",
            evidence=str(rpath('/etc/security/limits.conf'))))
    return findings

def sysctl_suggest_snippet(findings: Optional[List[Dict[str, Any]]] = None) -> str:
    """Render a recommended sysctl drop-in. NEVER applied automatically."""
    failing = set()
    if findings is not None:
        for f in findings:
            if f["category"] == "sysctl" and f["severity"] != "pass":
                failing.add(f["id"].replace("-DRIFT", ""))
    lines = [
        "# ============================================================",
        f"# OHardn v{__version__} — recommended sysctl hardening snippet",
        f"# Generated {stamp()} on {socket.gethostname()}",
        "# REVIEW BEFORE USE. OHardn never applies this file itself.",
        "# Install:  sudo cp <this-file> /etc/sysctl.d/60-ohardn.conf",
        "#           sudo sysctl --system",
        "# ============================================================",
        "",
    ]
    group = ""
    for rule in SYSCTL_RULES:
        key = rule["key"]
        cid = "SYS-" + key.replace(".", "-").upper()
        if rule["sev"] == "info":
            continue
        grp_name = key.split(".")[0] + "." + key.split(".")[1]
        if grp_name != group:
            group = grp_name
            lines.append(f"# ── {group} " + "─" * max(4, 50 - len(group)))
        val = rule["rec"].split(",")[0]
        mark = "" if not failing or cid in failing else "# (already compliant) "
        note = "  # review: routers/containers" if rule.get("router_ok") else ""
        note = note or ("  # review: desktops" if rule.get("desktop_ok") else "")
        lines.append(f"{mark}{key} = {val}{note}")
    lines.append("")
    return "\n".join(lines)
