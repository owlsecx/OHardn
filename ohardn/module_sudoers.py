from __future__ import annotations

import hashlib
import os
import re
import socket
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config import CONFIG, cfg_list
from .finding_model import finding
from .safe_access import Skips, mode_str, owner_name, read_text, readable, rpath

# ═══════════════════════════════════════════════════════════════
# MODULE — SUDOERS
# ═══════════════════════════════════════════════════════════════

_SUDO_ALIAS_RE = re.compile(r"^(User_Alias|Runas_Alias|Host_Alias|Cmnd_Alias|Cmd_Alias)\s+(.+)$")
_SUDO_DEFAULTS_RE = re.compile(r"^Defaults([:@!>][^\s]+)?\s+(.+)$")
_SUDO_INCLUDE_RE = re.compile(r"^[#@](include|includedir)\s+(.+)$")

# Commands that give a shell / arbitrary file write when allowed via sudo
_SUDO_ESCAPE_CMDS = {
    "vi", "vim", "nvim", "nano", "less", "more", "man", "find", "awk", "gawk", "perl",
    "python", "python2", "python3", "ruby", "lua", "bash", "sh", "zsh", "dash", "env",
    "tee", "cp", "mv", "dd", "tar", "zip", "rsync", "git", "ftp", "scp", "ssh", "nmap",
    "docker", "systemctl", "journalctl", "chmod", "chown", "su", "node", "php", "ed",
    "sed", "apt", "apt-get", "yum", "dnf", "pip", "pip3", "make", "gdb", "strace",
    "crontab", "mount", "openssl", "socat", "nc", "ncat", "busybox", "tclsh", "expect",
}

class SudoRule:
    def __init__(self, who: str, hosts: str, runas: str, tags: List[str],
                 cmds: str, origin: str, raw: str) -> None:
        self.who, self.hosts, self.runas = who, hosts, runas
        self.tags, self.cmds, self.origin, self.raw = tags, cmds, origin, raw

    def to_dict(self) -> Dict[str, Any]:
        return {"who": self.who, "hosts": self.hosts, "runas": self.runas,
                "tags": self.tags, "cmds": self.cmds, "origin": self.origin}

class SudoersParse:
    def __init__(self) -> None:
        self.rules: List[SudoRule] = []
        self.defaults: List[Tuple[str, str, str]] = []   # (scope, value, origin)
        self.aliases: Dict[str, Dict[str, str]] = {}
        self.includes: List[Tuple[str, str]] = []         # (target, origin)
        self.files: List[str] = []
        self.unreadable: List[str] = []
        self.perm_issues: List[Tuple[str, str]] = []

def _sudo_logical_lines(text: str) -> List[Tuple[int, str]]:
    """Join backslash continuations, strip comments (but keep #include)."""
    out: List[Tuple[int, str]] = []
    buf, start = "", 0
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if not buf:
            start = n
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        s = buf.strip()
        buf = ""
        if not s:
            continue
        if s.startswith("#") and not re.match(r"^#include(dir)?\s", s):
            continue
        if not s.startswith(("#include", "@include")) and "#" in s:
            s = re.sub(r"\s#.*$", "", s).strip()
        out.append((start, s))
    return out

def _split_top(s: str, sep: str = ",") -> List[str]:
    """Split on separator not inside parentheses."""
    parts, depth, cur = [], 0, ""
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if ch == sep and depth == 0:
            parts.append(cur.strip()); cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur.strip())
    return parts

def _parse_user_spec(line: str, origin: str, out: SudoersParse) -> None:
    # user_list host_list = [(runas)] [TAG:] cmds [: host = ...]
    m = re.match(r"^(\S+(?:\s*,\s*\S+)*)\s+(.+)$", line)
    if not m or "=" not in line:
        return
    who = m.group(1)
    rest = m.group(2)
    for spec in re.split(r"\s:\s", rest):
        if "=" not in spec:
            continue
        hosts, rhs = spec.split("=", 1)
        rhs = rhs.strip()
        for entry in _split_top(rhs):
            runas = ""
            rm = re.match(r"^\(([^)]*)\)\s*(.*)$", entry)
            if rm:
                runas, entry = rm.group(1).strip(), rm.group(2)
            tags: List[str] = []
            while True:
                tm = re.match(r"^([A-Z_]+):\s*(.*)$", entry)
                if not tm or tm.group(1) in ("ALL",):
                    break
                tags.append(tm.group(1)); entry = tm.group(2)
            out.rules.append(SudoRule(who.strip(), hosts.strip(), runas or "root",
                                      tags, entry.strip(), origin, line))

def _check_sudo_file_perms(p: Path, out: SudoersParse) -> None:
    try:
        st = os.stat(p)
    except OSError:
        return
    if st.st_mode & (stat.S_IWOTH | stat.S_IWGRP):
        out.perm_issues.append((str(p), f"writable by group/others ({mode_str(st.st_mode)})"))
    if st.st_uid != 0 and CONFIG.get("root", "/") == "/" and not str(p).startswith("/tmp"):
        out.perm_issues.append((str(p), f"owned by {owner_name(st.st_uid)} instead of root"))

def parse_sudoers(path: Path, out: Optional[SudoersParse] = None, depth: int = 0) -> SudoersParse:
    out = out or SudoersParse()
    if depth > 8 or str(path) in out.files:
        return out
    if not readable(path):
        if path.exists():
            out.unreadable.append(str(path))
        return out
    text = read_text(path)
    if text is None:
        out.unreadable.append(str(path)); return out
    out.files.append(str(path))
    _check_sudo_file_perms(path, out)
    for n, line in _sudo_logical_lines(text):
        origin = f"{path}:{n}"
        im = _SUDO_INCLUDE_RE.match(line)
        if im:
            kind, target = im.group(1), im.group(2).strip().strip('"')
            target = target.replace("%h", socket.gethostname())
            tp = Path(target)
            if not tp.is_absolute():
                tp = path.parent / tp
            elif CONFIG.get("root", "/") != "/":
                tp = rpath(target)
            out.includes.append((f"{kind} {target}", origin))
            if kind == "includedir":
                try:
                    for f in sorted(tp.iterdir()):
                        # sudo skips files ending in ~ or containing '.'
                        if f.name.endswith("~") or "." in f.name or not f.is_file():
                            continue
                        parse_sudoers(f, out, depth + 1)
                except OSError:
                    if tp.exists():
                        out.unreadable.append(str(tp))
            else:
                parse_sudoers(tp, out, depth + 1)
            continue
        am = _SUDO_ALIAS_RE.match(line)
        if am:
            kind = am.group(1)
            for part in am.group(2).split(":"):
                if "=" in part:
                    k, v = part.split("=", 1)
                    out.aliases.setdefault(kind, {})[k.strip()] = v.strip()
            continue
        dm = _SUDO_DEFAULTS_RE.match(line)
        if dm:
            for v in _split_top(dm.group(2)):
                out.defaults.append((dm.group(1) or "", v.strip(), origin))
            continue
        _parse_user_spec(line, origin, out)
    return out

def _expand_alias(name: str, kind: str, sp: SudoersParse) -> List[str]:
    vals = sp.aliases.get(kind, {})
    if kind == "Cmnd_Alias":
        vals = {**sp.aliases.get("Cmd_Alias", {}), **vals}
    if name in vals:
        return [x.strip() for x in _split_top(vals[name])]
    return [name]

def _is_admin_principal(who: str) -> bool:
    w = who.strip()
    if w in ("root",):
        return True
    if w.startswith("%"):
        return w[1:].lstrip(":") in cfg_list("admin_groups")
    return False

def _cmd_base(cmd: str) -> str:
    c = cmd.strip().lstrip("!")
    c = re.sub(r"^(sha\d+|digest):\S+\s+", "", c)
    first = c.split()[0] if c.split() else c
    return os.path.basename(first)

def audit_sudoers(skips: Skips, path: Optional[str] = None) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    main = Path(path).expanduser() if path else rpath("/etc/sudoers")
    if not main.exists():
        skips.add("sudo", f"{main} not found (sudo not installed?)")
        return findings
    sp = parse_sudoers(main)
    if not path:
        # Also scan sudoers.d even if #includedir was missing / unreadable main file
        d = rpath("/etc/sudoers.d")
        if d.is_dir() and not any("sudoers.d" in i for i, _ in sp.includes):
            try:
                for f in sorted(d.iterdir()):
                    if f.is_file() and "." not in f.name and not f.name.endswith("~"):
                        parse_sudoers(f, sp, 1)
            except OSError:
                sp.unreadable.append(str(d))
    if sp.unreadable:
        skips.add("sudo", "Unreadable (run as root): " + ", ".join(sp.unreadable[:6]))
    if not sp.files:
        return findings

    for f, why in sp.perm_issues:
        findings.append(finding(
            "sudo", "SUDO-PERM-" + hashlib.md5(f.encode()).hexdigest()[:6].upper(), "critical",
            f"Sudoers file {f} is {why}",
            "Anyone who can modify sudoers can grant themselves root.",
            f"sudo chown root:root {f} && sudo chmod 0440 {f}", evidence=f))

    for inc, origin in sp.includes:
        findings.append(finding("sudo", "SUDO-INCLUDE", "info", f"Include directive: {inc}",
                                "Included files are part of the effective policy — review them.",
                                evidence=origin))

    nopw, noauth, broad, escapes, negated = 0, 0, 0, 0, 0
    for r in sp.rules:
        principals = []
        for w in _split_top(r.who):
            principals.extend(_expand_alias(w, "User_Alias", sp))
        cmds = []
        for c in _split_top(r.cmds):
            cmds.extend(_expand_alias(c, "Cmnd_Alias", sp))
        non_admin = [p for p in principals if not _is_admin_principal(p)]
        all_cmds = any(c.strip() == "ALL" for c in cmds)
        runas_all = "ALL" in r.runas.replace(":", " ").split()
        rid = hashlib.md5((r.origin + r.raw).encode()).hexdigest()[:6].upper()
        who_s = ", ".join(principals)
        if "NOPASSWD" in r.tags:
            nopw += 1
            sev = "high" if all_cmds else "medium"
            if principals == ["root"]:
                sev = "low"
            findings.append(finding(
                "sudo", f"SUDO-NOPASSWD-{rid}", sev,
                f"NOPASSWD for {who_s} → {r.cmds[:60]}",
                "Commands run without re-authentication; a hijacked session or "
                "malicious process gains these privileges silently.",
                "Remove the NOPASSWD: tag or restrict it to specific, safe, "
                "fully-qualified commands (edit with visudo).",
                evidence=r.origin, actual=r.raw[:160]))
        if any(c.strip() == "ALL" for c in cmds) and non_admin and runas_all is not None:
            if all_cmds:
                broad += 1
                findings.append(finding(
                    "sudo", f"SUDO-BROAD-{rid}", "high",
                    f"Broad ALL privileges for non-admin principal(s): {', '.join(non_admin)}",
                    f"'{r.raw[:100]}' grants unrestricted root to accounts outside the "
                    f"admin groups ({', '.join(cfg_list('admin_groups'))}).",
                    "Grant access via an admin group, or restrict to the specific "
                    "commands required (least privilege).", evidence=r.origin))
        for c in cmds:
            cs = c.strip()
            if cs.startswith("!"):
                negated += 1
                findings.append(finding(
                    "sudo", f"SUDO-NEGATION-{rid}", "medium",
                    f"Negated command '{cs}' for {who_s}",
                    "Blacklisting commands with '!' is trivially bypassed (copy/rename "
                    "the binary, or use a shell escape).",
                    "Use an explicit allow-list of commands instead of negations.",
                    evidence=r.origin))
                continue
            if cs == "ALL":
                continue
            base = _cmd_base(cs)
            if base in _SUDO_ESCAPE_CMDS:
                escapes += 1
                findings.append(finding(
                    "sudo", f"SUDO-ESCAPE-{rid}-{base.upper()}", "high",
                    f"{who_s} may run '{base}' via sudo (shell-escape capable)",
                    f"'{base}' can spawn a shell or write arbitrary files, so this rule "
                    "is effectively full root.",
                    "Replace with a narrowly scoped wrapper script, or use sudoedit for "
                    "editing files.", evidence=r.origin, actual=cs[:120]))
            elif cs and not cs.startswith(("/", "sudoedit", "sha", "digest")):
                findings.append(finding(
                    "sudo", f"SUDO-RELPATH-{rid}", "medium",
                    f"Command '{cs[:60]}' is not fully qualified",
                    "Non-absolute command paths are rejected by modern sudo and indicate "
                    "a misconfiguration.", "Use absolute paths in sudoers.",
                    evidence=r.origin))
            if re.search(r"\*", cs) and cs != "ALL":
                findings.append(finding(
                    "sudo", f"SUDO-WILDCARD-{rid}", "medium",
                    f"Wildcard in sudo command '{cs[:60]}'",
                    "Wildcards in arguments often allow unexpected options / paths "
                    "(e.g. /bin/cat /var/log/* ../../etc/shadow).",
                    "Avoid wildcards in command arguments.", evidence=r.origin))

    # ── Defaults ────────────────────────────────────────────
    dvals = [(s, v, o) for s, v, o in sp.defaults]
    flat = [v for _, v, _ in dvals]
    for scope, v, o in dvals:
        if v.replace(" ", "") == "!authenticate":
            noauth += 1
            findings.append(finding(
                "sudo", "SUDO-NOAUTH-" + hashlib.md5(o.encode()).hexdigest()[:6].upper(),
                "critical" if not scope else "high",
                f"Defaults{scope} !authenticate", "Disables password prompts for sudo"
                + (" globally." if not scope else f" for scope '{scope}'."),
                "Remove '!authenticate' from sudoers.", evidence=o))
        if v.startswith("!env_reset") or v.replace(" ", "") == "!env_reset":
            findings.append(finding(
                "sudo", "SUDO-ENVRESET", "high", "env_reset disabled",
                "The caller's environment (LD_PRELOAD, PATH, PYTHONPATH…) leaks into root commands.",
                "Remove '!env_reset'.", evidence=o))
        if re.match(r"env_keep\s*\+?=", v) and re.search(r"LD_PRELOAD|LD_LIBRARY_PATH|PYTHONPATH|PERL5LIB", v):
            findings.append(finding(
                "sudo", "SUDO-ENVKEEP", "high", f"Dangerous env_keep: {v[:80]}",
                "Preserving loader / interpreter search paths enables trivial root escalation.",
                "Remove LD_* / *PATH variables from env_keep.", evidence=o))
        if v.startswith("timestamp_timeout"):
            m = re.search(r"=\s*(-?\d+)", v)
            if m and (int(m.group(1)) < 0 or int(m.group(1)) > 30):
                findings.append(finding(
                    "sudo", "SUDO-TIMESTAMP", "low", f"Long sudo credential cache: {v}",
                    "A long or infinite timestamp keeps sudo unlocked after use.",
                    "Use 'Defaults timestamp_timeout=5' (or 0).", evidence=o))
    if not any(v.startswith("secure_path") for v in flat):
        findings.append(finding(
            "sudo", "SUDO-SECURE-PATH", "low", "No 'Defaults secure_path' set",
            "Without secure_path the caller's PATH may be used to resolve commands.",
            "Add: Defaults secure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\""))
    if not any(v.startswith(("use_pty", "log_output", "logfile", "log_input")) for v in flat):
        findings.append(finding(
            "sudo", "SUDO-LOGGING", "low", "No sudo I/O logging / use_pty configured",
            "CIS recommends 'Defaults use_pty' and 'Defaults logfile=/var/log/sudo.log'.",
            "Add 'Defaults use_pty' and 'Defaults logfile=\"/var/log/sudo.log\"'."))
    if not (nopw or noauth or broad or escapes or negated or sp.perm_issues):
        findings.append(finding("sudo", "SUDO-POLICY", "pass",
                                f"No risky sudo grants found ({len(sp.rules)} rule(s) "
                                f"in {len(sp.files)} file(s))"))
    return findings

def sudoers_summary(path: Optional[str] = None) -> Optional[SudoersParse]:
    main = Path(path).expanduser() if path else rpath("/etc/sudoers")
    if not main.exists():
        return None
    return parse_sudoers(main)
