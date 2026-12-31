from __future__ import annotations

import grp
import os
import pwd
import re
import stat
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config import CONFIG, cfg_list
from .finding_model import finding
from .safe_access import Skips, group_name, is_root, mode_str, owner_name, read_text, rpath
from .ui_primitives import progress_bar

# ═══════════════════════════════════════════════════════════════
# MODULE — FILESYSTEM
# ═══════════════════════════════════════════════════════════════

# SUID/SGID binaries that are expected on most distributions
_SUID_EXPECTED = {
    "su", "sudo", "passwd", "chsh", "chfn", "gpasswd", "newgrp", "mount", "umount",
    "fusermount", "fusermount3", "pkexec", "ping", "ping6", "unix_chkpwd", "crontab",
    "ssh-keysign", "dbus-daemon-launch-helper", "polkit-agent-helper-1", "at",
    "expiry", "chage", "wall", "write", "bsd-write", "ssh-agent", "dotlockfile",
    "pam_extrausers_chkpwd", "mount.nfs", "mount.cifs", "Xorg.wrap", "chrome-sandbox",
    "snap-confine", "newuidmap", "newgidmap", "staprun", "vmware-user-suid-wrapper",
    "pppd", "plocate", "mlocate", "locate", "utempter", "ntfs-3g", "sg", "traceroute6.iputils",
    "lxc-user-nic", "Xorg", "kismet_cap_linux_wifi", "fusermount-glusterfs",
}

# Binaries that allow privilege escalation when SUID (GTFOBins-style)
_SUID_RISKY = {
    "bash", "sh", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "busybox",
    "python", "python2", "python3", "perl", "ruby", "php", "lua", "node", "tclsh",
    "find", "vim", "vi", "nano", "less", "more", "awk", "gawk", "nawk", "sed", "ed",
    "cp", "mv", "dd", "tar", "zip", "unzip", "rsync", "env", "tee", "nmap", "gdb",
    "strace", "docker", "systemctl", "openssl", "socat", "nc", "ncat", "netcat",
    "wget", "curl", "base64", "xxd", "chmod", "chown", "install", "date", "diff",
    "cut", "head", "tail", "sort", "uniq", "od", "hexdump", "git", "make", "taskset",
    "time", "timeout", "nice", "ionice", "stdbuf", "xargs", "expect", "screen", "tmux",
    "journalctl", "man", "aria2c", "jq", "cpio", "ar", "file", "column", "flock",
}

_CRITICAL_FILES = [
    # path, max mode, required owner, required group (None = any), severity
    ("/etc/passwd",   0o644, "root", None,     "high"),
    ("/etc/group",    0o644, "root", None,     "high"),
    ("/etc/shadow",   0o640, "root", None,     "critical"),
    ("/etc/gshadow",  0o640, "root", None,     "critical"),
    ("/etc/passwd-",  0o644, "root", None,     "medium"),
    ("/etc/shadow-",  0o640, "root", None,     "high"),
    ("/etc/sudoers",  0o440, "root", "root",   "critical"),
    ("/etc/crontab",  0o644, "root", None,     "medium"),
    ("/etc/ssh/sshd_config", 0o644, "root", None, "medium"),
    ("/etc/login.defs", 0o644, "root", None,   "low"),
    ("/etc/hosts",    0o644, "root", None,     "low"),
    ("/etc/fstab",    0o644, "root", None,     "low"),
    ("/boot/grub/grub.cfg",  0o644, "root", None, "low"),
    ("/boot/grub2/grub.cfg", 0o644, "root", None, "low"),
]

_SKIP_TREES = ("/proc", "/sys", "/dev", "/run", "/snap", "/var/lib/docker",
               "/var/lib/containers", "/var/lib/flatpak", "/tmp", "/var/tmp",
               "/dev/shm", "/var/crash", "/var/lib/lxcfs")

_TMP_LIKE = ("/tmp", "/var/tmp", "/dev/shm", "/var/crash", "/run/lock",
             "/var/lock", "/var/spool/cron/crontabs", "/var/lib/php/sessions",
             "/var/metrics", "/var/spool/samba", "/var/mail")

class FsScan:
    def __init__(self) -> None:
        self.ww_dirs: List[Tuple[str, str]] = []
        self.ww_files: List[str] = []
        self.suid: List[Tuple[str, str, str, int]] = []   # path, kind, owner, size
        self.unowned: List[str] = []
        self.scanned = 0
        self.denied = 0
        self.truncated = False
        self.elapsed = 0.0

def _is_tmp_like(p: str) -> bool:
    return any(p == t or p.startswith(t + "/") for t in _TMP_LIKE)

def scan_filesystem(paths: Optional[List[str]] = None, live: bool = False) -> FsScan:
    """Walk configured trees (no symlink following, single filesystem)."""
    res = FsScan()
    paths = paths or cfg_list("fs_scan_paths")
    max_entries = int(CONFIG.get("fs_max_entries", 200000))
    deadline = time.time() + float(CONFIG.get("fs_scan_seconds", 45.0))
    t0 = time.time()
    valid_uids = set()
    valid_gids = set()
    try:
        valid_uids = {p.pw_uid for p in pwd.getpwall()}
        valid_gids = {g.gr_gid for g in grp.getgrall()}
    except Exception:
        pass
    seen_dev: Dict[str, int] = {}
    for top in paths:
        tp = rpath(top)
        if not tp.exists():
            continue
        try:
            top_dev = os.lstat(tp).st_dev
        except OSError:
            continue
        stack = [str(tp)]
        while stack:
            if res.scanned >= max_entries or time.time() > deadline:
                res.truncated = True
                break
            d = stack.pop()
            if any(d == s or d.startswith(s + "/") for s in _SKIP_TREES) and CONFIG.get("root", "/") == "/":
                continue
            try:
                it = os.scandir(d)
            except PermissionError:
                res.denied += 1; continue
            except OSError:
                continue
            with it:
                for e in it:
                    res.scanned += 1
                    if live and res.scanned % 5000 == 0:
                        sys.stdout.write("\r" + progress_bar(res.scanned % max_entries,
                                         max_entries, label=f"{res.scanned:,} entries"))
                        sys.stdout.flush()
                    try:
                        st = e.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    m = st.st_mode
                    if stat.S_ISLNK(m):
                        continue
                    if valid_uids and (st.st_uid not in valid_uids or st.st_gid not in valid_gids):
                        if len(res.unowned) < 500:
                            res.unowned.append(e.path)
                    if stat.S_ISDIR(m):
                        if st.st_dev != top_dev:
                            continue
                        if (m & stat.S_IWOTH) and not _is_tmp_like(e.path):
                            sticky = bool(m & stat.S_ISVTX)
                            res.ww_dirs.append((e.path, "sticky" if sticky else "NO sticky"))
                        stack.append(e.path)
                    elif stat.S_ISREG(m):
                        if m & (stat.S_ISUID | stat.S_ISGID):
                            kind = ("SUID" if m & stat.S_ISUID else "") + \
                                   ("+" if (m & stat.S_ISUID and m & stat.S_ISGID) else "") + \
                                   ("SGID" if m & stat.S_ISGID else "")
                            res.suid.append((e.path, kind, owner_name(st.st_uid), st.st_size))
                        if (m & stat.S_IWOTH) and len(res.ww_files) < 1000:
                            res.ww_files.append(e.path)
            if res.truncated:
                break
    if live:
        sys.stdout.write("\r" + " " * 70 + "\r"); sys.stdout.flush()
    res.elapsed = time.time() - t0
    _ = seen_dev
    return res

def _check_file_perm(path: str, max_mode: int, owner: str, group: Optional[str],
                     sev: str) -> Optional[Dict[str, Any]]:
    p = rpath(path)
    try:
        st = os.stat(p)
    except FileNotFoundError:
        return None
    except OSError:
        return None
    perm = stat.S_IMODE(st.st_mode)
    issues = []
    if perm & ~max_mode:
        issues.append(f"mode {oct(perm)[2:].zfill(4)} exceeds {oct(max_mode)[2:].zfill(4)}")
    own = owner_name(st.st_uid)
    if CONFIG.get("root", "/") == "/" and own != owner:
        issues.append(f"owner {own} (expected {owner})")
    gname = group_name(st.st_gid)
    if group and CONFIG.get("root", "/") == "/" and gname != group:
        issues.append(f"group {gname} (expected {group})")
    cid = "FS-PERM-" + path.strip("/").replace("/", "-").upper()
    if issues:
        # world-readable shadow is always critical
        if path.startswith(("/etc/shadow", "/etc/gshadow")) and perm & stat.S_IROTH:
            sev = "critical"
        if perm & stat.S_IWOTH:
            sev = "critical"
        return finding("fs", cid, sev, f"{path}: " + "; ".join(issues),
                       "Critical authentication / configuration files must not be "
                       "writable (or, for shadow files, readable) by unprivileged users.",
                       f"sudo chown {owner}:{group or 'root'} {path} && sudo chmod "
                       f"{oct(max_mode)[2:]} {path}",
                       evidence=f"{mode_str(st.st_mode)} {own}:{gname}",
                       expected=f"<= {oct(max_mode)[2:]} {owner}", actual=oct(perm)[2:])
    return finding("fs", cid, "pass", f"{path} permissions OK ({oct(perm)[2:]})")

def audit_filesystem(skips: Skips, live: bool = False, deep: bool = True) -> Tuple[List[Dict[str, Any]], Optional[FsScan]]:
    findings: List[Dict[str, Any]] = []
    # ── Critical file permissions ───────────────────────────
    for path, mx, own, gp, sev in _CRITICAL_FILES:
        f = _check_file_perm(path, mx, own, gp, sev)
        if f:
            findings.append(f)
    # ── Sticky bit on tmp dirs ──────────────────────────────
    for t in ("/tmp", "/var/tmp", "/dev/shm"):
        p = rpath(t)
        try:
            st = os.stat(p)
        except OSError:
            continue
        m = st.st_mode
        cid = "FS-STICKY-" + t.strip("/").replace("/", "-").upper()
        if (m & stat.S_IWOTH) and not (m & stat.S_ISVTX):
            findings.append(finding(
                "fs", cid, "high", f"{t} is world-writable without the sticky bit",
                "Without +t any user can delete or replace other users' files.",
                f"sudo chmod 1777 {t}", evidence=mode_str(m), expected="drwxrwxrwt"))
        else:
            findings.append(finding("fs", cid, "pass", f"{t} sticky bit set ({mode_str(m)})"))
    # ── Mount options for /tmp etc. ─────────────────────────
    mounts = read_text(Path("/proc/mounts")) or ""
    mtab: Dict[str, str] = {}
    for line in mounts.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            mtab[parts[1]] = parts[3]
    if CONFIG.get("root", "/") == "/":
        for mp in ("/tmp", "/dev/shm", "/var/tmp"):
            if mp not in mtab:
                if mp == "/tmp":
                    findings.append(finding(
                        "fs", "FS-MOUNT-TMP", "low", "/tmp is not a separate mount",
                        "CIS recommends a dedicated /tmp (tmpfs) mounted nodev,nosuid,noexec.",
                        "Enable tmp.mount (systemctl enable tmp.mount) or add a tmpfs "
                        "entry in /etc/fstab."))
                continue
            opts = mtab[mp].split(",")
            missing = [o for o in ("nodev", "nosuid", "noexec") if o not in opts]
            if missing:
                findings.append(finding(
                    "fs", "FS-MOUNT-" + mp.strip("/").replace("/", "-").upper(), "low",
                    f"{mp} mounted without {','.join(missing)}",
                    "Missing mount options let attackers run binaries / devices from "
                    "a world-writable location.",
                    f"Add {','.join(missing)} to the {mp} entry in /etc/fstab and remount.",
                    evidence=f"{mp} {mtab[mp]}"))
    if not deep:
        return findings, None
    # ── Walk ────────────────────────────────────────────────
    if not is_root():
        skips.add("fs", "Not root: unreadable directories are skipped in SUID/world-writable scan")
    scan = scan_filesystem(live=live)
    if scan.truncated:
        skips.add("fs", f"Filesystem scan stopped at {scan.scanned:,} entries / time budget "
                        "(raise fs_max_entries / fs_scan_seconds in settings)")
    # world-writable dirs outside tmp
    nosticky = [p for p, s in scan.ww_dirs if s == "NO sticky"]
    sticky = [p for p, s in scan.ww_dirs if s == "sticky"]
    if nosticky:
        findings.append(finding(
            "fs", "FS-WW-DIRS-NOSTICKY", "high",
            f"{len(nosticky)} world-writable director(ies) without sticky bit outside tmp",
            "Examples: " + ", ".join(nosticky[:8]),
            "chmod o-w <dir> (or chmod +t if shared scratch space is intended).",
            evidence="\n".join(nosticky[:50])))
    if sticky:
        findings.append(finding(
            "fs", "FS-WW-DIRS-STICKY", "low",
            f"{len(sticky)} world-writable sticky director(ies) outside standard tmp paths",
            "Examples: " + ", ".join(sticky[:8]),
            "Confirm each is intended shared space; otherwise chmod o-w.",
            evidence="\n".join(sticky[:50])))
    if not scan.ww_dirs:
        findings.append(finding("fs", "FS-WW-DIRS", "pass",
                                "No world-writable directories outside tmp locations"))
    if scan.ww_files:
        findings.append(finding(
            "fs", "FS-WW-FILES", "medium",
            f"{len(scan.ww_files)} world-writable regular file(s)",
            "Examples: " + ", ".join(scan.ww_files[:8]),
            "chmod o-w <file>", evidence="\n".join(scan.ww_files[:50])))
    # SUID/SGID
    risky, unexpected = [], []
    for path, kind, own, size in scan.suid:
        base = os.path.basename(path)
        if base in _SUID_RISKY or re.match(r"^(python|perl|ruby|php|lua)[\d.]*$", base):
            risky.append((path, kind, own))
        elif base not in _SUID_EXPECTED:
            unexpected.append((path, kind, own))
    for path, kind, own in risky:
        findings.append(finding(
            "fs", "FS-SUID-RISKY-" + os.path.basename(path).upper(), "critical",
            f"{kind} bit on escalation-capable binary {path} (owner {own})",
            "This binary can spawn a shell or read/write arbitrary files; with "
            f"{kind} set any local user can become {own}.",
            f"sudo chmod u-s,g-s {path}", evidence=path))
    if unexpected:
        findings.append(finding(
            "fs", "FS-SUID-UNEXPECTED", "medium",
            f"{len(unexpected)} non-standard SUID/SGID binar(ies)",
            "Review: " + ", ".join(p for p, _, _ in unexpected[:10]),
            "Remove the bit (chmod u-s,g-s) from binaries that do not need it.",
            evidence="\n".join(f"{k:<9} {o:<10} {p}" for p, k, o in unexpected[:100])))
    findings.append(finding(
        "fs", "FS-SUID-INVENTORY", "info",
        f"SUID/SGID inventory: {len(scan.suid)} file(s) "
        f"({len(risky)} risky, {len(unexpected)} non-standard)",
        f"Scanned {scan.scanned:,} entries in {scan.elapsed:.1f}s; {scan.denied} dir(s) denied.",
        evidence="\n".join(f"{k:<9} {o:<10} {p}" for p, k, o, _ in scan.suid[:300])))
    if scan.unowned:
        findings.append(finding(
            "fs", "FS-UNOWNED", "low", f"{len(scan.unowned)} file(s) with no valid owner/group",
            "Orphaned files may be adopted by a future account with the same UID.",
            "Assign an owner: chown root:root <file> (or remove).",
            evidence="\n".join(scan.unowned[:50])))
    return findings, scan
