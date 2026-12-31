from __future__ import annotations

import grp
import os
import pwd
import shutil
import stat
import subprocess
from pathlib import Path
from typing import List, Optional, Tuple

from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# SAFE SYSTEM ACCESS HELPERS  (read-only)
# ═══════════════════════════════════════════════════════════════

def is_root() -> bool:
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False

def rpath(p: str) -> Path:
    """Resolve a system path relative to the configured audit root.

    Allows auditing a mounted image / chroot (e.g. --root /mnt/img)
    without touching the running system.  /proc is always live.
    """
    root = CONFIG.get("root", "/") or "/"
    if root == "/" or p.startswith("/proc"):
        return Path(p)
    return Path(root) / p.lstrip("/")

def read_text(p: Path, limit: int = 4 * 1024 * 1024) -> Optional[str]:
    """Read a text file; return None when missing or unreadable."""
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except (OSError, ValueError):
        return None

def readable(p: Path) -> bool:
    try:
        return p.exists() and os.access(p, os.R_OK)
    except OSError:
        return False

def which(cmd: str) -> Optional[str]:
    try:
        return shutil.which(cmd)
    except Exception:
        return None

def run_cmd(argv: List[str], timeout: Optional[float] = None) -> Tuple[int, str, str]:
    """Run a read-only command safely. Returns (rc, stdout, stderr).

    rc = -1 when the binary is missing, -2 on timeout, -3 other error.
    """
    t = float(timeout if timeout is not None else CONFIG.get("cmd_timeout", 8.0))
    if not argv or not which(argv[0]):
        return -1, "", f"{argv[0] if argv else '?'} not found"
    try:
        env = dict(os.environ)
        env["LC_ALL"] = "C"
        env["SYSTEMD_PAGER"] = ""
        env["SYSTEMD_COLORS"] = "0"
        cp = subprocess.run(argv, capture_output=True, timeout=t, env=env,
                            stdin=subprocess.DEVNULL)
        return (cp.returncode,
                cp.stdout.decode("utf-8", "replace"),
                cp.stderr.decode("utf-8", "replace"))
    except subprocess.TimeoutExpired:
        return -2, "", f"timeout after {t:.0f}s"
    except (OSError, ValueError) as e:
        return -3, "", str(e)

def mode_str(m: int) -> str:
    try:
        return stat.filemode(m)
    except Exception:
        return oct(m)

def owner_name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, OverflowError):
        return str(uid)

def group_name(gid: int) -> str:
    try:
        return grp.getgrgid(gid).gr_name
    except (KeyError, OverflowError):
        return str(gid)

class Skips:
    """Collects checks that were skipped (permissions, missing tools)."""
    def __init__(self) -> None:
        self.items: List[Tuple[str, str]] = []

    def add(self, cat: str, reason: str) -> None:
        self.items.append((cat, reason))

    def for_cat(self, cat: str) -> List[str]:
        return [r for c, r in self.items if c == cat]
