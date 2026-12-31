from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .colour_design_system import C, color
from .config import cfg_list

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {
    "critical": 30, "high": 15, "medium": 7, "low": 3, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.BG_RED + C.WHITE + C.BOLD,
    "high":     C.RED + C.BOLD,
    "medium":   C.ORANGE,
    "low":      C.YELLOW,
    "info":     C.BLUE,
    "pass":     C.GREEN,
}

# category id → (display name, weight)
CATEGORIES: Dict[str, Tuple[str, int]] = {
    "sysctl":   ("Kernel / sysctl",        25),
    "users":    ("Users & authentication", 20),
    "sudo":     ("Sudoers",                15),
    "fs":       ("Filesystem",             20),
    "services": ("Services & timers",      10),
    "network":  ("Network exposure",       10),
}

def sev_badge(sev: str) -> str:
    return color(f" {sev.upper():<8} ", _SEV_COLOR.get(sev, C.WHITE))

def finding(cat: str, check_id: str, sev: str, title: str, detail: str = "",
            remediation: str = "", evidence: str = "", expected: str = "",
            actual: str = "") -> Dict[str, Any]:
    """Build a normalised finding dictionary."""
    if sev not in SEVERITIES:
        sev = "info"
    return {
        "category":    cat,
        "id":          check_id,
        "severity":    sev,
        "title":       title,
        "detail":      detail,
        "remediation": remediation,
        "evidence":    evidence,
        "expected":    expected,
        "actual":      actual,
    }

def sev_rank(sev: str) -> int:
    try:
        return SEVERITIES.index(sev)
    except ValueError:
        return len(SEVERITIES)

def is_ignored(check_id: str) -> bool:
    ign = cfg_list("ignore_checks")
    for pat in ign:
        if pat == check_id or (pat.endswith("*") and check_id.startswith(pat[:-1])):
            return True
    return False
