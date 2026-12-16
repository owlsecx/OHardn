from __future__ import annotations

import os
import platform
import re
import socket
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .colour_design_system import C
from .config import CONFIG
from .finding_model import CATEGORIES, SEVERITIES, _SEV_PENALTY, is_ignored, sev_rank
from .identity_constants import __version__
from .module_filesystem import audit_filesystem
from .module_network import audit_network
from .module_services import audit_services
from .module_sudoers import audit_sudoers
from .module_sysctl import audit_sysctl
from .module_users import audit_users
from .safe_access import Skips, is_root, owner_name, read_text, rpath
from .ui_primitives import info, stamp

# ═══════════════════════════════════════════════════════════════
# AUDIT ENGINE, SCORING & GRADE
# ═══════════════════════════════════════════════════════════════

ALL_SECTIONS = ["sysctl", "users", "sudo", "fs", "services", "network"]

def host_info() -> Dict[str, Any]:
    osr = read_text(rpath("/etc/os-release")) or ""
    m = re.search(r'^PRETTY_NAME="?([^"\n]+)"?', osr, re.M)
    return {
        "hostname": socket.gethostname(),
        "os":       m.group(1) if m else platform.system(),
        "kernel":   platform.release(),
        "arch":     platform.machine(),
        "user":     owner_name(os.geteuid()) if hasattr(os, "geteuid") else "?",
        "root":     is_root(),
        "audit_root": CONFIG.get("root", "/"),
        "python":   platform.python_version(),
        "in_container": Path("/.dockerenv").exists() or Path("/run/.containerenv").exists(),
    }

def run_audit(sections: Optional[List[str]] = None, live: bool = False,
              sudoers_path: Optional[str] = None, deep_fs: bool = True) -> Dict[str, Any]:
    """Run selected audit modules. Never raises; errors become skips."""
    sections = sections or list(ALL_SECTIONS)
    skips = Skips()
    findings: List[Dict[str, Any]] = []
    extra: Dict[str, Any] = {}
    t0 = time.time()

    def _guard(name: str, fn, *a, **kw):
        if live:
            info(f"Auditing {CATEGORIES[name][0]} ...")
        try:
            return fn(*a, **kw)
        except Exception as e:   # never crash
            skips.add(name, f"internal error: {type(e).__name__}: {e}")
            if os.environ.get("OHARDN_DEBUG"):
                traceback.print_exc()
            return None

    if "sysctl" in sections:
        r = _guard("sysctl", audit_sysctl, skips)
        findings.extend(r or [])
    if "users" in sections:
        r = _guard("users", audit_users, skips)
        findings.extend(r or [])
    if "sudo" in sections:
        r = _guard("sudo", audit_sudoers, skips, sudoers_path)
        findings.extend(r or [])
    if "fs" in sections:
        r = _guard("fs", audit_filesystem, skips, live, deep_fs)
        if r:
            findings.extend(r[0])
            if r[1] is not None:
                extra["suid"] = [{"path": p, "kind": k, "owner": o} for p, k, o, _ in r[1].suid]
    if "services" in sections:
        r = _guard("services", audit_services, skips)
        if r:
            findings.extend(r[0]); extra["services"] = r[1]
    if "network" in sections:
        r = _guard("network", audit_network, skips)
        if r:
            findings.extend(r[0]); extra["listeners"] = r[1]

    findings = [f for f in findings if not is_ignored(f["id"])]
    findings.sort(key=lambda f: (sev_rank(f["severity"]), f["category"], f["id"]))
    report = {
        "tool":      "OHardn",
        "version":   __version__,
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "local_time": stamp(),
        "host":      host_info(),
        "sections":  sections,
        "findings":  findings,
        "skipped":   [{"category": c, "reason": r} for c, r in skips.items],
        "extra":     extra,
        "elapsed":   round(time.time() - t0, 2),
    }
    report.update(compute_score(findings, sections))
    return report

def compute_score(findings: List[Dict[str, Any]], sections: List[str]) -> Dict[str, Any]:
    """Weighted 0–100 score from per-category subscores (diminishing penalties)."""
    subs: Dict[str, Dict[str, Any]] = {}
    for cat in sections:
        cf_ = [f for f in findings if f["category"] == cat]
        # Diminishing penalties: each finding removes its penalty percentage
        # of the *remaining* score, so many low findings never zero a category.
        remaining = 100.0
        for f in cf_:
            remaining *= (1.0 - _SEV_PENALTY.get(f["severity"], 0) / 100.0)
        counts = {s: sum(1 for f in cf_ if f["severity"] == s) for s in SEVERITIES}
        subs[cat] = {"score": int(round(max(0.0, remaining))), "counts": counts,
                     "weight": CATEGORIES[cat][1]}
    tw = sum(v["weight"] for v in subs.values()) or 1
    score = sum(v["score"] * v["weight"] for v in subs.values()) / tw
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    grade = grade_for(score)
    capped = ""
    if crit and grade in ("A", "B", "C"):
        grade, capped = "D", "critical finding(s) cap the grade at D"
    elif high >= 4 and grade in ("A", "B"):
        grade, capped = "C", "≥4 high findings cap the grade at C"
    totals = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    return {"score": round(score, 1), "grade": grade, "grade_cap": capped,
            "subscores": subs, "totals": totals}

def grade_for(score: float) -> str:
    if score >= 90: return "A"
    if score >= 80: return "B"
    if score >= 70: return "C"
    if score >= 60: return "D"
    if score >= 50: return "E"
    return "F"

_GRADE_COLOR = {"A": C.GREEN, "B": C.GREEN, "C": C.YELLOW, "D": C.ORANGE,
                "E": C.RED, "F": C.RED + C.BOLD}

def fail_threshold_hit(report: Dict[str, Any], level: str) -> bool:
    """True if any finding is at or above the given severity (or grade below letter)."""
    level = level.lower().strip()
    if level in ("a", "b", "c", "d", "e", "f"):
        return "ABCDEF".index(report["grade"]) > "ABCDEF".index(level.upper())
    if level not in SEVERITIES:
        return False
    lim = sev_rank(level)
    return any(sev_rank(f["severity"]) <= lim for f in report["findings"]
               if f["severity"] not in ("pass", "info") or level == "info")
