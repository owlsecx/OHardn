from __future__ import annotations

import json
import re
import socket
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .colour_design_system import C, color
from .config import _BASELINE_DIR
from .finding_model import sev_rank
from .identity_constants import __version__
from .ui_primitives import err, info, ok, print_header, section, warn

# ═══════════════════════════════════════════════════════════════
# BASELINE / DIFF
# ═══════════════════════════════════════════════════════════════

def snapshot(report: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "tool": "OHardn", "version": __version__, "kind": "baseline",
        "taken": report["generated"], "host": report["host"]["hostname"],
        "score": report["score"], "grade": report["grade"],
        "sections": report["sections"],
        "findings": {f["id"]: {"severity": f["severity"], "title": f["title"],
                               "category": f["category"]}
                     for f in report["findings"]},
        "suid": sorted(s["path"] for s in report.get("extra", {}).get("suid", [])),
        "listeners": sorted(f"{l['proto'][:3]}/{l['port']}"
                            for l in report.get("extra", {}).get("listeners", [])),
        "enabled_units": sorted(report.get("extra", {}).get("services", {}).get("enabled", [])),
    }

def default_baseline_path() -> Path:
    host = re.sub(r"[^A-Za-z0-9_.-]", "_", socket.gethostname())
    return _BASELINE_DIR / f"{host}.json"

def save_baseline(report: Dict[str, Any], path: Optional[str] = None) -> Optional[Path]:
    p = Path(path).expanduser() if path else default_baseline_path()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(snapshot(report), indent=2), encoding="utf-8")
        return p
    except OSError as e:
        err(f"Cannot write baseline: {e}")
        return None

def load_baseline(path: str) -> Optional[Dict[str, Any]]:
    try:
        data = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        err(f"Cannot read baseline {path}: {e}")
        return None
    if not isinstance(data, dict) or data.get("tool") != "OHardn":
        # allow a full JSON report as a baseline too
        if isinstance(data, dict) and isinstance(data.get("findings"), list):
            return snapshot(data)
        err("Not an OHardn baseline / report file.")
        return None
    if isinstance(data.get("findings"), list):
        return snapshot(data)
    return data

def diff_baseline(base: Dict[str, Any], report: Dict[str, Any]) -> Dict[str, Any]:
    cur = snapshot(report)
    bf, cf_ = base.get("findings", {}), cur["findings"]
    common_sections = set(base.get("sections", [])) & set(cur["sections"])
    new, fixed, changed = [], [], []
    for fid, f in cf_.items():
        if f["category"] not in common_sections:
            continue
        b = bf.get(fid)
        if b is None:
            if f["severity"] not in ("pass", "info"):
                new.append({"id": fid, **f})
        elif b["severity"] != f["severity"]:
            changed.append({"id": fid, "from": b["severity"], "to": f["severity"],
                            "title": f["title"],
                            "worse": sev_rank(f["severity"]) < sev_rank(b["severity"])})
    for fid, b in bf.items():
        if b.get("category") in common_sections and fid not in cf_ and b["severity"] not in ("pass", "info"):
            fixed.append({"id": fid, **b})
    def _sd(k: str) -> Tuple[List[str], List[str]]:
        a, c = set(base.get(k, [])), set(cur.get(k, []))
        return sorted(c - a), sorted(a - c)
    suid_add, suid_rm = _sd("suid")
    lst_add, lst_rm = _sd("listeners")
    unit_add, unit_rm = _sd("enabled_units")
    regress = bool(new) or any(c["worse"] for c in changed) or bool(suid_add) or \
        float(cur["score"]) < float(base.get("score", 0)) - 0.05
    return {"base_taken": base.get("taken"), "base_score": base.get("score"),
            "base_grade": base.get("grade"), "score": cur["score"], "grade": cur["grade"],
            "new": new, "fixed": fixed, "changed": changed,
            "suid_added": suid_add, "suid_removed": suid_rm,
            "listeners_added": lst_add, "listeners_removed": lst_rm,
            "units_added": unit_add, "units_removed": unit_rm,
            "regression": regress}

def render_diff(d: Dict[str, Any]) -> None:
    print_header("Baseline Diff")
    info(f"Baseline taken: {d['base_taken']}")
    delta = float(d["score"]) - float(d["base_score"] or 0)
    dc = C.GREEN if delta >= 0 else C.RED
    print(f"  Score: {d['base_score']} ({d['base_grade']}) → {d['score']} ({d['grade']})  "
          + color(f"{delta:+.1f}", dc + C.BOLD))
    def _list(title: str, items: List[str], clr: str, sign: str) -> None:
        if not items:
            return
        section(f"{title} ({len(items)})")
        for i in items[:40]:
            print(f"  │ {color(sign, clr)} {i}")
    _list("New findings", [f"[{f['severity'].upper()}] {f['title']}" for f in d["new"]], C.RED, "+")
    _list("Resolved findings", [f"[{f['severity'].upper()}] {f['title']}" for f in d["fixed"]],
          C.GREEN, "-")
    _list("Severity changes", [f"{c['from']} → {c['to']}  {c['title']}" for c in d["changed"]],
          C.ORANGE, "~")
    _list("New SUID/SGID files", d["suid_added"], C.RED, "+")
    _list("Removed SUID/SGID files", d["suid_removed"], C.GREEN, "-")
    _list("New listeners", d["listeners_added"], C.ORANGE, "+")
    _list("Closed listeners", d["listeners_removed"], C.GREEN, "-")
    _list("Newly enabled units", d["units_added"], C.ORANGE, "+")
    _list("Disabled units", d["units_removed"], C.GREEN, "-")
    print()
    if d["regression"]:
        warn("REGRESSION detected since baseline.")
    else:
        ok("No regression since baseline.")

def diff_to_text(d: Dict[str, Any]) -> str:
    L = [f"OHardn baseline diff — baseline {d['base_taken']}",
         f"Score {d['base_score']} ({d['base_grade']}) -> {d['score']} ({d['grade']})",
         f"Regression: {'YES' if d['regression'] else 'no'}", ""]
    for k, lbl in (("new", "NEW"), ("fixed", "FIXED")):
        for f in d[k]:
            L.append(f"{lbl:<6} [{f['severity']}] {f['id']} {f['title']}")
    for c in d["changed"]:
        L.append(f"CHANGE {c['id']} {c['from']} -> {c['to']}")
    for k in ("suid_added", "suid_removed", "listeners_added", "listeners_removed",
              "units_added", "units_removed"):
        for i in d[k]:
            L.append(f"{k:<18} {i}")
    return "\n".join(L) + "\n"
