from __future__ import annotations

from .accepted import accepted_text
import textwrap
from typing import Any, Dict, List, Optional

from .audit_engine import _GRADE_COLOR
from .colour_design_system import C, color, terminal_width
from .config import CONFIG
from .finding_model import CATEGORIES, _SEV_COLOR, sev_badge
from .ui_primitives import hint, info, print_header, section, wrap_print

# ═══════════════════════════════════════════════════════════════
# RENDERING
# ═══════════════════════════════════════════════════════════════

def score_bar(score: float, width: int = 20) -> str:
    filled = int(round(width * score / 100))
    clr = C.GREEN if score >= 80 else C.YELLOW if score >= 60 else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def render_host(report: Dict[str, Any]) -> None:
    h = report["host"]
    section("Host")
    print(f"  │ {color('Hostname', C.DIM):<20} {color(h['hostname'], C.WHITE)}")
    print(f"  │ {color('OS', C.DIM):<20} {color(h['os'], C.WHITE)}")
    print(f"  │ {color('Kernel', C.DIM):<20} {color(h['kernel'] + ' ' + h['arch'], C.WHITE)}")
    priv = color("root", C.GREEN) if h["root"] else color(f"{h['user']} (unprivileged)", C.ORANGE)
    print(f"  │ {color('Running as', C.DIM):<20} {priv}")
    if h.get("audit_root", "/") != "/":
        print(f"  │ {color('Audit root', C.DIM):<20} {color(h['audit_root'], C.CYAN)}")
    if h.get("in_container"):
        print(f"  │ {color('Environment', C.DIM):<20} {color('container detected', C.YELLOW)}")

def render_findings(report: Dict[str, Any], categories: Optional[List[str]] = None,
                    show_passed: Optional[bool] = None, verbose: bool = True) -> None:
    sp = CONFIG.get("show_passed", False) if show_passed is None else show_passed
    cats = categories or report["sections"]
    for cat in cats:
        fl = [f for f in report["findings"] if f["category"] == cat]
        if not sp:
            fl_show = [f for f in fl if f["severity"] != "pass"]
        else:
            fl_show = fl
        npass = sum(1 for f in fl if f["severity"] == "pass")
        section(f"{CATEGORIES[cat][0]}  " + color(f"({len(fl) - npass} issue(s), {npass} passed)", C.DIM))
        if not fl_show:
            print(f"  │ {color('✔ no issues', C.GREEN)}")
        for f in fl_show:
            print(f"  │ {sev_badge(f['severity'])} {color(f['title'], C.WHITE)}")
            if verbose and f["severity"] != "pass":
                if f["detail"]:
                    wrap_print(f["detail"], indent=14)
                if f["remediation"]:
                    for ln in textwrap.wrap("Fix: " + f["remediation"],
                                            width=max(40, min(terminal_width(), 100) - 16)):
                        print(" " * 14 + color(ln, C.GREEN))
                if f["evidence"] and "\n" not in f["evidence"]:
                    print(" " * 14 + color("Evidence: " + f["evidence"][:120], C.DIM))
        for r in [s["reason"] for s in report["skipped"] if s["category"] == cat]:
            print(f"  │ {color('[skip]', C.DIM)} {color(r, C.DIM)}")
        print(color("  └" + "─" * 40, C.YELLOW))

def render_grade(report: Dict[str, Any]) -> None:
    section("Score & Grade")
    g = report["grade"]
    sc = float(report["score"])
    print(f"  │ {color('Overall', C.BOLD):<20} {score_bar(sc, 30)} "
          f"{color(f'{sc:5.1f}/100', C.WHITE)}  "
          f"{color(' ' + g + ' ', _GRADE_COLOR.get(g, C.WHITE) + C.BOLD)}")
    if report.get("grade_cap"):
        print(f"  │ {color('(' + report['grade_cap'] + ')', C.DIM)}")
    print("  │")
    for cat, sub in report["subscores"].items():
        name = CATEGORIES[cat][0]
        c = sub["counts"]
        cnt = " ".join(color(f"{c[s]}{s[0].upper()}", _SEV_COLOR[s])
                       for s in ("critical", "high", "medium", "low") if c[s])
        print(f"  │ {name:<24} {score_bar(sub['score'])} {sub['score']:3d}  "
              f"{color('w' + str(sub['weight']), C.DIM)}  {cnt}")
    t = report["totals"]
    print("  │")
    print("  │ " + "  ".join(f"{color(s.upper(), _SEV_COLOR[s])}: {t[s]}"
                             for s in ("critical", "high", "medium", "low", "info", "pass")))

def top_actions(report: Dict[str, Any], n: int = 7) -> List[Dict[str, Any]]:
    acts = [f for f in report["findings"]
            if f["severity"] in ("critical", "high", "medium") and f["remediation"]]
    return acts[:n]

def render_top_actions(report: Dict[str, Any], n: int = 7) -> None:
    acts = top_actions(report, n)
    if not acts:
        return
    section("Top remediation actions")
    for i, f in enumerate(acts, 1):
        print(f"  │ {color(str(i) + '.', C.CYAN)} {sev_badge(f['severity'])} {f['title'][:70]}")
        print(" " * 8 + color("→ " + f["remediation"][:160], C.GREEN))

def render_report(report: Dict[str, Any], verbose: bool = True) -> None:
    print_header(f"OHardn Report — {report['host']['hostname']}  ({report['local_time']})")
    render_host(report)
    render_findings(report, verbose=verbose)
    render_grade(report)
    render_top_actions(report)
    print()
    info(f"Completed in {report['elapsed']}s — "
         f"{len(report['findings'])} checks, {len(report['skipped'])} skip note(s).")
    if not report["host"]["root"]:
        hint("Run with sudo for complete shadow / sudoers / filesystem coverage.")
    print(accepted_text(report), end="")
