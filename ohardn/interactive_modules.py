from __future__ import annotations

from .accepted import accepted_text
from .recognise import sudoers_problem
from .accepted import load_accepted
from .accepted import apply_accepted
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from .audit_engine import ALL_SECTIONS, run_audit
from .baseline_diff import default_baseline_path, diff_baseline, diff_to_text, load_baseline, render_diff, save_baseline
from .colour_design_system import C, color
from .config import CONFIG, _BASELINE_DIR, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .finding_model import CATEGORIES, _SEV_PENALTY
from .identity_constants import __author__, __edition__, __version__, __website__
from .module_filesystem import _SUID_RISKY
from .module_services import _RISKY_SERVICES
from .module_sudoers import sudoers_summary
from .module_sysctl import SYSCTL_RULES, sysctl_suggest_snippet
from .rendering import render_findings, render_grade, render_host, render_report, render_top_actions
from .safe_access import is_root
from .save_clipboard import offer_clipboard, offer_export, offer_save
from .ui_primitives import ask, confirm, err, hint, info, menu_choice, ok, print_header, section, table, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

_LAST: Dict[str, Any] = {}

def _remember(rep: Dict[str, Any]) -> None:
    _LAST["report"] = rep

def _without_accepted(rep: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts."""
    if CONFIG.get("accept_file"):
        try:
            rep = apply_accepted(rep, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return rep


def _run_live(sections: List[str], **kw: Any) -> Dict[str, Any]:
    print()
    rep = _without_accepted(run_audit(sections, live=True, **kw))
    _remember(rep)
    return rep

def module_full() -> None:
    print_header("Full Hardening Audit")
    info("Audit-only: nothing on this system will be modified.")
    if not is_root():
        warn("Running unprivileged — shadow, some sudoers files and protected "
             "directories will be skipped.")
    rep = _run_live(list(ALL_SECTIONS))
    render_report(rep, verbose=True)
    offer_export(rep, "full")

def module_section(cat: str) -> None:
    print_header(f"{CATEGORIES[cat][0]} Audit")
    kw: Dict[str, Any] = {}
    if cat == "sudo":
        alt = ask("Sudoers file to audit (blank = /etc/sudoers)", "")
        if alt:
            kw["sudoers_path"] = alt
    rep = _run_live([cat], **kw)
    render_findings(rep, [cat], verbose=True)
    render_grade(rep)
    if cat == "network" and rep.get("extra", {}).get("listeners"):
        section("Listening sockets")
        rows = [[l["proto"], l["addr"], str(l["port"]), l["process"] or "-"]
                for l in rep["extra"]["listeners"][:80]]
        table(["Proto", "Address", "Port", "Process"], rows)
    if cat == "fs" and rep.get("extra", {}).get("suid") and confirm("Show full SUID/SGID inventory?"):
        rows = [[s["kind"], s["owner"], s["path"]] for s in rep["extra"]["suid"]]
        table(["Bits", "Owner", "Path"], rows, max_col=70)
    if cat == "sysctl" and confirm("Generate recommended sysctl snippet (--suggest)?"):
        _suggest_interactive(rep)
    offer_export(rep, cat)

def _suggest_interactive(rep: Optional[Dict[str, Any]] = None) -> None:
    snippet = sysctl_suggest_snippet(rep["findings"] if rep else None)
    print()
    print(color(snippet, C.DIM))
    warn("This snippet is NOT applied. Review it, then install it yourself.")
    offer_save(snippet, "60-ohardn-sysctl.conf")
    offer_clipboard(snippet)

def module_suggest() -> None:
    print_header("Recommended sysctl Snippet")
    rep = _LAST.get("report")
    if not rep or "sysctl" not in rep["sections"]:
        rep = run_audit(["sysctl"])
    _suggest_interactive(rep)

def module_grade() -> None:
    print_header("Quick Grade")
    rep = _run_live(list(ALL_SECTIONS))
    render_host(rep)
    render_grade(rep)
    render_top_actions(rep)
    offer_export(rep, "grade")

def module_baseline() -> None:
    print_header("Baseline / Diff")
    opts = {"1": "Save new baseline (full audit)", "2": "Diff against baseline",
            "3": "List saved baselines", "B": "Back"}
    ch = menu_choice(opts)
    if ch in (None, "B"):
        return
    if ch == "1":
        rep = _LAST.get("report") if _LAST.get("report") and \
            confirm("Use last audit result?", True) else _run_live(list(ALL_SECTIONS))
        p = ask("Baseline path", str(default_baseline_path()))
        out = save_baseline(rep, p)
        if out:
            ok(f"Baseline saved → {color(str(out), C.CYAN)}")
    elif ch == "2":
        p = ask("Baseline file", str(default_baseline_path()))
        base = load_baseline(p)
        if not base:
            return
        rep = _run_live(base.get("sections") or list(ALL_SECTIONS))
        d = diff_baseline(base, rep)
        render_diff(d)
        txt = diff_to_text(d)
        offer_save(txt, f"ohardn-diff-{datetime.now():%Y%m%d-%H%M%S}.txt")
        offer_clipboard(txt)
    elif ch == "3":
        try:
            files = sorted(_BASELINE_DIR.glob("*.json"))
        except OSError:
            files = []
        if not files:
            info(f"No baselines in {_BASELINE_DIR}")
        for f in files:
            try:
                d = json.loads(f.read_text(encoding="utf-8"))
                print(f"  {color('•', C.CYAN)} {f.name:<30} {d.get('taken', '?')}  "
                      f"score {d.get('score', '?')} ({d.get('grade', '?')})")
            except (OSError, ValueError):
                print(f"  {color('•', C.RED)} {f.name} (unreadable)")

def module_sudo_file() -> None:
    print_header("Audit a Sudoers File")
    info("Parse any sudoers-format file (e.g. a candidate change before deploying).")
    p = ask("Path to sudoers file")
    if not p:
        err("No path entered."); return
    if not Path(p).expanduser().exists():
        err(f"Not found: {p}"); return
    why = sudoers_problem(Path(p).expanduser())
    if why:
        err("Not graded: " + why); return
    rep = _without_accepted(run_audit(["sudo"], sudoers_path=p))
    _remember(rep)
    render_findings(rep, ["sudo"])
    print(accepted_text(rep), end="")
    sp = sudoers_summary(p)
    if sp and sp.rules:
        section("Parsed rules")
        rows = [[r.who, r.runas, ",".join(r.tags) or "-", r.cmds[:50], r.origin.split(":")[-1]]
                for r in sp.rules]
        table(["Who", "RunAs", "Tags", "Commands", "Line"], rows)
    offer_export(rep, "sudoers")

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i:>2}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:56], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}   Reset defaults")
        print(f"  {color('[B]', C.RED)}   Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, float):
                    nv: Any = float(v)
                    if not 1 <= nv <= 600:
                        raise ValueError("must be 1–600")
                elif isinstance(cur, int):
                    nv = int(v)
                    if nv < 0:
                        raise ValueError("must be >= 0")
                else:
                    nv = v
                    if k == "root" and not Path(nv).expanduser().is_dir():
                        raise ValueError("directory does not exist")
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OHardn")
    print()
    info(f"Version : {__version__} — {__edition__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    print()
    section("Scoring model (weights)")
    for cat, (name, w) in CATEGORIES.items():
        print(f"  │ {name:<26} {color('■' * w, C.CYAN)} {w}")
    print("  │")
    print("  │ Penalties: " + ", ".join(f"{s}={p}" for s, p in _SEV_PENALTY.items() if p))
    print()
    hint("Grades: A ≥90, B ≥80, C ≥70, D ≥60, E ≥50, F <50.")
    hint("Any critical finding caps the grade at D; ≥4 high findings cap it at C.")
    hint("OHardn is audit-only and never changes system configuration.")
    hint(f"{len(SYSCTL_RULES)} sysctl rules · {len(_RISKY_SERVICES)} risky service signatures · "
         f"{len(_SUID_RISKY)} risky SUID binaries.")
