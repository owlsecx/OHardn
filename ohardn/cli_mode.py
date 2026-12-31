from __future__ import annotations

from .accepted import apply_accepted
from .accepted import load_accepted
from .recognise import sudoers_problem
import argparse
import sys
from pathlib import Path
from typing import List, Optional

from .audit_engine import ALL_SECTIONS, fail_threshold_hit, run_audit
from .baseline_diff import diff_baseline, diff_to_text, load_baseline, render_diff, save_baseline
from .colour_design_system import set_no_color
from .config import CONFIG
from .exports import _FORMATS, report_to_txt
from .finding_model import SEVERITIES
from .identity_constants import __author__, __edition__, __version__, __website__
from .module_sysctl import sysctl_suggest_snippet
from .rendering import render_report
from .ui_primitives import banner

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OHardn --all                         full audit (all categories)
  sudo OHardn --all                    full coverage (shadow, sudoers.d, all dirs)
  OHardn --sysctl --users              selected categories only
  OHardn --sudo --sudoers ./candidate  audit an alternative sudoers file
  OHardn --fs --quick-fs               permission checks without the tree walk
  OHardn --all --json -o report.json   machine-readable output
  OHardn --all --format md -o rep.md   Markdown report
  OHardn --all -o report.html --accept accepted.json   known exceptions stay out of the score
  OHardn --all --fail-on high          exit 2 if any high/critical finding (CI)
  OHardn --all --fail-on C             exit 2 if grade is worse than C
  OHardn --all --save-baseline         snapshot to ~/OHardn/baselines/<host>.json
  OHardn --all --diff base.json        compare against a baseline
  OHardn --suggest ~/60-ohardn.conf    write recommended sysctl snippet (never applied)
  OHardn --root /mnt/image --all       audit a mounted image / chroot (files only)

exit codes: 0 ok · 1 error · 2 --fail-on threshold hit / regression
OHardn is audit-only: it never modifies system settings.
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        try:
            sys.stdout.write(text)
            if not text.endswith("\n"):
                sys.stdout.write("\n")
        except BrokenPipeError:
            pass
    return 0

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="OHardn",
        description=f"OHardn v{__version__} — Linux host hardening auditor "
                    f"(CIS-style: sysctl, users, sudo, filesystem, services, network). "
                    f"{__website__}",
        epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_argument_group("categories")
    g.add_argument("--all", action="store_true", help="run every category (default)")
    g.add_argument("--sysctl", action="store_true", help="kernel / sysctl checks")
    g.add_argument("--users", action="store_true", help="users & authentication checks")
    g.add_argument("--sudo", action="store_true", help="sudoers checks")
    g.add_argument("--fs", action="store_true", help="filesystem checks")
    g.add_argument("--services", action="store_true", help="systemd services & timers")
    g.add_argument("--network", action="store_true", help="listening socket summary")
    o = ap.add_argument_group("output")
    o.add_argument("--json", action="store_true", help="JSON output (same as --format json)")
    o.add_argument("--format", choices=sorted(_FORMATS), help="txt | md | json | csv | html")
    o.add_argument("-o", "--output", metavar="FILE",
                   help="write the report to a file; its ending decides the format")
    o.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    o.add_argument("-q", "--quiet", action="store_true", help="only print the score line")
    o.add_argument("--show-passed", action="store_true", help="include passed checks")
    o.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    t = ap.add_argument_group("targets & tuning")
    t.add_argument("--sudoers", metavar="PATH", help="audit this sudoers file instead of /etc/sudoers")
    t.add_argument("--root", metavar="DIR", help="treat DIR as filesystem root for config files")
    t.add_argument("--quick-fs", action="store_true", help="skip the SUID / world-writable tree walk")
    t.add_argument("--fs-paths", metavar="LIST", help="comma list of trees to walk")
    t.add_argument("--allow", metavar="LIST", help="extra service allowlist (comma list)")
    t.add_argument("--ignore", metavar="LIST", help="check IDs to ignore (supports PREFIX*)")
    c = ap.add_argument_group("ci / baseline")
    c.add_argument("--fail-on", metavar="LEVEL",
                   help="exit 2 if a finding ≥ LEVEL (critical|high|medium|low) or grade worse than A–F")
    c.add_argument("--save-baseline", nargs="?", const="", metavar="FILE",
                   help="save a baseline snapshot (default ~/OHardn/baselines/<host>.json)")
    c.add_argument("--diff", metavar="FILE", help="diff against a baseline / JSON report")
    c.add_argument("--suggest", metavar="FILE",
                   help="write a recommended sysctl snippet to FILE (never applied)")
    ap.add_argument("--version", action="version",
                    version=f"OHardn {__version__} — {__edition__} | {__author__} | {__website__}")
    return ap

def cli_main(argv: Optional[List[str]] = None) -> int:
    ap = build_parser()
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return int(e.code or 0)
    if a.no_color:
        set_no_color(True)
    if a.root:
        if not Path(a.root).is_dir():
            print(f"[ERROR] --root {a.root}: not a directory", file=sys.stderr)
            return 1
        CONFIG["root"] = str(Path(a.root).resolve())
    if a.fs_paths:
        CONFIG["fs_scan_paths"] = a.fs_paths
    if a.allow:
        CONFIG["service_allowlist"] = ",".join(filter(None, [CONFIG.get("service_allowlist", ""), a.allow]))
    if a.ignore:
        CONFIG["ignore_checks"] = ",".join(filter(None, [CONFIG.get("ignore_checks", ""), a.ignore]))
    if a.fail_on and a.fail_on.lower() not in SEVERITIES + list("abcdef"):
        print(f"[ERROR] --fail-on: unknown level '{a.fail_on}'", file=sys.stderr)
        return 1

    sections = [s for s, flag in (("sysctl", a.sysctl), ("users", a.users), ("sudo", a.sudo),
                                  ("fs", a.fs), ("services", a.services),
                                  ("network", a.network)) if flag]
    if a.sudoers and "sudo" not in sections and not a.all:
        sections.append("sudo")
    suggest_only = bool(a.suggest) and not sections and not a.all
    if a.all or not sections:
        sections = list(ALL_SECTIONS) if not suggest_only else ["sysctl"]

    if a.root and not any((Path(CONFIG["root"]) / d).is_dir() for d in ("etc", "usr", "bin")):
        print(f"[ERROR] not graded: no Linux file system under {a.root}", file=sys.stderr)
        return 1
    if a.sudoers:
        why = sudoers_problem(Path(a.sudoers).expanduser())
        if why:
            print(f"[ERROR] not graded: {a.sudoers} ({why})", file=sys.stderr)
            return 1
    accepted = []
    if a.accept or CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(a.accept or CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1

    machine = a.json or a.format in ("json", "csv")
    live = sys.stderr.isatty() and not machine and not a.quiet and not a.output
    if live:
        banner()
    report = run_audit(sections, live=False, sudoers_path=a.sudoers, deep_fs=not a.quick_fs)
    if accepted:
        report = apply_accepted(report, accepted)
    rc = 0

    if a.suggest:
        snippet = sysctl_suggest_snippet(report["findings"])
        p = Path(a.suggest).expanduser()
        if p.exists() and p.is_dir():
            p = p / "60-ohardn-sysctl.conf"
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(snippet, encoding="utf-8")
            print(f"[+] recommended sysctl snippet written to {p} (NOT applied)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write snippet: {e}", file=sys.stderr)
            rc = 1
        if suggest_only:
            return rc

    if a.save_baseline is not None:
        bp = save_baseline(report, a.save_baseline or None)
        if bp:
            print(f"[+] baseline saved → {bp}", file=sys.stderr)
        else:
            rc = 1

    diff = None
    if a.diff:
        base = load_baseline(a.diff)
        if base is None:
            return 1
        diff = diff_baseline(base, report)
        report["diff"] = diff

    by_name = Path(a.output).suffix.lower().lstrip(".") if a.output else ""
    fmt = "json" if a.json else (a.format or (by_name if by_name in _FORMATS else "txt" if a.output else ""))
    if a.quiet:
        line = (f"OHardn {report['host']['hostname']}: score {report['score']}/100 "
                f"grade {report['grade']} | " +
                " ".join(f"{s}={report['totals'][s]}" for s in ("critical", "high", "medium", "low")))
        print(line)
        if a.output:
            rc = _emit(_FORMATS[fmt or "txt"](report), a.output) or rc
    elif fmt:
        if fmt == "txt":
            text = report_to_txt(report, include_pass=a.show_passed)
            if diff:
                text += "\n" + diff_to_text(diff)
        else:
            text = _FORMATS[fmt](report)
        rc = _emit(text, a.output) or rc
    else:
        if a.show_passed:
            CONFIG["show_passed"] = True
        render_report(report, verbose=True)
        if diff:
            render_diff(diff)

    if a.fail_on and fail_threshold_hit(report, a.fail_on):
        print(f"[!] --fail-on {a.fail_on}: threshold hit (grade {report['grade']})", file=sys.stderr)
        rc = 2
    if diff and diff["regression"] and rc == 0:
        rc = 2
    return rc
