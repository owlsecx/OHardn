from __future__ import annotations

from .accepted import accepted_text
from .html_report import report_to_html
import csv
import io
import json
import textwrap
from typing import Any, Dict

from .finding_model import CATEGORIES, SEVERITIES
from .identity_constants import __author__, __edition__, __version__, __website__

# ═══════════════════════════════════════════════════════════════
# EXPORT — TXT / MD / JSON / CSV
# ═══════════════════════════════════════════════════════════════

def report_to_txt(report: Dict[str, Any], include_pass: bool = False) -> str:
    b = io.StringIO()
    h = report["host"]
    b.write("=" * 72 + "\n")
    b.write(f"  OHardn v{__version__} — Linux Host Hardening Report\n")
    b.write(f"  {__website__}  |  author {__author__}\n")
    b.write("=" * 72 + "\n")
    b.write(f"Host      : {h['hostname']}  ({h['os']}, kernel {h['kernel']} {h['arch']})\n")
    b.write(f"Generated : {report['local_time']}  (UTC {report['generated']})\n")
    b.write(f"Privilege : {'root' if h['root'] else h['user'] + ' (unprivileged)'}\n")
    b.write(f"Score     : {report['score']}/100   Grade: {report['grade']}"
            + (f"  ({report['grade_cap']})" if report.get("grade_cap") else "") + "\n")
    b.write("Totals    : " + ", ".join(f"{s}={report['totals'][s]}" for s in SEVERITIES) + "\n\n")
    b.write("Subscores:\n")
    for cat, sub in report["subscores"].items():
        b.write(f"  {CATEGORIES[cat][0]:<26} {sub['score']:3d}/100  (weight {sub['weight']})\n")
    for cat in report["sections"]:
        b.write("\n" + "-" * 72 + f"\n[{CATEGORIES[cat][0]}]\n" + "-" * 72 + "\n")
        for f in report["findings"]:
            if f["category"] != cat or (f["severity"] == "pass" and not include_pass):
                continue
            b.write(f"[{f['severity'].upper():<8}] {f['id']}\n  {f['title']}\n")
            if f["detail"]:
                b.write(textwrap.fill(f["detail"], 70, initial_indent="    ",
                                      subsequent_indent="    ") + "\n")
            if f["remediation"]:
                b.write(textwrap.fill("Fix: " + f["remediation"], 70, initial_indent="    ",
                                      subsequent_indent="         ") + "\n")
            if f["evidence"]:
                ev = f["evidence"].splitlines()
                b.write("    Evidence: " + ev[0] + "\n")
                for e in ev[1:40]:
                    b.write("              " + e + "\n")
        for s in report["skipped"]:
            if s["category"] == cat:
                b.write(f"[SKIP] {s['reason']}\n")
    b.write("\n" + "=" * 72 + "\nAudit-only report. OHardn does not modify system settings.\n")
    return b.getvalue() + accepted_text(report)

def _md_escape(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")

def report_to_md(report: Dict[str, Any]) -> str:
    h = report["host"]
    L = [f"# OHardn Hardening Report — `{h['hostname']}`", "",
         f"*OHardn v{__version__} — {__edition__} · [{__website__}](https://{__website__})*", "",
         "| Item | Value |", "|---|---|",
         f"| OS | {h['os']} |", f"| Kernel | {h['kernel']} ({h['arch']}) |",
         f"| Generated | {report['local_time']} |",
         f"| Privilege | {'root' if h['root'] else 'unprivileged'} |",
         f"| **Score** | **{report['score']}/100** |",
         f"| **Grade** | **{report['grade']}** {report.get('grade_cap', '')} |", "",
         "## Subscores", "", "| Category | Score | Weight | C | H | M | L |",
         "|---|---:|---:|---:|---:|---:|---:|"]
    for cat, sub in report["subscores"].items():
        c = sub["counts"]
        L.append(f"| {CATEGORIES[cat][0]} | {sub['score']} | {sub['weight']} | "
                 f"{c['critical']} | {c['high']} | {c['medium']} | {c['low']} |")
    L += ["", "## Findings", ""]
    for cat in report["sections"]:
        fl = [f for f in report["findings"] if f["category"] == cat and f["severity"] != "pass"]
        L.append(f"### {CATEGORIES[cat][0]}")
        L.append("")
        if not fl:
            L.append("_No issues._")
        else:
            L += ["| Severity | ID | Finding | Remediation |", "|---|---|---|---|"]
            for f in fl:
                L.append(f"| **{f['severity'].upper()}** | `{f['id']}` | {_md_escape(f['title'])} | "
                         f"{_md_escape(f['remediation'])} |")
        sk = [s["reason"] for s in report["skipped"] if s["category"] == cat]
        for s in sk:
            L.append(f"\n> skipped: {s}")
        L.append("")
    L.append("---\n_Audit-only. OHardn never modifies system settings._")
    return "\n".join(L) + "\n" + accepted_text(report, "md")

def _jsonable(report: Dict[str, Any]) -> Dict[str, Any]:
    return json.loads(json.dumps(report, default=str))

def report_to_json(report: Dict[str, Any]) -> str:
    return json.dumps(_jsonable(report), indent=2, ensure_ascii=False)

def report_to_csv(report: Dict[str, Any]) -> str:
    b = io.StringIO()
    w = csv.writer(b)
    w.writerow(["host", "category", "id", "severity", "title", "expected", "actual",
                "remediation", "evidence"])
    for f in report["findings"]:
        w.writerow([report["host"]["hostname"], f["category"], f["id"], f["severity"],
                    f["title"], f["expected"], f["actual"], f["remediation"],
                    f["evidence"].splitlines()[0] if f["evidence"] else ""])
    return b.getvalue()

_FORMATS = {"txt": report_to_txt, "md": report_to_md, "json": report_to_json, "csv": report_to_csv,
    "html": report_to_html,
}
