from __future__ import annotations

from typing import Any, Callable, Dict, List

from .audit_engine import compute_score

# ═══════════════════════════════════════════════════════════════
# ONE FORM OF THE FINDINGS FOR THE PAGE AND THE ACCEPTED LIST
# ═══════════════════════════════════════════════════════════════


def _plain(f: Dict[str, Any]) -> Dict[str, Any]:
    seen = str(f.get("evidence") or "") or " ".join(
        x for x in ("expected " + f["expected"] if f.get("expected") else "",
                    "actual " + f["actual"] if f.get("actual") else "") if x)
    return {"rule": f["id"], "severity": f["severity"], "title": f["title"], "file": "", "line": 0,
            "target": f["category"], "evidence": seen, "detail": str(f.get("detail") or ""),
            "fix": str(f.get("remediation") or ""), "refs": ""}


def findings_of(rep: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [_plain(f) for f in rep["findings"] if f["severity"] != "pass"]


def with_findings(rep: Dict[str, Any], keep: Callable[[Dict[str, Any]], bool]) -> Dict[str, Any]:
    """The report with only the findings that `keep` wants, scored again."""
    kept = [f for f in rep["findings"] if f["severity"] == "pass" or keep(_plain(f))]
    return dict(rep, findings=kept, **compute_score(kept, rep["sections"]))


def head_of(rep: Dict[str, Any]) -> Dict[str, Any]:
    root = rep["host"].get("audit_root") or ""
    return {"generated": rep["generated"], "root": "" if root == "/" else root, "score": rep["score"],
            "grade": rep["grade"],
            "targets": [[c, f"{len([f for f in rep['findings'] if f['category'] == c])} checks", f"{v['score']}/100"]
                        for c, v in rep["subscores"].items()],
            "notes": [f"{s['category']}: {s['reason']}" for s in rep.get("skipped") or []]}
