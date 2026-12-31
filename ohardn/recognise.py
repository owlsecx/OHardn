from __future__ import annotations

import re
from pathlib import Path

# ═══════════════════════════════════════════════════════════════
# IS IT A SUDOERS FILE AT ALL?
# ═══════════════════════════════════════════════════════════════

# One line that only such a file has is enough; a file without any is not
# graded: no finding in it would look like a safe policy.
_SUDOERS = re.compile(
    r"^\s*(?:Defaults\b|(?:User|Runas|Host|Cmnd|Cmd)_Alias\s|[@#]\s*include(?:dir)?\s+\S"
    r"|[%+#]?[\w.@\\-][^=\n]*\s+\S+\s*=\s*(?:\(|[A-Z_]+:|/|!|ALL\b|sudoedit\b|[A-Z][A-Z0-9_]*\s*(?:,|$)))", re.M)


def sudoers_problem(path: Path) -> str:
    """Reason why a file cannot be graded as sudoers, "" if it can."""
    if not path.is_file():
        return "not found"
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        return e.strerror or str(e)
    return "" if _SUDOERS.search(text) else "no sudoers setting in it"
