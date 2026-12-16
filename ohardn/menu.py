from __future__ import annotations

import sys
import time

from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .identity_constants import __website__
from .interactive_modules import module_about, module_baseline, module_full, module_grade, module_section, module_settings, module_sudo_file, module_suggest
from .ui_primitives import banner, err, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Full Audit",          "all categories, findings, grade"),
    ("2",  C.GREEN,   "Quick Grade",         "0–100 score, A–F, top actions"),
    ("3",  C.CYAN,    "Sysctl / Kernel",     "/proc/sys vs sysctl.conf + drift"),
    ("4",  C.CYAN,    "Users & Auth",        "UID 0, empty passwords, homes, PAM"),
    ("5",  C.CYAN,    "Sudoers",             "NOPASSWD, !authenticate, broad ALL"),
    ("6",  C.CYAN,    "Filesystem",          "world-writable, SUID/SGID, perms"),
    ("7",  C.CYAN,    "Services & Timers",   "enabled systemd units, allowlist"),
    ("8",  C.CYAN,    "Network Exposure",    "listening TCP/UDP summary"),
    ("9",  C.MAGENTA, "Audit Sudoers File",  "check any sudoers-format file"),
    ("10", C.MAGENTA, "Sysctl Snippet",      "recommended values (never applied)"),
    ("11", C.MAGENTA, "Baseline / Diff",     "snapshot & catch regressions"),
    ("S",  C.YELLOW,  "Settings",            "allowlist, scan paths, admin groups ..."),
    ("A",  C.YELLOW,  "About",               "version & scoring model"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_full,
    "2":  module_grade,
    "3":  lambda: module_section("sysctl"),
    "4":  lambda: module_section("users"),
    "5":  lambda: module_section("sudo"),
    "6":  lambda: module_section("fs"),
    "7":  lambda: module_section("services"),
    "8":  lambda: module_section("network"),
    "9":  module_sudo_file,
    "10": module_suggest,
    "11": module_baseline,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            choice = "X"
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            except Exception as e:
                err(f"Unexpected error: {e}")
            try:
                pause()
            except EOFError:
                pass
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
