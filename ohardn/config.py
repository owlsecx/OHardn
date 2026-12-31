from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from .ui_primitives import err

# ═══════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════

_APP_DIR      = Path.home() / "OHardn"
_CONFIG_FILE  = _APP_DIR / "config.json"
_BASELINE_DIR = _APP_DIR / "baselines"

_DEFAULT_CONFIG: Dict[str, Any] = {
    "accept_file":      "",
    "root":               "/",
    "cmd_timeout":        8.0,
    "fs_scan_paths":      "/etc,/usr,/var,/opt,/srv,/home,/root,/bin,/sbin,/lib",
    "fs_max_entries":     200000,
    "fs_scan_seconds":    45.0,
    "service_allowlist":  "",
    "unwanted_services":  "avahi-daemon,cups,cups-browsed,rpcbind,nfs-server,snmpd",
    "admin_groups":       "sudo,wheel,admin,root",
    "pass_max_days":      365,
    "ignore_checks":      "",
    "save_dir":           str(_APP_DIR),
    "clipboard":          True,
    "show_passed":        False,
}

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg and isinstance(v, type(cfg[k])):
                        cfg[k] = v
                    elif k in cfg and isinstance(cfg[k], float) and isinstance(v, int):
                        cfg[k] = float(v)
    except (OSError, ValueError):
        pass
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()

def cfg_list(key: str) -> List[str]:
    """Split a comma-separated config value into a clean list."""
    raw = CONFIG.get(key, "") or ""
    return [x.strip() for x in str(raw).split(",") if x.strip()]
