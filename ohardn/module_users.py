from __future__ import annotations

import os
import re
import stat
from typing import Any, Dict, List

from .config import CONFIG, cfg_list
from .finding_model import finding
from .safe_access import Skips, mode_str, owner_name, read_text, readable, rpath

# ═══════════════════════════════════════════════════════════════
# MODULE — USERS & AUTHENTICATION
# ═══════════════════════════════════════════════════════════════

_NOLOGIN_SHELLS = ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false",
                   "/usr/bin/false", "/usr/bin/nologin", "/bin/nologin", "")

def parse_passwd(text: str) -> List[Dict[str, Any]]:
    users: List[Dict[str, Any]] = []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 7:
            continue
        try:
            uid, gid = int(parts[2]), int(parts[3])
        except ValueError:
            continue
        users.append({"name": parts[0], "pw": parts[1], "uid": uid, "gid": gid,
                      "gecos": parts[4], "home": parts[5], "shell": parts[6],
                      "line": n})
    return users

def parse_shadow(text: str) -> Dict[str, Dict[str, str]]:
    out: Dict[str, Dict[str, str]] = {}
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) < 2 or not parts[0]:
            continue
        out[parts[0]] = {"hash": parts[1],
                         "lastchg": parts[2] if len(parts) > 2 else "",
                         "max": parts[4] if len(parts) > 4 else ""}
    return out

def parse_group(text: str) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) < 4:
            continue
        try:
            gid = int(parts[2])
        except ValueError:
            gid = -1
        out[parts[0]] = {"gid": gid, "members": [m for m in parts[3].split(",") if m]}
    return out

def parse_login_defs(text: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        bits = s.split(None, 1)
        if len(bits) == 2:
            out[bits[0].upper()] = bits[1].strip()
    return out

def _hash_algo(h: str) -> str:
    if h.startswith("$y$"):  return "yescrypt"
    if h.startswith("$gy$"): return "gost-yescrypt"
    if h.startswith("$7$"):  return "scrypt"
    if h.startswith("$6$"):  return "sha512crypt"
    if h.startswith("$5$"):  return "sha256crypt"
    if h.startswith(("$2a$", "$2b$", "$2y$")): return "bcrypt"
    if h.startswith("$1$"):  return "md5crypt"
    if h.startswith("$"):    return "unknown"
    if len(h) == 13:         return "des"
    return "other"

def audit_users(skips: Skips) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    ptxt = read_text(rpath("/etc/passwd"))
    if ptxt is None:
        skips.add("users", "/etc/passwd unreadable — user checks skipped")
        return findings
    users = parse_passwd(ptxt)
    gtxt = read_text(rpath("/etc/group")) or ""
    groups = parse_group(gtxt)

    # ── UID 0 accounts ──────────────────────────────────────
    uid0 = [u for u in users if u["uid"] == 0]
    extra = [u for u in uid0 if u["name"] != "root"]
    if extra:
        for u in extra:
            findings.append(finding(
                "users", "USR-UID0-" + u["name"].upper(), "critical",
                f"Account '{u['name']}' has UID 0 (root equivalent)",
                "Any account with UID 0 has full root privileges and bypasses "
                "sudo auditing. This is a classic backdoor technique.",
                f"Remove or re-number the account: sudo usermod -u <new-uid> {u['name']} "
                "(or userdel) after confirming it is not required.",
                evidence=f"/etc/passwd:{u['line']}", expected="only root", actual=u["name"]))
    else:
        findings.append(finding("users", "USR-UID0", "pass", "Only 'root' has UID 0"))

    # ── Duplicate UIDs / names ──────────────────────────────
    seen: Dict[int, List[str]] = {}
    for u in users:
        seen.setdefault(u["uid"], []).append(u["name"])
    dups = {k: v for k, v in seen.items() if len(v) > 1 and k != 0}
    for uid, names in dups.items():
        findings.append(finding(
            "users", f"USR-DUPUID-{uid}", "medium", f"Duplicate UID {uid}: {', '.join(names)}",
            "Shared UIDs make file ownership and audit trails ambiguous.",
            "Assign unique UIDs to every account.", evidence="/etc/passwd"))
    names_seen: Dict[str, int] = {}
    for u in users:
        names_seen[u["name"]] = names_seen.get(u["name"], 0) + 1
    for name, cnt in names_seen.items():
        if cnt > 1:
            findings.append(finding(
                "users", f"USR-DUPNAME-{name.upper()}", "high",
                f"Username '{name}' appears {cnt} times in /etc/passwd",
                "Duplicate names cause unpredictable authentication behaviour.",
                "Remove the duplicate entry with vipw.", evidence="/etc/passwd"))

    # ── Password field in passwd ────────────────────────────
    for u in users:
        if u["pw"] == "":
            findings.append(finding(
                "users", "USR-PASSWD-EMPTY-" + u["name"].upper(), "critical",
                f"Account '{u['name']}' has an empty password field in /etc/passwd",
                "An empty second field means no password is required to log in.",
                f"Lock it: sudo passwd -l {u['name']} (or set a password).",
                evidence=f"/etc/passwd:{u['line']}"))
        elif u["pw"] not in ("x", "*", "!") and not u["pw"].startswith("!"):
            findings.append(finding(
                "users", "USR-PASSWD-HASH-" + u["name"].upper(), "high",
                f"Password hash for '{u['name']}' stored in world-readable /etc/passwd",
                "Hashes in /etc/passwd can be read and cracked by any local user.",
                "Run 'sudo pwconv' to move hashes into /etc/shadow.",
                evidence=f"/etc/passwd:{u['line']}"))

    # ── Shadow (only if permitted) ──────────────────────────
    sp = rpath("/etc/shadow")
    stxt = read_text(sp) if readable(sp) else None
    if stxt is None:
        skips.add("users", "/etc/shadow not readable (run as root for empty-password "
                           "and hash-algorithm checks)")
    else:
        shadow = parse_shadow(stxt)
        weak_algos: Dict[str, List[str]] = {}
        for name, s in shadow.items():
            h = s["hash"]
            if h == "":
                findings.append(finding(
                    "users", "USR-SHADOW-EMPTY-" + name.upper(), "critical",
                    f"Account '{name}' has an EMPTY password in /etc/shadow",
                    "Anyone can log in as this user without a password (where PAM "
                    "nullok is set) — a direct path to compromise.",
                    f"sudo passwd -l {name}   # or set a strong password",
                    evidence="/etc/shadow"))
                continue
            if h.startswith(("!", "*")):
                continue
            algo = _hash_algo(h)
            if algo in ("md5crypt", "des", "other", "unknown"):
                weak_algos.setdefault(algo, []).append(name)
        for algo, names in weak_algos.items():
            findings.append(finding(
                "users", "USR-WEAKHASH-" + algo.upper(), "high",
                f"Weak password hash ({algo}) for: {', '.join(names[:8])}",
                "Legacy hash algorithms are quick to brute-force on GPUs.",
                "Set ENCRYPT_METHOD YESCRYPT (or SHA512) in /etc/login.defs and "
                "force a password change: sudo chage -d 0 <user>.",
                evidence="/etc/shadow"))
        if not weak_algos:
            findings.append(finding("users", "USR-HASHALGO", "pass",
                                    "All set passwords use modern hash algorithms"))

    # ── Interactive system accounts ─────────────────────────
    login_defs = parse_login_defs(read_text(rpath("/etc/login.defs")) or "")
    try:
        uid_min = int(login_defs.get("UID_MIN", "1000"))
    except ValueError:
        uid_min = 1000
    sys_shell = [u for u in users if 0 < u["uid"] < uid_min
                 and u["shell"] not in _NOLOGIN_SHELLS
                 and u["name"] not in ("sync", "shutdown", "halt")]
    if sys_shell:
        findings.append(finding(
            "users", "USR-SYS-SHELL", "low",
            f"{len(sys_shell)} system account(s) have a login shell",
            "Service accounts rarely need an interactive shell; one is useful to "
            "attackers who compromise the service. Accounts: "
            + ", ".join(f"{u['name']}({u['shell']})" for u in sys_shell[:10]),
            "sudo usermod -s /usr/sbin/nologin <account>", evidence="/etc/passwd"))

    # ── Home directories ────────────────────────────────────
    ww_homes, other_owned, missing_home = [], [], []
    for u in users:
        if u["uid"] != 0 and u["uid"] < uid_min:
            continue
        if u["shell"] in _NOLOGIN_SHELLS:
            continue
        hp = rpath(u["home"]) if u["home"] else None
        if not hp:
            continue
        try:
            st = os.stat(hp)
        except FileNotFoundError:
            missing_home.append(u["name"]); continue
        except OSError:
            continue
        if not stat.S_ISDIR(st.st_mode):
            continue
        if st.st_mode & stat.S_IWOTH:
            ww_homes.append((u["name"], u["home"], mode_str(st.st_mode)))
        elif st.st_mode & (stat.S_IWGRP):
            ww_homes.append((u["name"], u["home"], mode_str(st.st_mode) + " (group-writable)"))
        if st.st_uid != u["uid"]:
            other_owned.append((u["name"], u["home"], owner_name(st.st_uid)))
    for name, home, m in ww_homes:
        sev = "high" if "group" not in m else "medium"
        findings.append(finding(
            "users", "USR-HOME-WRITABLE-" + name.upper(), sev,
            f"Home directory of '{name}' is writable by others ({home} {m})",
            "Others can plant .bashrc / .ssh/authorized_keys files and hijack the account.",
            f"sudo chmod 750 {home}", evidence=home, actual=m, expected="drwxr-x--- or stricter"))
    for name, home, own in other_owned:
        findings.append(finding(
            "users", "USR-HOME-OWNER-" + name.upper(), "medium",
            f"Home of '{name}' ({home}) is owned by '{own}'",
            "A home directory owned by another user lets that user control the account's files.",
            f"sudo chown {name}: {home}", evidence=home))
    if missing_home:
        findings.append(finding(
            "users", "USR-HOME-MISSING", "low",
            f"Login account(s) with missing home: {', '.join(missing_home[:10])}",
            "Missing homes can be created by an attacker if the parent is writable.",
            "Create the home with correct ownership or disable the account."))
    if not ww_homes and not other_owned:
        findings.append(finding("users", "USR-HOMES", "pass",
                                "Login account home directories have safe permissions"))

    # ── login.defs password ageing ──────────────────────────
    if not login_defs:
        skips.add("users", "/etc/login.defs not found/readable")
    else:
        limit = int(CONFIG.get("pass_max_days", 365))
        pmd = login_defs.get("PASS_MAX_DAYS")
        try:
            pmd_i = int(pmd) if pmd is not None else 99999
        except ValueError:
            pmd_i = 99999
        if pmd_i > limit:
            findings.append(finding(
                "users", "USR-PASS-MAX-DAYS", "low",
                f"PASS_MAX_DAYS = {pmd if pmd else 'unset'} (policy ≤ {limit})",
                "Passwords never expire. Modern NIST guidance de-emphasises forced "
                "rotation, but CIS benchmarks still require a maximum age.",
                f"Set 'PASS_MAX_DAYS {limit}' in /etc/login.defs and apply to "
                "existing users with chage -M.", evidence="/etc/login.defs",
                expected=f"<= {limit}", actual=str(pmd)))
        else:
            findings.append(finding("users", "USR-PASS-MAX-DAYS", "pass",
                                    f"PASS_MAX_DAYS = {pmd_i}"))
        pmin = login_defs.get("PASS_MIN_DAYS", "0")
        if pmin.isdigit() and int(pmin) < 1:
            findings.append(finding(
                "users", "USR-PASS-MIN-DAYS", "info", f"PASS_MIN_DAYS = {pmin}",
                "Users can cycle passwords immediately back to an old one.",
                "Set 'PASS_MIN_DAYS 1' in /etc/login.defs.", evidence="/etc/login.defs"))
        um = login_defs.get("UMASK", "")
        if um and um.isdigit() and int(um, 8) & 0o007 != 0o007 and int(um, 8) & 0o002 == 0:
            findings.append(finding(
                "users", "USR-UMASK", "low", f"Default UMASK {um} leaves files world-writable",
                "New files may be created writable by everyone.",
                "Set 'UMASK 027' (or 022 at minimum) in /etc/login.defs.",
                evidence="/etc/login.defs", actual=um, expected="027"))
        em = login_defs.get("ENCRYPT_METHOD", "").upper()
        if em and em not in ("YESCRYPT", "SHA512", "SCRYPT", "BCRYPT", "GOST_YESCRYPT"):
            findings.append(finding(
                "users", "USR-ENCRYPT-METHOD", "medium", f"ENCRYPT_METHOD = {em}",
                "A weak hashing algorithm is configured for new passwords.",
                "Set 'ENCRYPT_METHOD YESCRYPT' (or SHA512) in /etc/login.defs.",
                evidence="/etc/login.defs"))

    # ── PAM hints ───────────────────────────────────────────
    findings.extend(_audit_pam(skips))

    # ── Privileged group membership ─────────────────────────
    admin = []
    for g in cfg_list("admin_groups"):
        if g in groups:
            admin.extend(f"{m}({g})" for m in groups[g]["members"])
    if admin:
        findings.append(finding(
            "users", "USR-ADMIN-GROUPS", "info",
            f"{len(admin)} member(s) of administrative groups",
            "Review regularly: " + ", ".join(admin[:15]),
            "Remove users who no longer need administrative rights (gpasswd -d)."))
    for risky in ("docker", "lxd", "disk", "shadow", "adm"):
        if risky in groups and groups[risky]["members"]:
            sev = "medium" if risky in ("docker", "lxd", "disk") else "low"
            findings.append(finding(
                "users", f"USR-GROUP-{risky.upper()}", sev,
                f"Users in '{risky}' group: {', '.join(groups[risky]['members'][:10])}",
                {"docker": "docker group membership is equivalent to root.",
                 "lxd":    "lxd group membership is equivalent to root.",
                 "disk":   "disk group can read raw block devices (shadow, keys).",
                 "shadow": "shadow group can read password hashes.",
                 "adm":    "adm group can read system logs, which may contain secrets."}[risky],
                f"Remove unnecessary members: sudo gpasswd -d <user> {risky}"))
    return findings

def _audit_pam(skips: Skips) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    candidates = ["/etc/pam.d/common-password", "/etc/pam.d/system-auth",
                  "/etc/pam.d/password-auth"]
    texts = [(c, read_text(rpath(c))) for c in candidates]
    texts = [(c, t) for c, t in texts if t is not None]
    if not texts:
        skips.add("users", "No readable PAM password stack (common-password/system-auth)")
        return findings
    blob = "\n".join(t for _, t in texts)
    active = "\n".join(l for l in blob.splitlines() if l.strip() and not l.strip().startswith("#"))
    src = ", ".join(c for c, _ in texts)
    if "nullok" in active:
        findings.append(finding(
            "users", "USR-PAM-NULLOK", "medium", "PAM 'nullok' allows empty passwords",
            "With nullok, accounts that have an empty password can authenticate.",
            "Remove 'nullok' from pam_unix lines (verify no account relies on it).",
            evidence=src))
    if not re.search(r"pam_(pwquality|cracklib|passwdqc)\.so", active):
        pwq = read_text(rpath("/etc/security/pwquality.conf"))
        findings.append(finding(
            "users", "USR-PAM-PWQUALITY", "low", "No password-quality module in PAM stack",
            "Without pam_pwquality / pam_passwdqc users can choose trivially weak passwords."
            + (" (pwquality.conf exists but the module is not referenced.)" if pwq else ""),
            "Install libpam-pwquality and add 'password requisite pam_pwquality.so retry=3'.",
            evidence=src))
    else:
        pwq = read_text(rpath("/etc/security/pwquality.conf")) or ""
        m = re.search(r"^\s*minlen\s*=\s*(\d+)", pwq, re.M)
        m2 = re.search(r"minlen=(\d+)", active)
        minlen = int(m.group(1)) if m else (int(m2.group(1)) if m2 else 8)
        if minlen < 12:
            findings.append(finding(
                "users", "USR-PAM-MINLEN", "low", f"Password minimum length {minlen} (< 12)",
                "Short minimum lengths permit easily brute-forced passwords.",
                "Set 'minlen = 14' in /etc/security/pwquality.conf.",
                evidence="/etc/security/pwquality.conf", actual=str(minlen), expected=">= 12"))
        else:
            findings.append(finding("users", "USR-PAM-PWQUALITY", "pass",
                                    f"Password quality enforced (minlen {minlen})"))
    if re.search(r"pam_unix\.so[^\n]*\b(md5|bigcrypt|des)\b", active):
        findings.append(finding(
            "users", "USR-PAM-WEAKHASH", "high", "pam_unix configured with a weak hash",
            "md5/bigcrypt/des password hashing is obsolete.",
            "Use 'yescrypt' or 'sha512' on the pam_unix password line.", evidence=src))
    if not re.search(r"pam_(faillock|tally2)\.so", active):
        auth = read_text(rpath("/etc/pam.d/common-auth")) or ""
        if not re.search(r"pam_(faillock|tally2)\.so", auth):
            findings.append(finding(
                "users", "USR-PAM-LOCKOUT", "low", "No account lockout (pam_faillock) configured",
                "Unlimited local password guessing is possible.",
                "Enable pam_faillock (deny=5 unlock_time=900) in the auth stack."))
    return findings
