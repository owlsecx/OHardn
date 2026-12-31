<h1 align="center">🦉 OHardn</h1>

<p align="center"><b>Linux Host Hardening Auditor</b><br/>
sysctl · users · sudoers · filesystem · SUID/SGID · services · network · score · grade · baseline · diff</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OHardn/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY.** Audit only hosts you own or are permitted to
> assess. **OHardn is strictly audit-only** — it never changes a system setting.
> `--suggest` writes a recommended snippet to a path you choose; it is never
> applied automatically.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OHardn audits a Linux host's **security posture**, read-only. It compares live
**kernel / sysctl** values against persisted `sysctl.conf` + `sysctl.d`
drop-ins (with drift detection), reviews **users & authentication** (extra UID 0
accounts, empty/unlocked passwords, login.defs ageing, PAM hints), parses
**sudoers** (`includedir`, aliases, `NOPASSWD`, `!authenticate`, broad grants),
inventories the **filesystem** (world-writable dirs, SUID/SGID with GTFOBins-style
risky binaries, `/tmp` sticky bit, critical file perms), lists enabled **systemd
services & timers** against an allowlist, and summarises **network exposure**.
It produces a weighted **0–100 score**, an **A–F grade**, per-category subscores
and per-finding **remediation**, plus JSON **baseline** snapshots with regression
**diff**, and exports to HTML / TXT / MD / JSON / CSV.

## 💭 Why I built this

Host hardening is a long checklist spread across `/proc/sys`, `/etc/sysctl.d`,
shadow, sudoers, SUID bits and systemd units — easy to drift, hard to eyeball.
Most tools either only read one corner of it or want to *change* your box. I
wanted one offline auditor that reads every corner the way the kernel and PAM
do, scores and grades it, tells me exactly how to fix each gap, snapshots a
baseline so I can catch regressions — and never, ever touches a setting.

## ✨ Features

- **Kernel / sysctl** — live `/proc/sys` vs persisted config, drift, recommended values
- **Users & auth** — extra UID 0, empty/unlocked passwords, world-writable homes, ageing, PAM hints
- **Sudoers** — includes/includedir, aliases, `NOPASSWD`, `!authenticate`, broad `ALL=(ALL)` grants, `env_keep`/`secure_path`
- **Filesystem** — world-writable, SUID/SGID inventory (risky binaries), `/tmp` sticky, critical file perms
- **Services & timers** — enabled systemd units vs allowlist, legacy/risky daemons
- **Network** — listening TCP/UDP via `ss`, `netstat` or `/proc/net` fallback
- **Score & grade** — weighted 0–100, A–F, per-category subscores, remediation per finding
- **Baseline / diff** — JSON snapshots + regression diff
- `--suggest` sysctl snippet writer (never applied), `--root` for mounted images / chroots
- Export: **HTML · TXT · Markdown · JSON · CSV**, interactive menu TUI + full non-interactive CLI
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **No false A** — an empty tree or a file that is no sudoers policy is refused instead of graded

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Dependencies:** Python standard library only (no external pip packages required)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OHardn.git
cd OHardn
pip install .          # installs the `OHardn` command
# or: python3 -m ohardn
```

## 🚀 Usage

```bash
OHardn                               # interactive menu
OHardn --all                         # full audit (all categories)
sudo OHardn --all                    # full coverage (shadow, sudoers.d, all dirs)
OHardn --sysctl --users              # selected categories only
OHardn --all --json -o report.json   # machine-readable output
OHardn --all --fail-on high          # exit 2 if any high/critical finding (CI)
OHardn --all --save-baseline         # snapshot to ~/OHardn/baselines/<host>.json
OHardn --all --diff base.json        # compare against a baseline
OHardn --suggest ~/60-ohardn.conf    # write recommended sysctl snippet (never applied)
OHardn --root /mnt/image --all       # audit a mounted image / chroot (files only)
OHardn --root ./image -o report.html            # the file name decides the format
OHardn --root ./image --accept accepted.json    # known exceptions, see below
```

Exit codes: `0` done, `1` error or a tree or file that cannot be graded, `2` the
`--fail-on` level was reached or `--diff` found a regression.

### Accepted findings

```json
[
  {"rule": "sysctl.kernel.sysrq", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`rule` is the `id` of a finding in the JSON or CSV report. `where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

Exit codes: `0` ok · `1` error · `2` `--fail-on` threshold hit / regression.

## 🗂️ Project layout

A Python package (`ohardn/`): `colour_design_system`, `ui_primitives`,
`identity_constants`, `config`, `finding_model`, `safe_access`, the audit
modules (`module_sysctl`, `module_users`, `module_sudoers`, `module_filesystem`,
`module_services`, `module_network`), `audit_engine`, `rendering`, `exports`,
`save_clipboard`, `baseline_diff`, `interactive_modules`, `menu`, `accepted`, `html_report`, `htmlkit`, `interrupt`, `recognise`, `view`, `cli_mode` and
`entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OHardn/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
