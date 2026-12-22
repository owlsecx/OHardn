<h1 align="center">🦉 OHardn</h1>

<p align="center"><b>Linux Host Hardening Auditor</b><br/>
sysctl · users · sudoers · filesystem · SUID/SGID · services · network · score · grade · baseline · diff</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OScan"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OHardn/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only hosts you own or are permitted to assess. **OHardn is strictly audit-only** — it never changes a system setting. `--suggest` writes a recommended snippet to a path you choose; it is never applied automatically. Unauthorised use is illegal.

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
**diff**, and exports to TXT / MD / JSON / CSV.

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
- Export: **TXT · Markdown · JSON · CSV**, interactive menu TUI + full non-interactive CLI

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only
- System tools: `systemctl` (optional, for the services module)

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
```

Exit codes: `0` ok · `1` error · `2` `--fail-on` threshold hit / regression.

## 🗂️ Project layout

A Python package (`ohardn/`): `colour_design_system`, `ui_primitives`,
`identity_constants`, `config`, `finding_model`, `safe_access`, the audit
modules (`module_sysctl`, `module_users`, `module_sudoers`, `module_filesystem`,
`module_services`, `module_network`), `audit_engine`, `rendering`, `exports`,
`save_clipboard`, `baseline_diff`, `interactive_modules`, `menu`, `cli_mode` and
`entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OHardn/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
