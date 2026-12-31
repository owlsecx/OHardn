# OHardn — Linux Host Hardening Auditor
# Audits a Linux host's security posture (read-only, audit-only): kernel/sysctl
# values (live vs persisted, with drift), users & authentication, sudoers,
# filesystem (world-writable, SUID/SGID, critical file perms), systemd services
# & timers, and network exposure. Produces a weighted 0–100 score, an A–F grade,
# per-category subscores and per-finding remediation, with JSON baseline
# snapshots + regression diff and TXT / MD / JSON / CSV export. Standard library only.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
