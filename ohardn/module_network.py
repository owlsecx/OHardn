from __future__ import annotations

import re
import socket
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .finding_model import finding
from .safe_access import Skips, is_root, read_text, run_cmd, which

# ═══════════════════════════════════════════════════════════════
# MODULE — NETWORK EXPOSURE SUMMARY
# ═══════════════════════════════════════════════════════════════

_TCP_STATES = {"0A": "LISTEN"}

_PORT_HINTS: Dict[int, Tuple[str, str]] = {
    21: ("ftp", "medium"), 23: ("telnet", "critical"), 25: ("smtp", "info"),
    53: ("dns", "info"), 69: ("tftp", "high"), 111: ("rpcbind", "low"),
    135: ("msrpc", "medium"), 139: ("netbios", "medium"), 161: ("snmp", "medium"),
    389: ("ldap", "low"), 445: ("smb", "medium"), 512: ("rexec", "critical"),
    513: ("rlogin", "critical"), 514: ("rsh/syslog", "high"), 631: ("ipp/cups", "low"),
    873: ("rsync", "low"), 1433: ("mssql", "medium"), 2049: ("nfs", "low"),
    2375: ("docker-api", "critical"), 3306: ("mysql", "medium"), 3389: ("rdp", "medium"),
    5432: ("postgres", "medium"), 5900: ("vnc", "medium"), 5353: ("mdns", "info"),
    6379: ("redis", "high"), 9200: ("elasticsearch", "high"), 11211: ("memcached", "high"),
    27017: ("mongodb", "high"), 22: ("ssh", "info"), 80: ("http", "info"),
    443: ("https", "info"), 10250: ("kubelet", "high"), 2379: ("etcd", "high"),
}

def _hex_to_addr(h: str, v6: bool) -> str:
    try:
        if not v6:
            b = bytes.fromhex(h)[::-1]
            return socket.inet_ntop(socket.AF_INET, b)
        raw = bytes.fromhex(h)
        b = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
        return socket.inet_ntop(socket.AF_INET6, b)
    except (ValueError, OSError):
        return h

def _proc_listeners() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for proto, fname, v6 in (("tcp", "/proc/net/tcp", False), ("tcp6", "/proc/net/tcp6", True),
                             ("udp", "/proc/net/udp", False), ("udp6", "/proc/net/udp6", True)):
        txt = read_text(Path(fname))
        if not txt:
            continue
        for line in txt.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 4:
                continue
            local, st = parts[1], parts[3]
            if proto.startswith("tcp") and st != "0A":
                continue
            if proto.startswith("udp") and st != "07":
                continue
            try:
                addr_h, port_h = local.split(":")
                port = int(port_h, 16)
            except ValueError:
                continue
            out.append({"proto": proto, "addr": _hex_to_addr(addr_h, v6),
                        "port": port, "process": ""})
    return out

def _ss_listeners() -> Optional[List[Dict[str, Any]]]:
    rc, out, _ = run_cmd(["ss", "-H", "-lntup"])
    if rc != 0:
        rc, out, _ = run_cmd(["ss", "-lntup"])
        if rc != 0:
            return None
    res: List[Dict[str, Any]] = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0] in ("Netid", "State"):
            continue
        proto = parts[0]
        local = parts[4]
        m = re.match(r"^(.*):(\d+|\*)$", local)
        if not m or m.group(2) == "*":
            continue
        addr = m.group(1).strip("[]")
        addr = re.sub(r"%\S+$", "", addr)
        pm = re.search(r'users:\(\("([^"]+)"', line)
        res.append({"proto": proto, "addr": addr, "port": int(m.group(2)),
                    "process": pm.group(1) if pm else ""})
    return res

def _netstat_listeners() -> Optional[List[Dict[str, Any]]]:
    rc, out, _ = run_cmd(["netstat", "-lntup"])
    if rc != 0:
        return None
    res: List[Dict[str, Any]] = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4 or not parts[0].startswith(("tcp", "udp")):
            continue
        m = re.match(r"^(.*):(\d+)$", parts[3])
        if not m:
            continue
        proc = parts[-1].split("/", 1)[-1] if "/" in parts[-1] else ""
        res.append({"proto": parts[0], "addr": m.group(1), "port": int(m.group(2)),
                    "process": proc})
    return res

def get_listeners() -> Tuple[List[Dict[str, Any]], str]:
    for fn, name in ((_ss_listeners, "ss"), (_netstat_listeners, "netstat")):
        try:
            r = fn()
        except Exception:
            r = None
        if r is not None:
            return r, name
    return _proc_listeners(), "/proc/net"

def _is_loopback(addr: str) -> bool:
    return addr.startswith("127.") or addr in ("::1", "localhost") or addr.startswith("::ffff:127.")

def _is_wildcard(addr: str) -> bool:
    return addr in ("0.0.0.0", "*", "::", "[::]", "")

def audit_network(skips: Skips) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    findings: List[Dict[str, Any]] = []
    listeners, source = get_listeners()
    if not listeners and source == "/proc/net" and not Path("/proc/net/tcp").exists():
        skips.add("network", "No ss/netstat and /proc/net unavailable — network summary skipped")
        return findings, []
    uniq: Dict[Tuple[str, str, int], Dict[str, Any]] = {}
    for l in listeners:
        uniq[(l["proto"][:3], l["addr"], l["port"])] = l
    listeners = sorted(uniq.values(), key=lambda x: (x["proto"], x["port"]))
    exposed = [l for l in listeners if not _is_loopback(l["addr"])]
    findings.append(finding(
        "network", "NET-SUMMARY", "info",
        f"{len(listeners)} listening socket(s), {len(exposed)} on non-loopback addresses "
        f"(source: {source})",
        "High-level exposure view; use a dedicated flow tool for deeper analysis.",
        evidence="\n".join(f"{l['proto']:<5} {l['addr']:>28}:{l['port']:<6} {l['process']}"
                           for l in listeners[:200])))
    if source == "/proc/net" and not is_root():
        skips.add("network", "Process names unavailable (no ss/netstat or not root)")
    flagged = 0
    for l in exposed:
        hint_ = _PORT_HINTS.get(l["port"])
        if not hint_:
            continue
        svc, sev = hint_
        if sev == "info":
            continue
        if not _is_wildcard(l["addr"]) and sev in ("low",):
            continue
        flagged += 1
        scope = "all interfaces" if _is_wildcard(l["addr"]) else l["addr"]
        findings.append(finding(
            "network", f"NET-{l['proto'][:3].upper()}-{l['port']}", sev,
            f"{svc} ({l['proto']}/{l['port']}) listening on {scope}"
            + (f" — {l['process']}" if l["process"] else ""),
            f"{svc} is exposed beyond localhost. Services such as databases, caches "
            "and management APIs should bind to 127.0.0.1 or be firewalled.",
            f"Bind {svc} to 127.0.0.1 in its config, or restrict with nftables/ufw "
            f"(e.g. ufw deny {l['port']}/{l['proto'][:3]}).",
            evidence=f"{l['proto']} {l['addr']}:{l['port']}"))
    # firewall presence hint
    fw = None
    for tool, argv in (("nft", ["nft", "list", "ruleset"]), ("ufw", ["ufw", "status"]),
                       ("iptables", ["iptables", "-S"])):
        if which(tool):
            rc, out, _ = run_cmd(argv, timeout=5)
            if rc == 0 and out.strip():
                fw = (tool, out)
                break
    if fw is None and exposed:
        if is_root():
            findings.append(finding(
                "network", "NET-FIREWALL", "medium", "No active host firewall ruleset detected",
                "Services listening on external interfaces are not filtered by nftables/ufw/iptables.",
                "Enable a default-deny inbound policy (ufw default deny incoming && ufw enable)."))
        else:
            skips.add("network", "Firewall ruleset requires root to inspect")
    elif fw is not None and fw[0] == "ufw" and "inactive" in fw[1].lower() and exposed:
        findings.append(finding(
            "network", "NET-FIREWALL", "medium", "ufw is installed but inactive",
            "Listening services are not filtered by the host firewall.",
            "sudo ufw default deny incoming && sudo ufw enable"))
    if flagged == 0 and exposed:
        findings.append(finding("network", "NET-RISKY-PORTS", "pass",
                                "No well-known risky services exposed on external interfaces"))
    elif not exposed:
        findings.append(finding("network", "NET-EXPOSURE", "pass",
                                "All listening sockets are bound to loopback"))
    return findings, listeners
