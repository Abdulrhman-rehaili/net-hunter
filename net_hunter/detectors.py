"""Network threat-hunting detections over decoded packets.

Every finding is mapped to MITRE ATT&CK. Detections are batch-oriented
(the whole capture is loaded), which matches the typical threat-hunting
workflow: "here is a PCAP from the incident, what happened?"
"""
from __future__ import annotations

import ipaddress
import math
import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List

from .pcap import Packet


@dataclass
class Config:
    scan_ports: int = 20            # distinct dst ports from one src -> one dst
    sweep_hosts: int = 10           # distinct hosts probed by one src (same port / ICMP)
    scan_window: float = 60.0       # seconds
    dns_label_len: int = 40         # longest-label threshold
    dns_entropy: float = 3.5        # Shannon entropy threshold (bits/char) on subdomain
    dns_unique_subs: int = 30       # unique subdomains under one base domain
    beacon_min_conns: int = 6       # minimum connections to evaluate periodicity
    beacon_max_cv: float = 0.15     # coefficient of variation of intervals (jitter)


@dataclass
class Finding:
    rule: str
    severity: str
    mitre: str
    first_seen: float
    src: str
    dst: str
    summary: str
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        d["first_seen"] = datetime.fromtimestamp(self.first_seen, timezone.utc).isoformat()
        return d


RFC1918 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def is_rfc1918(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return any(addr in net for net in RFC1918)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def base_domain(name: str) -> str:
    """Naive registrable domain: last two labels (last three for e.g. co.uk / com.sa)."""
    parts = name.split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "com", "net", "org", "gov", "edu", "ac"} \
            and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _max_in_window(events: list, window: float) -> tuple:
    """events: sorted [(ts, key)] -> (max distinct keys within any window, start ts)."""
    best, best_start, lo = 0, events[0][0] if events else 0.0, 0
    counts: Counter = Counter()
    for hi, (ts, key) in enumerate(events):
        counts[key] += 1
        while ts - events[lo][0] > window:
            k = events[lo][1]
            counts[k] -= 1
            if counts[k] == 0:
                del counts[k]
            lo += 1
        if len(counts) > best:
            best, best_start = len(counts), events[lo][0]
    return best, best_start


class Analyzer:
    def __init__(self, config: Config | None = None):
        self.cfg = config or Config()

    def run(self, packets: List[Packet]) -> List[Finding]:
        packets = sorted(packets, key=lambda p: p.ts)
        findings: List[Finding] = []
        for fn in (self.port_scan, self.host_sweep, self.dns_tunneling, self.beaconing):
            findings.extend(fn(packets))
        return sorted(findings, key=lambda f: f.first_seen)

    # ------------------------------------------------------------------
    def port_scan(self, packets: List[Packet]) -> List[Finding]:
        """Vertical scan: one source hitting many ports on one target (T1046)."""
        per_pair: Dict[tuple, list] = defaultdict(list)
        for p in packets:
            if p.is_syn or (p.proto == "UDP" and p.dport != 53):
                per_pair[(p.src, p.dst)].append((p.ts, (p.proto, p.dport)))
        out = []
        for (src, dst), evs in per_pair.items():
            n, start = _max_in_window(evs, self.cfg.scan_window)
            if n >= self.cfg.scan_ports:
                ports = sorted({k[1] for _, k in evs})
                out.append(Finding(
                    "port_scan", "high", "T1046", start, src, dst,
                    f"{src} probed {len(ports)} ports on {dst} "
                    f"({n} within {self.cfg.scan_window:.0f}s)",
                    {"ports_sample": ports[:25], "distinct_ports": len(ports)}))
        return out

    def host_sweep(self, packets: List[Packet]) -> List[Finding]:
        """Horizontal scan / ping sweep: one source touching many hosts (T1018/T1046)."""
        groups: Dict[tuple, list] = defaultdict(list)
        for p in packets:
            if p.proto == "ICMP" and p.icmp_type == 8:
                groups[(p.src, "ICMP echo")].append((p.ts, p.dst))
            elif p.is_syn:
                groups[(p.src, f"tcp/{p.dport}")].append((p.ts, p.dst))
        out = []
        for (src, what), evs in groups.items():
            n, start = _max_in_window(evs, self.cfg.scan_window)
            if n >= self.cfg.sweep_hosts:
                hosts = sorted({d for _, d in evs}, key=ipaddress.ip_address)
                mitre = "T1018" if what == "ICMP echo" else "T1046"
                out.append(Finding(
                    "host_sweep", "medium", mitre, start, src, f"{len(hosts)} hosts",
                    f"{src} swept {len(hosts)} hosts using {what}",
                    {"targets_sample": hosts[:20], "probe": what}))
        return out

    def dns_tunneling(self, packets: List[Packet]) -> List[Finding]:
        """Long / high-entropy / high-cardinality subdomains (T1071.004, T1048)."""
        by_base: Dict[tuple, dict] = {}
        for p in packets:
            if not p.dns_query or p.dns_is_response:
                continue
            base = base_domain(p.dns_query)
            sub = p.dns_query[: -len(base)].rstrip(".")
            if not sub:
                continue
            st = by_base.setdefault((p.src, base), {"subs": set(), "first": p.ts,
                                                    "max_label": 0, "entropy": [],
                                                    "qtypes": Counter(), "count": 0})
            st["subs"].add(sub)
            st["count"] += 1
            st["qtypes"][p.dns_qtype] += 1
            st["max_label"] = max(st["max_label"], max(len(l) for l in sub.split(".")))
            st["entropy"].append(shannon_entropy(sub.replace(".", "")))
        out = []
        for (src, base), st in by_base.items():
            avg_ent = statistics.mean(st["entropy"])
            reasons = []
            if st["max_label"] >= self.cfg.dns_label_len:
                reasons.append(f"label length {st['max_label']}")
            if avg_ent >= self.cfg.dns_entropy and len(st["subs"]) >= 5:
                reasons.append(f"avg entropy {avg_ent:.2f}")
            if len(st["subs"]) >= self.cfg.dns_unique_subs:
                reasons.append(f"{len(st['subs'])} unique subdomains")
            if len(reasons) >= 2:
                qtypes = {({1: "A", 16: "TXT", 28: "AAAA", 5: "CNAME", 15: "MX"}
                           .get(k, str(k))): v for k, v in st["qtypes"].items()}
                out.append(Finding(
                    "dns_tunneling", "high", "T1071.004", st["first"], src, base,
                    f"Possible DNS tunneling/exfiltration to *.{base}: " + ", ".join(reasons),
                    {"queries": st["count"], "unique_subdomains": len(st["subs"]),
                     "avg_entropy": round(avg_ent, 2), "qtypes": qtypes,
                     "example": next(iter(st["subs"]))[:80] + "." + base}))
        return out

    def beaconing(self, packets: List[Packet]) -> List[Finding]:
        """Regular-interval outbound connections = C2 heartbeat (T1071.001 / T1573)."""
        flows: Dict[tuple, list] = defaultdict(list)
        for p in packets:
            if p.is_syn:
                flows[(p.src, p.dst, p.dport)].append(p.ts)
        out = []
        for (src, dst, dport), times in flows.items():
            if len(times) < self.cfg.beacon_min_conns:
                continue
            gaps = [b - a for a, b in zip(times, times[1:])]
            mean = statistics.mean(gaps)
            if mean < 1.0:          # bursts (scans, browsers) are not beacons
                continue
            cv = statistics.pstdev(gaps) / mean
            if cv <= self.cfg.beacon_max_cv:
                internal_dst = is_rfc1918(dst)
                out.append(Finding(
                    "c2_beaconing", "medium" if internal_dst else "high", "T1071.001",
                    times[0], src, f"{dst}:{dport}",
                    f"{src} → {dst}:{dport} every ~{mean:.1f}s "
                    f"({len(times)} connections, jitter {cv*100:.1f}%)",
                    {"connections": len(times), "interval_s": round(mean, 2),
                     "jitter_cv": round(cv, 3)}))
        return out


def top_talkers(packets: List[Packet], n: int = 5) -> list:
    c: Counter = Counter()
    for p in packets:
        c[(p.src, p.dst)] += p.length
    return c.most_common(n)
