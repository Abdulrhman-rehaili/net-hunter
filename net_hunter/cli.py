"""python -m net_hunter capture.pcap [-f table|json] [options]"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timezone

from .detectors import Analyzer, Config, top_talkers
from .pcap import PcapError, read_pcap


def _fmt_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f}{unit}"
        n /= 1024
    return f"{n:.1f}TB"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="net-hunter",
                                 description="Hunt for scans, DNS tunneling and C2 beaconing in a PCAP.")
    ap.add_argument("pcap")
    ap.add_argument("-f", "--format", choices=["table", "json"], default="table")
    ap.add_argument("--scan-ports", type=int, default=20)
    ap.add_argument("--sweep-hosts", type=int, default=10)
    ap.add_argument("--beacon-jitter", type=float, default=0.15,
                    help="max coefficient of variation for beacon intervals (0.15)")
    args = ap.parse_args(argv)

    try:
        with open(args.pcap, "rb") as fh:
            packets = list(read_pcap(fh))
    except (OSError, PcapError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    cfg = Config(scan_ports=args.scan_ports, sweep_hosts=args.sweep_hosts,
                 beacon_max_cv=args.beacon_jitter)
    findings = Analyzer(cfg).run(packets)

    if args.format == "json":
        for f in findings:
            print(json.dumps(f.to_dict()))
        return 2 if findings else 0

    if packets:
        start = datetime.fromtimestamp(packets[0].ts, timezone.utc)
        dur = packets[-1].ts - packets[0].ts
        protos = Counter(p.proto for p in packets)
        print(f"Capture: {args.pcap}  |  {len(packets)} IPv4 packets  |  "
              f"{start:%Y-%m-%d %H:%M:%S} UTC  |  {dur:.0f}s")
        print("Protocols: " + ", ".join(f"{k}={v}" for k, v in protos.most_common()))
        print("Top talkers: " + "; ".join(f"{s}→{d} {_fmt_bytes(b)}"
                                          for (s, d), b in top_talkers(packets, 3)))
        print()
    if not findings:
        print("No findings. ✔")
        return 0
    print(f"{'TIME (UTC)':8}  {'SEV':6} {'MITRE':10} {'RULE':14} SUMMARY")
    print("-" * 110)
    for f in findings:
        t = datetime.fromtimestamp(f.first_seen, timezone.utc)
        print(f"{t:%H:%M:%S}    {f.severity.upper():6} {f.mitre:10} {f.rule:14} {f.summary}")
    print(f"\n{len(findings)} finding(s)")
    return 2


if __name__ == "__main__":
    sys.exit(main())
