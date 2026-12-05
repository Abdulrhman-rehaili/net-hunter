"""Build samples/sample.pcap: a reproducible synthetic capture with a known
mix of benign traffic and four attack behaviours. Re-run to regenerate:

    python samples/generate_sample.py
"""
import base64
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from net_hunter.pcap import (PcapWriter, TCP_ACK, TCP_SYN, build_frame,  # noqa: E402
                             dns_query_payload)

random.seed(1337)
T0 = 1796428800.0          # 2026-12-05 00:00:00 UTC
frames = []


def add(ts, *a, **kw):
    frames.append((ts, build_frame(*a, **kw)))


# 1) benign: web browsing + normal DNS from workstations
for i in range(120):
    ws = f"10.10.20.{random.randint(10, 60)}"
    t = T0 + random.uniform(0, 900)
    site = random.choice(["www.google.com", "outlook.office365.com", "github.com",
                          "www.moe.gov.sa", "cdn.jsdelivr.net", "api.github.com"])
    add(t, ws, "10.10.0.53", "UDP", random.randint(40000, 60000), 53,
        payload=dns_query_payload(site, i))
    add(t + 0.05, ws, f"142.250.{random.randint(1, 250)}.{random.randint(1, 250)}", "TCP",
        random.randint(40000, 60000), 443, flags=TCP_SYN)
    add(t + 0.1, ws, "142.250.1.1", "TCP", 50000, 443, flags=TCP_ACK)

# 2) port scan: 10.10.20.99 (compromised host) scans the DB server
for i, port in enumerate(random.sample(range(1, 1025), 150)):
    add(T0 + 120 + i * 0.02, "10.10.20.99", "10.10.5.20", "TCP", 61000 + i, port, flags=TCP_SYN)

# 3) ping sweep of the server subnet
for i in range(1, 41):
    add(T0 + 100 + i * 0.1, "10.10.20.99", f"10.10.5.{i}", "ICMP")

# 4) DNS tunneling / exfiltration via TXT queries
secret = (b"user=admin;pass=Summer2026!;db=prod;" * 40)
chunks = [base64.b32encode(secret[i:i + 30]).decode().rstrip("=").lower()
          for i in range(0, len(secret), 30)]
for i, c in enumerate(chunks):
    add(T0 + 300 + i * 1.5, "10.10.20.77", "10.10.0.53", "UDP", 53000 + i, 53,
        payload=dns_query_payload(f"{c}.{i:04x}.cdn-telemetry-sync.com", 1000 + i, qtype=16))

# 5) C2 beaconing every ~60s with 5% jitter to an external IP
t = T0 + 5
while t < T0 + 900:
    add(t, "10.10.20.45", "203.0.113.66", "TCP", random.randint(49152, 65535), 8443, flags=TCP_SYN)
    t += 60 * random.uniform(0.95, 1.05)

frames.sort(key=lambda x: x[0])
out = Path(__file__).resolve().parent / "sample.pcap"
with out.open("wb") as fh:
    w = PcapWriter(fh)
    for ts, fr in frames:
        w.write(ts, fr)
print(f"wrote {len(frames)} packets -> {out}")
