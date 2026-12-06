# 🌐 net-hunter

**Dependency-free PCAP threat hunting: port scans, ping sweeps, DNS tunneling and C2 beaconing — mapped to MITRE ATT&CK.**

![CI](https://github.com/Abdulrhman-rehaili/net-hunter/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

During an incident you are often handed a packet capture and one question: *what happened on the wire?* `net-hunter` answers that from the command line. It ships with its **own PCAP parser written from scratch** (Ethernet → 802.1Q → IPv4 → TCP/UDP/ICMP → DNS) so every header offset is visible and explained in code — no Scapy, no tshark.

## Detections

| Rule | MITRE ATT&CK | What it catches | How |
|---|---|---|---|
| `port_scan` | [T1046](https://attack.mitre.org/techniques/T1046/) Network Service Discovery | Nmap-style vertical scans | ≥ 20 distinct dst ports from one src → one dst inside a 60 s sliding window (SYN-only packets) |
| `host_sweep` | [T1018](https://attack.mitre.org/techniques/T1018/) / T1046 | Ping sweeps, horizontal scans | ≥ 10 hosts probed with ICMP echo or the same TCP port |
| `dns_tunneling` | [T1071.004](https://attack.mitre.org/techniques/T1071/004/) / [T1048](https://attack.mitre.org/techniques/T1048/) | Data exfiltration / C2 over DNS (iodine, dnscat2, DNSExfiltrator) | Per base domain: long labels, high **Shannon entropy**, many unique subdomains (2 of 3 must hold) |
| `c2_beaconing` | [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Implants calling home (Cobalt Strike, Sliver, Meterpreter) | Connections to the same dst:port at regular intervals — low **coefficient of variation** (jitter ≤ 15%) |

## Quick start

```bash
git clone https://github.com/Abdulrhman-rehaili/net-hunter.git
cd net-hunter
python3 -m net_hunter samples/sample.pcap
```

```
Capture: samples/sample.pcap  |  614 IPv4 packets  |  2026-12-05 00:00:03 UTC  |  895s
Protocols: TCP=406, UDP=168, ICMP=40
Top talkers: 10.10.20.99→10.10.5.20 8KB; 10.10.20.77→10.10.0.53 6KB; 10.10.20.45→203.0.113.66 864B

TIME (UTC)  SEV    MITRE      RULE           SUMMARY
--------------------------------------------------------------------------------------------------------------
00:00:05    HIGH   T1071.001  c2_beaconing   10.10.20.45 → 203.0.113.66:8443 every ~59.6s (16 connections, jitter 2.9%)
00:01:40    MEDIUM T1018      host_sweep     10.10.20.99 swept 40 hosts using ICMP echo
00:02:00    HIGH   T1046      port_scan      10.10.20.99 probed 150 ports on 10.10.5.20 (150 within 60s)
00:05:00    HIGH   T1071.004  dns_tunneling  Possible DNS tunneling/exfiltration to *.cdn-telemetry-sync.com: label length 48, avg entropy 4.53, 48 unique subdomains

4 finding(s)
```

The sample capture is synthetic and reproducible (`python3 samples/generate_sample.py`). It mixes ~360 benign packets (web + DNS from workstations, including `www.moe.gov.sa`) with four attacks — and the benign traffic produces **zero false positives**.

## Usage

```bash
python3 -m net_hunter capture.pcap                    # human-readable
python3 -m net_hunter capture.pcap -f json | jq .     # JSON Lines for SIEM / scripting
python3 -m net_hunter capture.pcap --scan-ports 50 --sweep-hosts 25 --beacon-jitter 0.25

# Capture your own traffic to analyse (Linux)
sudo tcpdump -i eth0 -w lab.pcap
# pcapng (Wireshark default) -> pcap
editcap -F pcap capture.pcapng capture.pcap
```

Exit code `2` when there are findings, `0` when clean, `1` on read errors.

## The detection math (why it works)

**Shannon entropy** measures randomness per character: `H = -Σ p(c)·log2 p(c)`.
English-like hostnames (`mail`, `outlook`) score ≈ 2.5–3.2 bits; Base32/Base64-encoded stolen data scores ≈ 4.5+. Entropy alone false-positives on CDNs (`d3a8f1x.cloudfront.net`), so the rule requires **two** independent signals.

**Beaconing:** for each `src → dst:port`, take the gaps between connections. A human browsing produces irregular gaps; malware sleeping `60s ± 5%` produces nearly identical gaps.
`CV = stdev(gaps) / mean(gaps)` → `0.03` for the sample implant vs `> 1.0` for normal traffic. Attackers add jitter to evade this, which is why the threshold is tunable.

**Sliding window distinct count** (scans): a two-pointer window over time-sorted events keeps a counter of distinct ports/hosts in O(n).

## Try it against real tools (lab only)

```bash
nmap -sS -p 1-1000 <lab-target>                       # -> port_scan
nmap -sn 192.168.56.0/24                               # -> host_sweep
# dnscat2 / iodine in a lab                            # -> dns_tunneling
```

Only scan systems you own or have written permission to test.

## Limitations & roadmap

- IPv4 only; pcapng not parsed (convert with `editcap`)
- Batch mode: whole capture loaded in memory
- [ ] IPv6, pcapng
- [ ] Zeek `conn.log` / `dns.log` input
- [ ] JA3/JA4 TLS fingerprinting
- [ ] Threat-intel lookup for destination IPs

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — for educational and defensive use.
