import io
import unittest
from pathlib import Path

from net_hunter.detectors import Analyzer, base_domain, shannon_entropy
from net_hunter.pcap import (PcapError, PcapWriter, TCP_SYN, TCP_ACK, build_frame,
                             decode, dns_query_payload, read_pcap)

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "sample.pcap"


def make_pcap(frames):
    buf = io.BytesIO()
    w = PcapWriter(buf)
    for ts, f in frames:
        w.write(ts, f)
    buf.seek(0)
    return list(read_pcap(buf))


class PcapTests(unittest.TestCase):
    def test_tcp_roundtrip(self):
        [p] = make_pcap([(100.5, build_frame("10.0.0.1", "8.8.8.8", "TCP", 1234, 443))])
        self.assertEqual((p.src, p.dst, p.proto, p.sport, p.dport), ("10.0.0.1", "8.8.8.8", "TCP", 1234, 443))
        self.assertTrue(p.is_syn)
        self.assertAlmostEqual(p.ts, 100.5)

    def test_synack_is_not_syn(self):
        p = decode(build_frame("1.1.1.1", "2.2.2.2", "TCP", 1, 2, flags=TCP_SYN | TCP_ACK), 0)
        self.assertFalse(p.is_syn)

    def test_dns_decode(self):
        p = decode(build_frame("10.0.0.1", "10.0.0.53", "UDP", 5000, 53,
                               payload=dns_query_payload("Mail.Example.COM", qtype=16)), 0)
        self.assertEqual(p.dns_query, "mail.example.com")
        self.assertEqual(p.dns_qtype, 16)

    def test_rejects_non_pcap(self):
        with self.assertRaises(PcapError):
            list(read_pcap(io.BytesIO(b"\x0a\x0d\x0d\x0a" + b"\0" * 40)))


class HelperTests(unittest.TestCase):
    def test_entropy(self):
        self.assertEqual(shannon_entropy("aaaa"), 0)
        self.assertGreater(shannon_entropy("x7f9qk2mzp4w"), 3.4)

    def test_base_domain(self):
        self.assertEqual(base_domain("a.b.example.com"), "example.com")
        self.assertEqual(base_domain("www.moe.gov.sa"), "moe.gov.sa")


class DetectionTests(unittest.TestCase):
    def rules(self, frames):
        return [f.rule for f in Analyzer().run(make_pcap(frames))]

    def test_port_scan(self):
        frames = [(i * 0.01, build_frame("10.0.0.9", "10.0.0.20", "TCP", 40000, port))
                  for i, port in enumerate(range(1, 100))]
        self.assertIn("port_scan", self.rules(frames))

    def test_few_ports_is_not_scan(self):
        frames = [(i, build_frame("10.0.0.9", "10.0.0.20", "TCP", 40000, p))
                  for i, p in enumerate([80, 443, 22])]
        self.assertEqual(self.rules(frames), [])

    def test_beacon_detected_and_external_is_high(self):
        frames = [(i * 30.0, build_frame("10.0.0.5", "198.51.100.7", "TCP", 50000 + i, 443))
                  for i in range(10)]
        [f] = Analyzer().run(make_pcap(frames))
        self.assertEqual((f.rule, f.severity), ("c2_beaconing", "high"))

    def test_irregular_traffic_is_not_beacon(self):
        times = [0, 3, 50, 52, 200, 420, 421, 900]
        frames = [(t, build_frame("10.0.0.5", "198.51.100.7", "TCP", 50000 + i, 443))
                  for i, t in enumerate(times)]
        self.assertNotIn("c2_beaconing", self.rules(frames))

    def test_normal_dns_not_flagged(self):
        names = ["www.google.com", "mail.google.com", "docs.google.com", "drive.google.com"] * 10
        frames = [(i, build_frame("10.0.0.5", "10.0.0.53", "UDP", 5000 + i, 53,
                                  payload=dns_query_payload(n, i))) for i, n in enumerate(names)]
        self.assertEqual(self.rules(frames), [])


class SampleTests(unittest.TestCase):
    def test_sample_findings(self):
        with SAMPLE.open("rb") as fh:
            rules = sorted(f.rule for f in Analyzer().run(list(read_pcap(fh))))
        self.assertEqual(rules, ["c2_beaconing", "dns_tunneling", "host_sweep", "port_scan"])


if __name__ == "__main__":
    unittest.main()
