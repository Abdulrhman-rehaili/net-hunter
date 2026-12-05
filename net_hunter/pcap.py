"""Minimal, dependency-free PCAP reader/writer and packet decoder.

Decodes: Ethernet (+802.1Q VLAN) -> IPv4 -> TCP / UDP / ICMP, plus DNS queries.
Writing a parser by hand is deliberate: it shows exactly where each header
field lives, which is what you need to understand when reading Wireshark.
"""
from __future__ import annotations

import socket
import struct
from dataclasses import dataclass
from typing import BinaryIO, Iterator, Optional

PCAP_MAGIC_US = 0xA1B2C3D4
PCAP_MAGIC_NS = 0xA1B23C4D
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101

TCP_FIN, TCP_SYN, TCP_RST, TCP_PSH, TCP_ACK = 0x01, 0x02, 0x04, 0x08, 0x10


@dataclass
class Packet:
    ts: float
    src: str
    dst: str
    proto: str                     # "TCP" | "UDP" | "ICMP" | "OTHER"
    sport: int = 0
    dport: int = 0
    flags: int = 0                 # TCP flags
    icmp_type: int = -1
    length: int = 0
    dns_query: Optional[str] = None
    dns_qtype: int = 0
    dns_is_response: bool = False

    @property
    def is_syn(self) -> bool:      # connection attempt (SYN without ACK)
        return self.proto == "TCP" and self.flags & TCP_SYN and not self.flags & TCP_ACK


class PcapError(ValueError):
    pass


def read_pcap(fh: BinaryIO) -> Iterator[Packet]:
    header = fh.read(24)
    if len(header) < 24:
        raise PcapError("file too short for a pcap global header")
    for endian in ("<", ">"):
        magic = struct.unpack(endian + "I", header[:4])[0]
        if magic in (PCAP_MAGIC_US, PCAP_MAGIC_NS):
            break
    else:
        raise PcapError("not a libpcap file (pcapng is not supported: "
                        "convert with `editcap -F pcap in.pcapng out.pcap`)")
    divisor = 1e9 if magic == PCAP_MAGIC_NS else 1e6
    linktype = struct.unpack(endian + "I", header[20:24])[0]

    while True:
        rec = fh.read(16)
        if len(rec) < 16:
            return
        sec, frac, incl_len, orig_len = struct.unpack(endian + "IIII", rec)
        data = fh.read(incl_len)
        if len(data) < incl_len:
            return
        pkt = decode(data, sec + frac / divisor, linktype, orig_len)
        if pkt is not None:
            yield pkt


def decode(data: bytes, ts: float, linktype: int = LINKTYPE_ETHERNET,
           orig_len: int = 0) -> Optional[Packet]:
    if linktype == LINKTYPE_ETHERNET:
        if len(data) < 14:
            return None
        ethertype = struct.unpack("!H", data[12:14])[0]
        offset = 14
        if ethertype == 0x8100 and len(data) >= 18:          # 802.1Q VLAN tag
            ethertype = struct.unpack("!H", data[16:18])[0]
            offset = 18
        if ethertype != 0x0800:                              # IPv4 only
            return None
        ip = data[offset:]
    elif linktype == LINKTYPE_RAW:
        ip = data
    else:
        return None

    if len(ip) < 20 or ip[0] >> 4 != 4:
        return None
    ihl = (ip[0] & 0x0F) * 4
    proto_num = ip[9]
    src, dst = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
    l4 = ip[ihl:]
    pkt = Packet(ts=ts, src=src, dst=dst, proto="OTHER", length=orig_len or len(data))

    if proto_num == 6 and len(l4) >= 14:
        pkt.proto = "TCP"
        pkt.sport, pkt.dport = struct.unpack("!HH", l4[:4])
        pkt.flags = l4[13]
    elif proto_num == 17 and len(l4) >= 8:
        pkt.proto = "UDP"
        pkt.sport, pkt.dport = struct.unpack("!HH", l4[:4])
        if 53 in (pkt.sport, pkt.dport):
            _decode_dns(l4[8:], pkt)
    elif proto_num == 1 and len(l4) >= 1:
        pkt.proto = "ICMP"
        pkt.icmp_type = l4[0]
    return pkt


def _decode_dns(payload: bytes, pkt: Packet) -> None:
    if len(payload) < 12:
        return
    flags, qdcount = struct.unpack("!HH", payload[2:6])
    if qdcount < 1:
        return
    labels, i = [], 12
    while i < len(payload):
        n = payload[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0:                      # compression pointer: unusual in a question
            return
        labels.append(payload[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
    else:
        return
    if i + 2 <= len(payload):
        pkt.dns_qtype = struct.unpack("!H", payload[i:i + 2])[0]
    pkt.dns_query = ".".join(labels).lower()
    pkt.dns_is_response = bool(flags & 0x8000)


# --------------------------------------------------------------------------
# Writer (used to build the reproducible sample capture and test fixtures)
# --------------------------------------------------------------------------
def _checksum(b: bytes) -> int:
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b)//2}H", b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def build_frame(src: str, dst: str, proto: str, sport: int = 0, dport: int = 0,
                flags: int = TCP_SYN, payload: bytes = b"", icmp_type: int = 8) -> bytes:
    if proto == "TCP":
        l4 = struct.pack("!HHIIBBHHH", sport, dport, 1000, 0, 5 << 4, flags, 64240, 0, 0) + payload
        pnum = 6
    elif proto == "UDP":
        l4 = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
        pnum = 17
    else:
        body = struct.pack("!BBHHH", icmp_type, 0, 0, 1, 1) + payload
        l4 = body[:2] + struct.pack("!H", _checksum(body)) + body[4:]
        pnum = 1
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 1, 0, 64, pnum, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    ip = ip[:10] + struct.pack("!H", _checksum(ip)) + ip[12:]
    eth = b"\x00\x11\x22\x33\x44\x55" + b"\x66\x77\x88\x99\xaa\xbb" + b"\x08\x00"
    return eth + ip + l4


def dns_query_payload(name: str, qid: int = 1, qtype: int = 1) -> bytes:
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", qtype, 1)


class PcapWriter:
    def __init__(self, fh: BinaryIO):
        self.fh = fh
        fh.write(struct.pack("<IHHiIII", PCAP_MAGIC_US, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET))

    def write(self, ts: float, frame: bytes) -> None:
        sec = int(ts)
        usec = int(round((ts - sec) * 1e6))
        self.fh.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame)
