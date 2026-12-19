"""Pure-Python offline PCAP & PCAPNG packet parser (zero Npcap/Scapy dependency).

Supports:
- Classic PCAP (little-endian and big-endian, microsecond & nanosecond magic)
- PCAPNG (Section Header Block + Enhanced Packet Block)
- Ethernet II -> IPv4 -> TCP / UDP / ICMP
- DNS query name extraction (UDP port 53)
- Bounded packet limit (max 5000) to protect 8 GB RAM hosts
- Heuristic anomaly checks (plaintext credential ports, suspicious ports, high-entropy DNS, port sweep)
"""

import math
import socket
import struct
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

MAX_PACKETS = 5000
PLAINTEXT_PORTS = {21, 23, 80, 110, 143}
SUSPICIOUS_PORTS = {4444, 5555, 6667, 9001, 1337, 31337}


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 2)


def _iter_pcap_frames(data: bytes) -> tuple[str, list[bytes]]:
    if len(data) < 24:
        raise ValueError("File is too small to be a valid PCAP or PCAPNG capture.")

    magic = data[:4]
    frames: list[bytes] = []

    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
        fmt = "PCAP"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
        fmt = "PCAP"
    elif magic == b"\x0a\x0d\x0d\x0a":
        # PCAPNG parser
        pos = 0
        bo = "<"
        while pos + 12 <= len(data) and len(frames) < MAX_PACKETS:
            block_type = struct.unpack_from(bo + "I", data, pos)[0]
            if pos == 0 and block_type == 0x0A0D0D0A and pos + 12 <= len(data):
                bom = data[pos + 8 : pos + 12]
                bo = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            block_len = struct.unpack_from(bo + "I", data, pos + 4)[0]
            if block_len < 12 or pos + block_len > len(data):
                break
            if block_type == 0x00000006 and block_len >= 32:  # Enhanced Packet Block
                cap_len = struct.unpack_from(bo + "I", data, pos + 20)[0]
                pkt_start = pos + 28
                pkt_end = pkt_start + cap_len
                if pkt_end <= pos + block_len - 4:
                    frames.append(data[pkt_start:pkt_end])
            pos += block_len
        return "PCAPNG", frames
    else:
        raise ValueError("Unrecognized capture format. Upload a valid .pcap or .pcapng file.")

    # Classic PCAP record loop
    pos = 24
    while pos + 16 <= len(data) and len(frames) < MAX_PACKETS:
        _ts_sec, _ts_usec, incl_len, _orig_len = struct.unpack_from(endian + "IIII", data, pos)
        pos += 16
        if incl_len == 0 or pos + incl_len > len(data):
            break
        frames.append(data[pos : pos + incl_len])
        pos += incl_len

    return fmt, frames


def _parse_dns_qname(payload: bytes) -> str | None:
    if len(payload) < 13:
        return None
    idx = 12
    labels: list[str] = []
    for _ in range(20):
        if idx >= len(payload):
            return None
        length = payload[idx]
        if length == 0:
            break
        if length > 63 or idx + 1 + length > len(payload):
            return None
        labels.append(payload[idx + 1 : idx + 1 + length].decode("ascii", errors="ignore"))
        idx += 1 + length
    return ".".join(labels) if labels else None


def analyze_pcap_file(file_path: Path, original_name: str) -> dict[str, Any]:
    data = file_path.read_bytes()
    capture_format, frames = _iter_pcap_frames(data)

    proto_counts: Counter[str] = Counter()
    src_ips: Counter[str] = Counter()
    dst_ips: Counter[str] = Counter()
    dst_ports: Counter[int] = Counter()
    dns_queries: list[str] = []
    src_to_dst_ports: dict[str, set[int]] = defaultdict(set)
    sample_packets: list[dict[str, Any]] = []
    total_bytes = 0

    for frame in frames:
        total_bytes += len(frame)
        if len(frame) < 14:
            proto_counts["OTHER"] += 1
            continue
        eth_type = struct.unpack_from("!H", frame, 12)[0]
        if eth_type != 0x0800 or len(frame) < 34:
            proto_counts["NON_IPV4"] += 1
            continue

        ihl = (frame[14] & 0x0F) * 4
        if ihl < 20 or 14 + ihl > len(frame):
            continue
        ip_proto = frame[23]
        src_ip = socket.inet_ntoa(frame[26:30])
        dst_ip = socket.inet_ntoa(frame[30:34])
        src_ips[src_ip] += 1
        dst_ips[dst_ip] += 1

        l4 = frame[14 + ihl :]
        src_port: int | None = None
        dst_port: int | None = None
        proto_name = "OTHER"

        if ip_proto == 6 and len(l4) >= 4:
            proto_name = "TCP"
            src_port, dst_port = struct.unpack_from("!HH", l4, 0)
            dst_ports[dst_port] += 1
            src_to_dst_ports[src_ip].add(dst_port)
        elif ip_proto == 17 and len(l4) >= 8:
            proto_name = "UDP"
            src_port, dst_port = struct.unpack_from("!HH", l4, 0)
            dst_ports[dst_port] += 1
            if dst_port == 53 or src_port == 53:
                proto_name = "DNS"
                qname = _parse_dns_qname(l4[8:])
                if qname and qname not in dns_queries and len(dns_queries) < 50:
                    dns_queries.append(qname)
        elif ip_proto == 1:
            proto_name = "ICMP"

        proto_counts[proto_name] += 1
        if len(sample_packets) < 25:
            sample_packets.append(
                {
                    "protocol": proto_name,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "length": len(frame),
                }
            )

    anomalies: list[dict[str, Any]] = []
    # Check plaintext credential ports
    seen_plain = sorted(p for p in dst_ports if p in PLAINTEXT_PORTS)
    if seen_plain:
        anomalies.append(
            {
                "title": f"Unencrypted Plaintext Protocol Ports Observed ({', '.join(map(str, seen_plain))})",
                "severity": "LOW",
                "category": "unencrypted_traffic",
                "description": "Traffic to legacy plaintext ports was detected inside the capture.",
            }
        )
    # Check suspicious ports
    seen_susp = sorted(p for p in dst_ports if p in SUSPICIOUS_PORTS)
    if seen_susp:
        anomalies.append(
            {
                "title": f"Unusual High-Risk Port Activity ({', '.join(map(str, seen_susp))})",
                "severity": "HIGH",
                "category": "suspicious_port",
                "description": "Capture contains traffic targeting commonly abused research/C2 ports.",
            }
        )
    # Check high-entropy DNS labels
    high_ent_dns = [q for q in dns_queries if len(q) >= 40 and _shannon_entropy(q.split(".")[0]) >= 3.6]
    if high_ent_dns:
        anomalies.append(
            {
                "title": f"High-Entropy DNS Query Pattern ({len(high_ent_dns)} domain(s))",
                "severity": "MEDIUM",
                "category": "dns_anomaly",
                "description": f"Example long/high-entropy query: {high_ent_dns[0][:80]}",
            }
        )
    # Check potential port sweep
    for sip, port_set in src_to_dst_ports.items():
        if len(port_set) >= 15:
            anomalies.append(
                {
                    "title": f"Potential Port Sweep from {sip} ({len(port_set)} unique ports)",
                    "severity": "MEDIUM",
                    "category": "port_sweep",
                    "description": f"Source IP {sip} contacted {len(port_set)} distinct TCP destination ports.",
                }
            )

    return {
        "file_name": Path(original_name).name,
        "capture_format": capture_format,
        "packet_count": len(frames),
        "total_bytes": total_bytes,
        "protocols": [{"protocol": k, "packets": v} for k, v in proto_counts.most_common()],
        "top_src_ips": [{"ip": ip, "packets": c} for ip, c in src_ips.most_common(10)],
        "top_dst_ips": [{"ip": ip, "packets": c} for ip, c in dst_ips.most_common(10)],
        "top_dst_ports": [{"port": p, "packets": c} for p, c in dst_ports.most_common(10)],
        "dns_queries": dns_queries[:25],
        "sample_packets": sample_packets,
        "anomalies": anomalies,
    }

