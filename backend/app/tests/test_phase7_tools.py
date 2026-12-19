"""Phase 7 automated tests covering all 5 real cybersecurity tool engines & DB integration."""

import hashlib
import io
import socket
import struct
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from app.core import crud


def _start_local_lab_http_server():
    """Spin up a temporary loopback-only HTTP server for real Web Recon & Vuln Scanner tests."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Server", "CyberLab-MockLab/1.0")
            self.send_header("Set-Cookie", "lab_session=abc123; Path=/")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(b"cyberlab local test")

        def log_message(self, format, *args):  # noqa: A002
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def _build_synthetic_pcap() -> bytes:
    """Build a valid little-endian classic PCAP with 1 TCP(80+4444) and 1 DNS UDP packet."""
    # Global header: magic, v2.4, tz=0, sigfigs=0, snaplen=65535, linktype=Ethernet(1)
    buf = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))

    def add_eth_ipv4(proto: int, src: str, dst: str, l4: bytes):
        eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
        total_len = 20 + len(l4)
        ip = struct.pack(
            "!BBHHHBBH4s4s",
            0x45, 0, total_len, 1, 0, 64, proto, 0,
            socket.inet_aton(src),
            socket.inet_aton(dst),
        )
        frame = eth + ip + l4
        buf.extend(struct.pack("<IIII", 1700000000, 0, len(frame), len(frame)))
        buf.extend(frame)

    # Packet 1: TCP 127.0.0.1:50000 -> 192.168.56.10:4444
    tcp = struct.pack("!HHIIBBHHH", 50000, 4444, 1, 0, 0x50, 0x02, 8192, 0, 0)
    add_eth_ipv4(6, "127.0.0.1", "192.168.56.10", tcp)

    # Packet 2: TCP 127.0.0.1:50001 -> 192.168.56.10:80
    tcp_http = struct.pack("!HHIIBBHHH", 50001, 80, 1, 0, 0x50, 0x02, 8192, 0, 0)
    add_eth_ipv4(6, "127.0.0.1", "192.168.56.10", tcp_http)

    # Packet 3: UDP DNS query for 'example.invalid'
    dns_hdr = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b"\x07example\x07invalid\x00" + struct.pack("!HH", 1, 1)
    dns_payload = dns_hdr + qname
    udp = struct.pack("!HHHH", 53000, 53, 8 + len(dns_payload), 0) + dns_payload
    add_eth_ipv4(17, "127.0.0.1", "192.168.56.1", udp)

    return bytes(buf)


def test_tool1_network_scanner_real_and_guards(client, test_db_session):
    # Public IP blocked
    pub = client.post("/api/tools/network/discover", json={"subnet": "8.8.8.8/32"})
    assert pub.status_code == 400
    assert "private" in pub.json()["error"]["message"].lower()

    # Oversized subnet blocked
    big = client.post("/api/tools/network/discover", json={"subnet": "10.0.0.0/16"})
    assert big.status_code == 400

    # Real loopback discovery works & persists
    ok = client.post(
        "/api/tools/network/discover",
        json={"subnet": "127.0.0.1/32", "probe_ports": [80], "timeout_seconds": 0.1, "max_hosts": 1},
    )
    assert ok.status_code == 201, ok.text
    body = ok.json()
    assert body["data_source"] == "REAL_LIVE"
    assert body["active_host_count"] == 1
    assert body["hosts"][0]["ip"] == "127.0.0.1"
    assert len(crud.list_scans(test_db_session, scan_type="network_discovery")) == 1
    assert client.get("/api/tools/network/history").json()["count"] == 1


def test_tool2_and_tool3_real_local_http_server(client, test_db_session):
    server, port = _start_local_lab_http_server()
    try:
        url = f"http://127.0.0.1:{port}/"

        # Unauthorized external domain blocked on both tools
        assert client.post("/api/tools/web-recon/analyze", json={"url": "https://example.org"}).status_code == 403
        assert client.post("/api/tools/vuln-scanner/assess", json={"url": "https://example.org"}).status_code == 403

        # Real Web Recon
        recon = client.post(
            "/api/tools/web-recon/analyze",
            json={"url": url, "check_dns": True, "check_tls": False},
        )
        assert recon.status_code == 201, recon.text
        rdata = recon.json()
        assert rdata["data_source"] == "REAL_LIVE"
        assert rdata["http_status"] == 200
        assert any("CyberLab-MockLab" in t for t in rdata["server_technologies"])
        assert any(h["header"] == "X-Content-Type-Options" and h["present"] for h in rdata["security_headers"])

        # Real non-destructive Vulnerability Assessment
        vuln = client.post("/api/tools/vuln-scanner/assess", json={"url": url})
        assert vuln.status_code == 201, vuln.text
        vdata = vuln.json()
        assert vdata["data_source"] == "REAL_LIVE"
        assert vdata["http_status"] == 200
        titles = [f["title"] for f in vdata["findings"]]
        assert any("HTTP Transport" in t for t in titles)
        assert any("Cookie 'lab_session'" in t for t in titles)
        assert any("Wildcard CORS" in t for t in titles)
        assert any("Content-Security-Policy" in t for t in titles)

        # Persisted in DB
        assert len(crud.list_findings(test_db_session, scan_id=vdata["scan_id"])) >= 4
        assert client.get("/api/tools/web-recon/history").json()["count"] == 1
        assert client.get("/api/tools/vuln-scanner/history").json()["count"] == 1
    finally:
        server.shutdown()
        server.server_close()


def test_tool4_file_analyzer_static_only(client, test_db_session, tmp_path):
    # Benign standard EICAR test string (never executed)
    eicar_content = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    expected_sha256 = hashlib.sha256(eicar_content).hexdigest()

    resp = client.post(
        "/api/tools/file-analyzer/upload",
        files={"file": ("eicar_test.txt", io.BytesIO(eicar_content), "text/plain")},
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["data_source"] == "REAL_IMPORTED"
    assert body["hashes"]["sha256"] == expected_sha256
    assert body["executed_on_host"] is False
    assert body["quarantine_id"].endswith(".quarantine")
    assert any("EICAR" in i["title"] for i in body["indicators"])
    assert client.get("/api/tools/file-analyzer/history").json()["count"] == 1

    # Also clean up created quarantine test file from vault so workspace stays tidy
    from app.config import get_settings

    qfile = get_settings().data_dir / "vault" / body["quarantine_id"]
    if qfile.exists():
        qfile.unlink()


def test_tool5_traffic_analyzer_real_pcap_and_validation(client, test_db_session):
    # Reject invalid extension
    bad_ext = client.post(
        "/api/tools/traffic-analyzer/upload",
        files={"file": ("not_a_capture.txt", io.BytesIO(b"hello"), "text/plain")},
    )
    assert bad_ext.status_code == 400

    # Reject corrupt pcap magic
    bad_magic = client.post(
        "/api/tools/traffic-analyzer/upload",
        files={"file": ("broken.pcap", io.BytesIO(b"\x00" * 40), "application/octet-stream")},
    )
    assert bad_magic.status_code == 400

    # Real synthetic PCAP with TCP/4444, TCP/80, and DNS query
    pcap_bytes = _build_synthetic_pcap()
    resp = client.post(
        "/api/tools/traffic-analyzer/upload",
        files={"file": ("lab_test.pcap", io.BytesIO(pcap_bytes), "application/octet-stream")},
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["data_source"] == "REAL_IMPORTED"
    assert body["capture_format"] == "PCAP"
    assert body["packet_count"] == 3
    assert "example.invalid" in body["dns_queries"]
    anom_titles = [a["title"] for a in body["anomalies"]]
    assert any("4444" in t for t in anom_titles)
    assert any("80" in t for t in anom_titles)
    assert client.get("/api/tools/traffic-analyzer/history").json()["count"] == 1

    # Clean up synthetic test capture from data/pcaps
    from app.config import get_settings

    for p in (get_settings().data_dir / "pcaps").glob("*.pcap"):
        p.unlink(missing_ok=True)

