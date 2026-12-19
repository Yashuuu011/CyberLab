"""Website Reconnaissance engine (read-only DNS, HTTP headers, TLS cert & server tech)."""

import socket
import ssl
from typing import Any
from urllib.parse import urlparse

import dns.resolver
import httpx

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]


def _lookup_dns(hostname: str) -> dict[str, Any]:
    records: dict[str, list[str]] = {"A": [], "AAAA": [], "MX": [], "TXT": [], "CNAME": []}
    resolved_ips: list[str] = []

    try:
        for info in socket.getaddrinfo(hostname, None):
            ip = info[4][0]
            if ip not in resolved_ips:
                resolved_ips.append(ip)
    except OSError:
        pass

    resolver = dns.resolver.Resolver()
    resolver.lifetime = 3.0
    for rtype in ("A", "AAAA", "MX", "TXT", "CNAME"):
        try:
            answers = resolver.resolve(hostname, rtype)
            records[rtype] = [str(r) for r in answers][:10]
        except Exception:
            records[rtype] = []

    return {"resolved_ips": resolved_ips, "records": records}


def _inspect_tls(hostname: str, port: int, timeout: float) -> dict[str, Any]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                subject = dict(x[0] for x in cert.get("subject", ())) if cert else {}
                issuer = dict(x[0] for x in cert.get("issuer", ())) if cert else {}
                return {
                    "tls_enabled": True,
                    "protocol": ssock.version(),
                    "cipher": cipher[0] if cipher else None,
                    "subject_cn": subject.get("commonName"),
                    "issuer_cn": issuer.get("commonName"),
                    "not_before": cert.get("notBefore") if cert else None,
                    "not_after": cert.get("notAfter") if cert else None,
                    "verified": True,
                }
    except ssl.SSLCertVerificationError as exc:
        return {"tls_enabled": True, "verified": False, "error": str(exc)}
    except OSError as exc:
        return {"tls_enabled": False, "verified": False, "error": str(exc)}


def perform_web_recon(
    url: str,
    *,
    check_dns: bool = True,
    check_tls: bool = True,
    timeout_seconds: float = 6.0,
) -> dict[str, Any]:
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise ValueError("URL does not contain a valid hostname.")

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    dns_info = _lookup_dns(hostname) if check_dns else {"resolved_ips": [], "records": {}}
    tls_info = (
        _inspect_tls(hostname, port, timeout_seconds)
        if (check_tls and parsed.scheme == "https")
        else {"tls_enabled": False, "note": "Scheme is HTTP or TLS check disabled."}
    )

    http_status: int | None = None
    headers_map: dict[str, str] = {}
    security_headers_status: list[dict[str, Any]] = []
    technologies: list[str] = []
    http_error: str | None = None

    try:
        with httpx.Client(
            timeout=timeout_seconds,
            follow_redirects=False,
            verify=True,
            headers={"User-Agent": "CyberLab-Recon/0.7 (Authorized Lab Audit)"},
        ) as client:
            resp = client.get(url)
            http_status = resp.status_code
            headers_map = {k: v for k, v in resp.headers.items()}

            for hname in SECURITY_HEADERS:
                val = resp.headers.get(hname)
                security_headers_status.append(
                    {
                        "header": hname,
                        "present": val is not None,
                        "value": val,
                    }
                )

            server = resp.headers.get("Server")
            powered = resp.headers.get("X-Powered-By")
            if server:
                technologies.append(f"Server: {server}")
            if powered:
                technologies.append(f"X-Powered-By: {powered}")
    except httpx.HTTPError as exc:
        http_error = f"{exc.__class__.__name__}: {exc}"

    return {
        "url": url,
        "hostname": hostname,
        "scheme": parsed.scheme,
        "port": port,
        "http_status": http_status,
        "http_error": http_error,
        "dns": dns_info,
        "tls": tls_info,
        "security_headers": security_headers_status,
        "server_technologies": technologies,
        "response_header_count": len(headers_map),
    }

