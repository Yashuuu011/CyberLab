"""Defensive, non-destructive web security misconfiguration assessment engine.

Checks performed (zero exploitation, zero brute force, single read-only GET):
- Missing HTTP security headers (HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy)
- Insecure transport (plain HTTP vs HTTPS)
- TLS protocol / certificate verification inspection
- Cookie security attributes (HttpOnly, Secure, SameSite)
- Exposed Server / X-Powered-By version banners
- Permissive wildcard CORS (`Access-Control-Allow-Origin: *`)
"""

import socket
import ssl
from typing import Any
from urllib.parse import urlparse

import httpx


def assess_web_security(url: str, *, timeout_seconds: float = 6.0) -> dict[str, Any]:
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise ValueError("Invalid URL hostname.")

    findings: list[dict[str, Any]] = []
    http_status: int | None = None
    http_error: str | None = None

    # 1. Plaintext HTTP transport check
    if parsed.scheme == "http":
        findings.append(
            {
                "title": "Unencrypted HTTP Transport",
                "severity": "MEDIUM",
                "category": "transport_security",
                "description": f"Target '{url}' uses HTTP without TLS encryption.",
                "evidence": {"scheme": "http"},
                "recommendation": "Enable HTTPS with a valid TLS certificate and redirect HTTP to HTTPS.",
            }
        )
    else:
        # 2. TLS inspection for HTTPS targets
        port = parsed.port or 443
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=timeout_seconds) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    proto = ssock.version() or ""
                    if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
                        findings.append(
                            {
                                "title": f"Deprecated TLS Protocol Negotiated ({proto})",
                                "severity": "HIGH",
                                "category": "tls_configuration",
                                "description": f"Server negotiated legacy protocol {proto}.",
                                "evidence": {"protocol": proto},
                                "recommendation": "Disable TLS 1.0/1.1 and enforce TLS 1.2 or TLS 1.3.",
                            }
                        )
        except ssl.SSLCertVerificationError as exc:
            findings.append(
                {
                    "title": "TLS Certificate Verification Failed",
                    "severity": "MEDIUM",
                    "category": "tls_configuration",
                    "description": str(exc),
                    "evidence": {"error": str(exc)},
                    "recommendation": "Install a properly signed, unexpired certificate matching the hostname.",
                }
            )
        except OSError:
            pass

    # 3. Single safe GET request for header, cookie, and CORS inspection
    try:
        with httpx.Client(
            timeout=timeout_seconds,
            follow_redirects=False,
            verify=True,
            headers={"User-Agent": "CyberLab-VulnAudit/0.7 (Non-Destructive)"},
        ) as client:
            resp = client.get(url)
            http_status = resp.status_code

            header_rules = [
                ("Content-Security-Policy", "MEDIUM", "Helps mitigate XSS and content injection attacks."),
                ("X-Content-Type-Options", "LOW", "Prevents MIME-type sniffing ('nosniff')."),
                ("X-Frame-Options", "LOW", "Mitigates clickjacking framing attacks."),
                ("Referrer-Policy", "LOW", "Controls sensitive URL leakage in Referer headers."),
            ]
            if parsed.scheme == "https":
                header_rules.append(
                    ("Strict-Transport-Security", "MEDIUM", "Forces browsers to connect strictly over HTTPS.")
                )

            for header, sev, rationale in header_rules:
                if header not in resp.headers:
                    findings.append(
                        {
                            "title": f"Missing Security Header: {header}",
                            "severity": sev,
                            "category": "security_headers",
                            "description": f"{header} is absent from the HTTP response.",
                            "evidence": {"header": header, "http_status": http_status},
                            "recommendation": rationale,
                        }
                    )

            # Exposed version / technology banners
            for banner in ("Server", "X-Powered-By"):
                val = resp.headers.get(banner)
                if val:
                    findings.append(
                        {
                            "title": f"Exposed Technology Banner: {banner}",
                            "severity": "INFO",
                            "category": "information_disclosure",
                            "description": f"Response discloses {banner}: {val}",
                            "evidence": {"header": banner, "value": val},
                            "recommendation": f"Consider suppressing or generalizing the {banner} header.",
                        }
                    )

            # Wildcard CORS misconfiguration
            acao = resp.headers.get("Access-Control-Allow-Origin")
            acac = resp.headers.get("Access-Control-Allow-Credentials")
            if acao == "*":
                sev = "HIGH" if (acac and acac.lower() == "true") else "LOW"
                findings.append(
                    {
                        "title": "Wildcard CORS Policy Detected",
                        "severity": sev,
                        "category": "cors_misconfiguration",
                        "description": "Server responds with Access-Control-Allow-Origin: *.",
                        "evidence": {"acao": acao, "acac": acac},
                        "recommendation": "Restrict CORS origins to an explicit allowlist.",
                    }
                )

            # Cookie security attribute checks
            for cookie_hdr in resp.headers.get_list("set-cookie"):
                lower = cookie_hdr.lower()
                cname = cookie_hdr.split("=", 1)[0].strip()
                missing_attrs = []
                if "httponly" not in lower:
                    missing_attrs.append("HttpOnly")
                if parsed.scheme == "https" and "secure" not in lower:
                    missing_attrs.append("Secure")
                if "samesite" not in lower:
                    missing_attrs.append("SameSite")
                if missing_attrs:
                    findings.append(
                        {
                            "title": f"Cookie '{cname}' Missing Security Attributes",
                            "severity": "MEDIUM",
                            "category": "cookie_security",
                            "description": f"Cookie '{cname}' lacks: {', '.join(missing_attrs)}.",
                            "evidence": {"cookie_name": cname, "missing_attributes": missing_attrs},
                            "recommendation": "Set HttpOnly, Secure (for HTTPS), and SameSite=Lax/Strict.",
                        }
                    )
    except httpx.HTTPError as exc:
        http_error = f"{exc.__class__.__name__}: {exc}"

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in findings:
        severity_counts[f["severity"]] = severity_counts.get(f["severity"], 0) + 1

    return {
        "url": url,
        "http_status": http_status,
        "http_error": http_error,
        "findings_count": len(findings),
        "severity_counts": severity_counts,
        "findings": findings,
    }

