"""Centralized registry & isolated adapters for all 5 integrated Phase 7/8 modules."""

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.core.unified import (
    empty_severity_distribution,
    normalize_severity_db,
    to_display_severity,
)
from app.tools.file_analyzer.engine import analyze_static_file
from app.tools.network_scanner.engine import discover_hosts, validate_private_ipv4_target
from app.tools.traffic_analyzer.engine import analyze_pcap_file
from app.tools.vuln_scanner.engine import assess_web_security
from app.tools.web_recon.engine import perform_web_recon

# Legacy Phase 7 scan_type -> canonical unified module_name mapping
SCAN_TYPE_TO_MODULE: dict[str, str] = {
    "network_discovery": "network_scanner",
    "network_scanner": "network_scanner",
    "web_recon": "web_recon",
    "vuln_assessment": "vuln_scanner",
    "vuln_scanner": "vuln_scanner",
    "file_analysis": "file_analyzer",
    "file_analyzer": "file_analyzer",
    "traffic_analysis": "traffic_analyzer",
    "traffic_analyzer": "traffic_analyzer",
}


@dataclass(frozen=True)
class ModuleDescriptor:
    module_name: str
    display_name: str
    scan_type: str
    route_prefix: str
    frontend_path: str
    input_mode: str  # "json" | "upload"
    requires_scope_allowlist: bool
    description: str
    runner: Callable[[str, dict[str, Any]], dict[str, Any]]


def _summarize_findings(findings: list[dict[str, Any]], extra: dict[str, Any]) -> dict[str, Any]:
    dist = empty_severity_distribution()
    for f in findings:
        label = to_display_severity(f.get("severity"))
        dist[label] = dist.get(label, 0) + 1
    return {
        "total_findings": len(findings),
        "severity_distribution": dist,
        **extra,
    }


def _run_network_scanner(target: str, options: dict[str, Any]) -> dict[str, Any]:
    ports = options.get("probe_ports") or [22, 80, 443, 3389, 5432, 8000]
    timeout = float(options.get("timeout_seconds", 0.25))
    max_hosts = int(options.get("max_hosts", 64))
    raw = discover_hosts(
        target,
        probe_ports=[int(p) for p in ports if 1 <= int(p) <= 65535][:12],
        timeout_seconds=min(2.0, max(0.05, timeout)),
        max_hosts=min(254, max(1, max_hosts)),
    )
    findings = []
    for h in raw["hosts"]:
        port_list = ", ".join(str(p) for p in h["open_ports"]) or "none probed open"
        findings.append(
            {
                "title": f"Active Host Discovered: {h['ip']}",
                "description": f"Hostname: {h['hostname'] or 'unknown'} | MAC: {h['mac_address'] or 'unavailable'} | Open ports: {port_list}",
                "severity": normalize_severity_db("Informational"),
                "category": "host_discovery",
                "evidence": h,
                "recommendation": "Verify this host and its listening ports are expected inside the authorized lab.",
            }
        )
    summary = _summarize_findings(
        findings,
        {
            "subnet": raw["subnet"],
            "hosts_checked": raw["hosts_checked"],
            "active_host_count": raw["active_host_count"],
            "duration_seconds": raw["duration_seconds"],
        },
    )
    return {"summary": summary, "findings": findings, "details": raw}


def _run_web_recon(target: str, options: dict[str, Any]) -> dict[str, Any]:
    raw = perform_web_recon(
        target,
        check_dns=bool(options.get("check_dns", True)),
        check_tls=bool(options.get("check_tls", True)),
        timeout_seconds=min(15.0, max(1.0, float(options.get("timeout_seconds", 6.0)))),
    )
    findings: list[dict[str, Any]] = []
    missing = [h["header"] for h in raw["security_headers"] if not h["present"]]
    if missing:
        sev = "LOW" if len(missing) <= 2 else "MEDIUM"
        findings.append(
            {
                "title": f"Missing {len(missing)} Security Header(s)",
                "description": f"Headers absent on {target}: {', '.join(missing)}",
                "severity": normalize_severity_db(sev),
                "category": "security_headers",
                "evidence": {"missing_headers": missing, "http_status": raw["http_status"]},
                "recommendation": "Add standard browser defense headers (CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy).",
            }
        )
    if raw["server_technologies"]:
        findings.append(
            {
                "title": "Server Technology Banner Observed",
                "description": "; ".join(raw["server_technologies"]),
                "severity": normalize_severity_db("Informational"),
                "category": "technology_disclosure",
                "evidence": {"technologies": raw["server_technologies"]},
                "recommendation": "Consider minimizing version details exposed in response headers.",
            }
        )
    summary = _summarize_findings(
        findings,
        {
            "http_status": raw["http_status"],
            "http_error": raw["http_error"],
            "resolved_ips": raw["dns"]["resolved_ips"],
            "tls_enabled": bool(raw["tls"].get("tls_enabled")),
            "server_technologies": raw["server_technologies"],
        },
    )
    return {"summary": summary, "findings": findings, "details": raw}


def _run_vuln_scanner(target: str, options: dict[str, Any]) -> dict[str, Any]:
    raw = assess_web_security(
        target,
        timeout_seconds=min(15.0, max(1.0, float(options.get("timeout_seconds", 6.0)))),
    )
    findings = [
        {
            "title": item["title"],
            "description": item["description"],
            "severity": normalize_severity_db(item["severity"]),
            "category": item["category"],
            "evidence": item["evidence"],
            "recommendation": item.get("recommendation", ""),
        }
        for item in raw["findings"]
    ]
    summary = _summarize_findings(
        findings,
        {
            "http_status": raw["http_status"],
            "http_error": raw["http_error"],
        },
    )
    return {"summary": summary, "findings": findings, "details": raw}


def _run_file_analyzer(target: str, options: dict[str, Any]) -> dict[str, Any]:
    file_path = Path(options["file_path"])
    raw = analyze_static_file(file_path, target)
    findings = [
        {
            "title": ind["title"],
            "description": ind["description"],
            "severity": normalize_severity_db(ind["severity"]),
            "category": ind["category"],
            "evidence": {
                "sha256": raw["hashes"]["sha256"],
                "file_type": raw["file_type"],
                "entropy": raw["entropy"],
            },
            "recommendation": "Review the file offline in an isolated environment. Never execute untrusted samples on the host.",
        }
        for ind in raw["indicators"]
    ]
    summary = _summarize_findings(
        findings,
        {
            "file_type": raw["file_type"],
            "size_bytes": raw["size_bytes"],
            "entropy": raw["entropy"],
            "sha256": raw["hashes"]["sha256"],
            "risk_score": raw["risk_score"],
            "executed_on_host": False,
        },
    )
    return {"summary": summary, "findings": findings, "details": raw}


def _run_traffic_analyzer(target: str, options: dict[str, Any]) -> dict[str, Any]:
    file_path = Path(options["file_path"])
    raw = analyze_pcap_file(file_path, target)
    findings = [
        {
            "title": anom["title"],
            "description": anom["description"],
            "severity": normalize_severity_db(anom["severity"]),
            "category": anom["category"],
            "evidence": {"capture_format": raw["capture_format"], "file_name": raw["file_name"]},
            "recommendation": "Investigate the source/destination endpoints and correlate with host logs.",
        }
        for anom in raw["anomalies"]
    ]
    summary = _summarize_findings(
        findings,
        {
            "capture_format": raw["capture_format"],
            "packet_count": raw["packet_count"],
            "total_bytes": raw["total_bytes"],
            "protocols": raw["protocols"],
            "dns_query_count": len(raw["dns_queries"]),
        },
    )
    return {"summary": summary, "findings": findings, "details": raw}


MODULE_REGISTRY: dict[str, ModuleDescriptor] = {
    "network_scanner": ModuleDescriptor(
        module_name="network_scanner",
        display_name="Network Scanner",
        scan_type="network_discovery",
        route_prefix="/api/tools/network",
        frontend_path="/network-scanner",
        input_mode="json",
        requires_scope_allowlist=False,  # Enforces strict private IPv4 / <= /24 validation directly
        description="Safe private-subnet IPv4 host discovery, TCP connect probes, ARP MAC & reverse DNS.",
        runner=_run_network_scanner,
    ),
    "web_recon": ModuleDescriptor(
        module_name="web_recon",
        display_name="Website Reconnaissance",
        scan_type="web_recon",
        route_prefix="/api/tools/web-recon",
        frontend_path="/web-recon",
        input_mode="json",
        requires_scope_allowlist=True,
        description="Read-only DNS lookup, HTTP status/header inspection, TLS cert metadata & server tech.",
        runner=_run_web_recon,
    ),
    "vuln_scanner": ModuleDescriptor(
        module_name="vuln_scanner",
        display_name="Vulnerability Scanner",
        scan_type="vuln_assessment",
        route_prefix="/api/tools/vuln-scanner",
        frontend_path="/vulnerability-scanner",
        input_mode="json",
        requires_scope_allowlist=True,
        description="Non-destructive misconfiguration audit (headers, TLS, cookies, banners, CORS).",
        runner=_run_vuln_scanner,
    ),
    "file_analyzer": ModuleDescriptor(
        module_name="file_analyzer",
        display_name="File Analyzer",
        scan_type="file_analysis",
        route_prefix="/api/tools/file-analyzer",
        frontend_path="/file-analyzer",
        input_mode="upload",
        requires_scope_allowlist=False,
        description="Static-only quarantine hashing, magic ID, entropy, PE structure & heuristic indicators.",
        runner=_run_file_analyzer,
    ),
    "traffic_analyzer": ModuleDescriptor(
        module_name="traffic_analyzer",
        display_name="Traffic Analyzer",
        scan_type="traffic_analysis",
        route_prefix="/api/tools/traffic-analyzer",
        frontend_path="/traffic-analyzer",
        input_mode="upload",
        requires_scope_allowlist=False,
        description="Offline PCAP/PCAPNG packet parsing, protocol breakdown, DNS extraction & anomaly checks.",
        runner=_run_traffic_analyzer,
    ),
}


def resolve_module_name(scan_type_or_module: str | None) -> str:
    if not scan_type_or_module:
        return "unknown"
    key = scan_type_or_module.strip().lower()
    return SCAN_TYPE_TO_MODULE.get(key, key)


def validate_module_target(module_name: str, target: str) -> None:
    """Perform module-specific fail-fast target validation prior to creating a scan row."""
    if module_name == "network_scanner":
        validate_private_ipv4_target(target)
    elif module_name in ("web_recon", "vuln_scanner"):
        lower = target.strip().lower()
        if not (lower.startswith("http://") or lower.startswith("https://")):
            raise ValueError("Target URL must start with http:// or https://")

