"""Idempotent database seeding for defaults and clearly labeled DEMO_SIMULATED data."""

import hashlib
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.audit import record_audit_event
from app.core.models import (
    Alert,
    AuthorizedTarget,
    ModuleConfig,
    Report,
    ScanResult,
    SecurityScan,
    User,
)
from app.core.security import hash_password

logger = logging.getLogger("cyberlab.seed")

MODULE_CATALOG = [
    {
        "module_key": "network_scanner",
        "code": "A",
        "display_name": "Network Scanner (NetRecon)",
        "category": "reconnaissance",
        "description": "Authorized host discovery, port scanning, DNS analysis, and asset inventory.",
        "route_prefix": "/api/network",
        "mode": "interface_ready",
        "config_json": {"default_timeout_sec": 3, "require_scope_allowlist": True},
    },
    {
        "module_key": "web_security",
        "code": "B",
        "display_name": "Web Security Analyzer (WebSec)",
        "category": "web_security",
        "description": "HTTP security header checks, TLS audit, basic vulnerability checks, and OWASP labs.",
        "route_prefix": "/api/websec",
        "mode": "interface_ready",
        "config_json": {"max_redirects": 5, "read_only_probes": True},
    },
    {
        "module_key": "link_guard",
        "code": "C",
        "display_name": "LinkGuard — URL Analysis",
        "category": "threat_intel",
        "description": "Phishing indicator checks, URL obfuscation heuristics, redirect trace, and risk scoring.",
        "route_prefix": "/api/linkguard",
        "mode": "interface_ready",
        "config_json": {"max_redirect_hops": 5, "render_js": False},
    },
    {
        "module_key": "droid_audit",
        "code": "D",
        "display_name": "DroidAudit — Android Security",
        "category": "mobile_security",
        "description": "Static APK analysis, manifest/permission audit, and read-only authorized ADB inspection.",
        "route_prefix": "/api/droidaudit",
        "mode": "interface_ready",
        "config_json": {"max_apk_size_mb": 50, "adb_read_only": True},
    },
    {
        "module_key": "win_monitor",
        "code": "E",
        "display_name": "WinMonitor — Windows Endpoint",
        "category": "endpoint_security",
        "description": "Live process/socket telemetry, Event Log & Sysmon ingestion, persistence indicators.",
        "route_prefix": "/api/winmonitor",
        "mode": "live_telemetry_partial",
        "config_json": {"psutil_live_enabled": True, "sysmon_optional": True},
    },
    {
        "module_key": "malware_lab",
        "code": "F",
        "display_name": "Malware Analysis Laboratory",
        "category": "malware_analysis",
        "description": "Static-only hashing, magic ID, PE metadata, YARA rule interface, quarantine workflow.",
        "route_prefix": "/api/malware",
        "mode": "interface_ready",
        "config_json": {"execute_samples": False, "max_sample_size_mb": 25},
    },
    {
        "module_key": "net_watch",
        "code": "G",
        "display_name": "NetWatch — Network Traffic",
        "category": "network_monitoring",
        "description": "Packet/PCAP inspection, DNS/TCP/UDP stats, anomaly detection, interface discovery.",
        "route_prefix": "/api/netwatch",
        "mode": "live_telemetry_partial",
        "config_json": {"buffer_size": 2000, "live_capture_requires_npcap": True},
    },
    {
        "module_key": "forensics",
        "code": "H",
        "display_name": "Digital Forensics",
        "category": "forensics",
        "description": "Evidence metadata, SHA-256 verification, log investigation, custody & timelines.",
        "route_prefix": "/api/forensics",
        "mode": "interface_ready",
        "config_json": {"verify_sha256_on_ingest": True},
    },
    {
        "module_key": "reports",
        "code": "R",
        "display_name": "Security Reports",
        "category": "reporting",
        "description": "Unified security and forensic report generation, cataloging, and integrity hashing.",
        "route_prefix": "/api/reports",
        "mode": "interface_ready",
        "config_json": {"supported_formats": ["json", "html", "csv"]},
    },
]


def seed_database(db: Session, *, include_demo_data: bool = True) -> None:
    """Seed required defaults idempotently without duplicating existing records."""
    settings = get_settings()

    # 1. Seed bootstrap admin account (only when users table is empty)
    user_count = db.execute(select(func.count(User.id))).scalar_one()
    if user_count == 0:
        if settings.bootstrap_admin_password == "CHANGE_ME_STRONG_PASSWORD_12!":
            logger.warning(
                "Using default bootstrap admin password from .env — change it immediately in .env!"
            )
        admin = User(
            username=settings.bootstrap_admin_username,
            email=f"{settings.bootstrap_admin_username}@cyberlab.local",
            hashed_password=hash_password(settings.bootstrap_admin_password),
            role="admin",
            is_active=True,
        )
        db.add(admin)
        db.commit()
        db.refresh(admin)
        record_audit_event(
            db,
            action="system.bootstrap_admin_created",
            actor_username="system",
            resource=f"user:{admin.username}",
            status_code=201,
            details={"role": "admin"},
        )

    # 2. Seed safe default authorized targets (loopback only)
    for host, desc in (
        ("127.0.0.1", "Local loopback testing interface"),
        ("localhost", "Local hostname testing target"),
        ("::1", "IPv6 loopback testing interface"),
    ):
        exists = db.execute(
            select(AuthorizedTarget).where(AuthorizedTarget.target == host)
        ).scalar_one_or_none()
        if exists is None:
            db.add(
                AuthorizedTarget(
                    target=host,
                    target_type="host",
                    description=desc,
                    owner="local-lab",
                    is_active=True,
                    created_by="system",
                )
            )
    db.commit()

    # 3. Seed 9 module configurations
    for mod in MODULE_CATALOG:
        exists = db.execute(
            select(ModuleConfig).where(ModuleConfig.module_key == mod["module_key"])
        ).scalar_one_or_none()
        if exists is None:
            db.add(ModuleConfig(**mod, enabled=True, updated_by="system"))
    db.commit()

    # 4. Seed clearly labeled DEMO_SIMULATED data so API interfaces are immediately inspectable
    if include_demo_data and settings.enable_simulated_data_endpoint:
        scan_count = db.execute(select(func.count(SecurityScan.id))).scalar_one()
        if scan_count == 0:
            now = datetime.now(timezone.utc)
            demo_scan = SecurityScan(
                module="network_scanner",
                target="127.0.0.1",
                scan_type="simulated_baseline",
                status="completed",
                data_source="DEMO_SIMULATED",
                summary="[SIMULATED] Baseline loopback port discovery sample for Phase 3 API validation.",
                metadata_json={"simulated": True, "ports_checked": 100},
                created_by="system",
                started_at=now - timedelta(minutes=12),
                completed_at=now - timedelta(minutes=11),
            )
            db.add(demo_scan)
            db.flush()

            db.add_all(
                [
                    ScanResult(
                        scan_id=demo_scan.id,
                        finding_type="open_port",
                        title="[SIMULATED] HTTP Service Detected on Port 8000",
                        severity="INFO",
                        description="Simulated training finding representing a local FastAPI dev server.",
                        evidence_json={"port": 8000, "protocol": "tcp", "service": "http"},
                        recommendation="Keep dev servers bound strictly to 127.0.0.1.",
                        data_source="DEMO_SIMULATED",
                    ),
                    ScanResult(
                        scan_id=demo_scan.id,
                        finding_type="missing_header",
                        title="[SIMULATED] Missing Content-Security-Policy Header",
                        severity="LOW",
                        description="Simulated WebSec educational finding for header hardening.",
                        evidence_json={"header": "Content-Security-Policy"},
                        recommendation="Configure a restrictive CSP header before production deployment.",
                        data_source="DEMO_SIMULATED",
                    ),
                ]
            )
            db.add_all(
                [
                    Alert(
                        module="link_guard",
                        title="[SIMULATED] Lookalike Domain Indicator Flagged",
                        severity="HIGH",
                        status="open",
                        source_ip="203.0.113.10",
                        target="http://login-example-verify.invalid",
                        description="Simulated phishing alert for API dashboard verification.",
                        data_source="DEMO_SIMULATED",
                        scan_id=demo_scan.id,
                    ),
                    Alert(
                        module="win_monitor",
                        title="[SIMULATED] Encoded PowerShell Review Notice",
                        severity="MEDIUM",
                        status="open",
                        source_ip="127.0.0.1",
                        target="powershell.exe",
                        description="Simulated Sysmon correlation alert for Phase 3 UI testing.",
                        data_source="DEMO_SIMULATED",
                    ),
                    Alert(
                        module="net_watch",
                        title="[SIMULATED] High-Entropy DNS Query Sample",
                        severity="LOW",
                        status="acknowledged",
                        source_ip="127.0.0.1",
                        target="dns-sample.invalid",
                        description="Simulated NetWatch anomaly entry.",
                        data_source="DEMO_SIMULATED",
                        acknowledged_by="system",
                        acknowledged_at=now - timedelta(minutes=5),
                    ),
                ]
            )
            db.add(
                Report(
                    title="[SIMULATED] Phase 3 Foundation Baseline Report",
                    report_type="assessment",
                    module="all",
                    report_format="json",
                    status="generated",
                    file_path=None,
                    sha256_hash=hashlib.sha256(b"cyberlab-phase3-simulated-report").hexdigest(),
                    data_source="DEMO_SIMULATED",
                    summary="Simulated sample report demonstrating CyberLab report catalog structure.",
                    created_by="system",
                )
            )
            db.commit()

