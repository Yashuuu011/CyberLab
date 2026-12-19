"""Centralized Phase 8 reporting service (individual & consolidated JSON/HTML)."""

import hashlib
import html
import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.lab_models import Scan
from app.core.module_registry import MODULE_REGISTRY
from app.core.scan_manager import find_scan_by_ref, serialize_unified_scan
from app.core.unified import SEVERITY_ORDER, empty_severity_distribution


def _attach_integrity_hash(payload: dict[str, Any]) -> dict[str, Any]:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {**payload, "sha256_integrity": hashlib.sha256(canonical).hexdigest()}


def build_scan_report(db: Session, scan_ref: str) -> dict[str, Any] | None:
    scan = find_scan_by_ref(db, scan_ref)
    if scan is None:
        return None
    serialized = serialize_unified_scan(db, scan, include_findings=True)
    sev_breakdown = empty_severity_distribution()
    for f in serialized["findings"]:
        sev_breakdown[f["severity"]] = sev_breakdown.get(f["severity"], 0) + 1

    report = {
        "report_type": "individual_scan",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "data_source": "REAL_LIVE",
        "scan": {
            "scan_id": serialized["scan_id"],
            "db_id": serialized["db_id"],
            "module_name": serialized["module_name"],
            "display_name": serialized["display_name"],
            "target": serialized["target"],
            "status": serialized["status"],
            "started_at": serialized["started_at"],
            "completed_at": serialized["completed_at"],
            "error_message": serialized["error_message"],
        },
        "summary": serialized["summary"],
        "severity_breakdown": sev_breakdown,
        "findings": serialized["findings"],
    }
    return _attach_integrity_hash(report)


def build_consolidated_report(
    db: Session, *, module_name: str | None = None, limit: int = 100
) -> dict[str, Any]:
    stmt = select(Scan).order_by(Scan.created_at.desc()).limit(limit)
    if module_name:
        mod = module_name.strip().lower()
        desc = MODULE_REGISTRY.get(mod)
        if desc:
            stmt = stmt.where(or_(Scan.module_name == mod, Scan.scan_type == desc.scan_type))
        else:
            stmt = stmt.where(or_(Scan.module_name == mod, Scan.scan_type == mod))

    scans = db.execute(stmt).scalars().all()
    serialized_scans = [serialize_unified_scan(db, s, include_findings=True) for s in scans]

    sev_breakdown = empty_severity_distribution()
    status_counts = {"queued": 0, "running": 0, "completed": 0, "failed": 0, "cancelled": 0}
    total_findings = 0

    for s in serialized_scans:
        status_counts[s["status"]] = status_counts.get(s["status"], 0) + 1
        for f in s["findings"]:
            total_findings += 1
            sev_breakdown[f["severity"]] = sev_breakdown.get(f["severity"], 0) + 1

    report = {
        "report_type": "consolidated_security_report",
        "filter_module": module_name or "all",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "data_source": "REAL_LIVE",
        "overview": {
            "total_scans": len(serialized_scans),
            "status_counts": status_counts,
            "total_findings": total_findings,
            "severity_breakdown": sev_breakdown,
        },
        "scans": serialized_scans,
    }
    return _attach_integrity_hash(report)


def render_report_html(report: dict[str, Any]) -> str:
    """Render a safe, HTML-escaped standalone report download."""
    esc = html.escape
    is_single = report.get("report_type") == "individual_scan"
    title = (
        f"CyberLab Scan Report — {report['scan']['display_name']}"
        if is_single
        else "CyberLab Consolidated Security Report"
    )
    sev = (
        report["severity_breakdown"]
        if is_single
        else report["overview"]["severity_breakdown"]
    )
    sev_rows = "".join(
        f"<tr><td>{esc(label)}</td><td>{int(sev.get(label, 0))}</td></tr>"
        for label in SEVERITY_ORDER
    )

    findings_list = (
        report["findings"]
        if is_single
        else [
            {**f, "_scan_target": s["target"], "_module": s["display_name"]}
            for s in report["scans"]
            for f in s["findings"]
        ]
    )
    finding_rows = "".join(
        "<tr>"
        f"<td><strong>{esc(str(f['severity']))}</strong></td>"
        f"<td>{esc(str(f['title']))}</td>"
        f"<td>{esc(str(f['category']))}</td>"
        f"<td>{esc(str(f['description']))}</td>"
        f"<td>{esc(str(f.get('recommendation', '')))}</td>"
        "</tr>"
        for f in findings_list
    ) or '<tr><td colspan="5">No findings recorded.</td></tr>'

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>{esc(title)}</title>
<style>
  body {{ font-family: Segoe UI, Arial, sans-serif; background:#0b1120; color:#e2e8f0; margin:2rem; }}
  h1, h2 {{ color:#60a5fa; }}
  .meta {{ color:#94a3b8; font-size:0.85rem; margin-bottom:1.5rem; }}
  table {{ width:100%; border-collapse:collapse; margin:1rem 0 2rem; font-size:0.85rem; }}
  th, td {{ border:1px solid #334155; padding:0.5rem 0.7rem; text-align:left; vertical-align:top; }}
  th {{ background:#1e293b; color:#f8fafc; }}
  code {{ color:#34d399; word-break:break-all; }}
</style>
</head>
<body>
  <h1>{esc(title)}</h1>
  <div class="meta">
    Generated: {esc(str(report.get('generated_at')))} |
    Data Source: {esc(str(report.get('data_source')))}<br/>
    SHA-256 Integrity: <code>{esc(str(report.get('sha256_integrity', '')))}</code>
  </div>
  <h2>Severity Breakdown</h2>
  <table><thead><tr><th>Severity</th><th>Count</th></tr></thead><tbody>{sev_rows}</tbody></table>
  <h2>Findings ({len(findings_list)})</h2>
  <table>
    <thead><tr><th>Severity</th><th>Title</th><th>Category</th><th>Description</th><th>Recommendation</th></tr></thead>
    <tbody>{finding_rows}</tbody>
  </table>
</body>
</html>"""

