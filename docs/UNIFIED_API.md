# CyberLab — Unified API Reference (Phase 8)

Base prefix: `/api/unified` (all existing Phase 2–7 routes remain active and unchanged).

## Endpoints

| Method | Path | Purpose | Status Codes |
|---|---|---|---|
| `GET` | `/api/unified/modules` | List all 5 integrated modules with live operational status & counts | `200` |
| `GET` | `/api/unified/dashboard` | Live metrics (`total_scans`, `active_scans`, `completed_scans`, `failed_scans`, `total_findings`), 5-tier severity distribution, recent activity, module status | `200` |
| `POST` | `/api/unified/scans` | Queue a background scan (`network_scanner`, `web_recon`, `vuln_scanner`) | `202`, `400`, `403`, `409`, `422`, `429` |
| `POST` | `/api/unified/scans/upload` | Quarantine/validate file upload & queue (`file_analyzer`, `traffic_analyzer`) | `202`, `400`, `409`, `429` |
| `GET` | `/api/unified/scans` | Search/filter history (`module_name`, `status`, `q`, `limit`) | `200` |
| `GET` | `/api/unified/scans/{scan_ref}` | Get standardized scan result by UUID `scan_id` or integer `db_id` | `200`, `404` |
| `POST` | `/api/unified/scans/{scan_ref}/cancel` | Cancel a `queued` or `running` scan | `200`, `404` |
| `GET` | `/api/unified/reports/scan/{scan_ref}` | Individual scan report (`format=json|html`, `download=true|false`) | `200`, `404` |
| `GET` | `/api/unified/reports/consolidated` | Consolidated report (`module_name=`, `format=json|html`, `download=true|false`) | `200` |

## Standardized Scan Result Schema
```json
{
  "scan_id": "550e8400-e29b-41d4-a716-446655440000",
  "db_id": 12,
  "module_name": "vuln_scanner",
  "display_name": "Vulnerability Scanner",
  "target": "http://127.0.0.1:8000/api/health",
  "status": "completed",
  "started_at": "2026-12-19T14:20:00+00:00",
  "completed_at": "2026-12-19T14:20:01+00:00",
  "created_at": "2026-12-19T14:20:00+00:00",
  "summary": { "total_findings": 3, "severity_distribution": { "Critical": 0, "High": 0, "Medium": 2, "Low": 0, "Informational": 1 } },
  "error_message": "",
  "findings_count": 3,
  "findings": [
    {
      "finding_id": 41,
      "title": "Unencrypted HTTP Transport",
      "description": "Target uses HTTP without TLS encryption.",
      "severity": "Medium",
      "category": "transport_security",
      "evidence": { "scheme": "http" },
      "recommendation": "Enable HTTPS with a valid TLS certificate.",
      "timestamp": "2026-12-19T14:20:01+00:00"
    }
  ]
}
```

