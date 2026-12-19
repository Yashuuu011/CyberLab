# CyberLab — Centralized Module Integration (Phase 8)

## Overview
Phase 8 integrates all five independently developed Phase 7 cybersecurity tools under a single orchestration layer **without rewriting or merging their internal engines**:

| Module Key | Display Name | Independent Engine | Input Mode | Scope Restriction |
|---|---|---|---|---|
| `network_scanner` | Network Scanner | `app/tools/network_scanner/` | JSON | Private/loopback IPv4, max `/24` |
| `web_recon` | Website Reconnaissance | `app/tools/web_recon/` | JSON | `authorized_targets` allowlist |
| `vuln_scanner` | Vulnerability Scanner | `app/tools/vuln_scanner/` | JSON | `authorized_targets` allowlist |
| `file_analyzer` | File Analyzer | `app/tools/file_analyzer/` | Multipart Upload | Quarantine vault, 25 MB cap, never executed |
| `traffic_analyzer` | Traffic Analyzer | `app/tools/traffic_analyzer/` | Multipart Upload | Offline `.pcap`/`.pcapng`, 50 MB / 5,000 packets |

## Architecture
- **Central Module Registry (`backend/app/core/module_registry.py`):** Maps each module key (plus legacy Phase 7 `scan_type` aliases) to a `ModuleDescriptor` containing metadata, validation rules, and an adapter function returning normalized `{ summary, findings, details }`.
- **Error Isolation:** Every module runs inside the ScanManager worker wrapper. An unhandled error inside one module updates only that scan's status to `failed`, stores `error_message`, logs to `activity_logs`, and never crashes other modules or the FastAPI server.
- **Centralized Severity Taxonomy (`backend/app/core/unified.py`):** All findings normalize to **Critical**, **High**, **Medium**, **Low**, or **Informational** (stored in DB as `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` to preserve Phase 6 `CHECK` constraints without inflating severity).

## Database Integration
No duplicate tables were created. Migration `0003_phase8_unified_scans` extends:
- `scans`: adds `scan_uid` (UUID, unique, indexed), `module_name` (indexed), `summary` (JSON), `error_message` (Text).
- `findings`: adds `recommendation` (Text).

## Frontend Integration
- **Dashboard (`DashboardPage.tsx`):** Reads 100% live operational metrics from `GET /api/unified/dashboard`.
- **Scan History (`ScanHistoryPage.tsx`):** Searchable/filterable unified table, finding inspector, cancel control, and JSON/HTML report downloads.
- **Security Reports (`ReportsPage.tsx`, `/reports`):** Consolidated and per-scan reports with SHA-256 integrity digests.

