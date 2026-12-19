# CyberLab — Scan Management & Lifecycle (Phase 8)

## Lifecycle States
Every scan managed by `ScanManager` (`backend/app/core/scan_manager.py`) transitions cleanly through:
- `queued` — Validated, assigned a unique UUID `scan_uid`, persisted in `scans`, waiting for a worker slot.
- `running` — Worker thread acquired, `started_at` recorded, executing isolated module adapter.
- `completed` — Findings persisted to `findings`, normalized `summary` saved, `completed_at` recorded.
- `failed` — Exception or timeout caught safely; `error_message` stored, `activity_logs` updated.
- `cancelled` — Cancellation flag set via `POST /api/unified/scans/{scan_ref}/cancel`.

## Resource & Safety Controls (8 GB RAM Optimized)
1. **Bounded Concurrency:** `ThreadPoolExecutor(max_workers=settings.max_workers)` (default `2` workers — zero Celery/Redis memory overhead).
2. **Task Timeout:** Every background scan runs under a strict `60s` timeout (`FuturesTimeoutError` transitions the scan to `failed` and logs `scan.timeout`).
3. **Deduplication:** Identical `(module_name, target)` pairs cannot be queued concurrently while `queued` or `running` (`409 Conflict`).
4. **Thread-Safe DB Sessions:** Each worker opens its own fresh `SessionLocal()` session and closes it in `finally:`; request-scoped sessions are never shared across threads.
5. **Audit Trail:** Every state transition (`scan.queued`, `scan.completed`, `scan.failed`, `scan.cancelled`, `scan.timeout`) writes a record to `activity_logs`.
6. **File & Scope Hygiene:** Pre-flight target validation (`network_scanner` private IPv4 / max `/24`, `web_recon`/`vuln_scanner` allowlist) and upload validation/quarantine execute **before** creating a scan row.

