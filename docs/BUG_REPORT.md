# CyberLab — Bug & Issue Tracking Report (Phase 9)

**Date:** 2026-12-19

| Bug ID | Severity | Location | Root Cause | Fix Applied | Verification | Status |
|---|---|---|---|---|---|---|
| **BUG-01** | **High** | `backend/app/tests/conftest.py` | Isolated SQLite test engine did not execute `PRAGMA foreign_keys=ON;`, allowing orphan `Finding` rows during tests despite production enforcing FK constraints. | Added SQLAlchemy `connect` event listener enabling `PRAGMA foreign_keys=ON;` on the test engine. | Re-ran `test_database_transaction_rollback_and_fk_safety` — now raises `IntegrityError` and rolls back cleanly (`59 passed`). | **Fixed** |
| **BUG-02** | **High** (Static Security) | `backend/app/tools/file_analyzer/engine.py` | `hashlib.md5()` and `hashlib.sha1()` omitted `usedforsecurity=False` (flagged by Bandit `B324` and Ruff `S324`). | Added `usedforsecurity=False` to both non-cryptographic IOC hash calls. | `bandit -ll` reports `0` High / `0` Medium; `ruff` `S324` clean. | **Fixed** |
| **BUG-03** | **Low** (Hardening) | `backend/app/tools/network_scanner/engine.py` | `subprocess.run(["arp", "-a"])` used a partial executable path (`B607` / `S607`), risking PATH hijacking on Windows. | Resolved full binary path via `shutil.which("arp")` before invocation. | `ruff` `S607` and `bandit` `B607` both resolved. | **Fixed** |
| **BUG-04** | **Low** (Test Hygiene) | `backend/app/tests/test_phase7_tools.py` | `test_tool5_traffic_analyzer_real_pcap_and_validation` left synthetic `.pcap` test files behind in `data/pcaps/`. | Added cleanup step removing synthetic `.pcap` files at test end (matching `test_tool4`). | Re-ran pytest; `data/pcaps/` remains tidy. | **Fixed** |
| **BUG-05** | **Low** (Code Quality) | `scan_manager.py`, `test_phase6_database.py`, `test_phase8_unified.py` | Unused imports (`time`, `StaticPool`, `Base`, `check_database_connection`, `app`) and unsorted import blocks (`F401`, `I001`). | Removed unused imports and sorted import blocks. | `ruff check app --select F401,I001,S324,S607` → **All checks passed!** | **Fixed** |

## Historical Bugs Fixed in Earlier Phases (Confirmed Non-Regressed)
- **Phase 2:** `errors.py` missed unmatched `404` routes (`fastapi.HTTPException` → `starlette.exceptions.HTTPException`).
- **Phase 3:** `errors.py` threw `TypeError` serializing Pydantic v2 `ValueError` in `RequestValidationError` (`jsonable_encoder(..., custom_encoder={Exception: str})`).
- **Phase 7:** Fail-fast validation added before DB inserts in `network_scanner/service.py` and `traffic_analyzer/service.py`.

## Deferred / Non-Blocking Items
- **Vite bundle size warning** (`729.95 kB` JS single chunk due to Recharts) — optimize via lazy imports/code splitting later.
- **Ruff style debt** (`128 B008` FastAPI `Depends()` defaults, `111 E501` long lines, `26 UP017` `timezone.utc`) — harmless stylistic warnings.
- **Harmless upstream warnings:** `StarletteDeprecationWarning` (`fastapi.testclient`) and Alembic `path_separator` notice.

