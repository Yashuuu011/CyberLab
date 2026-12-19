# CyberLab — Database Configuration & Integration Guide (Phase 6)

## 1. Database Architecture

CyberLab uses **SQLAlchemy 2.0** + **Alembic** with dual-engine compatibility:
- **Primary Target:** **PostgreSQL 16** (via `psycopg` v3 binary driver)
- **Lightweight Dev Fallback:** **SQLite (WAL mode + `PRAGMA foreign_keys=ON`)** for low-RAM offline development

### Phase 6 Tables (`backend/app/core/lab_models.py`)
| Table | Purpose | Key Constraints & Relationships |
|---|---|---|
| `lab_targets` | Authorized laboratory targets | Unique indexed `target_address`, `CHECK` on `target_type` & `authorization_status` |
| `scans` | Scan execution lifecycle | Optional FK `lab_target_id -> lab_targets.id` (`ON DELETE SET NULL`), `CHECK` on `status`, composite index `(scan_type, status)` |
| `findings` | Findings tied to scans | FK `scan_id -> scans.id` (`ON DELETE CASCADE`), `CHECK` on `severity`, composite index `(scan_id, severity)` |
| `activity_logs` | Module action logs | `CHECK` on `status`, composite index `(module, created_at)` |
| `settings` | Non-secret JSON key/value store | Unique indexed `setting_key`; API rejects keys containing `secret`/`password`/`token`/`api_key` |

*All 8 existing Phase 3 tables (`users`, `authorized_targets`, `security_scans`, `scan_results`, `alerts`, `reports`, `audit_logs`, `module_configs`) are preserved untouched.*

---

## 2. Environment Variables

Configure inside `F:\CyberLab\.env` (never committed to Git). Reference template: `F:\CyberLab\backend\.env.example`.

```env
# PostgreSQL Profile (Primary)
DATABASE_URL=postgresql+psycopg://cyberlab:CHANGE_ME_DB_PASSWORD@127.0.0.1:5432/cyberlab

# SQLite WAL Profile (Low-RAM local fallback)
# DATABASE_URL=sqlite:///f:/CyberLab/data/db/cyberlab.sqlite3

# Pool & Resilience Tuning
DB_POOL_SIZE=5
DB_MAX_OVERFLOW=5
DB_POOL_RECYCLE_SECONDS=1800
DB_CONNECT_TIMEOUT_SECONDS=5
DB_ECHO=false
```

---

## 3. PostgreSQL Installation & Startup (Windows PowerShell)

### Option A — Optional Docker PostgreSQL (Low-RAM 256 MB cap)
```powershell
Set-Location F:\CyberLab
$env:POSTGRES_PASSWORD = "ChooseAStrongPasswordHere"
docker compose -f docker-compose.postgres.yml up -d
docker compose -f docker-compose.postgres.yml ps
```

### Option B — Native Windows PostgreSQL Installer
Install PostgreSQL 16 (official EDB installer), create database & least-privilege user in `psql`:
```sql
CREATE USER cyberlab WITH PASSWORD 'ChooseAStrongPasswordHere';
CREATE DATABASE cyberlab OWNER cyberlab;
```

Update `DATABASE_URL` in `F:\CyberLab\.env` to match, then run Alembic migrations below.

---

## 4. Alembic Migration Commands

```powershell
Set-Location F:\CyberLab\backend

# Inspect current revision
..\.venv\Scripts\alembic.exe current

# Upgrade to latest schema (0001 + 0002)
..\.venv\Scripts\alembic.exe upgrade head

# Downgrade Phase 6 migration only (safe rollback test)
..\.venv\Scripts\alembic.exe downgrade 0001_initial_schema

# Generate a new migration after model changes
..\.venv\Scripts\alembic.exe revision --autogenerate -m "describe change"
```

---

## 5. Health Check & CRUD Endpoints

- `GET /api/database/health` — Live `SELECT 1` probe returning `status` (`connected` / `disconnected`), `engine`, `latency_ms`, and **masked** target URL (returns `503` if disconnected).
- `GET /api/health` — Preserved Phase 3/5 global health endpoint.
- CRUD Routes (RBAC-protected on mutations, Pydantic v2 validated):
  - `/api/db/targets` (`GET`, `POST`, `PATCH /{id}`, `DELETE /{id}`)
  - `/api/db/scans` (`GET`, `POST`, `PATCH /{id}`, `DELETE /{id}`)
  - `/api/db/findings` (`GET`, `POST`)
  - `/api/db/activity-logs` (`GET`, `POST`)
  - `/api/db/settings` (`GET`, `PUT /{setting_key}`)

---

## 6. Troubleshooting

- **`connection refused` on `127.0.0.1:5432`:** Ensure PostgreSQL service or Docker Desktop + `docker-compose.postgres.yml` is running.
- **`password authentication failed`:** Confirm `DATABASE_URL` matches `POSTGRES_USER`/`POSTGRES_PASSWORD` (URL-encode special characters in passwords like `@` → `%40`).
- **Offline fallback:** Temporarily switch `DATABASE_URL` to `sqlite:///f:/CyberLab/data/db/cyberlab.sqlite3` and run `alembic upgrade head`.
- **SQLite `database is locked`:** Ensure only 1 Uvicorn worker runs (`--workers 1`); WAL mode and `busy_timeout` are automatically enabled.

