# CyberLab — Frontend & Backend Integration Guide (Phase 5)

## 1. Architecture Overview

```text
React + TypeScript + Vite (http://127.0.0.1:5173)
  └── Axios client (frontend/src/services/api.ts)
        └── baseURL = import.meta.env.VITE_API_BASE_URL (http://127.0.0.1:8000)
              └── FastAPI + CORSMiddleware (backend/app/main.py)
                    ├── SQLAlchemy 2.0 (SQLite WAL default / PostgreSQL optional)
                    └── Structured JSON Error & Security Header Middleware
```

- **Backend Entrypoint:** `F:\CyberLab\backend\app\main.py` (`app.main:app`)
- **Frontend API Service:** `F:\CyberLab\frontend\src\services\api.ts`
- **Live Polling Context:** `F:\CyberLab\frontend\src\components\layout\AppLayout.tsx` (checks `GET /api/health` on mount, on manual Retry, and every `VITE_HEALTH_POLL_MS` ms so backend shutdown and restart are automatically reflected).

---

## 2. Environment Configuration

### Backend (`F:\CyberLab\.env`)
```env
HOST=127.0.0.1
PORT=8000
APP_ENV=development
DATABASE_URL=sqlite:///f:/CyberLab/data/db/cyberlab.sqlite3
CORS_ORIGINS=http://localhost:5173,http://127.0.0.1:5173
```

### Frontend (`F:\CyberLab\frontend\.env`)
```env
VITE_API_BASE_URL=http://127.0.0.1:8000
VITE_HEALTH_POLL_MS=10000
```

> **Security Note:** Never store JWT secrets, passwords, or database URLs in `frontend/.env`. Variables prefixed with `VITE_` are embedded in the client bundle.

---

## 3. Connected Read-Only Endpoints (Phase 5)

| Method | Path | Frontend Caller | Purpose | Provenance |
|---|---|---|---|---|
| `GET` | `/api/health` | `fetchBackendHealth()` | Live API status, DB check, uptime, RSS RAM, host RAM/CPU | `REAL_LIVE` |
| `GET` | `/api/system/info` | `fetchSystemInfo()` | Python/OS runtime, security controls, optional CLI tool readiness | `REAL_LIVE` |
| `GET` | `/api/modules` | `fetchModules()` | Persistent registry of all 9 CyberLab modules | `REAL_LIVE` |
| `GET` | `/api/dashboard/overview` | `fetchDashboardOverview()` | DB KPIs, severity counts, recent alerts (`include_simulated=true/false`) | DB-reported (`data_source`) |
| `GET` | `/api/alerts` | `fetchAlerts(limit)` | Filtered list of persisted security alerts | DB-reported (`data_source`) |

*Existing Phase 2 backward-compatible alias `GET /api/v1/system/health` remains active.*
*Active scanning engines (Modules A–H) remain unimplemented until Phase 6.*

---

## 4. Standard Error Format

All API errors (`404`, `422`, `401`, `403`, `429`, `500`) return structured JSON:
```json
{
  "error": {
    "code": "HTTP_404",
    "message": "Not Found",
    "path": "/api/invalid",
    "request_id": "a1b2c3d4e5f6",
    "timestamp": "2026-12-19T13:45:00+00:00"
  }
}
```
The frontend normalizes these responses (plus timeouts and network disconnects) inside `extractApiError()` in `src/services/api.ts`.

---

## 5. CORS Configuration

FastAPI enables `CORSMiddleware` strictly for configured origins:
- **Allowed Origins:** `http://localhost:5173`, `http://127.0.0.1:5173` (via `CORS_ORIGINS`)
- **Allowed Methods:** `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`
- **Allowed Headers:** `Authorization`, `Content-Type`, `X-Request-ID`
- **Credentials:** `True`

If you change the frontend port or hostname, update `CORS_ORIGINS` in `F:\CyberLab\.env` and restart FastAPI.

---

## 6. Local Development Startup (Windows PowerShell)

```powershell
# Option A: Launch both servers in separate windows
Set-Location F:\CyberLab
.\scripts\start_dev.ps1

# Option B: Manual terminals
# Terminal 1 — FastAPI Backend
Set-Location F:\CyberLab\backend
..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1 --reload

# Terminal 2 — React Frontend
Set-Location F:\CyberLab\frontend
npm run dev
```

- **Frontend UI:** `http://127.0.0.1:5173`
- **Backend API:** `http://127.0.0.1:8000`
- **Swagger Docs:** `http://127.0.0.1:8000/docs`

