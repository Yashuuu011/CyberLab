# CyberLab — Ethical Hacking & Cybersecurity Research Laboratory

A modular, defensive-first, low-footprint cybersecurity research laboratory optimized for **Windows 10 with 8 GB RAM**.

## Architecture & Ethics
- **Authorized Scope Only:** Active scanning modules (`NetRecon`, `WebSec`, active `LinkGuard` probes) will enforce an explicit `authorized_targets` allowlist.
- **Static-Only Malware Vault:** `MalwareLab` never executes unknown files; samples are stored under UUID `.quarantine` filenames and analyzed as read-only byte streams.
- **Strict Data Provenance:** Every record is tagged as `REAL_LIVE`, `REAL_IMPORTED`, or `DEMO_SIMULATED`. Simulated training data is never presented as real findings.
- **8 GB RAM First:** SQLite (WAL mode) default with PostgreSQL support via `DATABASE_URL`, single-worker FastAPI, bounded thread pool (`max_workers=2`), and optional on-demand external adapters (Nmap, Wireshark/`tshark`, ADB, JADX, MobSF, Kali WSL2).

## Technology Stack (Phase 2 Foundation)
- **Backend:** Python, FastAPI, Uvicorn (`--workers 1`), Pydantic v2, `pydantic-settings`, `psutil`
- **Frontend:** React 18, TypeScript, Vite, Tailwind CSS, Lucide Icons
- **Database (configured for Phase 5):** SQLite (WAL default) / PostgreSQL opt-in via SQLAlchemy 2.0 + Alembic

## Quick Start (Windows PowerShell)
```powershell
Set-Location F:\CyberLab

# 1. Check installed tools & RAM
.\scripts\check_tools.ps1

# 2. Set up Python venv, core deps, and .env (generates random JWT_SECRET_KEY)
.\scripts\setup.ps1

# 3. Install frontend dependencies
Set-Location F:\CyberLab\frontend
npm install
Set-Location F:\CyberLab

# 4. Run dev servers (Backend :8000 + Frontend :5173)
.\scripts\start_dev.ps1

# OR run Low-RAM single-process mode (serves built UI from FastAPI on :8000)
.\scripts\start_lowram.ps1
```

## Phase 2 Endpoints
- `GET /api/v1/system/health` — Live backend status, uptime, Python version, process RSS RAM, host RAM/CPU metrics, and `data_source: "REAL_LIVE"`
- `GET /docs` — Interactive OpenAPI (Swagger) documentation

## Verification Commands
```powershell
# Backend tests
Set-Location F:\CyberLab\backend
..\.venv\Scripts\python.exe -m pytest

# Frontend type-check & production build
Set-Location F:\CyberLab\frontend
npm run build
```

## Core Modules (Planned for Phase 6+)
| ID | Module | Purpose |
|---|---|---|
| A | `network_scanner` (NetRecon) | Authorized host discovery, port scanning, DNS & inventory |
| B | `web_security` (WebSec) | Security headers, TLS audit, OWASP Top 10 labs |
| C | `link_guard` (LinkGuard) | Phishing indicators, URL obfuscation, redirect trace, risk score |
| D | `droid_audit` (DroidAudit) | Static APK/manifest inspection & read-only ADB device audit |
| E | `win_monitor` (WinMonitor) | Processes, sockets, Event Logs/Sysmon, persistence indicators |
| F | `malware_lab` (MalwareLab) | Hashing, magic ID, entropy, strings, PE & YARA static analysis |
| G | `net_watch` (NetWatch) | PCAP/packet inspection, DNS/TCP/UDP stats, anomaly alerts |
| H | `forensics` (Forensics) | Case/evidence vault, SHA-256 verification, timeline & reporting |

## Build Phases
- [x] Phase 1: System architecture & requirements
- [x] Phase 2: Project foundation (structure, venv, FastAPI, React+Vite, CORS, health API, logging, errors)
- [ ] Phase 3: Backend core implementation (DB wiring, Auth/RBAC, Audit chain, Scope gate, SSRF guard, Task runner, Tool probe, WS hub)
- [ ] Phase 4: Frontend SOC dashboard shell
- [ ] Phase 5: Database integration & Alembic migrations
- [ ] Phase 6: Individual modules (A → B → C → F → E → D → G → H)
- [ ] Phase 7: Cross-module integration & unified reports
- [ ] Phase 8: Security testing
- [ ] Phase 9: Documentation
- [ ] Phase 10: Low-RAM production deployment
