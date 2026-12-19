# CyberLab — Performance Report (Phase 9)

**Date:** 2026-12-19
**Test Host:** Windows 10 · 11.89 GB Total RAM (targeting 8 GB RAM compatibility) · Single Uvicorn Worker (`--workers 1`) · SQLite WAL

## 1. Endpoint Latency Benchmark (Sequential, `n=10`)
| Endpoint | Average | Min | Max | Notes |
|---|---:|---:|---:|---|
| `GET /api/health` | `19.56 ms` | `14.03 ms` | `31.15 ms` | Includes `SELECT 1` + `psutil` metrics |
| `GET /api/database/health` | `14.52 ms` | `6.73 ms` | `70.15 ms` | Cold first query causes max spike |
| `GET /api/unified/modules` | `18.65 ms` | `11.30 ms` | `57.61 ms` | Aggregates 5 modules from DB |
| `GET /api/unified/dashboard` | `32.08 ms` | `22.77 ms` | `44.36 ms` | Full KPI + severity + activity + status |
| `GET /api/unified/scans` | `19.62 ms` | `15.00 ms` | `28.76 ms` | Indexed scan history query |

## 2. Controlled Concurrency & Scan Timing
| Workload | Result | Elapsed |
|---|---|---|
| **HTTPX 10× concurrent `GET /api/health`** | `10/10 HTTP 200` (0 errors) | `4,432.06 ms` |
| **PowerShell `Start-Job` 10× burst** | `10/10 HTTP 200` | `51,435.8 ms` *(PS runspace spawn overhead, not server)* |
| **Loopback Network Discovery (`127.0.0.1/32`, 3 ports)** | `completed` | `854.7 ms` total (`0.515 s` engine) |

## 3. Resource Footprint (8 GB RAM Budget)
- **FastAPI Process RSS RAM (start → after benchmarks & scan):** **`102.89 MB` → `105.88 MB`** (`+2.99 MB`, zero runaway growth)
- **Host RAM Snapshot:** `7.64 / 11.89 GB` (`64.2%`)
- **Host CPU Snapshot (during burst):** `72.4%` *(background OS + test runner included)*
- **Frontend Production Bundle:** `index.html 0.49 kB`, CSS `21.01 kB` (`4.57 kB` gzip), JS `729.95 kB` (`209.03 kB` gzip)

## 4. Observations & Recommendations
1. **Low Memory Efficiency Confirmed:** Single-worker FastAPI + SQLite WAL stays comfortably near **`~105 MB RSS`**, making it well suited for **8 GB RAM** hosts.
2. **Code Splitting:** Splitting Recharts pages via `React.lazy()` will shrink initial frontend bundle parse time and clear Vite's `500 kB` chunk notice.
3. **Database Indexing:** All hot filter columns (`scan_uid`, `module_name`, `status`, `severity`, `created_at`) are indexed; PostgreSQL tuning (`DB_POOL_SIZE=5`, `pool_pre_ping=True`) is preconfigured for larger datasets.

