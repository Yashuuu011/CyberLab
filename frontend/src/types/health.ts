/// <reference types="vite/client" />

export interface SystemHealthResponse {
  status: 'ok' | string;
  service: string;
  version: string;
  environment: string;
  phase: string;
  data_source: 'REAL_LIVE' | 'REAL_IMPORTED' | 'DEMO_SIMULATED';
  timestamp: string;
  uptime_seconds: number;
  runtime: {
    python_version: string;
    platform: string;
    process_rss_mb: number;
  };
  host_resources: {
    ram_total_gb: number;
    ram_used_gb: number;
    ram_available_gb: number;
    ram_percent: number;
    cpu_percent: number;
  };
  config: {
    strict_scope_enforcement: boolean;
    max_workers: number;
    database_engine: string;
  };
}

