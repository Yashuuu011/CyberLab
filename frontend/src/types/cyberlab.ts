export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export type DataSource = 'REAL_LIVE' | 'REAL_IMPORTED' | 'DEMO_SIMULATED';

export type ScanStatus = 'completed' | 'queued' | 'failed' | 'cancelled';

export interface BackendHealth {
  status: string;
  service: string;
  version: string;
  environment?: string;
  phase?: string;
  data_source?: DataSource;
  timestamp?: string;
  uptime_seconds?: number;
  database?: {
    engine: string;
    status: string;
  };
  runtime?: {
    python_version: string;
    platform: string;
    process_rss_mb: number;
  };
  host_resources?: {
    ram_total_gb: number;
    ram_used_gb: number;
    ram_available_gb: number;
    ram_percent: number;
    cpu_percent: number;
  };
  config?: {
    strict_scope_enforcement: boolean;
    max_workers: number;
    database_engine: string;
  };
}

export interface ScanRecord {
  id: string;
  tool: string;
  target: string;
  profile: string;
  status: ScanStatus;
  findingsCount: number;
  highestSeverity: Severity;
  durationSec: number;
  timestamp: string;
  dataSource: DataSource;
  summary: string;
}

export interface FindingItem {
  id: string;
  title: string;
  tool: string;
  target: string;
  severity: Severity;
  category: string;
  timestamp: string;
  dataSource: DataSource;
  description: string;
  recommendation: string;
}

export interface LabEvent {
  id: string;
  timestamp: string;
  source: string;
  severity: Severity;
  message: string;
  dataSource: DataSource;
}

export interface ActivityPoint {
  day: string;
  scans: number;
  findings: number;
}

export interface SeverityDatum {
  name: Severity;
  count: number;
  color: string;
}

export interface ExternalToolStatus {
  name: string;
  status: 'AVAILABLE' | 'UNAVAILABLE' | string;
  path: string | null;
  required: boolean;
  installed_distros?: string[];
}

export interface SystemInfoResponse {
  service: string;
  version: string;
  environment: string;
  data_source: DataSource;
  runtime: {
    python_version: string;
    platform: string;
    cpu_count: number;
    ram_total_gb: number;
  };
  database_engine: string;
  registered_modules: number;
  security_controls: {
    password_hashing: string;
    auth_mechanism: string;
    rbac_roles: string[];
    rate_limiting: boolean;
    strict_scope_enforcement: boolean;
    audit_hash_chain: string;
  };
  resource_caps: {
    max_workers: number;
    max_sample_size_mb: number;
    max_pcap_size_mb: number;
    max_apk_size_mb: number;
    netwatch_buffer_size: number;
  };
  external_tools: ExternalToolStatus[];
}

export interface ModuleConfigItem {
  id: number;
  module_key: string;
  code: string;
  display_name: string;
  category: string;
  description: string;
  enabled: boolean;
  mode: string;
  route_prefix: string;
  updated_by: string;
  updated_at: string | null;
}

export interface ModulesListResponse {
  data_source: DataSource;
  count: number;
  modules: ModuleConfigItem[];
}

export interface BackendAlertItem {
  id: number;
  module: string;
  title: string;
  severity: Severity;
  status: string;
  source_ip?: string | null;
  target?: string | null;
  description?: string;
  data_source: DataSource;
  acknowledged_by?: string | null;
  acknowledged_at?: string | null;
  created_at: string;
}

export interface AlertsListResponse {
  count: number;
  alerts: BackendAlertItem[];
}

export interface DashboardOverviewResponse {
  data_source: DataSource;
  contains_simulated_data: boolean;
  kpis: {
    total_scans: number;
    total_findings: number;
    open_alerts: number;
    total_alerts: number;
    total_reports: number;
    enabled_modules: number;
    host_ram_percent: number;
  };
  severity_breakdown: Record<Severity, number>;
  recent_alerts: BackendAlertItem[];
}

