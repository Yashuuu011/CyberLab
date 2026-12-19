import axios, { AxiosError, AxiosInstance, AxiosRequestConfig } from 'axios';
import type {
  AlertsListResponse,
  BackendHealth,
  DashboardOverviewResponse,
  ModulesListResponse,
  SystemInfoResponse,
} from '../types/cyberlab';

export const API_BASE_URL: string = (import.meta.env.VITE_API_BASE_URL ?? '').replace(/\/+$/, '');

export const HEALTH_POLL_MS: number = Math.max(
  5000,
  Number(import.meta.env.VITE_HEALTH_POLL_MS ?? 10000) || 10000,
);

export const apiClient: AxiosInstance = axios.create({
  baseURL: API_BASE_URL,
  timeout: 15000,
  headers: {
    Accept: 'application/json',
    'Content-Type': 'application/json',
  },
});

export interface ApiErrorInfo {
  message: string;
  status?: number;
  code?: string;
  isNetworkError: boolean;
}

export function extractApiError(error: unknown): ApiErrorInfo {
  if (axios.isAxiosError(error)) {
    const axiosErr = error as AxiosError<{
      error?: { code?: string; message?: string };
      detail?: string;
    }>;
    if (axiosErr.code === 'ECONNABORTED') {
      return {
        message: 'Backend request timed out. Check if FastAPI is responsive.',
        code: 'TIMEOUT',
        isNetworkError: true,
      };
    }
    if (!axiosErr.response) {
      const target = API_BASE_URL || 'configured API proxy';
      return {
        message: `Cannot reach backend API at ${target}. Verify FastAPI is running and CORS allows this origin.`,
        code: 'NETWORK_ERROR',
        isNetworkError: true,
      };
    }
    const payload = axiosErr.response.data;
    const msg =
      payload?.error?.message ||
      (typeof payload?.detail === 'string' ? payload.detail : undefined) ||
      `Request failed with HTTP ${axiosErr.response.status}`;
    return {
      message: msg,
      status: axiosErr.response.status,
      code: payload?.error?.code,
      isNetworkError: false,
    };
  }
  if (error instanceof Error) {
    return { message: error.message, isNetworkError: false };
  }
  return { message: 'An unexpected error occurred.', isNetworkError: false };
}

export async function apiGet<T>(url: string, config?: AxiosRequestConfig): Promise<T> {
  const { data } = await apiClient.get<T>(url, config);
  return data;
}

export async function apiPost<TResponse, TBody = unknown>(
  url: string,
  body: TBody,
  config?: AxiosRequestConfig,
): Promise<TResponse> {
  const { data } = await apiClient.post<TResponse>(url, body, config);
  return data;
}

export async function fetchBackendHealth(): Promise<{
  health: BackendHealth;
  latencyMs: number;
}> {
  const started = performance.now();
  const health = await apiGet<BackendHealth>('/api/health');
  const latencyMs = Math.round(performance.now() - started);
  return { health, latencyMs };
}

export async function fetchSystemInfo(): Promise<SystemInfoResponse> {
  return apiGet<SystemInfoResponse>('/api/system/info');
}

export async function fetchModules(): Promise<ModulesListResponse> {
  return apiGet<ModulesListResponse>('/api/modules');
}

export async function fetchDashboardOverview(
  includeSimulated = true,
): Promise<DashboardOverviewResponse> {
  return apiGet<DashboardOverviewResponse>('/api/dashboard/overview', {
    params: { include_simulated: includeSimulated },
  });
}

export async function fetchAlerts(limit = 10): Promise<AlertsListResponse> {
  return apiGet<AlertsListResponse>('/api/alerts', { params: { limit } });
}

// ---------------------------------------------------------------------------
// Phase 7 Live Tool API Functions
// ---------------------------------------------------------------------------

export interface NetworkHostResult {
  ip: string;
  hostname: string | null;
  mac_address: string | null;
  status: string;
  open_ports: number[];
  discovery_method: string;
}

export interface NetworkDiscoveryResponse {
  scan_id: number;
  subnet: string;
  status: string;
  data_source: 'REAL_LIVE';
  hosts_checked: number;
  active_host_count: number;
  duration_seconds: number;
  hosts: NetworkHostResult[];
  started_at: string;
  completed_at: string;
}

export async function runNetworkDiscovery(payload: {
  subnet: string;
  probe_ports: number[];
  timeout_seconds: number;
  max_hosts: number;
}): Promise<NetworkDiscoveryResponse> {
  return apiPost<NetworkDiscoveryResponse>('/api/tools/network/discover', payload, {
    timeout: 30000,
  });
}

export interface WebReconResponse {
  scan_id: number;
  data_source: 'REAL_LIVE';
  url: string;
  hostname: string;
  scheme: string;
  port: number;
  http_status: number | null;
  http_error: string | null;
  dns: {
    resolved_ips: string[];
    records: Record<string, string[]>;
  };
  tls: {
    tls_enabled: boolean;
    protocol?: string;
    cipher?: string;
    subject_cn?: string;
    issuer_cn?: string;
    not_after?: string;
    verified?: boolean;
    error?: string;
    note?: string;
  };
  security_headers: { header: string; present: boolean; value: string | null }[];
  server_technologies: string[];
  response_header_count: number;
}

export async function runWebRecon(payload: {
  url: string;
  check_dns: boolean;
  check_tls: boolean;
}): Promise<WebReconResponse> {
  return apiPost<WebReconResponse>('/api/tools/web-recon/analyze', payload, { timeout: 25000 });
}

export interface VulnFinding {
  title: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  category: string;
  description: string;
  recommendation: string;
  evidence: Record<string, unknown>;
}

export interface VulnAssessmentResponse {
  scan_id: number;
  data_source: 'REAL_LIVE';
  url: string;
  http_status: number | null;
  http_error: string | null;
  findings_count: number;
  severity_counts: Record<string, number>;
  findings: VulnFinding[];
}

export async function runVulnAssessment(payload: { url: string }): Promise<VulnAssessmentResponse> {
  return apiPost<VulnAssessmentResponse>('/api/tools/vuln-scanner/assess', payload, {
    timeout: 25000,
  });
}

export interface FileAnalysisResponse {
  scan_id: number;
  data_source: 'REAL_IMPORTED';
  quarantine_id: string;
  file_name: string;
  size_bytes: number;
  file_type: string;
  entropy: number;
  hashes: { md5: string; sha1: string; sha256: string };
  printable_string_count: number;
  sample_strings: string[];
  pe_analysis: {
    available: boolean;
    machine?: string;
    number_of_sections?: number;
    entry_point?: string;
    sections?: { name: string; virtual_size: number; raw_size: number; entropy: number }[];
    packer_section_hits?: string[];
    imported_dlls?: string[];
    notable_api_imports?: string[];
    error?: string;
  } | null;
  indicators: { title: string; severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO'; category: string; description: string }[];
  risk_score: number;
  executed_on_host: boolean;
}

export async function uploadFileForAnalysis(file: File): Promise<FileAnalysisResponse> {
  const form = new FormData();
  form.append('file', file);
  const { data } = await apiClient.post<FileAnalysisResponse>('/api/tools/file-analyzer/upload', form, {
    headers: { 'Content-Type': 'multipart/form-data' },
    timeout: 30000,
  });
  return data;
}

export interface TrafficAnalysisResponse {
  scan_id: number;
  data_source: 'REAL_IMPORTED';
  file_name: string;
  capture_format: string;
  packet_count: number;
  total_bytes: number;
  protocols: { protocol: string; packets: number }[];
  top_src_ips: { ip: string; packets: number }[];
  top_dst_ips: { ip: string; packets: number }[];
  top_dst_ports: { port: number; packets: number }[];
  dns_queries: string[];
  sample_packets: {
    protocol: string;
    src_ip: string;
    dst_ip: string;
    src_port: number | null;
    dst_port: number | null;
    length: number;
  }[];
  anomalies: { title: string; severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO'; category: string; description: string }[];
}

export async function uploadPcapForAnalysis(file: File): Promise<TrafficAnalysisResponse> {
  const form = new FormData();
  form.append('file', file);
  const { data } = await apiClient.post<TrafficAnalysisResponse>(
    '/api/tools/traffic-analyzer/upload',
    form,
    { headers: { 'Content-Type': 'multipart/form-data' }, timeout: 30000 },
  );
  return data;
}

export interface DbScanRecord {
  id: number;
  scan_type: string;
  target: string;
  status: string;
  lab_target_id: number | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
}

export async function fetchDbScans(limit = 50): Promise<{ count: number; scans: DbScanRecord[] }> {
  return apiGet<{ count: number; scans: DbScanRecord[] }>('/api/db/scans', { params: { limit } });
}

// ---------------------------------------------------------------------------
// Phase 8 Unified Platform, Scan Manager & Reporting APIs
// ---------------------------------------------------------------------------

export interface UnifiedFinding {
  finding_id: number | string;
  title: string;
  description: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';
  category: string;
  evidence: Record<string, unknown>;
  recommendation: string;
  timestamp: string;
}

export interface UnifiedScanRecord {
  scan_id: string;
  db_id: number;
  module_name: string;
  display_name: string;
  target: string;
  status: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled';
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
  summary: Record<string, unknown>;
  error_message: string;
  findings_count: number;
  findings: UnifiedFinding[];
}

export interface UnifiedModuleStatus {
  module_name: string;
  display_name: string;
  description: string;
  route_prefix: string;
  frontend_path: string;
  input_mode: 'json' | 'upload';
  requires_scope_allowlist: boolean;
  operational_status: 'ready' | 'running';
  total_scans: number;
  active_scans: number;
  completed_scans: number;
  failed_scans: number;
  last_run_at: string | null;
}

export interface UnifiedActivityItem {
  id: number;
  action: string;
  module: string;
  status: string;
  details: Record<string, unknown>;
  timestamp: string;
}

export interface UnifiedDashboardResponse {
  data_source: 'REAL_LIVE';
  metrics: {
    total_scans: number;
    active_scans: number;
    completed_scans: number;
    failed_scans: number;
    cancelled_scans: number;
    total_findings: number;
  };
  severity_distribution: { severity: string; count: number }[];
  severity_map: Record<string, number>;
  module_status: UnifiedModuleStatus[];
  recent_scans: UnifiedScanRecord[];
  recent_activity: UnifiedActivityItem[];
}

export interface ConsolidatedReportResponse {
  report_type: string;
  filter_module: string;
  generated_at: string;
  data_source: 'REAL_LIVE';
  sha256_integrity: string;
  overview: {
    total_scans: number;
    status_counts: Record<string, number>;
    total_findings: number;
    severity_breakdown: Record<string, number>;
  };
  scans: UnifiedScanRecord[];
}

export async function fetchUnifiedDashboard(): Promise<UnifiedDashboardResponse> {
  return apiGet<UnifiedDashboardResponse>('/api/unified/dashboard');
}

export async function fetchUnifiedScans(params?: {
  module_name?: string;
  status?: string;
  q?: string;
  limit?: number;
}): Promise<{ data_source: 'REAL_LIVE'; count: number; scans: UnifiedScanRecord[] }> {
  return apiGet('/api/unified/scans', { params });
}

export async function fetchUnifiedScanDetail(scanRef: string): Promise<UnifiedScanRecord> {
  return apiGet<UnifiedScanRecord>(`/api/unified/scans/${encodeURIComponent(scanRef)}`);
}

export async function cancelUnifiedScan(scanRef: string): Promise<UnifiedScanRecord> {
  return apiPost<UnifiedScanRecord>(`/api/unified/scans/${encodeURIComponent(scanRef)}/cancel`, {});
}

export async function fetchConsolidatedReport(
  moduleName?: string,
): Promise<ConsolidatedReportResponse> {
  return apiGet<ConsolidatedReportResponse>('/api/unified/reports/consolidated', {
    params: {
      ...(moduleName ? { module_name: moduleName } : {}),
      format: 'json',
    },
  });
}

export function getScanReportUrl(scanRef: string, format: 'json' | 'html', download = true): string {
  return `${API_BASE_URL}/api/unified/reports/scan/${encodeURIComponent(scanRef)}?format=${format}&download=${download}`;
}

export function getConsolidatedReportUrl(
  format: 'json' | 'html',
  moduleName?: string,
  download = true,
): string {
  const qs = new URLSearchParams({ format, download: String(download) });
  if (moduleName) qs.set('module_name', moduleName);
  return `${API_BASE_URL}/api/unified/reports/consolidated?${qs.toString()}`;
}
