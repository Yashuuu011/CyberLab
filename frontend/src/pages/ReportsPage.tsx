import { Download, FileText, RefreshCw } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { DataSourceBadge, SeverityBadge } from '../components/ui/Badges';
import { Panel, StatCard } from '../components/ui/Card';
import { EmptyState, ErrorBanner } from '../components/ui/States';
import {
  extractApiError,
  fetchConsolidatedReport,
  getConsolidatedReportUrl,
  getScanReportUrl,
  type ConsolidatedReportResponse,
} from '../services/api';

const MODULES = [
  { key: '', label: 'All Integrated Modules' },
  { key: 'network_scanner', label: 'Network Scanner' },
  { key: 'web_recon', label: 'Website Reconnaissance' },
  { key: 'vuln_scanner', label: 'Vulnerability Scanner' },
  { key: 'file_analyzer', label: 'File Analyzer' },
  { key: 'traffic_analyzer', label: 'Traffic Analyzer' },
];

export default function ReportsPage() {
  const [moduleFilter, setModuleFilter] = useState('');
  const [report, setReport] = useState<ConsolidatedReportResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadReport = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchConsolidatedReport(moduleFilter || undefined);
      setReport(data);
    } catch (err) {
      setReport(null);
      setError(extractApiError(err).message);
    } finally {
      setLoading(false);
    }
  }, [moduleFilter]);

  useEffect(() => {
    void loadReport();
  }, [loadReport]);

  return (
    <div className="space-y-6">
      <Panel
        title="Consolidated Security Report"
        subtitle="Real DB-generated report with SHA-256 integrity hash"
        action={
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={moduleFilter}
              onChange={(e) => setModuleFilter(e.target.value)}
              className="rounded-lg border border-slate-700 bg-[#080d18] px-3 py-1.5 text-xs text-white focus:border-blue-500 focus:outline-none"
            >
              {MODULES.map((m) => (
                <option key={m.key} value={m.key}>
                  {m.label}
                </option>
              ))}
            </select>
            <button
              type="button"
              onClick={() => void loadReport()}
              disabled={loading}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200 hover:border-blue-500"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              Refresh
            </button>
            <a
              href={getConsolidatedReportUrl('json', moduleFilter || undefined, true)}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-100 hover:border-blue-500"
            >
              <Download className="h-3.5 w-3.5" /> JSON
            </a>
            <a
              href={getConsolidatedReportUrl('html', moduleFilter || undefined, true)}
              className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500"
            >
              <Download className="h-3.5 w-3.5" /> HTML Report
            </a>
          </div>
        }
      >
        {error && <ErrorBanner message={error} />}

        {loading ? (
          <p className="py-8 text-center text-xs text-slate-400">Building consolidated report...</p>
        ) : !report ? (
          <EmptyState
            icon={<FileText className="h-5 w-5" />}
            title="Report unavailable"
            description="Ensure the FastAPI backend is running to generate live reports."
          />
        ) : (
          <div className="space-y-6">
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-[#080d18] px-3 py-2 text-[11px] text-slate-400">
              <span>
                Generated: <strong className="text-slate-200">{new Date(report.generated_at).toLocaleString()}</strong>
              </span>
              <span className="truncate font-mono text-emerald-300">
                SHA-256: {report.sha256_integrity}
              </span>
              <DataSourceBadge source={report.data_source} />
            </div>

            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <StatCard
                label="Scans Included"
                value={report.overview.total_scans}
                sublabel={`Filter: ${report.filter_module}`}
                icon={<FileText className="h-4 w-4" />}
                accent="blue"
              />
              <StatCard
                label="Total Findings"
                value={report.overview.total_findings}
                sublabel="Consolidated across scans"
                icon={<FileText className="h-4 w-4" />}
                accent="amber"
              />
              <StatCard
                label="Completed / Failed"
                value={`${report.overview.status_counts.completed ?? 0} / ${report.overview.status_counts.failed ?? 0}`}
                sublabel="Scan execution outcomes"
                icon={<FileText className="h-4 w-4" />}
                accent="emerald"
              />
              <StatCard
                label="High + Critical"
                value={
                  (report.overview.severity_breakdown.Critical ?? 0) +
                  (report.overview.severity_breakdown.High ?? 0)
                }
                sublabel="Priority findings"
                icon={<FileText className="h-4 w-4" />}
                accent="red"
              />
            </div>

            {/* Individual scan download list */}
            {report.scans.length === 0 ? (
              <EmptyState
                title="No scans match this report filter"
                description="Run a security tool to populate real report entries."
              />
            ) : (
              <div className="space-y-2.5">
                {report.scans.map((s) => (
                  <div
                    key={s.scan_id}
                    className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-[#080d18] p-3 text-xs"
                  >
                    <div>
                      <p className="font-semibold text-white">
                        {s.display_name} — <span className="font-mono text-slate-300">{s.target}</span>
                      </p>
                      <p className="mt-0.5 text-[11px] text-slate-400">
                        {s.scan_id.slice(0, 12)} · {s.findings_count} findings · Status: {s.status}
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      {s.findings[0] && <SeverityBadge severity={s.findings[0].severity} />}
                      <a
                        href={getScanReportUrl(s.scan_id, 'json', true)}
                        className="rounded border border-slate-700 px-2 py-1 text-[11px] text-slate-200 hover:border-blue-500"
                      >
                        JSON
                      </a>
                      <a
                        href={getScanReportUrl(s.scan_id, 'html', true)}
                        className="rounded border border-emerald-500/40 px-2 py-1 text-[11px] text-emerald-300 hover:bg-emerald-500/10"
                      >
                        HTML
                      </a>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </Panel>
    </div>
  );
}

