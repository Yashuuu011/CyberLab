import { Ban, Download, Eye, History, RefreshCw, Search, Trash2, X } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { DataSourceBadge, SeverityBadge, StatusPill } from '../components/ui/Badges';
import { Panel } from '../components/ui/Card';
import { EmptyState, ErrorBanner } from '../components/ui/States';
import {
  cancelUnifiedScan,
  deleteUnifiedScan,
  extractApiError,
  fetchUnifiedScanDetail,
  fetchUnifiedScans,
  getScanReportUrl,
  type UnifiedScanRecord,
} from '../services/api';

const MODULES = [
  { key: '', label: 'All Modules' },
  { key: 'network_scanner', label: 'Network Scanner' },
  { key: 'web_recon', label: 'Website Reconnaissance' },
  { key: 'vuln_scanner', label: 'Vulnerability Scanner' },
  { key: 'file_analyzer', label: 'File Analyzer' },
  { key: 'traffic_analyzer', label: 'Traffic Analyzer' },
];

export default function ScanHistoryPage() {
  const [scans, setScans] = useState<UnifiedScanRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [moduleFilter, setModuleFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [selected, setSelected] = useState<UnifiedScanRecord | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  const loadHistory = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const resp = await fetchUnifiedScans({
        module_name: moduleFilter || undefined,
        status: statusFilter || undefined,
        q: query.trim() || undefined,
        limit: 100,
      });
      setScans(resp.scans);
    } catch (err) {
      setError(extractApiError(err).message);
      setScans([]);
    } finally {
      setLoading(false);
    }
  }, [moduleFilter, statusFilter, query]);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory]);

  const handleInspect = async (scanRef: string) => {
    setDetailLoading(true);
    setError(null);
    try {
      const detail = await fetchUnifiedScanDetail(scanRef);
      setSelected(detail);
    } catch (err) {
      setError(extractApiError(err).message);
    } finally {
      setDetailLoading(false);
    }
  };

  const handleCancel = async (scanRef: string) => {
    try {
      const updated = await cancelUnifiedScan(scanRef);
      if (selected && selected.scan_id === updated.scan_id) {
        setSelected(updated);
      }
      await loadHistory();
    } catch (err) {
      setError(extractApiError(err).message);
    }
  };

  const handleDelete = async (scanRef: string) => {
    setError(null);
    try {
      await deleteUnifiedScan(scanRef);
      if (selected && selected.scan_id === scanRef) {
        setSelected(null);
      }
      await loadHistory();
    } catch (err) {
      setError(extractApiError(err).message);
    }
  };

  return (
    <div className="space-y-6">
      <Panel
        title="Unified Scan History"
        subtitle="Searchable lifecycle records from GET /api/unified/scans"
        action={
          <div className="flex items-center gap-2">
            <DataSourceBadge source="REAL_LIVE" />
            <button
              type="button"
              onClick={() => void loadHistory()}
              disabled={loading}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-200 hover:border-blue-500/50"
            >
              <RefreshCw className={`h-3 w-3 ${loading ? 'animate-spin' : ''}`} />
              Refresh
            </button>
          </div>
        }
      >
        <div className="mb-4 flex flex-wrap items-center gap-3">
          <div className="relative min-w-[220px] flex-1">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-500" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search by scan ID, target, or module..."
              className="w-full rounded-lg border border-slate-700 bg-[#080d18] py-2 pl-8 pr-3 text-xs text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none"
            />
          </div>
          <select
            value={moduleFilter}
            onChange={(e) => setModuleFilter(e.target.value)}
            className="rounded-lg border border-slate-700 bg-[#080d18] px-3 py-2 text-xs text-white focus:border-blue-500 focus:outline-none"
          >
            {MODULES.map((m) => (
              <option key={m.key} value={m.key}>
                {m.label}
              </option>
            ))}
          </select>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="rounded-lg border border-slate-700 bg-[#080d18] px-3 py-2 text-xs text-white focus:border-blue-500 focus:outline-none"
          >
            <option value="">All Statuses</option>
            <option value="queued">Queued</option>
            <option value="running">Running</option>
            <option value="completed">Completed</option>
            <option value="failed">Failed</option>
            <option value="cancelled">Cancelled</option>
          </select>
        </div>

        {error && (
          <div className="mb-4">
            <ErrorBanner message={error} />
          </div>
        )}

        {loading ? (
          <p className="py-8 text-center text-xs text-slate-400">Loading unified scan history...</p>
        ) : scans.length === 0 ? (
          <EmptyState
            icon={<History className="h-5 w-5" />}
            title="No matching scans found"
            description="Adjust your filters or run any of the 5 integrated security tools."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-[11px] uppercase text-slate-500">
                <tr>
                  <th className="py-2 pr-4">Scan ID</th>
                  <th className="py-2 pr-4">Module</th>
                  <th className="py-2 pr-4">Target</th>
                  <th className="py-2 pr-4">Status</th>
                  <th className="py-2 pr-4">Findings</th>
                  <th className="py-2 pr-4">Created</th>
                  <th className="py-2">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {scans.map((s) => (
                  <tr key={s.scan_id} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-4 font-mono text-slate-300">
                      {s.scan_id.slice(0, 12)}
                    </td>
                    <td className="py-2.5 pr-4 text-blue-300">{s.display_name}</td>
                    <td className="py-2.5 pr-4 font-mono text-slate-200">{s.target}</td>
                    <td className="py-2.5 pr-4">
                      <StatusPill status={s.status} />
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-slate-200">{s.findings_count}</td>
                    <td className="py-2.5 pr-4 font-mono text-[11px] text-slate-500">
                      {new Date(s.created_at).toLocaleString()}
                    </td>
                    <td className="py-2.5">
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => void handleInspect(s.scan_id)}
                          className="inline-flex items-center gap-1 rounded border border-slate-700 px-2 py-1 text-[11px] text-slate-200 hover:border-blue-500"
                        >
                          <Eye className="h-3 w-3" /> View
                        </button>
                        {(s.status === 'queued' || s.status === 'running') ? (
                          <button
                            type="button"
                            onClick={() => void handleCancel(s.scan_id)}
                            className="inline-flex items-center gap-1 rounded border border-red-500/40 px-2 py-1 text-[11px] text-red-300 hover:bg-red-500/10"
                          >
                            <Ban className="h-3 w-3" /> Cancel
                          </button>
                        ) : (
                          <button
                            type="button"
                            onClick={() => void handleDelete(s.scan_id)}
                            className="inline-flex items-center gap-1 rounded border border-red-500/30 px-2 py-1 text-[11px] text-red-300 hover:bg-red-500/10"
                            title="Delete scan record"
                          >
                            <Trash2 className="h-3 w-3" /> Delete
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {/* Selected Unified Scan Detail Inspector */}
      {(detailLoading || selected) && (
        <Panel
          title={selected ? `Scan Detail — ${selected.display_name}` : 'Loading scan detail...'}
          subtitle={selected ? `${selected.scan_id} · Target: ${selected.target}` : undefined}
          action={
            selected && (
              <div className="flex items-center gap-2">
                <a
                  href={getScanReportUrl(selected.scan_id, 'json', true)}
                  className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-200 hover:border-blue-500"
                >
                  <Download className="h-3 w-3" /> JSON
                </a>
                <a
                  href={getScanReportUrl(selected.scan_id, 'html', true)}
                  className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1 text-[11px] text-emerald-300 hover:bg-emerald-500/20"
                >
                  <Download className="h-3 w-3" /> HTML
                </a>
                <button
                  type="button"
                  onClick={() => setSelected(null)}
                  className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
                  aria-label="Close detail view"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            )
          }
        >
          {detailLoading || !selected ? (
            <p className="py-6 text-center text-xs text-slate-400">Loading standardized scan result...</p>
          ) : (
            <div className="space-y-4">
              {selected.error_message && <ErrorBanner message={selected.error_message} />}
              {selected.findings.length === 0 ? (
                <p className="text-xs text-slate-400">No findings associated with this scan.</p>
              ) : (
                <div className="space-y-2.5">
                  {selected.findings.map((f) => (
                    <div
                      key={String(f.finding_id)}
                      className="rounded-lg border border-slate-800 bg-[#080d18] p-3 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <p className="font-semibold text-white">{f.title}</p>
                        <SeverityBadge severity={f.severity} />
                      </div>
                      <p className="mt-1 text-slate-400">{f.description}</p>
                      {f.recommendation && (
                        <p className="mt-2 rounded bg-emerald-500/5 px-2 py-1 text-[11px] text-emerald-300">
                          <strong>Recommendation:</strong> {f.recommendation}
                        </p>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </Panel>
      )}
    </div>
  );
}
