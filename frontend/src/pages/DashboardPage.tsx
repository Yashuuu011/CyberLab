import {
  Activity,
  ArrowRight,
  CheckCircle2,
  FileSearch,
  Globe,
  Radar,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { Link, useOutletContext } from 'react-router-dom';
import {
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
} from 'recharts';
import type { LayoutContext } from '../components/layout/AppLayout';
import { DataSourceBadge, StatusPill } from '../components/ui/Badges';
import { Panel, StatCard } from '../components/ui/Card';
import { EmptyState, ErrorBanner } from '../components/ui/States';
import {
  extractApiError,
  fetchUnifiedDashboard,
  type UnifiedDashboardResponse,
} from '../services/api';

const SEVERITY_COLORS: Record<string, string> = {
  Critical: '#ef4444',
  High: '#f97316',
  Medium: '#eab308',
  Low: '#38bdf8',
  Informational: '#64748b',
};

const MODULE_ICONS: Record<string, typeof Radar> = {
  network_scanner: Radar,
  web_recon: Globe,
  vuln_scanner: ShieldAlert,
  file_analyzer: FileSearch,
  traffic_analyzer: Activity,
};

export default function DashboardPage() {
  const { health, healthError, healthLoading, latencyMs, lastCheckedAt, refreshHealth } =
    useOutletContext<LayoutContext>();
  const connected = Boolean(health && health.status === 'ok');

  const [dashboard, setDashboard] = useState<UnifiedDashboardResponse | null>(null);
  const [dataError, setDataError] = useState<string | null>(null);
  const [dataLoading, setDataLoading] = useState(false);

  const loadDashboard = useCallback(async () => {
    setDataLoading(true);
    setDataError(null);
    try {
      const data = await fetchUnifiedDashboard();
      setDashboard(data);
    } catch (err) {
      setDashboard(null);
      setDataError(extractApiError(err).message);
    } finally {
      setDataLoading(false);
    }
  }, []);

  useEffect(() => {
    if (connected) {
      void loadDashboard();
    } else {
      setDashboard(null);
    }
  }, [connected, loadDashboard]);

  const handleRefresh = async () => {
    await refreshHealth();
    await loadDashboard();
  };

  const sevData = dashboard
    ? dashboard.severity_distribution.map((item) => ({
        name: item.severity,
        count: item.count,
        color: SEVERITY_COLORS[item.severity] ?? '#64748b',
      }))
    : [];
  const hasFindings = sevData.some((s) => s.count > 0);

  return (
    <div className="space-y-6">
      {/* Live Backend Connection Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-[#0c1322] px-4 py-3">
        <div className="flex items-center gap-2.5 text-xs text-slate-300">
          <ShieldCheck
            className={`h-4 w-4 ${connected ? 'text-emerald-400' : 'text-red-400'}`}
          />
          <span>
            <strong className="text-white">Unified Platform Status:</strong>{' '}
            {healthLoading && !health
              ? 'Connecting to FastAPI backend...'
              : connected
                ? `Connected (${latencyMs !== null ? `${latencyMs} ms` : 'OK'}) · Live DB Telemetry`
                : 'Disconnected from Backend API'}
          </span>
          {lastCheckedAt && (
            <span className="hidden font-mono text-[11px] text-slate-500 sm:inline">
              · Checked {lastCheckedAt}
            </span>
          )}
        </div>

        <div className="flex items-center gap-2">
          {connected && <DataSourceBadge source="REAL_LIVE" />}
          <button
            type="button"
            onClick={() => void handleRefresh()}
            disabled={healthLoading || dataLoading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-slate-200 transition hover:border-blue-500/50 hover:text-blue-300 disabled:opacity-50"
          >
            <RefreshCw className={`h-3 w-3 ${healthLoading || dataLoading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {(healthError || (connected && dataError)) && (
        <ErrorBanner message={healthError ?? dataError ?? 'Unable to load dashboard data.'} />
      )}

      {/* Live Metrics KPI Grid */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
        <StatCard
          label="Total Scans"
          value={dashboard ? dashboard.metrics.total_scans : '—'}
          sublabel="Persisted unified records"
          icon={<Radar className="h-4 w-4" />}
          accent="blue"
        />
        <StatCard
          label="Active Scans"
          value={dashboard ? dashboard.metrics.active_scans : '—'}
          sublabel="Queued or running"
          icon={<Activity className="h-4 w-4" />}
          accent="blue"
        />
        <StatCard
          label="Completed Scans"
          value={dashboard ? dashboard.metrics.completed_scans : '—'}
          sublabel="Finished successfully"
          icon={<CheckCircle2 className="h-4 w-4" />}
          accent="emerald"
        />
        <StatCard
          label="Failed Scans"
          value={dashboard ? dashboard.metrics.failed_scans : '—'}
          sublabel={dashboard ? `${dashboard.metrics.cancelled_scans} cancelled` : 'Awaiting backend'}
          icon={<XCircle className="h-4 w-4" />}
          accent="red"
        />
        <StatCard
          label="Total Findings"
          value={dashboard ? dashboard.metrics.total_findings : '—'}
          sublabel="Normalized 5-tier severity"
          icon={<ShieldAlert className="h-4 w-4" />}
          accent="amber"
        />
      </div>

      {/* Integrated Module Status */}
      <Panel
        title="Integrated Security Modules"
        subtitle="Live operational status from GET /api/unified/dashboard"
        action={dashboard && <DataSourceBadge source={dashboard.data_source} />}
      >
        {!dashboard ? (
          <EmptyState
            title={connected ? 'Loading module status...' : 'Backend offline'}
            description="Connect FastAPI to display live status and scan counts for all 5 integrated modules."
          />
        ) : (
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
            {dashboard.module_status.map((mod) => {
              const Icon = MODULE_ICONS[mod.module_name] ?? Radar;
              return (
                <Link
                  key={mod.module_name}
                  to={mod.frontend_path}
                  className="group flex flex-col justify-between rounded-lg border border-slate-800 bg-[#080d18] p-3.5 transition hover:border-blue-500/50 hover:bg-blue-500/5"
                >
                  <div>
                    <div className="flex items-center justify-between">
                      <Icon className="h-4 w-4 text-blue-400" />
                      <StatusPill status={mod.operational_status === 'running' ? 'running' : 'completed'} />
                    </div>
                    <p className="mt-2.5 text-xs font-semibold text-slate-100">{mod.display_name}</p>
                    <p className="mt-1 text-[11px] text-slate-400">
                      {mod.total_scans} total · {mod.active_scans} active · {mod.failed_scans} failed
                    </p>
                  </div>
                  <span className="mt-3 inline-flex items-center gap-1 text-[11px] text-blue-400 transition-transform group-hover:translate-x-0.5">
                    Open tool <ArrowRight className="h-3 w-3" />
                  </span>
                </Link>
              );
            })}
          </div>
        )}
      </Panel>

      {/* Severity Distribution + Recent Activity */}
      <div className="grid gap-6 lg:grid-cols-3">
        <Panel
          title="Severity Distribution"
          subtitle="Critical · High · Medium · Low · Informational"
          action={dashboard && <DataSourceBadge source="REAL_LIVE" />}
        >
          {!dashboard ? (
            <EmptyState
              title="No live data"
              description="Connect to FastAPI to inspect real finding severities."
            />
          ) : (
            <>
              <div className="h-48 w-full">
                {hasFindings ? (
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={sevData.filter((s) => s.count > 0)}
                        dataKey="count"
                        nameKey="name"
                        cx="50%"
                        cy="50%"
                        innerRadius={45}
                        outerRadius={72}
                        paddingAngle={2}
                      >
                        {sevData
                          .filter((s) => s.count > 0)
                          .map((entry) => (
                            <Cell key={entry.name} fill={entry.color} />
                          ))}
                      </Pie>
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#0f172a',
                          border: '1px solid #334155',
                          borderRadius: '8px',
                          fontSize: '12px',
                        }}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                ) : (
                  <div className="flex h-full items-center justify-center text-xs text-slate-500">
                    Zero findings stored yet. Run a tool to populate real metrics.
                  </div>
                )}
              </div>
              <div className="mt-2 space-y-1.5 text-[11px]">
                {sevData.map((item) => (
                  <div
                    key={item.name}
                    className="flex items-center justify-between rounded bg-slate-900/70 px-2.5 py-1"
                  >
                    <span className="flex items-center gap-2 text-slate-300">
                      <span className="h-2 w-2 rounded-full" style={{ backgroundColor: item.color }} />
                      {item.name}
                    </span>
                    <span className="font-mono text-slate-200">{item.count}</span>
                  </div>
                ))}
              </div>
            </>
          )}
        </Panel>

        <Panel
          title="Recent Activity Log"
          subtitle="Real audit events from activity_logs"
          action={dashboard && <DataSourceBadge source="REAL_LIVE" />}
          className="lg:col-span-2"
        >
          {!dashboard ? (
            <EmptyState
              title="Activity stream unavailable"
              description="Reconnect to the FastAPI backend to load live platform activity."
            />
          ) : dashboard.recent_activity.length === 0 ? (
            <EmptyState
              title="No activity recorded"
              description="Actions performed across the 5 security modules will appear here."
            />
          ) : (
            <div className="space-y-2">
              {dashboard.recent_activity.map((ev) => (
                <div
                  key={ev.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-[#080d18] px-3 py-2.5 text-xs"
                >
                  <div>
                    <p className="font-mono text-slate-100">{ev.action}</p>
                    <p className="mt-0.5 text-[11px] text-slate-400">
                      Module: <span className="font-mono text-blue-300">{ev.module}</span> ·{' '}
                      {new Date(ev.timestamp).toLocaleString()}
                    </p>
                  </div>
                  <span
                    className={`rounded px-2 py-0.5 font-mono text-[10px] uppercase ${
                      ev.status === 'success'
                        ? 'bg-emerald-500/15 text-emerald-300'
                        : ev.status === 'error' || ev.status === 'blocked'
                          ? 'bg-red-500/15 text-red-300'
                          : 'bg-slate-800 text-slate-300'
                    }`}
                  >
                    {ev.status}
                  </span>
                </div>
              ))}
            </div>
          )}
        </Panel>
      </div>

      {/* Recent Scans Table */}
      <Panel
        title="Recent Unified Scans"
        subtitle="Real scan records persisted across all 5 modules"
        action={
          <div className="flex items-center gap-3 text-xs">
            <Link to="/reports" className="text-emerald-400 hover:text-emerald-300">
              Reports →
            </Link>
            <Link to="/scan-history" className="text-blue-400 hover:text-blue-300">
              Full history →
            </Link>
          </div>
        }
      >
        {!dashboard || dashboard.recent_scans.length === 0 ? (
          <EmptyState
            title="No scans persisted yet"
            description="Launch any tool from the sidebar to generate live scan history and findings."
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
                  <th className="py-2">Created</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {dashboard.recent_scans.map((s) => (
                  <tr key={s.scan_id} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-4 font-mono text-slate-300">
                      {s.scan_id.slice(0, 12)}
                    </td>
                    <td className="py-2.5 pr-4 text-slate-100">{s.display_name}</td>
                    <td className="py-2.5 pr-4 font-mono text-slate-400">{s.target}</td>
                    <td className="py-2.5 pr-4">
                      <StatusPill status={s.status} />
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-slate-200">{s.findings_count}</td>
                    <td className="py-2.5 font-mono text-[11px] text-slate-500">
                      {new Date(s.created_at).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}
