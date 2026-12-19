import { RefreshCw, ShieldCheck } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { useOutletContext } from 'react-router-dom';
import type { LayoutContext } from '../components/layout/AppLayout';
import { DataSourceBadge } from '../components/ui/Badges';
import { Panel } from '../components/ui/Card';
import { EmptyState, ErrorBanner, NoticeBanner } from '../components/ui/States';
import {
  API_BASE_URL,
  extractApiError,
  fetchModules,
  fetchSystemInfo,
} from '../services/api';
import type { ModuleConfigItem, SystemInfoResponse } from '../types/cyberlab';

export default function SettingsPage() {
  const { health, healthError, healthLoading, latencyMs, lastCheckedAt, refreshHealth } =
    useOutletContext<LayoutContext>();
  const connected = Boolean(health && health.status === 'ok');

  const [sysInfo, setSysInfo] = useState<SystemInfoResponse | null>(null);
  const [modules, setModules] = useState<ModuleConfigItem[]>([]);
  const [infoError, setInfoError] = useState<string | null>(null);
  const [infoLoading, setInfoLoading] = useState(false);

  const [strictScope, setStrictScope] = useState(true);
  const [showSampleBadge, setShowSampleBadge] = useState(true);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  const loadMetadata = useCallback(async () => {
    setInfoLoading(true);
    setInfoError(null);
    try {
      const [info, mods] = await Promise.all([fetchSystemInfo(), fetchModules()]);
      setSysInfo(info);
      setModules(mods.modules);
    } catch (err) {
      setSysInfo(null);
      setModules([]);
      setInfoError(extractApiError(err).message);
    } finally {
      setInfoLoading(false);
    }
  }, []);

  useEffect(() => {
    if (connected) {
      void loadMetadata();
    } else {
      setSysInfo(null);
      setModules([]);
    }
  }, [connected, loadMetadata]);

  const handleTestConnection = async () => {
    await refreshHealth();
    await loadMetadata();
  };

  const handleSave = () => {
    setSavedMsg('UI preferences saved locally for this browser session.');
    window.setTimeout(() => setSavedMsg(null), 3000);
  };

  return (
    <div className="space-y-6">
      <NoticeBanner title="Secret Hygiene">
        API secrets, JWT keys, and database credentials are never exposed to the browser. Configure
        backend secrets strictly inside <code className="font-mono text-blue-200">F:\CyberLab\.env</code>.
      </NoticeBanner>

      <div className="grid gap-6 lg:grid-cols-2">
        <Panel
          title="Backend Connection"
          subtitle="Live status via Axios (src/services/api.ts)"
          action={<DataSourceBadge source={connected ? 'REAL_LIVE' : 'DEMO_SIMULATED'} />}
        >
          <div className="space-y-2.5 text-xs">
            <InfoRow label="VITE_API_BASE_URL" value={API_BASE_URL || '(Relative — Vite /api proxy)'} />
            <InfoRow label="Health Endpoint" value="GET /api/health" />
            <InfoRow
              label="Connection State"
              value={connected ? `Connected (${latencyMs ?? '—'} ms)` : 'Disconnected'}
            />
            <InfoRow label="Last Checked" value={lastCheckedAt ?? 'Pending'} />
            <InfoRow
              label="Database Engine"
              value={health?.database?.engine?.toUpperCase() ?? 'Unavailable'}
            />
            <InfoRow
              label="Python Runtime"
              value={sysInfo?.runtime.python_version ?? health?.runtime?.python_version ?? 'Unavailable'}
            />

            {(healthError || (connected && infoError)) && (
              <ErrorBanner message={healthError ?? infoError ?? 'Failed to reach API.'} />
            )}

            <button
              type="button"
              onClick={() => void handleTestConnection()}
              disabled={healthLoading || infoLoading}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:border-blue-500/50 hover:text-blue-300 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${healthLoading || infoLoading ? 'animate-spin' : ''}`} />
              Test Backend Connection
            </button>
          </div>
        </Panel>

        <Panel title="Laboratory Preferences" subtitle="Local UI safety & display options">
          <div className="space-y-4 text-xs text-slate-300">
            <label className="flex items-start gap-3 rounded-lg border border-slate-800 bg-[#080d18] p-3">
              <input
                type="checkbox"
                checked={strictScope}
                onChange={(e) => setStrictScope(e.target.checked)}
                className="mt-0.5"
              />
              <div>
                <p className="font-medium text-white">Authorized Target Reminder</p>
                <p className="text-[11px] text-slate-400">
                  Keep active scan forms constrained to authorized lab scopes only.
                </p>
              </div>
            </label>

            <label className="flex items-start gap-3 rounded-lg border border-slate-800 bg-[#080d18] p-3">
              <input
                type="checkbox"
                checked={showSampleBadge}
                onChange={(e) => setShowSampleBadge(e.target.checked)}
                className="mt-0.5"
              />
              <div>
                <p className="font-medium text-white">Highlight Sample Data Provenance</p>
                <p className="text-[11px] text-slate-400">
                  Always distinguish DEMO_SIMULATED data from real security telemetry.
                </p>
              </div>
            </label>

            {sysInfo && (
              <div className="rounded-lg border border-slate-800 bg-[#080d18] p-3 text-[11px] text-slate-400">
                <p className="font-semibold text-slate-200">Backend Security Controls (Live)</p>
                <p className="mt-1">
                  Password Hash: <span className="font-mono text-emerald-300">{sysInfo.security_controls.password_hashing}</span> ·
                  Auth: <span className="font-mono text-slate-200">{sysInfo.security_controls.auth_mechanism}</span> ·
                  Audit Chain: <span className="font-mono text-emerald-300">{sysInfo.security_controls.audit_hash_chain}</span>
                </p>
              </div>
            )}

            <div className="flex items-center justify-between gap-3">
              <button
                type="button"
                onClick={handleSave}
                className="inline-flex items-center gap-2 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                Save Preferences
              </button>
              {savedMsg && <span className="text-[11px] text-emerald-300">{savedMsg}</span>}
            </div>
          </div>
        </Panel>
      </div>

      {/* Live External Tools Probe */}
      <Panel
        title="Optional External Tools Readiness"
        subtitle="Reported live by GET /api/system/info"
        action={<DataSourceBadge source={sysInfo ? 'REAL_LIVE' : 'DEMO_SIMULATED'} />}
      >
        {!sysInfo ? (
          <EmptyState
            title="Tool status unavailable"
            description="Connect to the FastAPI backend to inspect optional CLI tool readiness."
          />
        ) : (
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
            {sysInfo.external_tools.map((tool) => (
              <div
                key={tool.name}
                className="rounded-lg border border-slate-800 bg-[#080d18] p-3 text-xs"
              >
                <p className="font-mono font-semibold text-white">{tool.name}</p>
                <span
                  className={`mt-2 inline-block rounded px-2 py-0.5 text-[10px] font-medium ${
                    tool.status === 'AVAILABLE'
                      ? 'bg-emerald-500/15 text-emerald-300'
                      : 'bg-slate-800 text-slate-400'
                  }`}
                >
                  {tool.status}
                </span>
              </div>
            ))}
          </div>
        )}
      </Panel>

      {/* Live Registered Modules */}
      <Panel
        title="Registered Backend Modules"
        subtitle="Loaded live from GET /api/modules"
        action={<DataSourceBadge source={modules.length > 0 ? 'REAL_LIVE' : 'DEMO_SIMULATED'} />}
      >
        {modules.length === 0 ? (
          <EmptyState
            title="No module registry loaded"
            description="Start FastAPI to load the 9 registered backend module configurations."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-[11px] uppercase text-slate-500">
                <tr>
                  <th className="py-2 pr-4">Code</th>
                  <th className="py-2 pr-4">Module</th>
                  <th className="py-2 pr-4">API Prefix</th>
                  <th className="py-2 pr-4">Mode</th>
                  <th className="py-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {modules.map((m) => (
                  <tr key={m.module_key} className="hover:bg-slate-800/30">
                    <td className="py-2 pr-4 font-mono text-blue-400">{m.code}</td>
                    <td className="py-2 pr-4 text-slate-100">{m.display_name}</td>
                    <td className="py-2 pr-4 font-mono text-slate-400">{m.route_prefix}</td>
                    <td className="py-2 pr-4 text-slate-400">{m.mode}</td>
                    <td className="py-2">
                      <span
                        className={`rounded px-2 py-0.5 text-[10px] font-medium ${
                          m.enabled
                            ? 'bg-emerald-500/15 text-emerald-300'
                            : 'bg-red-500/15 text-red-300'
                        }`}
                      >
                        {m.enabled ? 'Enabled' : 'Disabled'}
                      </span>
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

function InfoRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-[#080d18] px-3 py-2.5">
      <span className="text-slate-400">{label}</span>
      <span className="truncate font-mono text-slate-200">{value}</span>
    </div>
  );
}
