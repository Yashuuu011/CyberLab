import { KeyRound, LogOut, Plus, RefreshCw, ShieldCheck, Trash2 } from 'lucide-react';
import { FormEvent, useCallback, useEffect, useState } from 'react';
import { useOutletContext } from 'react-router-dom';
import type { LayoutContext } from '../components/layout/AppLayout';
import { DataSourceBadge } from '../components/ui/Badges';
import { Panel } from '../components/ui/Card';
import { EmptyState, ErrorBanner, NoticeBanner } from '../components/ui/States';
import {
  addAuthorizedTarget,
  deleteAuthorizedTarget,
  extractApiError,
  fetchAuthorizedTargets,
  fetchBackendSettings,
  fetchModules,
  fetchSystemInfo,
  loginUser,
  saveBackendSetting,
  type AuthorizedTargetItem,
  type StoredSettingItem,
} from '../services/api';
import type { ModuleConfigItem, SystemInfoResponse } from '../types/cyberlab';

export default function SettingsPage() {
  const {
    health,
    healthError,
    healthLoading,
    latencyMs,
    lastCheckedAt,
    wsConnected,
    apiBaseUrl,
    authUser,
    refreshHealth,
    updateApiBaseUrl,
    restoreDefaultApiUrl,
    setAuthUser,
    logout,
  } = useOutletContext<LayoutContext>();

  const connected = Boolean(health && health.status === 'ok');

  // Runtime Backend URL
  const [urlInput, setUrlInput] = useState(apiBaseUrl);
  const [urlMsg, setUrlMsg] = useState<string | null>(null);

  // Auth login state
  const [loginUsername, setLoginUsername] = useState('');
  const [loginPassword, setLoginPassword] = useState('');
  const [loginBusy, setLoginBusy] = useState(false);
  const [loginErr, setLoginErr] = useState<string | null>(null);

  // System metadata
  const [sysInfo, setSysInfo] = useState<SystemInfoResponse | null>(null);
  const [modules, setModules] = useState<ModuleConfigItem[]>([]);
  const [infoError, setInfoError] = useState<string | null>(null);
  const [infoLoading, setInfoLoading] = useState(false);

  // Authorized targets CRUD
  const [targets, setTargets] = useState<AuthorizedTargetItem[]>([]);
  const [newTarget, setNewTarget] = useState('');
  const [newTargetType, setNewTargetType] = useState<'host' | 'ip' | 'cidr' | 'domain'>('domain');
  const [newTargetDesc, setNewTargetDesc] = useState('');
  const [targetErr, setTargetErr] = useState<string | null>(null);
  const [targetMsg, setTargetMsg] = useState<string | null>(null);

  // Real DB Settings editor
  const [dbSettings, setDbSettings] = useState<StoredSettingItem[]>([]);
  const [settingKey, setSettingKey] = useState('lab_banner_note');
  const [settingVal, setSettingVal] = useState('');
  const [settingMsg, setSettingMsg] = useState<string | null>(null);
  const [settingErr, setSettingErr] = useState<string | null>(null);

  useEffect(() => {
    setUrlInput(apiBaseUrl);
  }, [apiBaseUrl]);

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

  const loadProtectedData = useCallback(async () => {
    if (!connected || !authUser) {
      setTargets([]);
      setDbSettings([]);
      return;
    }
    try {
      const tResp = await fetchAuthorizedTargets();
      setTargets(tResp.targets);
    } catch {
      setTargets([]);
    }
    if (authUser.role === 'admin') {
      try {
        const sResp = await fetchBackendSettings();
        setDbSettings(sResp.settings);
      } catch {
        setDbSettings([]);
      }
    }
  }, [connected, authUser]);

  useEffect(() => {
    if (connected) {
      void loadMetadata();
    } else {
      setSysInfo(null);
      setModules([]);
    }
  }, [connected, loadMetadata]);

  useEffect(() => {
    void loadProtectedData();
  }, [loadProtectedData]);

  const handleSaveBackendUrl = async (e: FormEvent) => {
    e.preventDefault();
    setUrlMsg(null);
    await updateApiBaseUrl(urlInput);
    setUrlMsg('Backend URL updated in browser storage.');
    window.setTimeout(() => setUrlMsg(null), 3000);
  };

  const handleLogin = async (e: FormEvent) => {
    e.preventDefault();
    setLoginErr(null);
    setLoginBusy(true);
    try {
      const res = await loginUser(loginUsername.trim(), loginPassword);
      setAuthUser(res.user);
      setLoginPassword('');
    } catch (err) {
      setLoginErr(extractApiError(err).message);
    } finally {
      setLoginBusy(false);
    }
  };

  const handleAddTarget = async (e: FormEvent) => {
    e.preventDefault();
    setTargetErr(null);
    setTargetMsg(null);
    if (!newTarget.trim()) return;
    try {
      await addAuthorizedTarget({
        target: newTarget.trim(),
        target_type: newTargetType,
        description: newTargetDesc.trim() || 'Added via CyberLab Web UI',
        owner: authUser?.username ?? 'lab-admin',
      });
      setNewTarget('');
      setNewTargetDesc('');
      setTargetMsg('Authorized target added.');
      await loadProtectedData();
      window.setTimeout(() => setTargetMsg(null), 3000);
    } catch (err) {
      setTargetErr(extractApiError(err).message);
    }
  };

  const handleDeleteTarget = async (id: number) => {
    setTargetErr(null);
    try {
      await deleteAuthorizedTarget(id);
      await loadProtectedData();
    } catch (err) {
      setTargetErr(extractApiError(err).message);
    }
  };

  const handleSaveSetting = async (e: FormEvent) => {
    e.preventDefault();
    setSettingErr(null);
    setSettingMsg(null);
    if (!settingKey.trim()) return;
    try {
      await saveBackendSetting(settingKey.trim(), settingVal);
      setSettingMsg('Saved to backend database.');
      await loadProtectedData();
      window.setTimeout(() => setSettingMsg(null), 3000);
    } catch (err) {
      setSettingErr(extractApiError(err).message);
    }
  };

  return (
    <div className="space-y-6">
      <NoticeBanner title="Secret Hygiene">
        Backend secrets (JWT keys, DB passwords, admin bootstrap password) live strictly in your
        server environment (<code className="font-mono text-blue-200">.env</code> / Render env vars),
        never in frontend code.
      </NoticeBanner>

      {/* Row 1: Backend URL + Account Login */}
      <div className="grid gap-6 lg:grid-cols-2">
        <Panel
          title="Backend Server Connection"
          subtitle="Configure your FastAPI / Render URL directly in the browser"
          action={<DataSourceBadge source={connected ? 'REAL_LIVE' : 'DEMO_SIMULATED'} />}
        >
          <form onSubmit={(e) => void handleSaveBackendUrl(e)} className="space-y-3 text-xs">
            <div>
              <label className="mb-1 block text-[11px] font-medium text-slate-300" htmlFor="api-url">
                Backend API Base URL
              </label>
              <input
                id="api-url"
                type="url"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="https://cyberlab-backend.onrender.com or http://127.0.0.1:8000"
                className="w-full rounded-lg border border-slate-700 bg-[#080d18] px-3 py-2 font-mono text-xs text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div className="flex flex-wrap gap-2">
              <button
                type="submit"
                className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3 py-2 text-xs font-semibold text-white hover:bg-blue-500"
              >
                <ShieldCheck className="h-3.5 w-3.5" /> Save &amp; Connect
              </button>
              <button
                type="button"
                onClick={() => void restoreDefaultApiUrl()}
                className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-300 hover:text-white"
              >
                Reset Default
              </button>
              <button
                type="button"
                onClick={() => {
                  void refreshHealth();
                  void loadMetadata();
                }}
                disabled={healthLoading || infoLoading}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-200 hover:border-blue-500/50 disabled:opacity-50"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${healthLoading || infoLoading ? 'animate-spin' : ''}`} />
                Test
              </button>
            </div>

            {urlMsg && <p className="text-[11px] text-emerald-300">{urlMsg}</p>}
            {(healthError || (connected && infoError)) && (
              <ErrorBanner message={healthError ?? infoError ?? 'Failed to reach API.'} />
            )}

            <div className="space-y-1.5 pt-2">
              <InfoRow
                label="Status"
                value={
                  connected
                    ? wsConnected
                      ? 'Connected (Live WebSocket)'
                      : `Connected (${latencyMs ?? '—'} ms)`
                    : 'Disconnected'
                }
              />
              <InfoRow label="Last Checked" value={lastCheckedAt ?? 'Pending'} />
              <InfoRow
                label="Database Engine"
                value={health?.database?.engine?.toUpperCase() ?? 'Unavailable'}
              />
            </div>
          </form>
        </Panel>

        <Panel
          title="Account Login (JWT / RBAC)"
          subtitle="Sign in to write alerts, add authorized targets, and edit DB settings"
        >
          {authUser ? (
            <div className="space-y-3 text-xs">
              <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-emerald-200">
                <p className="font-semibold">
                  Signed in as <span className="font-mono">{authUser.username}</span>
                </p>
                <p className="mt-0.5 text-[11px] text-emerald-200/80">
                  Role: <span className="font-mono uppercase">{authUser.role}</span> · {authUser.email}
                </p>
              </div>
              <button
                type="button"
                onClick={logout}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-200 hover:border-red-500/50 hover:text-red-300"
              >
                <LogOut className="h-3.5 w-3.5" /> Sign Out
              </button>
            </div>
          ) : (
            <form onSubmit={(e) => void handleLogin(e)} className="space-y-3 text-xs">
              <div>
                <label className="mb-1 block text-[11px] font-medium text-slate-300" htmlFor="login-user">
                  Username
                </label>
                <input
                  id="login-user"
                  type="text"
                  value={loginUsername}
                  onChange={(e) => setLoginUsername(e.target.value)}
                  placeholder="admin"
                  required
                  className="w-full rounded-lg border border-slate-700 bg-[#080d18] px-3 py-2 text-xs text-white focus:border-blue-500 focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1 block text-[11px] font-medium text-slate-300" htmlFor="login-pass">
                  Password
                </label>
                <input
                  id="login-pass"
                  type="password"
                  value={loginPassword}
                  onChange={(e) => setLoginPassword(e.target.value)}
                  placeholder="Your BOOTSTRAP_ADMIN_PASSWORD"
                  required
                  className="w-full rounded-lg border border-slate-700 bg-[#080d18] px-3 py-2 text-xs text-white focus:border-blue-500 focus:outline-none"
                />
              </div>
              {loginErr && <ErrorBanner message={loginErr} />}
              <button
                type="submit"
                disabled={!connected || loginBusy}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
              >
                <KeyRound className="h-3.5 w-3.5" />
                {loginBusy ? 'Signing in...' : 'Sign In'}
              </button>
            </form>
          )}
        </Panel>
      </div>

      {/* Row 2: Authorized Targets Manager */}
      <Panel
        title="Authorized Targets Allowlist"
        subtitle="Add domains, hosts, or lab IPs authorized for Web Recon & Vulnerability Scanner"
        action={authUser && <DataSourceBadge source="REAL_LIVE" />}
      >
        {!authUser ? (
          <EmptyState
            title="Sign in required"
            description="Sign in as admin above to add or remove authorized testing targets in the database."
          />
        ) : (
          <div className="space-y-4">
            {authUser.role === 'admin' && (
              <form onSubmit={(e) => void handleAddTarget(e)} className="grid gap-2 sm:grid-cols-4">
                <input
                  type="text"
                  value={newTarget}
                  onChange={(e) => setNewTarget(e.target.value)}
                  placeholder="e.g. scanme.nmap.org or 192.168.56.10"
                  required
                  className="rounded-lg border border-slate-700 bg-[#080d18] px-3 py-2 font-mono text-xs text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none sm:col-span-2"
                />
                <select
                  value={newTargetType}
                  onChange={(e) => setNewTargetType(e.target.value as typeof newTargetType)}
                  className="rounded-lg border border-slate-700 bg-[#080d18] px-3 py-2 text-xs text-white focus:border-blue-500 focus:outline-none"
                >
                  <option value="domain">domain</option>
                  <option value="host">host</option>
                  <option value="ip">ip</option>
                  <option value="cidr">cidr</option>
                </select>
                <button
                  type="submit"
                  className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-blue-600 px-3 py-2 text-xs font-semibold text-white hover:bg-blue-500"
                >
                  <Plus className="h-3.5 w-3.5" /> Add Target
                </button>
              </form>
            )}
            {targetErr && <ErrorBanner message={targetErr} />}
            {targetMsg && <p className="text-xs text-emerald-300">{targetMsg}</p>}
            <div className="space-y-2">
              {targets.map((t) => (
                <div
                  key={t.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-[#080d18] px-3 py-2 text-xs"
                >
                  <div>
                    <span className="font-mono font-semibold text-emerald-300">{t.target}</span>
                    <span className="ml-2 text-[11px] text-slate-400">
                      ({t.target_type}) · {t.description || 'Authorized lab target'}
                    </span>
                  </div>
                  {authUser.role === 'admin' && (
                    <button
                      type="button"
                      onClick={() => void handleDeleteTarget(t.id)}
                      className="rounded border border-red-500/30 p-1 text-red-300 hover:bg-red-500/10"
                      title="Remove target"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}
      </Panel>

      {/* Row 3: Live DB Key-Value Settings (Admin) */}
      {authUser?.role === 'admin' && (
        <Panel
          title="Database Settings Editor"
          subtitle="Persisted directly in the SQLAlchemy settings table (PUT /api/db/settings/{key})"
        >
          <form onSubmit={(e) => void handleSaveSetting(e)} className="mb-4 grid gap-2 sm:grid-cols-3">
            <input
              type="text"
              value={settingKey}
              onChange={(e) => setSettingKey(e.target.value)}
              placeholder="setting_key (non-secret)"
              required
              className="rounded-lg border border-slate-700 bg-[#080d18] px-3 py-2 font-mono text-xs text-white focus:border-blue-500 focus:outline-none"
            />
            <input
              type="text"
              value={settingVal}
              onChange={(e) => setSettingVal(e.target.value)}
              placeholder="setting value"
              className="rounded-lg border border-slate-700 bg-[#080d18] px-3 py-2 text-xs text-white focus:border-blue-500 focus:outline-none"
            />
            <button
              type="submit"
              className="rounded-lg bg-emerald-600 px-3 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
            >
              Save to Database
            </button>
          </form>
          {settingErr && <ErrorBanner message={settingErr} />}
          {settingMsg && <p className="mb-2 text-xs text-emerald-300">{settingMsg}</p>}
          {dbSettings.length > 0 && (
            <div className="space-y-1.5 text-xs">
              {dbSettings.map((s) => (
                <div
                  key={s.id}
                  className="flex items-center justify-between rounded border border-slate-800 bg-[#080d18] px-3 py-2"
                >
                  <span className="font-mono text-blue-300">{s.setting_key}</span>
                  <span className="font-mono text-slate-200">{JSON.stringify(s.setting_value)}</span>
                </div>
              ))}
            </div>
          )}
        </Panel>
      )}

      {/* Row 4: Registered Backend Modules */}
      <Panel
        title="Registered Backend Modules"
        subtitle="Loaded live from GET /api/modules"
        action={<DataSourceBadge source={modules.length > 0 ? 'REAL_LIVE' : 'DEMO_SIMULATED'} />}
      >
        {modules.length === 0 ? (
          <EmptyState
            title="No module registry loaded"
            description="Connect to FastAPI to load the 9 registered backend module configurations."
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
      {sysInfo && (
        <p className="text-center font-mono text-[11px] text-slate-500">
          {sysInfo.service} v{sysInfo.version} · Python {sysInfo.runtime.python_version} · {sysInfo.security_controls.password_hashing} · Audit {sysInfo.security_controls.audit_hash_chain}
        </p>
      )}
    </div>
  );
}

function InfoRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-[#080d18] px-3 py-2">
      <span className="text-slate-400">{label}</span>
      <span className="truncate font-mono text-slate-200">{value}</span>
    </div>
  );
}
