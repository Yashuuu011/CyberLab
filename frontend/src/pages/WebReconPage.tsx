import { Globe, Play, RotateCcw } from 'lucide-react';
import { FormEvent, useState } from 'react';
import { Link } from 'react-router-dom';
import { DataSourceBadge } from '../components/ui/Badges';
import { Panel } from '../components/ui/Card';
import { EmptyState, ErrorBanner, LoadingState, NoticeBanner } from '../components/ui/States';
import { extractApiError, runWebRecon, type WebReconResponse } from '../services/api';

export default function WebReconPage() {
  const [url, setUrl] = useState('http://127.0.0.1:8000/api/health');
  const [checkDns, setCheckDns] = useState(true);
  const [checkTls, setCheckTls] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<WebReconResponse | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!/^https?:\/\/.+/i.test(url.trim())) {
      setError('Enter a valid http:// or https:// authorized lab URL.');
      return;
    }
    setLoading(true);
    setResult(null);
    try {
      const data = await runWebRecon({
        url: url.trim(),
        check_dns: checkDns,
        check_tls: checkTls,
      });
      setResult(data);
    } catch (err) {
      setError(extractApiError(err).message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <NoticeBanner title="Authorized Target Allowlist Enforced">
        Performs live read-only DNS, HTTP header, TLS certificate, and server banner inspection strictly
        against hosts registered in <code className="font-mono text-blue-200">authorized_targets</code>.
        Add your own authorized lab domain/IP under{' '}
        <Link to="/settings" className="font-semibold underline text-blue-200">
          Settings → Authorized Targets
        </Link>.
      </NoticeBanner>

      <div className="grid gap-6 lg:grid-cols-3">
        <Panel title="Recon Configuration" subtitle="POST /api/tools/web-recon/analyze">
          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300" htmlFor="web-url">
                Authorized Lab URL
              </label>
              <input
                id="web-url"
                type="text"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-[#080d18] px-3 py-2 font-mono text-xs text-white focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div className="space-y-2 text-xs text-slate-300">
              <label className="flex items-center gap-2">
                <input type="checkbox" checked={checkDns} onChange={(e) => setCheckDns(e.target.checked)} />
                DNS lookup &amp; IP resolution
              </label>
              <label className="flex items-center gap-2">
                <input type="checkbox" checked={checkTls} onChange={(e) => setCheckTls(e.target.checked)} />
                TLS certificate inspection (HTTPS)
              </label>
            </div>

            {error && <ErrorBanner message={error} />}

            <div className="flex gap-2">
              <button
                type="submit"
                disabled={loading}
                className="inline-flex flex-1 items-center justify-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
              >
                <Play className="h-3.5 w-3.5" />
                {loading ? 'Inspecting...' : 'Run Recon'}
              </button>
              <button
                type="button"
                onClick={() => {
                  setResult(null);
                  setError(null);
                }}
                className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-slate-300 hover:text-white"
              >
                <RotateCcw className="h-3.5 w-3.5" />
              </button>
            </div>
          </form>
        </Panel>

        <Panel
          title="Reconnaissance Output"
          subtitle={result ? `Scan #${result.scan_id} · HTTP ${result.http_status ?? 'Error'}` : 'Live DNS, HTTP & TLS results'}
          action={result && <DataSourceBadge source={result.data_source} />}
          className="lg:col-span-2"
        >
          {loading ? (
            <LoadingState label="Performing live read-only web reconnaissance..." />
          ) : !result ? (
            <EmptyState
              icon={<Globe className="h-5 w-5" />}
              title="No reconnaissance run yet"
              description="Submit an authorized lab URL (default points to your local CyberLab API) to inspect real headers and DNS records."
            />
          ) : (
            <div className="space-y-4">
              {result.http_error && <ErrorBanner message={result.http_error} />}

              <div className="grid gap-3 sm:grid-cols-3 text-xs">
                <div className="rounded-lg border border-slate-800 bg-[#080d18] p-3">
                  <p className="text-[11px] text-slate-400">HTTP Status</p>
                  <p className="mt-1 font-mono text-sm font-semibold text-white">
                    {result.http_status ?? 'N/A'}
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#080d18] p-3">
                  <p className="text-[11px] text-slate-400">Resolved IPs</p>
                  <p className="mt-1 truncate font-mono text-xs text-emerald-300">
                    {result.dns.resolved_ips.join(', ') || 'None'}
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#080d18] p-3">
                  <p className="text-[11px] text-slate-400">Server Tech</p>
                  <p className="mt-1 truncate font-mono text-xs text-slate-200">
                    {result.server_technologies.join(' | ') || 'Not disclosed'}
                  </p>
                </div>
              </div>

              <div className="space-y-2">
                {result.security_headers.map((h) => (
                  <div
                    key={h.header}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-[#080d18] px-3 py-2 text-xs"
                  >
                    <span className="font-mono text-slate-200">{h.header}</span>
                    <span
                      className={`rounded px-2 py-0.5 text-[10px] font-medium ${
                        h.present
                          ? 'bg-emerald-500/15 text-emerald-300'
                          : 'bg-amber-500/15 text-amber-300'
                      }`}
                    >
                      {h.present ? `Present (${h.value})` : 'Missing'}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </Panel>
      </div>
    </div>
  );
}
