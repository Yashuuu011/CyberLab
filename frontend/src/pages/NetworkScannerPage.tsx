import { Play, Radar, RotateCcw } from 'lucide-react';
import { FormEvent, useState } from 'react';
import { DataSourceBadge, SeverityBadge } from '../components/ui/Badges';
import { Panel } from '../components/ui/Card';
import { EmptyState, ErrorBanner, LoadingState, NoticeBanner } from '../components/ui/States';
import {
  extractApiError,
  runNetworkDiscovery,
  type NetworkDiscoveryResponse,
} from '../services/api';

export default function NetworkScannerPage() {
  const [subnet, setSubnet] = useState('127.0.0.1/32');
  const [portsInput, setPortsInput] = useState('22, 80, 443, 5432, 8000, 5173');
  const [maxHosts, setMaxHosts] = useState('32');
  const [timeoutSec, setTimeoutSec] = useState('0.25');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<NetworkDiscoveryResponse | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    const trimmed = subnet.trim();
    if (!trimmed) {
      setError('Enter an authorized private IPv4 address or CIDR (e.g., 127.0.0.1/32).');
      return;
    }
    const parsedPorts = portsInput
      .split(',')
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535)
      .slice(0, 12);

    if (parsedPorts.length === 0) {
      setError('Provide at least one valid TCP port (1–65535), comma-separated.');
      return;
    }

    setLoading(true);
    setResult(null);
    try {
      const data = await runNetworkDiscovery({
        subnet: trimmed,
        probe_ports: parsedPorts,
        timeout_seconds: Math.min(2, Math.max(0.05, Number(timeoutSec) || 0.25)),
        max_hosts: Math.min(254, Math.max(1, Number(maxHosts) || 32)),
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
      <NoticeBanner title="Authorized Private Subnets Only">
        Executes real, bounded discovery against <code className="font-mono text-blue-200">127.0.0.0/8</code> or
        RFC 1918 private lab ranges (max <code className="font-mono text-blue-200">/24</code>). Public IP ranges
        are rejected by the backend. Results are saved to SQLAlchemy <code className="font-mono text-blue-200">scans</code> &amp; <code className="font-mono text-blue-200">findings</code>.
      </NoticeBanner>

      <div className="grid gap-6 lg:grid-cols-3">
        <Panel title="Discovery Configuration" subtitle="Live backend TCP + ARP cache check">
          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300" htmlFor="net-subnet">
                Private Lab Host / CIDR
              </label>
              <input
                id="net-subnet"
                type="text"
                value={subnet}
                onChange={(e) => setSubnet(e.target.value)}
                placeholder="127.0.0.1/32 or 192.168.56.0/24"
                className="w-full rounded-lg border border-slate-700 bg-[#080d18] px-3 py-2 font-mono text-xs text-white focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300" htmlFor="net-ports">
                Probe Ports (max 12)
              </label>
              <input
                id="net-ports"
                type="text"
                value={portsInput}
                onChange={(e) => setPortsInput(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-[#080d18] px-3 py-2 font-mono text-xs text-white focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="mb-1.5 block text-xs font-medium text-slate-300" htmlFor="net-max">
                  Max Hosts
                </label>
                <input
                  id="net-max"
                  type="number"
                  min={1}
                  max={254}
                  value={maxHosts}
                  onChange={(e) => setMaxHosts(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-[#080d18] px-3 py-2 font-mono text-xs text-white focus:border-blue-500 focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1.5 block text-xs font-medium text-slate-300" htmlFor="net-timeout">
                  Timeout (s)
                </label>
                <input
                  id="net-timeout"
                  type="number"
                  step="0.05"
                  min={0.05}
                  max={2}
                  value={timeoutSec}
                  onChange={(e) => setTimeoutSec(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-[#080d18] px-3 py-2 font-mono text-xs text-white focus:border-blue-500 focus:outline-none"
                />
              </div>
            </div>

            {error && <ErrorBanner message={error} />}

            <div className="flex gap-2">
              <button
                type="submit"
                disabled={loading}
                className="inline-flex flex-1 items-center justify-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
              >
                <Play className="h-3.5 w-3.5" />
                {loading ? 'Scanning...' : 'Run Discovery'}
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
          title="Discovered Hosts"
          subtitle={
            result
              ? `Scan #${result.scan_id} · ${result.active_host_count} active / ${result.hosts_checked} checked (${result.duration_seconds}s)`
              : 'POST /api/tools/network/discover'
          }
          action={result && <DataSourceBadge source={result.data_source} />}
          className="lg:col-span-2"
        >
          {loading ? (
            <LoadingState label={`Running safe discovery across ${subnet}...`} />
          ) : !result ? (
            <EmptyState
              icon={<Radar className="h-5 w-5" />}
              title="Ready to discover authorized lab hosts"
              description="Submit a private IPv4 target (default 127.0.0.1/32) to run real backend host discovery."
            />
          ) : result.hosts.length === 0 ? (
            <EmptyState
              icon={<Radar className="h-5 w-5" />}
              title="No active hosts responded"
              description={`Checked ${result.hosts_checked} address(es) in ${result.duration_seconds}s.`}
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-[11px] uppercase text-slate-500">
                  <tr>
                    <th className="py-2 pr-4">IP Address</th>
                    <th className="py-2 pr-4">Hostname</th>
                    <th className="py-2 pr-4">MAC Address</th>
                    <th className="py-2 pr-4">Open Ports</th>
                    <th className="py-2 pr-4">Method</th>
                    <th className="py-2">Level</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {result.hosts.map((h) => (
                    <tr key={h.ip} className="hover:bg-slate-800/30">
                      <td className="py-2.5 pr-4 font-mono text-white">{h.ip}</td>
                      <td className="py-2.5 pr-4 text-slate-300">{h.hostname ?? '—'}</td>
                      <td className="py-2.5 pr-4 font-mono text-slate-400">{h.mac_address ?? '—'}</td>
                      <td className="py-2.5 pr-4 font-mono text-emerald-300">
                        {h.open_ports.length > 0 ? h.open_ports.join(', ') : 'none'}
                      </td>
                      <td className="py-2.5 pr-4 text-slate-400">{h.discovery_method}</td>
                      <td className="py-2.5">
                        <SeverityBadge severity="INFO" />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      </div>
    </div>
  );
}
