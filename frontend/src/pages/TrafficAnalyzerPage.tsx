import { Activity, Play, RotateCcw } from 'lucide-react';
import { FormEvent, useState } from 'react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { DataSourceBadge, SeverityBadge } from '../components/ui/Badges';
import { Panel } from '../components/ui/Card';
import { EmptyState, ErrorBanner, LoadingState, NoticeBanner } from '../components/ui/States';
import {
  extractApiError,
  uploadPcapForAnalysis,
  type TrafficAnalysisResponse,
} from '../services/api';

export default function TrafficAnalyzerPage() {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<TrafficAnalysisResponse | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!selectedFile) {
      setError('Select a .pcap or .pcapng capture file for offline analysis.');
      return;
    }
    if (!/\.(pcap|pcapng)$/i.test(selectedFile.name)) {
      setError('Only .pcap and .pcapng files are accepted.');
      return;
    }
    setLoading(true);
    setResult(null);
    try {
      const data = await uploadPcapForAnalysis(selectedFile);
      setResult(data);
    } catch (err) {
      setError(extractApiError(err).message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <NoticeBanner title="Offline PCAP / PCAPNG Analysis">
        Analyzes uploaded capture files using a bounded pure-Python parser (max 5,000 packets, max 50 MB).
        Unrestricted live packet capture is intentionally disabled.
      </NoticeBanner>

      <div className="grid gap-6 lg:grid-cols-3">
        <Panel title="Upload Capture" subtitle="POST /api/tools/traffic-analyzer/upload">
          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300" htmlFor="pcap-file">
                PCAP / PCAPNG File
              </label>
              <input
                id="pcap-file"
                type="file"
                accept=".pcap,.pcapng"
                onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
                className="w-full rounded-lg border border-slate-700 bg-[#080d18] px-3 py-2 text-xs text-slate-300 file:mr-3 file:rounded file:border-0 file:bg-slate-800 file:px-2.5 file:py-1 file:text-xs file:text-slate-200"
              />
            </div>

            {error && <ErrorBanner message={error} />}

            <div className="flex gap-2">
              <button
                type="submit"
                disabled={loading}
                className="inline-flex flex-1 items-center justify-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
              >
                <Play className="h-3.5 w-3.5" />
                {loading ? 'Parsing...' : 'Analyze Capture'}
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
          title="Traffic Summary & Protocol Distribution"
          subtitle={
            result
              ? `Scan #${result.scan_id} · ${result.capture_format} · ${result.packet_count} packets (${result.total_bytes.toLocaleString()} B)`
              : 'Upload a capture to view real packet statistics'
          }
          action={result && <DataSourceBadge source={result.data_source} />}
          className="lg:col-span-2"
        >
          {loading ? (
            <LoadingState label="Extracting packets, protocols, DNS queries, and anomalies..." />
          ) : !result ? (
            <EmptyState
              icon={<Activity className="h-5 w-5" />}
              title="No capture uploaded"
              description="Upload a .pcap or .pcapng file to inspect real protocol counts, top IPs/ports, and anomaly alerts."
            />
          ) : (
            <div className="space-y-4">
              <div className="h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={result.protocols} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="protocol" stroke="#64748b" fontSize={12} />
                    <YAxis stroke="#64748b" fontSize={12} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0f172a',
                        border: '1px solid #334155',
                        borderRadius: '8px',
                        fontSize: '12px',
                      }}
                    />
                    <Bar dataKey="packets" name="Packets" fill="#10b981" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>

              <div className="grid gap-3 sm:grid-cols-2 text-xs">
                <div className="rounded-lg border border-slate-800 bg-[#080d18] p-3">
                  <p className="font-semibold text-white">Top Source IPs</p>
                  <p className="mt-1 font-mono text-[11px] text-slate-300">
                    {result.top_src_ips.map((i) => `${i.ip} (${i.packets})`).join(', ') || 'None'}
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#080d18] p-3">
                  <p className="font-semibold text-white">DNS Queries ({result.dns_queries.length})</p>
                  <p className="mt-1 truncate font-mono text-[11px] text-emerald-300">
                    {result.dns_queries.slice(0, 4).join(', ') || 'None observed'}
                  </p>
                </div>
              </div>

              {result.anomalies.length > 0 && (
                <div className="space-y-2">
                  {result.anomalies.map((a, idx) => (
                    <div
                      key={`${a.title}-${idx}`}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-[#080d18] p-3 text-xs"
                    >
                      <div>
                        <p className="font-medium text-white">{a.title}</p>
                        <p className="text-[11px] text-slate-400">{a.description}</p>
                      </div>
                      <SeverityBadge severity={a.severity} />
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </Panel>
      </div>
    </div>
  );
}
