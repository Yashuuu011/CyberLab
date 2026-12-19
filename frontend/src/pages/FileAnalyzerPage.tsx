import { FileSearch, Play, RotateCcw, Shield } from 'lucide-react';
import { FormEvent, useState } from 'react';
import { DataSourceBadge, SeverityBadge } from '../components/ui/Badges';
import { Panel } from '../components/ui/Card';
import { EmptyState, ErrorBanner, LoadingState, NoticeBanner } from '../components/ui/States';
import {
  extractApiError,
  uploadFileForAnalysis,
  type FileAnalysisResponse,
} from '../services/api';

export default function FileAnalyzerPage() {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<FileAnalysisResponse | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!selectedFile) {
      setError('Select a file to quarantine and inspect statically (max 25 MB).');
      return;
    }
    if (selectedFile.size > 25 * 1024 * 1024) {
      setError('File exceeds the 25 MB safety limit.');
      return;
    }
    setLoading(true);
    setReport(null);
    try {
      const data = await uploadFileForAnalysis(selectedFile);
      setReport(data);
    } catch (err) {
      setError(extractApiError(err).message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <NoticeBanner title="Zero-Execution Quarantine Vault">
        Uploaded files are saved under randomized UUID <code className="font-mono text-blue-200">.quarantine</code> names
        and inspected strictly as read-only byte streams (SHA-256, magic type, entropy, PE headers, indicators).
        Files are <strong>never executed</strong>.
      </NoticeBanner>

      <div className="grid gap-6 lg:grid-cols-3">
        <Panel title="Upload Sample" subtitle="POST /api/tools/file-analyzer/upload">
          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300" htmlFor="file-picker">
                Choose File (max 25 MB)
              </label>
              <input
                id="file-picker"
                type="file"
                onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
                className="w-full rounded-lg border border-slate-700 bg-[#080d18] px-3 py-2 text-xs text-slate-300 file:mr-3 file:rounded file:border-0 file:bg-slate-800 file:px-2.5 file:py-1 file:text-xs file:text-slate-200"
              />
            </div>

            {selectedFile && (
              <p className="rounded bg-slate-900 px-3 py-2 font-mono text-[11px] text-slate-300">
                {selectedFile.name} ({selectedFile.size.toLocaleString()} bytes)
              </p>
            )}

            {error && <ErrorBanner message={error} />}

            <div className="flex gap-2">
              <button
                type="submit"
                disabled={loading}
                className="inline-flex flex-1 items-center justify-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
              >
                <Play className="h-3.5 w-3.5" />
                {loading ? 'Analyzing...' : 'Analyze Statically'}
              </button>
              <button
                type="button"
                onClick={() => {
                  setReport(null);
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
          title="Static Analysis Report"
          subtitle={report ? `Scan #${report.scan_id} · Risk Score ${report.risk_score}/100` : 'Hashes, file type, entropy & PE metadata'}
          action={report && <DataSourceBadge source={report.data_source} />}
          className="lg:col-span-2"
        >
          {loading ? (
            <LoadingState label="Quarantining file and running static inspection..." />
          ) : !report ? (
            <EmptyState
              icon={<FileSearch className="h-5 w-5" />}
              title="No sample uploaded"
              description="Upload any test file (such as a text file, PDF, or Windows PE binary) for real static inspection."
            />
          ) : (
            <div className="space-y-4 text-xs">
              <div className="grid gap-3 sm:grid-cols-3">
                <div className="rounded-lg border border-slate-800 bg-[#080d18] p-3">
                  <p className="text-[11px] text-slate-400">File Type</p>
                  <p className="mt-1 font-medium text-white">{report.file_type}</p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#080d18] p-3">
                  <p className="text-[11px] text-slate-400">Entropy / Size</p>
                  <p className="mt-1 font-mono text-white">
                    {report.entropy} bits · {report.size_bytes.toLocaleString()} B
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#080d18] p-3">
                  <p className="text-[11px] text-slate-400">Host Execution</p>
                  <p className="mt-1 flex items-center gap-1 font-medium text-emerald-300">
                    <Shield className="h-3.5 w-3.5" /> Disabled
                  </p>
                </div>
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#080d18] p-3">
                <p className="text-[11px] text-slate-400">SHA-256</p>
                <p className="mt-1 break-all font-mono text-emerald-300">{report.hashes.sha256}</p>
                <p className="mt-2 text-[10px] text-slate-500">
                  MD5: <span className="font-mono">{report.hashes.md5}</span> · Quarantine: <span className="font-mono">{report.quarantine_id}</span>
                </p>
              </div>

              {report.pe_analysis && report.pe_analysis.available && (
                <div className="rounded-lg border border-slate-800 bg-[#080d18] p-3">
                  <p className="font-semibold text-white">
                    PE Structure (Machine {report.pe_analysis.machine}, {report.pe_analysis.number_of_sections} sections)
                  </p>
                  <p className="mt-1 text-[11px] text-slate-400">
                    DLLs: {report.pe_analysis.imported_dlls?.join(', ') || 'None parsed'}
                  </p>
                </div>
              )}

              <div className="space-y-2">
                <p className="text-[11px] font-semibold uppercase text-slate-400">
                  Indicators ({report.indicators.length})
                </p>
                {report.indicators.length === 0 ? (
                  <p className="text-xs text-slate-500">No heuristic risk indicators triggered.</p>
                ) : (
                  report.indicators.map((ind, idx) => (
                    <div
                      key={`${ind.title}-${idx}`}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-[#080d18] p-3"
                    >
                      <div>
                        <p className="font-medium text-white">{ind.title}</p>
                        <p className="text-[11px] text-slate-400">{ind.description}</p>
                      </div>
                      <SeverityBadge severity={ind.severity} />
                    </div>
                  ))
                )}
              </div>
            </div>
          )}
        </Panel>
      </div>
    </div>
  );
}
