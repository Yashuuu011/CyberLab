import type { DataSource, ScanStatus, Severity } from '../../types/cyberlab';

export type AnySeverity =
  | Severity
  | 'Critical'
  | 'High'
  | 'Medium'
  | 'Low'
  | 'Informational';

const SEVERITY_STYLES: Record<string, string> = {
  CRITICAL: 'border-red-500/40 bg-red-500/15 text-red-300',
  HIGH: 'border-orange-500/40 bg-orange-500/15 text-orange-300',
  MEDIUM: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
  LOW: 'border-sky-500/40 bg-sky-500/15 text-sky-300',
  INFO: 'border-slate-500/40 bg-slate-500/15 text-slate-300',
  INFORMATIONAL: 'border-slate-500/40 bg-slate-500/15 text-slate-300',
};

export function SeverityBadge({ severity }: { severity: AnySeverity | string }) {
  const key = severity.toUpperCase();
  const style = SEVERITY_STYLES[key] ?? SEVERITY_STYLES.INFO;
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-[10px] font-semibold tracking-wide ${style}`}
    >
      {severity}
    </span>
  );
}

const SOURCE_META: Record<DataSource, { label: string; style: string }> = {
  REAL_LIVE: {
    label: 'LIVE TELEMETRY',
    style: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300',
  },
  REAL_IMPORTED: {
    label: 'IMPORTED',
    style: 'border-blue-500/40 bg-blue-500/10 text-blue-300',
  },
  DEMO_SIMULATED: {
    label: 'SAMPLE DATA',
    style: 'border-amber-500/40 bg-amber-500/10 text-amber-300',
  },
};

export function DataSourceBadge({ source }: { source: DataSource }) {
  const meta = SOURCE_META[source];
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 text-[10px] font-medium tracking-wide ${meta.style}`}
    >
      {meta.label}
    </span>
  );
}

const STATUS_STYLES: Record<string, string> = {
  completed: 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300',
  running: 'border-cyan-500/35 bg-cyan-500/10 text-cyan-300',
  queued: 'border-blue-500/35 bg-blue-500/10 text-blue-300',
  failed: 'border-red-500/35 bg-red-500/10 text-red-300',
  cancelled: 'border-slate-500/35 bg-slate-500/10 text-slate-300',
};

export function StatusPill({ status }: { status: ScanStatus | 'running' | string }) {
  const style = STATUS_STYLES[status.toLowerCase()] ?? STATUS_STYLES.cancelled;
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-medium capitalize ${style}`}
    >
      {status}
    </span>
  );
}
