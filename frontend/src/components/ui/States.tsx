import { AlertTriangle, Info, Loader2, SearchX } from 'lucide-react';
import type { ReactNode } from 'react';

export function EmptyState({
  title,
  description,
  icon,
}: {
  title: string;
  description: string;
  icon?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-slate-700/80 bg-[#080d18] px-6 py-10 text-center">
      <div className="mb-3 flex h-10 w-10 items-center justify-center rounded-full border border-slate-700 bg-slate-900 text-slate-400">
        {icon ?? <SearchX className="h-5 w-5" />}
      </div>
      <p className="text-sm font-medium text-slate-200">{title}</p>
      <p className="mt-1 max-w-md text-xs text-slate-400">{description}</p>
    </div>
  );
}

export function LoadingState({ label = 'Preparing preview results...' }: { label?: string }) {
  return (
    <div className="flex flex-col items-center justify-center rounded-lg border border-slate-800 bg-[#080d18] px-6 py-10 text-center">
      <Loader2 className="mb-3 h-6 w-6 animate-spin text-blue-400" />
      <p className="text-sm text-slate-300">{label}</p>
      <p className="mt-1 text-xs text-slate-500">UI preview simulation — no live scan is executing.</p>
    </div>
  );
}

export function ErrorBanner({ message }: { message: string }) {
  return (
    <div
      role="alert"
      className="flex items-start gap-3 rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-xs text-red-200"
    >
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
      <span>{message}</span>
    </div>
  );
}

export function NoticeBanner({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="flex items-start gap-3 rounded-lg border border-blue-500/30 bg-blue-500/10 px-4 py-3 text-xs text-blue-100">
      <Info className="mt-0.5 h-4 w-4 shrink-0 text-blue-400" />
      <div>
        <span className="font-semibold text-blue-200">{title}: </span>
        <span className="text-blue-100/90">{children}</span>
      </div>
    </div>
  );
}

