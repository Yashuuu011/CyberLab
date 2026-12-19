import { Menu, RefreshCw, Wifi, WifiOff } from 'lucide-react';
import type { BackendHealth } from '../../types/cyberlab';

export function Topbar({
  title,
  health,
  healthLoading,
  onMenuClick,
  onRefresh,
}: {
  title: string;
  health: BackendHealth | null;
  healthLoading: boolean;
  onMenuClick: () => void;
  onRefresh: () => void;
}) {
  const connected = Boolean(health && health.status === 'ok');

  return (
    <header className="sticky top-0 z-20 flex h-16 items-center justify-between border-b border-slate-800/90 bg-[#080d18]/95 px-4 backdrop-blur lg:px-6">
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={onMenuClick}
          className="rounded-lg border border-slate-800 p-2 text-slate-300 hover:bg-slate-800 lg:hidden"
          aria-label="Open navigation menu"
        >
          <Menu className="h-4 w-4" />
        </button>
        <div>
          <h1 className="text-sm font-semibold text-white sm:text-base">{title}</h1>
          <p className="hidden text-[11px] text-slate-400 sm:block">
            Phase 4 · React SOC Interface (UI Sample Mode)
          </p>
        </div>
      </div>

      <div className="flex items-center gap-2 sm:gap-3">
        <span
          className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium ${
            connected
              ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300'
              : 'border-red-500/35 bg-red-500/10 text-red-300'
          }`}
        >
          {connected ? <Wifi className="h-3.5 w-3.5" /> : <WifiOff className="h-3.5 w-3.5" />}
          <span className="hidden sm:inline">
            {healthLoading ? 'Checking API...' : connected ? 'API Connected' : 'API Offline'}
          </span>
        </span>

        <button
          type="button"
          onClick={onRefresh}
          disabled={healthLoading}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:border-blue-500/50 hover:text-blue-300 disabled:opacity-50"
          title="Recheck backend health endpoint"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${healthLoading ? 'animate-spin' : ''}`} />
          <span className="hidden md:inline">Check API</span>
        </button>
      </div>
    </header>
  );
}

