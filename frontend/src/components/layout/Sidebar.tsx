import {
  Activity,
  FileSearch,
  FileText,
  Globe,
  History,
  LayoutDashboard,
  Radar,
  Settings,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import { NavLink } from 'react-router-dom';

export const NAV_ITEMS = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
  { to: '/network-scanner', label: 'Network Scanner', icon: Radar },
  { to: '/web-recon', label: 'Website Reconnaissance', icon: Globe },
  { to: '/vulnerability-scanner', label: 'Vulnerability Scanner', icon: ShieldAlert },
  { to: '/file-analyzer', label: 'File Analyzer', icon: FileSearch },
  { to: '/traffic-analyzer', label: 'Traffic Analyzer', icon: Activity },
  { to: '/scan-history', label: 'Scan History', icon: History },
  { to: '/reports', label: 'Security Reports', icon: FileText },
  { to: '/settings', label: 'Settings', icon: Settings },
];

export function Sidebar({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}) {
  return (
    <>
      {/* Mobile backdrop */}
      {open && (
        <div
          className="fixed inset-0 z-30 bg-black/60 backdrop-blur-sm lg:hidden"
          onClick={onClose}
          aria-hidden="true"
        />
      )}

      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-slate-800/90 bg-[#080d18] transition-transform duration-200 lg:static lg:translate-x-0 ${
          open ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        {/* Brand */}
        <div className="flex h-16 items-center justify-between border-b border-slate-800/90 px-5">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-emerald-500/40 bg-emerald-500/10 text-emerald-400">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <p className="text-sm font-semibold tracking-tight text-white">CyberLab</p>
              <p className="text-[11px] text-slate-400">Ethical Hacking Lab</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-1 text-slate-400 hover:bg-slate-800 hover:text-white lg:hidden"
            aria-label="Close navigation menu"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Navigation */}
        <nav className="flex-1 space-y-1 overflow-y-auto px-3 py-4" aria-label="Primary navigation">
          <p className="mb-2 px-3 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
            SOC Workspace
          </p>
          {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              onClick={onClose}
              className={({ isActive }) =>
                `flex items-center gap-3 rounded-lg border px-3 py-2 text-xs font-medium transition-colors ${
                  isActive
                    ? 'border-blue-500/40 bg-blue-500/15 text-blue-300'
                    : 'border-transparent text-slate-400 hover:bg-slate-800/60 hover:text-slate-100'
                }`
              }
            >
              <Icon className="h-4 w-4 shrink-0" />
              <span className="truncate">{label}</span>
            </NavLink>
          ))}
        </nav>

        {/* Ethical boundary footer */}
        <div className="border-t border-slate-800/90 p-4">
          <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/5 p-3">
            <p className="text-[11px] font-semibold text-emerald-300">Authorized Lab Only</p>
            <p className="mt-1 text-[10px] leading-relaxed text-slate-400">
              Restricted to owned systems &amp; isolated training targets. Real-time SOC workspace.
            </p>
          </div>
        </div>
      </aside>
    </>
  );
}

