import { useCallback, useEffect, useRef, useState } from 'react';
import { Outlet, useLocation } from 'react-router-dom';
import { extractApiError, fetchBackendHealth, HEALTH_POLL_MS } from '../../services/api';
import type { BackendHealth } from '../../types/cyberlab';
import { Sidebar } from './Sidebar';
import { Topbar } from './Topbar';

const PAGE_TITLES: Record<string, string> = {
  '/': 'Security Operations Dashboard',
  '/network-scanner': 'Network Scanner',
  '/web-recon': 'Website Reconnaissance',
  '/vulnerability-scanner': 'Vulnerability Scanner',
  '/file-analyzer': 'File Analyzer',
  '/traffic-analyzer': 'Traffic Analyzer',
  '/scan-history': 'Scan History',
  '/reports': 'Consolidated Security Reports',
  '/settings': 'Laboratory Settings',
};

export interface LayoutContext {
  health: BackendHealth | null;
  healthError: string | null;
  healthLoading: boolean;
  latencyMs: number | null;
  lastCheckedAt: string | null;
  refreshHealth: () => Promise<void>;
}

export function AppLayout() {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [health, setHealth] = useState<BackendHealth | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [healthLoading, setHealthLoading] = useState(true);
  const [latencyMs, setLatencyMs] = useState<number | null>(null);
  const [lastCheckedAt, setLastCheckedAt] = useState<string | null>(null);
  const mountedRef = useRef(true);
  const { pathname } = useLocation();

  const checkHealth = useCallback(async (showSpinner: boolean) => {
    if (showSpinner) {
      setHealthLoading(true);
    }
    try {
      const { health: data, latencyMs: elapsed } = await fetchBackendHealth();
      if (!mountedRef.current) return;
      setHealth(data);
      setLatencyMs(elapsed);
      setHealthError(null);
      setLastCheckedAt(new Date().toLocaleTimeString());
    } catch (err) {
      if (!mountedRef.current) return;
      setHealth(null);
      setLatencyMs(null);
      setHealthError(extractApiError(err).message);
      setLastCheckedAt(new Date().toLocaleTimeString());
    } finally {
      if (mountedRef.current && showSpinner) {
        setHealthLoading(false);
      }
    }
  }, []);

  const refreshHealth = useCallback(async () => {
    await checkHealth(true);
  }, [checkHealth]);

  useEffect(() => {
    mountedRef.current = true;
    void checkHealth(true);
    const timer = window.setInterval(() => {
      void checkHealth(false);
    }, HEALTH_POLL_MS);

    return () => {
      mountedRef.current = false;
      window.clearInterval(timer);
    };
  }, [checkHealth]);

  const title = PAGE_TITLES[pathname] ?? 'CyberLab';
  const contextValue: LayoutContext = {
    health,
    healthError,
    healthLoading,
    latencyMs,
    lastCheckedAt,
    refreshHealth,
  };

  return (
    <div className="flex min-h-screen bg-[#060a12] text-slate-100">
      <Sidebar open={sidebarOpen} onClose={() => setSidebarOpen(false)} />
      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar
          title={title}
          health={health}
          healthLoading={healthLoading}
          onMenuClick={() => setSidebarOpen(true)}
          onRefresh={() => void refreshHealth()}
        />
        <main className="mx-auto w-full max-w-7xl flex-1 p-4 lg:p-6">
          <Outlet context={contextValue} />
        </main>
      </div>
    </div>
  );
}
