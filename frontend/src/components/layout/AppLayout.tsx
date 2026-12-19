import { useCallback, useEffect, useRef, useState } from 'react';
import { Outlet, useLocation } from 'react-router-dom';
import {
  clearAuthSession,
  extractApiError,
  fetchBackendHealth,
  fetchMe,
  getEffectiveApiBaseUrl,
  getLiveWebSocketUrl,
  getStoredToken,
  getStoredUser,
  HEALTH_POLL_MS,
  resetApiBaseUrl,
  setCustomApiBaseUrl,
  type AuthUser,
  type UnifiedDashboardResponse,
} from '../../services/api';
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
  wsConnected: boolean;
  liveDashboard: UnifiedDashboardResponse | null;
  apiBaseUrl: string;
  authUser: AuthUser | null;
  refreshHealth: () => Promise<void>;
  updateApiBaseUrl: (url: string) => Promise<void>;
  restoreDefaultApiUrl: () => Promise<void>;
  setAuthUser: (user: AuthUser | null) => void;
  logout: () => void;
}

export function AppLayout() {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [health, setHealth] = useState<BackendHealth | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [healthLoading, setHealthLoading] = useState(true);
  const [latencyMs, setLatencyMs] = useState<number | null>(null);
  const [lastCheckedAt, setLastCheckedAt] = useState<string | null>(null);
  const [wsConnected, setWsConnected] = useState(false);
  const [liveDashboard, setLiveDashboard] = useState<UnifiedDashboardResponse | null>(null);
  const [apiBaseUrl, setApiBaseUrl] = useState<string>(() => getEffectiveApiBaseUrl());
  const [authUser, setAuthUser] = useState<AuthUser | null>(() => getStoredUser());

  const mountedRef = useRef(true);
  const wsRef = useRef<WebSocket | null>(null);
  const { pathname } = useLocation();

  const checkHealth = useCallback(async (showSpinner: boolean) => {
    if (showSpinner) setHealthLoading(true);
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
      setLiveDashboard(null);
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

  const logout = useCallback(() => {
    clearAuthSession();
    setAuthUser(null);
  }, []);

  // Validate stored JWT session on startup
  useEffect(() => {
    if (getStoredToken()) {
      void fetchMe()
        .then((u) => {
          if (mountedRef.current) setAuthUser(u);
        })
        .catch(() => {
          clearAuthSession();
          if (mountedRef.current) setAuthUser(null);
        });
    }
  }, [apiBaseUrl]);

  // Initial health check + polling fallback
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
  }, [checkHealth, apiBaseUrl]);

  // Real-time WebSocket stream (/ws/live) when backend URL is connected
  useEffect(() => {
    const wsUrl = getLiveWebSocketUrl();
    if (!wsUrl || !health || health.status !== 'ok') {
      setWsConnected(false);
      return;
    }

    let closedByCleanup = false;
    let reconnectTimer: number | undefined;

    const connect = () => {
      if (closedByCleanup) return;
      try {
        const ws = new WebSocket(wsUrl);
        wsRef.current = ws;

        ws.onopen = () => {
          if (!closedByCleanup && mountedRef.current) {
            setWsConnected(true);
          }
        };

        ws.onmessage = (event) => {
          try {
            const msg = JSON.parse(event.data as string) as {
              type: string;
              health?: BackendHealth;
              dashboard?: UnifiedDashboardResponse;
            };
            if (msg.type === 'snapshot' && mountedRef.current) {
              if (msg.health) {
                setHealth(msg.health);
                setHealthError(null);
              }
              if (msg.dashboard) {
                setLiveDashboard(msg.dashboard);
              }
              setLastCheckedAt(new Date().toLocaleTimeString());
            }
          } catch {
            // ignore malformed WS frames
          }
        };

        ws.onclose = () => {
          if (!mountedRef.current) return;
          setWsConnected(false);
          if (!closedByCleanup) {
            reconnectTimer = window.setTimeout(connect, 5000);
          }
        };

        ws.onerror = () => {
          ws.close();
        };
      } catch {
        setWsConnected(false);
      }
    };

    connect();

    return () => {
      closedByCleanup = true;
      if (reconnectTimer !== undefined) window.clearTimeout(reconnectTimer);
      wsRef.current?.close();
      wsRef.current = null;
      setWsConnected(false);
    };
  }, [apiBaseUrl, Boolean(health && health.status === 'ok')]);

  const updateApiBaseUrl = useCallback(
    async (url: string) => {
      const cleaned = setCustomApiBaseUrl(url);
      setApiBaseUrl(cleaned);
      setLiveDashboard(null);
      await checkHealth(true);
    },
    [checkHealth],
  );

  const restoreDefaultApiUrl = useCallback(async () => {
    const def = resetApiBaseUrl();
    setApiBaseUrl(def);
    setLiveDashboard(null);
    await checkHealth(true);
  }, [checkHealth]);

  const title = PAGE_TITLES[pathname] ?? 'CyberLab';
  const contextValue: LayoutContext = {
    health,
    healthError,
    healthLoading,
    latencyMs,
    lastCheckedAt,
    wsConnected,
    liveDashboard,
    apiBaseUrl,
    authUser,
    refreshHealth,
    updateApiBaseUrl,
    restoreDefaultApiUrl,
    setAuthUser,
    logout,
  };

  return (
    <div className="flex min-h-screen bg-[#060a12] text-slate-100">
      <Sidebar open={sidebarOpen} onClose={() => setSidebarOpen(false)} />
      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar
          title={title}
          health={health}
          healthLoading={healthLoading}
          wsConnected={wsConnected}
          authUser={authUser}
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
