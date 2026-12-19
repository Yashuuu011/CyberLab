import type { SystemHealthResponse } from '../types/health';

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? '';

export async function fetchSystemHealth(): Promise<SystemHealthResponse> {
  const response = await fetch(`${API_BASE}/api/v1/system/health`, {
    headers: { Accept: 'application/json' },
  });
  if (!response.ok) {
    throw new Error(`Health check failed with HTTP ${response.status}`);
  }
  return response.json() as Promise<SystemHealthResponse>;
}

