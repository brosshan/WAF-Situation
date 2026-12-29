import type {
  AttackerIpItem,
  BlockedIpItem,
  CveSummaryItem,
  DashboardSummary,
  EventSearchFilters,
  HostHealthItem,
  HourlyTrendPoint,
  HttpSummary,
  IntelMatchesResponse,
  IpLookupResponse,
  MajorVulnsResponse,
  MapData,
  MapReplayItem,
  NewsSyncSchedule,
  RankingDim,
  RankingItem,
  SecurityEventDetail,
  SecurityNewsItem,
  SiteStatusItem,
  WatchedAlertItem,
  WatchedIpItem,
  WatchlistResponse,
} from '../types/api';

async function fetchJson<T>(path: string): Promise<T> {
  const res = await fetch(path, { headers: { Accept: 'application/json' } });
  if (!res.ok) {
    throw new Error(`API ${res.status}: ${path}`);
  }
  return (await res.json()) as T;
}

function buildQuery(params: Record<string, string | number | undefined>): string {
  const sp = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== '') {
      sp.set(k, String(v));
    }
  });
  const s = sp.toString();
  return s ? `?${s}` : '';
}

export const api = {
  summary: (window = '24h') => fetchJson<DashboardSummary>(`/api/v1/dashboard/summary${buildQuery({ window })}`),
  rankings: (by: RankingDim, limit = 10, window = '24h') =>
    fetchJson<{ by: string; window: string; items: RankingItem[] }>(
      `/api/v1/dashboard/rankings${buildQuery({ by, limit, window })}`
    ),
  mapData: (window = '24h') => fetchJson<MapData>(`/api/v1/dashboard/map${buildQuery({ window })}`),
  mapReplay: (window = '24h', limit = 120) =>
    fetchJson<{ items: MapReplayItem[] }>(`/api/v1/dashboard/map/replay${buildQuery({ window, limit })}`),
  hourlyTrends: (window = '24h') =>
    fetchJson<{ window: string; points: HourlyTrendPoint[] }>(
      `/api/v1/dashboard/trends/hourly${buildQuery({ window })}`
    ),
  events: (filters: EventSearchFilters) =>
    fetchJson<{ total: number; page: number; size: number; items: SecurityEventDetail[] }>(
      `/api/v1/events${buildQuery({
        window: filters.window ?? '24h',
        action: filters.action,
        severity: filters.severity,
        attack_type: filters.attack_type,
        site_id: filters.site_id,
        src_ip: filters.src_ip,
        country: filters.country,
        rule_id: filters.rule_id,
        tool: filters.tool,
        q: filters.q,
        page: filters.page ?? 1,
        size: filters.size ?? 50,
      })}`
    ),
  eventDetail: (eventId: string) =>
    fetchJson<SecurityEventDetail>(`/api/v1/events/${encodeURIComponent(eventId)}`),
  exportEventsCsvUrl: (filters: EventSearchFilters) =>
    `/api/v1/events/export${buildQuery({
      window: filters.window ?? '24h',
      action: filters.action,
      severity: filters.severity,
      attack_type: filters.attack_type,
      site_id: filters.site_id,
      src_ip: filters.src_ip,
      country: filters.country,
      rule_id: filters.rule_id,
      tool: filters.tool,
      q: filters.q,
    })}`,
  sitesStatus: (window = '24h') =>
    fetchJson<{ items: SiteStatusItem[] }>(`/api/v1/sites/status${buildQuery({ window })}`),
  httpSummary: (window = '24h') => fetchJson<HttpSummary>(`/api/v1/http/summary${buildQuery({ window })}`),
  blocks: () => fetchJson<{ readonly: boolean; items: BlockedIpItem[] }>('/api/v1/blocks'),
  hostsHealth: () => fetchJson<{ items: HostHealthItem[] }>('/api/v1/hosts/health'),
  intelMatches: (window = '24h') =>
    fetchJson<IntelMatchesResponse>(`/api/v1/intel/matches${buildQuery({ window })}`),
  intelCves: (window = '24h') =>
    fetchJson<{ items: CveSummaryItem[] }>(`/api/v1/intel/cves${buildQuery({ window })}`),
  intelNews: (limit = 20) => fetchJson<{ items: SecurityNewsItem[] }>(`/api/v1/intel/news${buildQuery({ limit })}`),
  newsSchedule: () => fetchJson<NewsSyncSchedule>('/api/v1/intel/news/schedule'),
  updateNewsSchedule: async (payload: {
    enabled: boolean;
    interval_min: number;
  }): Promise<NewsSyncSchedule> => {
    const res = await fetch('/api/v1/intel/news/schedule', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      let msg = `API ${res.status}`;
      try {
        const err = (await res.json()) as { error?: { message?: string } };
        if (err.error?.message) msg = err.error.message;
      } catch {
        // keep default message
      }
      throw new Error(msg);
    }
    return (await res.json()) as NewsSyncSchedule;
  },
  syncNewsNow: async (): Promise<{
    status: string;
    results: Record<string, unknown>;
    schedule: NewsSyncSchedule;
  }> => {
    const res = await fetch('/api/v1/intel/news/sync', {
      method: 'POST',
      headers: { Accept: 'application/json' },
    });
    if (!res.ok) {
      let msg = `API ${res.status}`;
      try {
        const err = (await res.json()) as { error?: { message?: string } };
        if (err.error?.message) msg = err.error.message;
      } catch {
        // keep default message
      }
      throw new Error(msg);
    }
    return (await res.json()) as {
      status: string;
      results: Record<string, unknown>;
      schedule: NewsSyncSchedule;
    };
  },
  majorVulns: (opts: { limit?: number; q?: string; ransomware_only?: boolean } = {}) =>
    fetchJson<MajorVulnsResponse>(
      `/api/v1/intel/major-vulns${buildQuery({
        limit: opts.limit ?? 30,
        q: opts.q,
        ransomware_only: opts.ransomware_only ? 'true' : undefined,
      })}`
    ),
  attackerIps: (window = '24h') =>
    fetchJson<{ items: AttackerIpItem[] }>(`/api/v1/ips/attackers${buildQuery({ window })}`),
  lookupIp: (ip: string, window = '30d') =>
    fetchJson<IpLookupResponse>(`/api/v1/ips/lookup${buildQuery({ ip, window })}`),
  watchlist: (window = '24h') => fetchJson<WatchlistResponse>(`/api/v1/watchlist${buildQuery({ window })}`),
  addWatchedIp: async (payload: {
    ip: string;
    label: string;
    notes?: string;
    alert_enabled?: boolean;
  }): Promise<{ item: WatchedIpItem | null; triggered_alert: WatchedAlertItem | null }> => {
    const res = await fetch('/api/v1/watchlist', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      let msg = `API ${res.status}`;
      try {
        const err = (await res.json()) as { error?: { message?: string } };
        if (err.error?.message) msg = err.error.message;
      } catch {
        // keep default message
      }
      throw new Error(msg);
    }
    return (await res.json()) as { item: WatchedIpItem | null; triggered_alert: WatchedAlertItem | null };
  },
  deleteWatchedIp: async (ip: string): Promise<void> => {
    const res = await fetch(`/api/v1/watchlist/${encodeURIComponent(ip)}`, {
      method: 'DELETE',
      headers: { Accept: 'application/json' },
    });
    if (!res.ok) {
      throw new Error(`API ${res.status}`);
    }
  },
  ackWatchAlerts: async (alert_id?: string): Promise<void> => {
    await fetch('/api/v1/watchlist/alerts/ack', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ alert_id: alert_id ?? null }),
    });
  },
};
