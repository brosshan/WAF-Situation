export interface KpiSummary {
  total_requests_24h: number;
  requests_last_minute: number;
  blocked_24h: number;
  block_rate_pct: number;
  attacker_ips_24h: number;
  active_sites_24h: number;
  detect_only_24h: number;
}

export interface CategorySlice {
  key: string;
  label: string;
  count: number;
  blocked_count: number;
  detect_count: number;
  pct: number;
}

export interface DashboardSummary {
  brand_prefix: string;
  server_time: string;
  last_log_time: string | null;
  collector_status: 'healthy' | 'delayed' | 'offline';
  heartbeat_yellow_sec: number;
  heartbeat_red_sec: number;
  kpi: KpiSummary;
  attack_breakdown: {
    total_security_events: number;
    categories: CategorySlice[];
    severity: { high: number; medium: number; low: number };
  };
}

export type RankingDim = 'country' | 'ip' | 'site' | 'path' | 'rule' | 'tool';

export interface RankingItem {
  rank: number;
  key: string;
  label: string;
  masked_label: string | null;
  count: number;
  meta: string | null;
  intel_hit: boolean;
}

export interface MapSourcePoint {
  country_code: string | null;
  country_name: string;
  city: string | null;
  lat: number;
  lon: number;
  total_events: number;
  blocked_events: number;
  detect_events: number;
  ip_count: number;
  top_attack_type: string;
  dominant_action: 'blocked' | 'detect';
}

export interface MapData {
  target: { label: string; lat: number; lon: number };
  sources: MapSourcePoint[];
  excluded_private_events: number;
}

export interface MapReplayItem {
  event_id: string;
  timestamp: string;
  src_ip: string;
  country_name: string;
  lat: number;
  lon: number;
  target_lat: number;
  target_lon: number;
  action: 'blocked' | 'detect';
  attack_type_label: string;
}

export interface HourlyTrendPoint {
  bucket_hour: string;
  requests: number;
  blocked: number;
  detect: number;
  block_rate_pct: number;
}

export interface SecurityEventDetail {
  event_id: string;
  seq: number;
  timestamp: string;
  site_id: string;
  site_domain: string;
  site_masked_label: string;
  src_ip: string;
  is_private_ip: boolean;
  country_code: string | null;
  country_name: string;
  city: string | null;
  lat: number | null;
  lon: number | null;
  asn: string | null;
  action: 'blocked' | 'detect' | 'allow';
  severity: 'high' | 'medium' | 'low';
  attack_type: string;
  attack_type_label: string;
  rule_id: string;
  rule_name: string;
  cve_id: string | null;
  http_method: string;
  uri_path: string;
  query_string: string;
  http_status: number;
  user_agent: string;
  tool_tag: string;
  referer: string;
  matched_snippet: string;
  intel_hits: string[];
}

export interface SiteStatusItem {
  site_id: string;
  domain: string;
  masked_label: string;
  display_label: string;
  blocked: number;
  detect: number;
  requests: number;
  status_5xx: number;
  health: 'healthy' | 'warn' | 'alert' | 'idle';
}

export interface HttpSummary {
  total_requests: number;
  status_2xx: number;
  status_3xx: number;
  status_4xx: number;
  status_5xx: number;
  avg_latency_ms: number;
  breakdown_codes: Array<{ code: string; label: string; count: number }>;
}

export interface BlockedIpItem {
  ip: string;
  country_name: string;
  reason: string;
  rule_id: string | null;
  source: string;
  blocked_at: string;
  expires_at: string | null;
}

export interface HostHealthItem {
  host_id: string;
  hostname: string;
  role: string;
  cpu_pct: number;
  mem_pct: number;
  disk_pct: number;
  load_1m: number;
  waf_status: 'running' | 'degraded' | 'down';
  collector_lag_sec: number;
  sampled_at: string;
}

export interface IntelMatchItem {
  ip: string;
  country_name: string;
  feeds: string[];
  total_events: number;
  blocked_events: number;
  pass_through_events: number;
  status: 'has_passthrough' | 'all_blocked';
}

export interface IntelMatchesResponse {
  attacker_ip_total: number;
  listed_ip_count: number;
  feed_status: {
    last_synced_at: string;
    stale: boolean;
    mode?: string;
    total_indicators?: number;
    auto_sync_enabled?: boolean;
    auto_sync_interval_min?: number;
  };
  items: IntelMatchItem[];
}

export interface MajorVulnItem {
  cve_id: string;
  source: string;
  vendor_project: string;
  product: string;
  title: string;
  summary: string;
  date_added: string;
  due_date: string;
  known_ransomware: string;
  local_hits: number;
  ref_url: string;
}

export interface MajorVulnsResponse {
  total_catalog_count: number;
  ransomware_count: number;
  items: MajorVulnItem[];
  tvn_items: SecurityNewsItem[];
  twisa_items?: SecurityNewsItem[];
}

export interface CveSummaryItem {
  cve_id: string;
  cvss_score: number;
  severity: string;
  summary: string;
  total_events: number;
  blocked_events: number;
  status: 'has_passthrough' | 'all_blocked';
  last_seen: string;
}

export interface SecurityNewsItem {
  item_id: string;
  source: string;
  published_at: string;
  title: string;
  severity: string;
  summary: string;
  url: string;
}

export interface NewsSyncSourceStatus {
  source_key: string;
  display_name: string;
  source_url: string;
  last_synced_at: string | null;
  record_count: number;
  status: 'ok' | 'error' | 'pending';
  last_error: string;
}

export interface NewsSyncSchedule {
  enabled: boolean;
  interval_min: number;
  preset_intervals_min: number[];
  last_synced_at: string | null;
  next_sync_at: string | null;
  is_syncing: boolean;
  sources: NewsSyncSourceStatus[];
}

export interface AttackerIpItem {
  ip: string;
  country_name: string;
  asn: string | null;
  total_events: number;
  blocked_events: number;
  pass_through_events: number;
  top_attack_type: string;
  intel_hits: string[];
  is_blocked: boolean;
  last_seen: string;
}

export interface EventSearchFilters {
  window?: string;
  action?: string;
  severity?: string;
  attack_type?: string;
  site_id?: string;
  src_ip?: string;
  country?: string;
  rule_id?: string;
  tool?: string;
  q?: string;
  page?: number;
  size?: number;
}

export interface IpLookupResponse {
  ip: string;
  ip_version: number;
  window: string;
  is_private_ip: boolean;
  risk_score: number;
  risk_level: 'high' | 'medium' | 'low' | 'clean' | 'private';
  risk_label: string;
  reasons: string[];
  geo: {
    available: boolean;
    country_code: string | null;
    country_name: string;
    city: string | null;
    lat: number | null;
    lon: number | null;
  };
  threat_intel: {
    matched: boolean;
    feeds: string[];
    total_indicators_checked: number;
  };
  is_blocked: boolean;
  block_info: BlockedIpItem | null;
  local_stats: {
    total_events: number;
    blocked_events: number;
    detect_events: number;
    severity: { high: number; medium: number; low: number };
    first_seen: string | null;
    last_seen: string | null;
    attack_types: Array<{ label: string; count: number }>;
    targeted_sites: Array<{ site_id: string; domain: string; masked_label: string; count: number }>;
    cve_ids: string[];
  };
  recent_events: SecurityEventDetail[];
}

export interface WatchedAlertItem {
  alert_id: string;
  ip: string;
  label: string;
  event_id: string | null;
  attack_type_label: string;
  site_domain: string;
  action: string;
  severity: string;
  message: string;
  triggered_at: string;
  acknowledged: boolean;
}

export interface WatchedIpItem {
  ip: string;
  label: string;
  notes: string;
  alert_enabled: boolean;
  created_at: string;
  last_attack_at: string | null;
  last_attack_type: string;
  total_attacks_recorded: number;
  country_name: string;
  city: string | null;
  lat: number | null;
  lon: number | null;
  is_private_ip: boolean;
  intel_hits: string[];
  window_total_events: number;
  window_blocked_events: number;
  window_detect_events: number;
  has_attack: boolean;
}

export interface WatchlistResponse {
  window: string;
  unread_alert_count: number;
  items: WatchedIpItem[];
  alerts: WatchedAlertItem[];
}
