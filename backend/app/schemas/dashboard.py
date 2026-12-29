"""API 回應與查詢模型（Pydantic v2）。"""

from __future__ import annotations

from pydantic import BaseModel


class KpiSummary(BaseModel):
    total_requests_24h: int
    requests_last_minute: int
    blocked_24h: int
    block_rate_pct: float
    attacker_ips_24h: int
    active_sites_24h: int
    detect_only_24h: int


class CategorySlice(BaseModel):
    key: str
    label: str
    count: int
    blocked_count: int
    detect_count: int
    pct: float


class SeverityBreakdown(BaseModel):
    high: int
    medium: int
    low: int


class AttackBreakdown(BaseModel):
    total_security_events: int
    categories: list[CategorySlice]
    severity: SeverityBreakdown


class DashboardSummaryResponse(BaseModel):
    brand_prefix: str
    server_time: str
    last_log_time: str | None
    collector_status: str
    heartbeat_yellow_sec: int
    heartbeat_red_sec: int
    kpi: KpiSummary
    attack_breakdown: AttackBreakdown


class RankingItem(BaseModel):
    rank: int
    key: str
    label: str
    masked_label: str | None = None
    count: int
    meta: str | None = None
    intel_hit: bool = False


class RankingsResponse(BaseModel):
    by: str
    window: str
    items: list[RankingItem]


class MapTarget(BaseModel):
    label: str
    lat: float
    lon: float


class MapSourcePoint(BaseModel):
    country_code: str | None
    country_name: str
    city: str | None
    lat: float
    lon: float
    total_events: int
    blocked_events: int
    detect_events: int
    ip_count: int
    top_attack_type: str
    dominant_action: str


class MapResponse(BaseModel):
    target: MapTarget
    sources: list[MapSourcePoint]
    excluded_private_events: int


class MapReplayItem(BaseModel):
    event_id: str
    timestamp: str
    src_ip: str
    country_name: str
    lat: float
    lon: float
    target_lat: float
    target_lon: float
    action: str
    attack_type_label: str


class HourlyTrendPoint(BaseModel):
    bucket_hour: str
    requests: int
    blocked: int
    detect: int
    block_rate_pct: float


class SecurityEventSummary(BaseModel):
    event_id: str
    seq: int
    timestamp: str
    site_id: str
    site_domain: str
    site_masked_label: str
    src_ip: str
    is_private_ip: bool
    country_code: str | None
    country_name: str
    action: str
    severity: str
    attack_type: str
    attack_type_label: str
    rule_id: str
    http_status: int
    intel_hits: list[str]


class SecurityEventDetail(SecurityEventSummary):
    city: str | None
    lat: float | None
    lon: float | None
    asn: str | None
    rule_name: str
    cve_id: str | None
    http_method: str
    uri_path: str
    query_string: str
    user_agent: str
    tool_tag: str
    referer: str
    matched_snippet: str


class EventsPageResponse(BaseModel):
    total: int
    page: int
    size: int
    items: list[SecurityEventDetail]


class SiteStatusItem(BaseModel):
    site_id: str
    domain: str
    masked_label: str
    display_label: str
    blocked: int
    detect: int
    requests: int
    status_5xx: int
    health: str


class HttpStatusSummaryResponse(BaseModel):
    total_requests: int
    status_2xx: int
    status_3xx: int
    status_4xx: int
    status_5xx: int
    avg_latency_ms: float
    breakdown_codes: list[dict[str, int | str]]


class BlockedIpItem(BaseModel):
    ip: str
    country_name: str
    reason: str
    rule_id: str | None
    source: str
    blocked_at: str
    expires_at: str | None


class HostHealthItem(BaseModel):
    host_id: str
    hostname: str
    role: str
    cpu_pct: float
    mem_pct: float
    disk_pct: float
    load_1m: float
    waf_status: str
    collector_lag_sec: int
    sampled_at: str


class IntelMatchItem(BaseModel):
    ip: str
    country_name: str
    feeds: list[str]
    total_events: int
    blocked_events: int
    pass_through_events: int
    status: str


class IntelMatchesResponse(BaseModel):
    attacker_ip_total: int
    listed_ip_count: int
    feed_status: dict[str, str | bool]
    items: list[IntelMatchItem]


class CveSummaryItem(BaseModel):
    cve_id: str
    cvss_score: float
    severity: str
    summary: str
    total_events: int
    blocked_events: int
    status: str
    last_seen: str


class SecurityNewsResponseItem(BaseModel):
    item_id: str
    source: str
    published_at: str
    title: str
    severity: str
    summary: str
    url: str


class AttackerIpSummaryItem(BaseModel):
    ip: str
    country_name: str
    asn: str | None
    total_events: int
    blocked_events: int
    pass_through_events: int
    top_attack_type: str
    intel_hits: list[str]
    is_blocked: bool
    last_seen: str
