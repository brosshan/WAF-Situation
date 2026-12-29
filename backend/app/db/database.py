"""SQLite WAL 連線管理與資料庫初始化。"""

from __future__ import annotations

import sqlite3
from pathlib import Path


def get_connection(db_path: Path) -> sqlite3.Connection:
    """建立安全且啟用 WAL 模式的 SQLite 連線。"""
    conn = sqlite3.connect(db_path.resolve().as_posix(), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS protected_sites (
    site_id TEXT PRIMARY KEY,
    domain TEXT NOT NULL UNIQUE,
    masked_label TEXT NOT NULL,
    display_label TEXT NOT NULL,
    target_lat REAL NOT NULL,
    target_lon REAL NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS security_events (
    event_id TEXT PRIMARY KEY,
    seq INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    site_id TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    is_private_ip INTEGER NOT NULL DEFAULT 0,
    country_code TEXT,
    country_name TEXT NOT NULL,
    city TEXT,
    lat REAL,
    lon REAL,
    asn TEXT,
    action TEXT NOT NULL CHECK (action IN ('blocked', 'detect', 'allow')),
    severity TEXT NOT NULL CHECK (severity IN ('high', 'medium', 'low')),
    attack_type TEXT NOT NULL,
    attack_type_label TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    cve_id TEXT,
    http_method TEXT NOT NULL,
    uri_path TEXT NOT NULL,
    query_string TEXT NOT NULL DEFAULT '',
    http_status INTEGER NOT NULL,
    user_agent TEXT NOT NULL,
    tool_tag TEXT NOT NULL,
    referer TEXT NOT NULL DEFAULT '',
    matched_snippet TEXT NOT NULL DEFAULT '',
    intel_hits_json TEXT NOT NULL DEFAULT '[]',
    FOREIGN KEY (site_id) REFERENCES protected_sites(site_id)
);

CREATE INDEX IF NOT EXISTS idx_events_ts_id
    ON security_events (timestamp DESC, event_id DESC);
CREATE INDEX IF NOT EXISTS idx_events_ts_action_sev
    ON security_events (timestamp DESC, action, severity);
CREATE INDEX IF NOT EXISTS idx_events_site_ts
    ON security_events (site_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_ip_ts
    ON security_events (src_ip, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_seq
    ON security_events (seq ASC);

CREATE TABLE IF NOT EXISTS traffic_hourly_buckets (
    bucket_hour TEXT NOT NULL,
    site_id TEXT NOT NULL,
    total_requests INTEGER NOT NULL DEFAULT 0,
    blocked_count INTEGER NOT NULL DEFAULT 0,
    detect_count INTEGER NOT NULL DEFAULT 0,
    status_2xx INTEGER NOT NULL DEFAULT 0,
    status_3xx INTEGER NOT NULL DEFAULT 0,
    status_4xx INTEGER NOT NULL DEFAULT 0,
    status_5xx INTEGER NOT NULL DEFAULT 0,
    avg_latency_ms REAL NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket_hour, site_id),
    FOREIGN KEY (site_id) REFERENCES protected_sites(site_id)
);

CREATE TABLE IF NOT EXISTS blocked_ips (
    ip TEXT PRIMARY KEY,
    country_name TEXT NOT NULL,
    reason TEXT NOT NULL,
    rule_id TEXT,
    source TEXT NOT NULL CHECK (source IN ('waf_auto', 'manual')),
    blocked_at TEXT NOT NULL,
    expires_at TEXT
);

CREATE TABLE IF NOT EXISTS host_health_snapshots (
    host_id TEXT PRIMARY KEY,
    hostname TEXT NOT NULL,
    role TEXT NOT NULL,
    cpu_pct REAL NOT NULL,
    mem_pct REAL NOT NULL,
    disk_pct REAL NOT NULL,
    load_1m REAL NOT NULL,
    waf_status TEXT NOT NULL CHECK (waf_status IN ('running', 'degraded', 'down')),
    collector_lag_sec INTEGER NOT NULL,
    sampled_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS security_news (
    item_id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    published_at TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('high', 'medium', 'low')),
    summary TEXT NOT NULL,
    url TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS threat_intel_entries (
    indicator TEXT NOT NULL,
    indicator_type TEXT NOT NULL CHECK (indicator_type IN ('ip', 'cidr')),
    feed_name TEXT NOT NULL,
    synced_at TEXT NOT NULL,
    PRIMARY KEY (indicator, feed_name)
);

CREATE INDEX IF NOT EXISTS idx_threat_intel_feed
    ON threat_intel_entries (feed_name);

CREATE TABLE IF NOT EXISTS cve_catalog (
    cve_id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    vendor_project TEXT NOT NULL DEFAULT '',
    product TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    date_added TEXT NOT NULL DEFAULT '',
    due_date TEXT NOT NULL DEFAULT '',
    known_ransomware TEXT NOT NULL DEFAULT '',
    synced_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_metadata (
    source_key TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    source_url TEXT NOT NULL,
    last_synced_at TEXT,
    record_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL CHECK (status IN ('ok', 'error', 'pending')),
    last_error TEXT NOT NULL DEFAULT '',
    meta_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS watched_ips (
    ip TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    alert_enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    last_attack_at TEXT,
    last_attack_type TEXT NOT NULL DEFAULT '',
    total_attacks_recorded INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS watched_ip_alerts (
    alert_id TEXT PRIMARY KEY,
    ip TEXT NOT NULL,
    label TEXT NOT NULL,
    event_id TEXT,
    attack_type_label TEXT NOT NULL,
    site_domain TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL DEFAULT 'blocked',
    severity TEXT NOT NULL DEFAULT 'medium',
    message TEXT NOT NULL,
    triggered_at TEXT NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_watch_alerts_ts
    ON watched_ip_alerts (triggered_at DESC);
CREATE INDEX IF NOT EXISTS idx_watch_alerts_ack_ts
    ON watched_ip_alerts (acknowledged, triggered_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_watch_alerts_ip_event
    ON watched_ip_alerts (ip, event_id)
    WHERE event_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS app_settings (
    setting_key TEXT PRIMARY KEY,
    setting_value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""


def init_db(db_path: Path) -> None:
    """建立資料目錄並初始化所有資料表與索引（避免 import 時產生副作用）。"""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with get_connection(db_path) as conn:
        conn.executescript(SCHEMA_SQL)
        conn.commit()
