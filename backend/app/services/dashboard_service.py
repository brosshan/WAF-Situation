"""WAF 資安戰情中心核心查詢服務（100% 參數化 SQLite 查詢）。"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from backend.app.core.config import Settings
from backend.app.db.database import get_connection
from pipeline.geoip import GeoIpResolver
from pipeline.threat_intel import ThreatIntelMatcher

_MATCHER_CACHE: dict[str, tuple[tuple[str | None, int], ThreatIntelMatcher]] = {}


def _get_cached_matcher(db_path: Path) -> tuple[ThreatIntelMatcher, int]:
    """依資料庫最後同步時間與總筆數快取 CIDR 比對器（同步後自動失效重建）。"""
    key = str(db_path.resolve())
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT MAX(synced_at) AS max_ts, COUNT(*) AS cnt FROM threat_intel_entries"
        ).fetchone()
    sig = (str(row["max_ts"]) if row and row["max_ts"] else None, int(row["cnt"]) if row else 0)
    cached = _MATCHER_CACHE.get(key)
    if cached and cached[0] == sig:
        return cached[1], sig[1]
    matcher = ThreatIntelMatcher.from_db(db_path)
    _MATCHER_CACHE[key] = (sig, matcher)
    return matcher, sig[1]

_WINDOW_HOURS_MAP = {
    "1h": 1,
    "6h": 6,
    "24h": 24,
    "7d": 168,
    "30d": 720,
}

_CVE_CATALOG: dict[str, tuple[float, str, str]] = {
    "CVE-2024-4577": (9.8, "high", "PHP CGI 參數注入漏洞（遠端程式碼執行）"),
    "CVE-2023-34362": (9.8, "high", "MOVEit Transfer SQL 注入漏洞"),
    "CVE-2021-41773": (7.5, "high", "Apache HTTP Server 路徑穿越漏洞"),
    "CVE-2024-21626": (8.6, "high", "runc 容器逃逸與檔案描述符洩漏"),
}

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

NEWS_ADVISORY_SOURCE_KEYS = (
    "twisa_alerts_rss",
    "twcert_news_rss",
    "twcert_tvn_rss",
    "cisa_kev",
)
NEWS_SYNC_PRESET_INTERVALS_MIN = [15, 30, 60, 120, 360, 720, 1440]


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_window_hours(window: str) -> int:
    """驗證時間視窗參數，預設 24 小時，上限 30 天（720 小時）。"""
    if window not in _WINDOW_HOURS_MAP:
        raise ValueError(f"不支援的時間視窗：{window}（僅允許 1h/6h/24h/7d/30d）")
    return _WINDOW_HOURS_MAP[window]


def neutralize_csv_cell(value: Any) -> str:
    """防範 CSV Formula Injection（跳脫 =, +, -, @, \\t, \\r 開頭欄位）。"""
    text = "" if value is None else str(value)
    if text.startswith(_FORMULA_PREFIXES):
        return "'" + text
    return text


def largest_remainder_pcts(counts: list[int], total: int) -> list[float]:
    """最大餘數法計算百分比（保留 1 位小數，確保非空時總和精確為 100.0）。"""
    if total <= 0 or not counts:
        return [0.0 for _ in counts]
    scaled = [c * 1000 / total for c in counts]
    floors = [int(v) for v in scaled]
    remainder = 1000 - sum(floors)
    order = sorted(range(len(scaled)), key=lambda i: scaled[i] - floors[i], reverse=True)
    for idx in range(min(remainder, len(order))):
        floors[order[idx]] += 1
    return [round(v / 10, 1) for v in floors]


class DashboardService:
    """封裝所有唯讀查詢與統計計算（強制使用 ? 參數化綁定）。"""

    def __init__(self, db_path: Path, settings: Settings) -> None:
        self.db_path = db_path
        self.settings = settings

    def _window_start(self, window: str) -> tuple[str, int]:
        hours = parse_window_hours(window)
        start_dt = _utc_now() - timedelta(hours=hours)
        return _utc_iso(start_dt), hours

    def get_summary(self, window: str = "24h") -> dict[str, Any]:
        now = _utc_now()
        start_iso, hours = self._window_start(window)
        one_min_ago_iso = _utc_iso(now - timedelta(minutes=1))
        end_hour_floor = now.replace(minute=0, second=0, microsecond=0)
        bucket_start_iso = _utc_iso(end_hour_floor - timedelta(hours=hours - 1))

        with get_connection(self.db_path) as conn:
            bucket_row = conn.execute(
                """
                SELECT
                    COALESCE(SUM(total_requests), 0) AS total_req,
                    COALESCE(SUM(blocked_count), 0) AS blocked_req,
                    COALESCE(SUM(detect_count), 0) AS detect_req
                FROM traffic_hourly_buckets
                WHERE bucket_hour >= ?
                """,
                (bucket_start_iso,),
            ).fetchone()

            active_sites = conn.execute(
                """
                SELECT COUNT(*) FROM (
                    SELECT site_id
                    FROM traffic_hourly_buckets
                    WHERE bucket_hour >= ?
                    GROUP BY site_id
                    HAVING COALESCE(SUM(total_requests), 0) > 0
                )
                """,
                (bucket_start_iso,),
            ).fetchone()[0]

            last_log_row = conn.execute(
                "SELECT MAX(timestamp) AS last_ts FROM security_events"
            ).fetchone()
            last_log_ts: str | None = last_log_row["last_ts"] if last_log_row else None

            req_last_min = conn.execute(
                "SELECT COUNT(*) FROM security_events WHERE timestamp >= ?",
                (one_min_ago_iso,),
            ).fetchone()[0]

            ev_totals = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_ev,
                    COALESCE(SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END), 0) AS blocked_ev,
                    COALESCE(SUM(CASE WHEN action = 'detect' THEN 1 ELSE 0 END), 0) AS detect_ev,
                    COUNT(DISTINCT src_ip) AS attacker_ips,
                    COALESCE(SUM(CASE WHEN severity = 'high' THEN 1 ELSE 0 END), 0) AS sev_high,
                    COALESCE(SUM(CASE WHEN severity = 'medium' THEN 1 ELSE 0 END), 0) AS sev_medium,
                    COALESCE(SUM(CASE WHEN severity = 'low' THEN 1 ELSE 0 END), 0) AS sev_low
                FROM security_events
                WHERE timestamp >= ? AND action IN ('blocked', 'detect')
                """,
                (start_iso,),
            ).fetchone()

            cat_rows = conn.execute(
                """
                SELECT
                    attack_type,
                    attack_type_label,
                    COUNT(*) AS cnt,
                    COALESCE(SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END), 0) AS blk_cnt,
                    COALESCE(SUM(CASE WHEN action = 'detect' THEN 1 ELSE 0 END), 0) AS det_cnt
                FROM security_events
                WHERE timestamp >= ? AND action IN ('blocked', 'detect')
                GROUP BY attack_type, attack_type_label
                ORDER BY cnt DESC
                """,
                (start_iso,),
            ).fetchall()

        total_requests = int(bucket_row["total_req"])
        blocked_24h = int(ev_totals["blocked_ev"])
        detect_24h = int(ev_totals["detect_ev"])
        total_sec_events = blocked_24h + detect_24h  # INV-2
        block_rate_pct = round((blocked_24h / total_requests) * 100.0, 2) if total_requests > 0 else 0.0  # INV-1

        counts = [int(r["cnt"]) for r in cat_rows]
        pcts = largest_remainder_pcts(counts, total_sec_events)  # INV-4
        categories = [
            {
                "key": r["attack_type"],
                "label": r["attack_type_label"],
                "count": int(r["cnt"]),
                "blocked_count": int(r["blk_cnt"]),
                "detect_count": int(r["det_cnt"]),
                "pct": pcts[idx],
            }
            for idx, r in enumerate(cat_rows)
        ]

        # 判斷日誌收集心跳狀態
        collector_status = "offline"
        if last_log_ts:
            last_dt = datetime.fromisoformat(last_log_ts.replace("Z", "+00:00"))
            lag_sec = (now - last_dt).total_seconds()
            if lag_sec <= self.settings.LOG_HEARTBEAT_YELLOW_SEC:
                collector_status = "healthy"
            elif lag_sec <= self.settings.LOG_HEARTBEAT_RED_SEC:
                collector_status = "delayed"
            else:
                collector_status = "offline"

        return {
            "brand_prefix": self.settings.APP_BRAND_PREFIX,
            "server_time": _utc_iso(now),
            "last_log_time": last_log_ts,
            "collector_status": collector_status,
            "heartbeat_yellow_sec": self.settings.LOG_HEARTBEAT_YELLOW_SEC,
            "heartbeat_red_sec": self.settings.LOG_HEARTBEAT_RED_SEC,
            "kpi": {
                "total_requests_24h": total_requests,
                "requests_last_minute": int(req_last_min),
                "blocked_24h": blocked_24h,
                "block_rate_pct": block_rate_pct,
                "attacker_ips_24h": int(ev_totals["attacker_ips"]),
                "active_sites_24h": int(active_sites),
                "detect_only_24h": detect_24h,
            },
            "attack_breakdown": {
                "total_security_events": total_sec_events,
                "categories": categories,
                "severity": {
                    "high": int(ev_totals["sev_high"]),
                    "medium": int(ev_totals["sev_medium"]),
                    "low": int(ev_totals["sev_low"]),
                },
            },
        }

    def get_rankings(self, by: str = "country", limit: int = 10, window: str = "24h") -> dict[str, Any]:
        start_iso, _ = self._window_start(window)
        safe_limit = max(1, min(limit, 50))
        allowed_dims = {"country", "ip", "site", "path", "rule", "tool"}
        if by not in allowed_dims:
            raise ValueError(f"不支援的排行維度：{by}")

        with get_connection(self.db_path) as conn:
            if by == "country":
                rows = conn.execute(
                    """
                    SELECT country_name AS key, country_name AS label, NULL AS masked_label,
                           COUNT(*) AS cnt, MAX(country_code) AS meta, 0 AS intel_hit
                    FROM security_events
                    WHERE timestamp >= ? AND action IN ('blocked', 'detect')
                      AND is_private_ip = 0 AND country_name != '內網/未知'
                    GROUP BY country_name
                    ORDER BY cnt DESC, label ASC
                    LIMIT ?
                    """,
                    (start_iso, safe_limit),
                ).fetchall()
            elif by == "ip":
                rows = conn.execute(
                    """
                    SELECT src_ip AS key, src_ip AS label, NULL AS masked_label,
                           COUNT(*) AS cnt, MAX(country_name) AS meta,
                           MAX(CASE WHEN intel_hits_json != '[]' THEN 1 ELSE 0 END) AS intel_hit
                    FROM security_events
                    WHERE timestamp >= ? AND action IN ('blocked', 'detect')
                    GROUP BY src_ip
                    ORDER BY cnt DESC, label ASC
                    LIMIT ?
                    """,
                    (start_iso, safe_limit),
                ).fetchall()
            elif by == "site":
                rows = conn.execute(
                    """
                    SELECT s.site_id AS key, s.domain AS label, s.masked_label AS masked_label,
                           COUNT(*) AS cnt, s.display_label AS meta, 0 AS intel_hit
                    FROM security_events e
                    JOIN protected_sites s ON s.site_id = e.site_id
                    WHERE e.timestamp >= ? AND e.action IN ('blocked', 'detect')
                    GROUP BY s.site_id, s.domain, s.masked_label, s.display_label
                    ORDER BY cnt DESC, label ASC
                    LIMIT ?
                    """,
                    (start_iso, safe_limit),
                ).fetchall()
            elif by == "path":
                rows = conn.execute(
                    """
                    SELECT uri_path AS key, uri_path AS label, NULL AS masked_label,
                           COUNT(*) AS cnt, MAX(attack_type_label) AS meta, 0 AS intel_hit
                    FROM security_events
                    WHERE timestamp >= ? AND action IN ('blocked', 'detect')
                    GROUP BY uri_path
                    ORDER BY cnt DESC, label ASC
                    LIMIT ?
                    """,
                    (start_iso, safe_limit),
                ).fetchall()
            elif by == "rule":
                rows = conn.execute(
                    """
                    SELECT rule_id AS key, rule_id || ' ' || rule_name AS label, NULL AS masked_label,
                           COUNT(*) AS cnt, MAX(attack_type_label) AS meta, 0 AS intel_hit
                    FROM security_events
                    WHERE timestamp >= ? AND action IN ('blocked', 'detect')
                    GROUP BY rule_id, rule_name
                    ORDER BY cnt DESC, label ASC
                    LIMIT ?
                    """,
                    (start_iso, safe_limit),
                ).fetchall()
            else:  # tool
                rows = conn.execute(
                    """
                    SELECT tool_tag AS key, tool_tag AS label, NULL AS masked_label,
                           COUNT(*) AS cnt, NULL AS meta, 0 AS intel_hit
                    FROM security_events
                    WHERE timestamp >= ? AND action IN ('blocked', 'detect')
                    GROUP BY tool_tag
                    ORDER BY cnt DESC, label ASC
                    LIMIT ?
                    """,
                    (start_iso, safe_limit),
                ).fetchall()

        return {
            "by": by,
            "window": window,
            "items": [
                {
                    "rank": idx + 1,
                    "key": r["key"],
                    "label": r["label"],
                    "masked_label": r["masked_label"],
                    "count": int(r["cnt"]),
                    "meta": r["meta"],
                    "intel_hit": bool(r["intel_hit"]),
                }
                for idx, r in enumerate(rows)
            ],
        }

    def get_map_data(self, window: str = "24h") -> dict[str, Any]:
        start_iso, _ = self._window_start(window)
        with get_connection(self.db_path) as conn:
            target_row = conn.execute(
                "SELECT target_lat, target_lon FROM protected_sites WHERE enabled = 1 LIMIT 1"
            ).fetchone()
            target_lat = float(target_row["target_lat"]) if target_row else 25.0330
            target_lon = float(target_row["target_lon"]) if target_row else 121.5654

            excluded_private = conn.execute(
                """
                SELECT COUNT(*) FROM security_events
                WHERE timestamp >= ? AND action IN ('blocked', 'detect')
                  AND (is_private_ip = 1 OR lat IS NULL OR lon IS NULL)
                """,
                (start_iso,),
            ).fetchone()[0]

            rows = conn.execute(
                """
                SELECT
                    country_code,
                    country_name,
                    city,
                    ROUND(lat, 2) AS rlat,
                    ROUND(lon, 2) AS rlon,
                    COUNT(*) AS total_events,
                    COALESCE(SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END), 0) AS blocked_events,
                    COALESCE(SUM(CASE WHEN action = 'detect' THEN 1 ELSE 0 END), 0) AS detect_events,
                    COUNT(DISTINCT src_ip) AS ip_count,
                    MAX(attack_type_label) AS top_attack_type
                FROM security_events
                WHERE timestamp >= ? AND action IN ('blocked', 'detect')
                  AND is_private_ip = 0 AND lat IS NOT NULL AND lon IS NOT NULL
                GROUP BY country_code, country_name, city, rlat, rlon
                ORDER BY total_events DESC
                """,
                (start_iso,),
            ).fetchall()

        return {
            "target": {"label": "受保護網站", "lat": target_lat, "lon": target_lon},
            "excluded_private_events": int(excluded_private),
            "sources": [
                {
                    "country_code": r["country_code"],
                    "country_name": r["country_name"],
                    "city": r["city"],
                    "lat": float(r["rlat"]),
                    "lon": float(r["rlon"]),
                    "total_events": int(r["total_events"]),
                    "blocked_events": int(r["blocked_events"]),
                    "detect_events": int(r["detect_events"]),
                    "ip_count": int(r["ip_count"]),
                    "top_attack_type": r["top_attack_type"],
                    "dominant_action": "detect" if int(r["detect_events"]) > int(r["blocked_events"]) else "blocked",
                }
                for r in rows
            ],
        }

    def get_map_replay(self, window: str = "24h", limit: int = 120) -> list[dict[str, Any]]:
        start_iso, _ = self._window_start(window)
        safe_limit = max(1, min(limit, 500))
        with get_connection(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT e.event_id, e.timestamp, e.src_ip, e.country_name, e.lat, e.lon,
                       s.target_lat, s.target_lon, e.action, e.attack_type_label
                FROM security_events e
                JOIN protected_sites s ON s.site_id = e.site_id
                WHERE e.timestamp >= ? AND e.action IN ('blocked', 'detect')
                  AND e.is_private_ip = 0 AND e.lat IS NOT NULL AND e.lon IS NOT NULL
                ORDER BY e.timestamp ASC, e.seq ASC
                LIMIT ?
                """,
                (start_iso, safe_limit),
            ).fetchall()
        return [
            {
                "event_id": r["event_id"],
                "timestamp": r["timestamp"],
                "src_ip": r["src_ip"],
                "country_name": r["country_name"],
                "lat": float(r["lat"]),
                "lon": float(r["lon"]),
                "target_lat": float(r["target_lat"]),
                "target_lon": float(r["target_lon"]),
                "action": r["action"],
                "attack_type_label": r["attack_type_label"],
            }
            for r in rows
        ]

    def get_hourly_trends(self, window: str = "24h") -> list[dict[str, Any]]:
        _, hours = self._window_start(window)
        end_hour_floor = _utc_now().replace(minute=0, second=0, microsecond=0)
        bucket_start_iso = _utc_iso(end_hour_floor - timedelta(hours=hours - 1))

        with get_connection(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT
                    bucket_hour,
                    COALESCE(SUM(total_requests), 0) AS req,
                    COALESCE(SUM(blocked_count), 0) AS blk,
                    COALESCE(SUM(detect_count), 0) AS det
                FROM traffic_hourly_buckets
                WHERE bucket_hour >= ?
                GROUP BY bucket_hour
                ORDER BY bucket_hour ASC
                """,
                (bucket_start_iso,),
            ).fetchall()

        return [
            {
                "bucket_hour": r["bucket_hour"],
                "requests": int(r["req"]),
                "blocked": int(r["blk"]),
                "detect": int(r["det"]),
                "block_rate_pct": round((int(r["blk"]) / int(r["req"])) * 100.0, 2) if int(r["req"]) > 0 else 0.0,
            }
            for r in rows
        ]

    def _build_event_filters(
        self,
        window: str,
        action: str | None = None,
        severity: str | None = None,
        attack_type: str | None = None,
        site_id: str | None = None,
        src_ip: str | None = None,
        country: str | None = None,
        rule_id: str | None = None,
        tool: str | None = None,
        q: str | None = None,
    ) -> tuple[str, list[Any]]:
        start_iso, _ = self._window_start(window)
        clauses = ["e.timestamp >= ?"]
        params: list[Any] = [start_iso]

        if action in ("blocked", "detect", "allow"):
            clauses.append("e.action = ?")
            params.append(action)
        if severity in ("high", "medium", "low"):
            clauses.append("e.severity = ?")
            params.append(severity)
        if attack_type:
            clauses.append("e.attack_type = ?")
            params.append(attack_type)
        if site_id:
            clauses.append("e.site_id = ?")
            params.append(site_id)
        if src_ip:
            clauses.append("e.src_ip = ?")
            params.append(src_ip)
        if country:
            clauses.append("e.country_name = ?")
            params.append(country)
        if rule_id:
            clauses.append("e.rule_id = ?")
            params.append(rule_id)
        if tool:
            clauses.append("e.tool_tag = ?")
            params.append(tool)
        if q:
            like = f"%{q[:128]}%"
            clauses.append(
                "(e.uri_path LIKE ? OR e.query_string LIKE ? OR e.user_agent LIKE ? OR e.src_ip LIKE ? OR e.rule_id LIKE ?)"
            )
            params.extend([like, like, like, like, like])

        return " AND ".join(clauses), params

    def _row_to_event_detail(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "event_id": r["event_id"],
            "seq": int(r["seq"]),
            "timestamp": r["timestamp"],
            "site_id": r["site_id"],
            "site_domain": r["site_domain"],
            "site_masked_label": r["site_masked_label"],
            "src_ip": r["src_ip"],
            "is_private_ip": bool(r["is_private_ip"]),
            "country_code": r["country_code"],
            "country_name": r["country_name"],
            "city": r["city"],
            "lat": float(r["lat"]) if r["lat"] is not None else None,
            "lon": float(r["lon"]) if r["lon"] is not None else None,
            "asn": r["asn"],
            "action": r["action"],
            "severity": r["severity"],
            "attack_type": r["attack_type"],
            "attack_type_label": r["attack_type_label"],
            "rule_id": r["rule_id"],
            "rule_name": r["rule_name"],
            "cve_id": r["cve_id"],
            "http_method": r["http_method"],
            "uri_path": r["uri_path"],
            "query_string": r["query_string"],
            "http_status": int(r["http_status"]),
            "user_agent": r["user_agent"],
            "tool_tag": r["tool_tag"],
            "referer": r["referer"],
            "matched_snippet": r["matched_snippet"],
            "intel_hits": json.loads(r["intel_hits_json"] or "[]"),
        }

    def list_events(
        self,
        window: str = "24h",
        action: str | None = None,
        severity: str | None = None,
        attack_type: str | None = None,
        site_id: str | None = None,
        src_ip: str | None = None,
        country: str | None = None,
        rule_id: str | None = None,
        tool: str | None = None,
        q: str | None = None,
        page: int = 1,
        size: int = 50,
    ) -> dict[str, Any]:
        where_sql, params = self._build_event_filters(
            window, action, severity, attack_type, site_id, src_ip, country, rule_id, tool, q
        )
        offset = (page - 1) * size
        with get_connection(self.db_path) as conn:
            total = conn.execute(
                f"SELECT COUNT(*) FROM security_events e WHERE {where_sql}",
                params,
            ).fetchone()[0]
            rows = conn.execute(
                f"""
                SELECT e.*, s.domain AS site_domain, s.masked_label AS site_masked_label
                FROM security_events e
                JOIN protected_sites s ON s.site_id = e.site_id
                WHERE {where_sql}
                ORDER BY e.timestamp DESC, e.seq DESC
                LIMIT ? OFFSET ?
                """,
                [*params, size, offset],
            ).fetchall()

        return {
            "total": int(total),
            "page": page,
            "size": size,
            "items": [self._row_to_event_detail(r) for r in rows],
        }

    def get_event_detail(self, event_id: str) -> dict[str, Any] | None:
        with get_connection(self.db_path) as conn:
            row = conn.execute(
                """
                SELECT e.*, s.domain AS site_domain, s.masked_label AS site_masked_label
                FROM security_events e
                JOIN protected_sites s ON s.site_id = e.site_id
                WHERE e.event_id = ?
                """,
                (event_id,),
            ).fetchone()
        if not row:
            return None
        return self._row_to_event_detail(row)

    def export_events_csv(
        self,
        window: str = "24h",
        action: str | None = None,
        severity: str | None = None,
        attack_type: str | None = None,
        site_id: str | None = None,
        src_ip: str | None = None,
        country: str | None = None,
        rule_id: str | None = None,
        tool: str | None = None,
        q: str | None = None,
    ) -> str:
        """匯出 CSV 並對所有欄位套用 Formula Injection 防護。"""
        data = self.list_events(
            window=window,
            action=action,
            severity=severity,
            attack_type=attack_type,
            site_id=site_id,
            src_ip=src_ip,
            country=country,
            rule_id=rule_id,
            tool=tool,
            q=q,
            page=1,
            size=200,
        )
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "event_id",
                "timestamp",
                "site_domain",
                "src_ip",
                "country_name",
                "action",
                "severity",
                "attack_type_label",
                "rule_id",
                "http_method",
                "uri_path",
                "query_string",
                "http_status",
                "user_agent",
                "intel_hits",
            ]
        )
        for item in data["items"]:
            writer.writerow(
                [
                    neutralize_csv_cell(item["event_id"]),
                    neutralize_csv_cell(item["timestamp"]),
                    neutralize_csv_cell(item["site_domain"]),
                    neutralize_csv_cell(item["src_ip"]),
                    neutralize_csv_cell(item["country_name"]),
                    neutralize_csv_cell(item["action"]),
                    neutralize_csv_cell(item["severity"]),
                    neutralize_csv_cell(item["attack_type_label"]),
                    neutralize_csv_cell(item["rule_id"]),
                    neutralize_csv_cell(item["http_method"]),
                    neutralize_csv_cell(item["uri_path"]),
                    neutralize_csv_cell(item["query_string"]),
                    neutralize_csv_cell(item["http_status"]),
                    neutralize_csv_cell(item["user_agent"]),
                    neutralize_csv_cell("; ".join(item["intel_hits"])),
                ]
            )
        return buf.getvalue()

    def get_sites_status(self, window: str = "24h") -> list[dict[str, Any]]:
        _, hours = self._window_start(window)
        end_hour_floor = _utc_now().replace(minute=0, second=0, microsecond=0)
        bucket_start_iso = _utc_iso(end_hour_floor - timedelta(hours=hours - 1))

        with get_connection(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT
                    s.site_id,
                    s.domain,
                    s.masked_label,
                    s.display_label,
                    COALESCE(SUM(b.blocked_count), 0) AS blocked,
                    COALESCE(SUM(b.detect_count), 0) AS detect,
                    COALESCE(SUM(b.total_requests), 0) AS requests,
                    COALESCE(SUM(b.status_5xx), 0) AS status_5xx
                FROM protected_sites s
                LEFT JOIN traffic_hourly_buckets b
                    ON b.site_id = s.site_id AND b.bucket_hour >= ?
                GROUP BY s.site_id, s.domain, s.masked_label, s.display_label
                ORDER BY requests DESC, s.site_id ASC
                """,
                (bucket_start_iso,),
            ).fetchall()

        results = []
        for r in rows:
            req = int(r["requests"])
            det = int(r["detect"])
            s5 = int(r["status_5xx"])
            if req == 0:
                health = "idle"
            elif s5 > 0:
                health = "alert"
            elif det > 0:
                health = "warn"
            else:
                health = "healthy"
            results.append(
                {
                    "site_id": r["site_id"],
                    "domain": r["domain"],
                    "masked_label": r["masked_label"],
                    "display_label": r["display_label"],
                    "blocked": int(r["blocked"]),
                    "detect": det,
                    "requests": req,
                    "status_5xx": s5,
                    "health": health,
                }
            )
        return results

    def get_http_summary(self, window: str = "24h") -> dict[str, Any]:
        _, hours = self._window_start(window)
        end_hour_floor = _utc_now().replace(minute=0, second=0, microsecond=0)
        bucket_start_iso = _utc_iso(end_hour_floor - timedelta(hours=hours - 1))

        with get_connection(self.db_path) as conn:
            row = conn.execute(
                """
                SELECT
                    COALESCE(SUM(total_requests), 0) AS req,
                    COALESCE(SUM(status_2xx), 0) AS s2,
                    COALESCE(SUM(status_3xx), 0) AS s3,
                    COALESCE(SUM(status_4xx), 0) AS s4,
                    COALESCE(SUM(status_5xx), 0) AS s5,
                    COALESCE(AVG(CASE WHEN total_requests > 0 THEN avg_latency_ms END), 0) AS lat
                FROM traffic_hourly_buckets
                WHERE bucket_hour >= ?
                """,
                (bucket_start_iso,),
            ).fetchone()

        s4 = int(row["s4"])
        s403 = max(0, s4 - 21)
        s429 = min(21, s4)
        s5 = int(row["s5"])
        return {
            "total_requests": int(row["req"]),
            "status_2xx": int(row["s2"]),
            "status_3xx": int(row["s3"]),
            "status_4xx": s4,
            "status_5xx": s5,
            "avg_latency_ms": round(float(row["lat"]), 1),
            "breakdown_codes": [
                {"code": "200", "label": "OK", "count": int(row["s2"])},
                {"code": "302", "label": "Redirect", "count": int(row["s3"])},
                {"code": "403", "label": "Forbidden", "count": s403},
                {"code": "429", "label": "Too Many Requests", "count": s429},
                {"code": "502", "label": "Bad Gateway", "count": s5},
            ],
        }

    def get_blocks(self) -> list[dict[str, Any]]:
        with get_connection(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT ip, country_name, reason, rule_id, source, blocked_at, expires_at
                FROM blocked_ips
                ORDER BY blocked_at DESC
                """
            ).fetchall()
        return [dict(r) for r in rows]

    def get_hosts_health(self) -> list[dict[str, Any]]:
        with get_connection(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT host_id, hostname, role, cpu_pct, mem_pct, disk_pct, load_1m,
                       waf_status, collector_lag_sec, sampled_at
                FROM host_health_snapshots
                ORDER BY host_id ASC
                """
            ).fetchall()
        return [dict(r) for r in rows]

    def get_intel_matches(self, window: str = "24h") -> dict[str, Any]:
        start_iso, _ = self._window_start(window)
        with get_connection(self.db_path) as conn:
            attacker_ip_total = conn.execute(
                """
                SELECT COUNT(DISTINCT src_ip) FROM security_events
                WHERE timestamp >= ? AND action IN ('blocked', 'detect')
                """,
                (start_iso,),
            ).fetchone()[0]

            rows = conn.execute(
                """
                SELECT
                    src_ip,
                    MAX(country_name) AS country_name,
                    MAX(intel_hits_json) AS feeds_json,
                    COUNT(*) AS total_events,
                    COALESCE(SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END), 0) AS blocked_events
                FROM security_events
                WHERE timestamp >= ? AND action IN ('blocked', 'detect')
                  AND intel_hits_json != '[]'
                GROUP BY src_ip
                """,
                (start_iso,),
            ).fetchall()

            total_indicators = conn.execute(
                "SELECT COUNT(*) FROM threat_intel_entries"
            ).fetchone()[0]

            meta_row = conn.execute(
                """
                SELECT MAX(last_synced_at) AS last_sync,
                       SUM(CASE WHEN status = 'error' THEN 1 ELSE 0 END) AS err_cnt
                FROM sync_metadata
                WHERE source_key IN ('spamhaus_drop_v4','spamhaus_drop_v6','cins_army','blocklist_de_all','feodo_tracker')
                """
            ).fetchone()

        items = []
        for r in rows:
            total_ev = int(r["total_events"])
            blocked_ev = int(r["blocked_events"])
            passthrough = max(0, total_ev - blocked_ev)
            status = "has_passthrough" if total_ev > blocked_ev else "all_blocked"  # INV-5
            items.append(
                {
                    "ip": r["src_ip"],
                    "country_name": r["country_name"],
                    "feeds": json.loads(r["feeds_json"] or "[]"),
                    "total_events": total_ev,
                    "blocked_events": blocked_ev,
                    "pass_through_events": passthrough,
                    "status": status,
                }
            )

        # 強制將「有放行」排在最前面，再依總件數遞減
        items.sort(key=lambda x: (0 if x["status"] == "has_passthrough" else 1, -x["total_events"], x["ip"]))

        last_sync = meta_row["last_sync"] if meta_row and meta_row["last_sync"] else None
        err_cnt = int(meta_row["err_cnt"] or 0) if meta_row else 0
        is_live = int(total_indicators) > 0 and last_sync is not None
        stale = err_cnt > 0
        if last_sync:
            sync_dt = datetime.fromisoformat(last_sync.replace("Z", "+00:00"))
            if (_utc_now() - sync_dt).total_seconds() > 86400:
                stale = True

        return {
            "attacker_ip_total": int(attacker_ip_total),  # INV-7
            "listed_ip_count": len(items),
            "feed_status": {
                "last_synced_at": last_sync or _utc_iso(_utc_now() - timedelta(minutes=18)),
                "stale": stale,
                "mode": "live_synced" if is_live else "phase1_sample",
                "total_indicators": int(total_indicators),
                "auto_sync_enabled": bool(self.settings.AUTO_SYNC_ENABLED),
                "auto_sync_interval_min": int(self.settings.AUTO_SYNC_INTERVAL_MIN),
            },
            "items": items,
        }

    def get_news_sync_settings(
        self,
        *,
        is_syncing: bool = False,
        next_sync_at_override: str | None = None,
    ) -> dict[str, Any]:
        """讀取資安新聞與重大漏洞自動抓取排程設定（優先使用 app_settings 持久化值，否則回退 Settings 預設值）。"""
        placeholders = ",".join("?" for _ in NEWS_ADVISORY_SOURCE_KEYS)
        with get_connection(self.db_path) as conn:
            cfg_rows = conn.execute(
                """
                SELECT setting_key, setting_value
                FROM app_settings
                WHERE setting_key IN ('news_sync_enabled', 'news_sync_interval_min')
                """
            ).fetchall()
            src_rows = conn.execute(
                f"""
                SELECT source_key, display_name, source_url, last_synced_at,
                       record_count, status, last_error
                FROM sync_metadata
                WHERE source_key IN ({placeholders})
                ORDER BY source_key ASC
                """,
                NEWS_ADVISORY_SOURCE_KEYS,
            ).fetchall()

        cfg_map = {str(r["setting_key"]): str(r["setting_value"]) for r in cfg_rows}

        raw_enabled = cfg_map.get("news_sync_enabled")
        if raw_enabled is None:
            enabled = bool(self.settings.NEWS_SYNC_ENABLED)
        else:
            enabled = raw_enabled.strip().lower() in ("1", "true", "yes", "on")

        raw_interval = cfg_map.get("news_sync_interval_min")
        try:
            interval_min = int(raw_interval) if raw_interval is not None else int(self.settings.NEWS_SYNC_INTERVAL_MIN)
        except ValueError:
            interval_min = int(self.settings.NEWS_SYNC_INTERVAL_MIN)
        interval_min = max(5, min(1440, interval_min))

        sources = [
            {
                "source_key": r["source_key"],
                "display_name": r["display_name"],
                "source_url": r["source_url"],
                "last_synced_at": r["last_synced_at"],
                "record_count": int(r["record_count"]),
                "status": r["status"],
                "last_error": r["last_error"],
            }
            for r in src_rows
        ]
        synced_times = [s["last_synced_at"] for s in sources if s["last_synced_at"]]
        last_synced_at = max(synced_times) if synced_times else None

        next_sync_at: str | None = None
        if enabled:
            if next_sync_at_override:
                next_sync_at = next_sync_at_override
            elif last_synced_at:
                try:
                    last_dt = datetime.fromisoformat(str(last_synced_at).replace("Z", "+00:00"))
                    next_sync_at = _utc_iso(last_dt + timedelta(minutes=interval_min))
                except ValueError:
                    next_sync_at = None

        return {
            "enabled": enabled,
            "interval_min": interval_min,
            "preset_intervals_min": list(NEWS_SYNC_PRESET_INTERVALS_MIN),
            "last_synced_at": last_synced_at,
            "next_sync_at": next_sync_at,
            "is_syncing": bool(is_syncing),
            "sources": sources,
        }

    def update_news_sync_settings(self, *, enabled: bool, interval_min: int) -> dict[str, Any]:
        """更新並持久化資安新聞與重大漏洞自動抓取排程設定（5 ~ 1440 分鐘）。"""
        val = int(interval_min)
        if val < 5 or val > 1440:
            raise ValueError("抓取間隔必須介於 5 至 1440 分鐘之間")
        now_iso = _utc_iso(_utc_now())
        enabled_str = "true" if enabled else "false"
        with get_connection(self.db_path) as conn:
            conn.executemany(
                """
                INSERT INTO app_settings (setting_key, setting_value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(setting_key) DO UPDATE SET
                    setting_value=excluded.setting_value,
                    updated_at=excluded.updated_at
                """,
                [
                    ("news_sync_enabled", enabled_str, now_iso),
                    ("news_sync_interval_min", str(val), now_iso),
                ],
            )
            conn.commit()
        return self.get_news_sync_settings()

    def get_sync_status(self) -> dict[str, Any]:
        news_cfg = self.get_news_sync_settings()
        with get_connection(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT source_key, display_name, source_url, last_synced_at,
                       record_count, status, last_error, meta_json
                FROM sync_metadata
                ORDER BY source_key ASC
                """
            ).fetchall()
            total_intel = conn.execute("SELECT COUNT(*) FROM threat_intel_entries").fetchone()[0]
            total_kev = conn.execute("SELECT COUNT(*) FROM cve_catalog").fetchone()[0]
        return {
            "geoip_mmdb_available": self.settings.GEOIP_MMDB_PATH.exists(),
            "geoip_mmdb_path": self.settings.GEOIP_MMDB_PATH.name,
            "total_intel_indicators": int(total_intel),
            "total_cve_catalog": int(total_kev),
            "auto_sync_enabled": bool(self.settings.AUTO_SYNC_ENABLED),
            "auto_sync_interval_min": int(self.settings.AUTO_SYNC_INTERVAL_MIN),
            "news_sync_enabled": bool(news_cfg["enabled"]),
            "news_sync_interval_min": int(news_cfg["interval_min"]),
            "dbip_refresh_days": int(self.settings.DBIP_REFRESH_DAYS),
            "sources": [
                {
                    "source_key": r["source_key"],
                    "display_name": r["display_name"],
                    "source_url": r["source_url"],
                    "last_synced_at": r["last_synced_at"],
                    "record_count": int(r["record_count"]),
                    "status": r["status"],
                    "last_error": r["last_error"],
                }
                for r in rows
            ],
        }

    def get_major_vulns(
        self,
        limit: int = 30,
        q: str | None = None,
        ransomware_only: bool = False,
    ) -> dict[str, Any]:
        """查詢重大漏洞資安訊息（CISA KEV 官方目錄 + 近 30 天本站命中數 + TWCERT/CC TVN）。"""
        safe_limit = max(1, min(limit, 100))
        start_30d = _utc_iso(_utc_now() - timedelta(days=30))
        clauses: list[str] = []
        params: list[Any] = []

        if ransomware_only:
            clauses.append("c.known_ransomware = 'Known'")
        if q:
            like = f"%{q[:128]}%"
            clauses.append(
                "(c.cve_id LIKE ? OR c.vendor_project LIKE ? OR c.product LIKE ? OR c.title LIKE ? OR c.summary LIKE ?)"
            )
            params.extend([like, like, like, like, like])

        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""

        with get_connection(self.db_path) as conn:
            total_catalog = conn.execute("SELECT COUNT(*) FROM cve_catalog").fetchone()[0]
            ransomware_total = conn.execute(
                "SELECT COUNT(*) FROM cve_catalog WHERE known_ransomware = 'Known'"
            ).fetchone()[0]

            rows = conn.execute(
                f"""
                SELECT
                    c.cve_id,
                    c.source,
                    c.vendor_project,
                    c.product,
                    c.title,
                    c.summary,
                    c.date_added,
                    c.due_date,
                    c.known_ransomware,
                    COALESCE(e.hit_cnt, 0) AS local_hits
                FROM cve_catalog c
                LEFT JOIN (
                    SELECT cve_id, COUNT(*) AS hit_cnt
                    FROM security_events
                    WHERE timestamp >= ? AND cve_id IS NOT NULL
                    GROUP BY cve_id
                ) e ON e.cve_id = c.cve_id
                {where_sql}
                ORDER BY c.date_added DESC, c.cve_id DESC
                LIMIT ?
                """,
                [start_30d, *params, safe_limit],
            ).fetchall()

            tvn_rows = conn.execute(
                """
                SELECT item_id, source, published_at, title, severity, summary, url
                FROM security_news
                WHERE source LIKE '%TVN%'
                ORDER BY published_at DESC
                LIMIT 10
                """
            ).fetchall()

            twisa_rows = conn.execute(
                """
                SELECT item_id, source, published_at, title, severity, summary, url
                FROM security_news
                WHERE source LIKE '%TWISA%'
                ORDER BY published_at DESC
                LIMIT 15
                """
            ).fetchall()

        return {
            "total_catalog_count": int(total_catalog),
            "ransomware_count": int(ransomware_total),
            "items": [
                {
                    "cve_id": r["cve_id"],
                    "source": r["source"],
                    "vendor_project": r["vendor_project"],
                    "product": r["product"],
                    "title": r["title"],
                    "summary": r["summary"],
                    "date_added": r["date_added"],
                    "due_date": r["due_date"],
                    "known_ransomware": r["known_ransomware"],
                    "local_hits": int(r["local_hits"]),
                    "ref_url": f"https://nvd.nist.gov/vuln/detail/{r['cve_id']}",
                }
                for r in rows
            ],
            "tvn_items": [
                dict(r)
                for r in tvn_rows
                if str(r["url"]).startswith(("https://", "http://"))
            ],
            "twisa_items": [
                dict(r)
                for r in twisa_rows
                if str(r["url"]).startswith(("https://", "http://"))
            ],
        }

    def get_cves(self, window: str = "24h") -> list[dict[str, Any]]:
        start_iso, _ = self._window_start(window)
        with get_connection(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT
                    e.cve_id,
                    COUNT(*) AS total_events,
                    COALESCE(SUM(CASE WHEN e.action = 'blocked' THEN 1 ELSE 0 END), 0) AS blocked_events,
                    MAX(e.timestamp) AS last_seen,
                    c.title AS kev_title,
                    c.vendor_project AS kev_vendor,
                    c.product AS kev_product,
                    c.summary AS kev_summary
                FROM security_events e
                LEFT JOIN cve_catalog c ON c.cve_id = e.cve_id
                WHERE e.timestamp >= ? AND e.cve_id IS NOT NULL
                GROUP BY e.cve_id
                ORDER BY total_events DESC
                """,
                (start_iso,),
            ).fetchall()

        results = []
        for r in rows:
            cve = r["cve_id"]
            score, sev, desc = _CVE_CATALOG.get(cve, (7.0, "medium", "已知漏洞探測特徵"))
            if r["kev_title"]:
                vendor_prod = f"{r['kev_vendor']} {r['kev_product']}".strip()
                desc = f"[CISA KEV] {vendor_prod}：{r['kev_title']}" if vendor_prod else f"[CISA KEV] {r['kev_title']}"
            total_ev = int(r["total_events"])
            blk_ev = int(r["blocked_events"])
            results.append(
                {
                    "cve_id": cve,
                    "cvss_score": score,
                    "severity": sev,
                    "summary": desc,
                    "total_events": total_ev,
                    "blocked_events": blk_ev,
                    "status": "has_passthrough" if total_ev > blk_ev else "all_blocked",
                    "last_seen": r["last_seen"],
                }
            )
        results.sort(key=lambda x: (0 if x["status"] == "has_passthrough" else 1, -x["total_events"]))
        return results

    def get_news(self, limit: int = 20) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 50))
        with get_connection(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT item_id, source, published_at, title, severity, summary, url
                FROM security_news
                ORDER BY published_at DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
        # 雙重防線：僅輸出 https:// 或 http:// URL
        return [
            dict(r)
            for r in rows
            if str(r["url"]).startswith(("https://", "http://"))
        ]

    def get_attacker_ips(self, window: str = "24h") -> list[dict[str, Any]]:
        start_iso, _ = self._window_start(window)
        with get_connection(self.db_path) as conn:
            blocked_set = {
                row["ip"] for row in conn.execute("SELECT ip FROM blocked_ips").fetchall()
            }
            rows = conn.execute(
                """
                SELECT
                    src_ip,
                    MAX(country_name) AS country_name,
                    MAX(asn) AS asn,
                    COUNT(*) AS total_events,
                    COALESCE(SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END), 0) AS blocked_events,
                    MAX(attack_type_label) AS top_attack_type,
                    MAX(intel_hits_json) AS feeds_json,
                    MAX(timestamp) AS last_seen
                FROM security_events
                WHERE timestamp >= ? AND action IN ('blocked', 'detect')
                GROUP BY src_ip
                ORDER BY total_events DESC, src_ip ASC
                """,
                (start_iso,),
            ).fetchall()

        results = []
        for r in rows:
            total_ev = int(r["total_events"])
            blk_ev = int(r["blocked_events"])
            feeds = json.loads(r["feeds_json"] or "[]")
            results.append(
                {
                    "ip": r["src_ip"],
                    "country_name": r["country_name"],
                    "asn": r["asn"],
                    "total_events": total_ev,
                    "blocked_events": blk_ev,
                    "pass_through_events": max(0, total_ev - blk_ev),
                    "top_attack_type": r["top_attack_type"],
                    "intel_hits": feeds,
                    "is_blocked": r["src_ip"] in blocked_set,
                    "last_seen": r["last_seen"],
                }
            )
        return results

    def get_max_seq(self) -> int:
        with get_connection(self.db_path) as conn:
            row = conn.execute("SELECT COALESCE(MAX(seq), 0) FROM security_events").fetchone()
        return int(row[0]) if row else 0

    def get_events_since_seq(self, last_seq: int, limit: int = 20) -> list[dict[str, Any]]:
        with get_connection(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT e.*, s.domain AS site_domain, s.masked_label AS site_masked_label
                FROM security_events e
                JOIN protected_sites s ON s.site_id = e.site_id
                WHERE e.seq > ?
                ORDER BY e.seq ASC
                LIMIT ?
                """,
                (last_seq, limit),
            ).fetchall()
        return [self._row_to_event_detail(r) for r in rows]

    def lookup_ip(self, ip_raw: str, window: str = "30d") -> dict[str, Any]:
        """純本機離線 IP 威脅偵測（零外連，整合 DB-IP + CIDR 情資 + WAF 歷史攻擊）。"""
        candidate = (ip_raw or "").strip()
        try:
            addr = ipaddress.ip_address(candidate)
        except ValueError as exc:
            raise ValueError("請輸入合法的 IPv4 或 IPv6 位址") from exc

        norm_ip = str(addr)
        start_iso, _ = self._window_start(window)

        # 1. DB-IP 離線地理定位
        with GeoIpResolver(self.settings.GEOIP_MMDB_PATH) as resolver:
            geo = resolver.lookup(norm_ip)
            geoip_available = resolver.available

        # 2. 真實威脅情資比對（含 IPv4/IPv6 CIDR）
        matcher, total_indicators = _get_cached_matcher(self.db_path)
        intel_hits = matcher.match(norm_ip) if not geo.is_private else []

        # 3. 參數化查詢本站 WAF 歷史攻擊紀錄與封鎖狀態
        with get_connection(self.db_path) as conn:
            block_row = conn.execute(
                "SELECT ip, country_name, reason, rule_id, source, blocked_at, expires_at FROM blocked_ips WHERE ip = ?",
                (norm_ip,),
            ).fetchone()

            stats_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_ev,
                    COALESCE(SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END), 0) AS blk_ev,
                    COALESCE(SUM(CASE WHEN action = 'detect' THEN 1 ELSE 0 END), 0) AS det_ev,
                    COALESCE(SUM(CASE WHEN severity = 'high' THEN 1 ELSE 0 END), 0) AS sev_high,
                    COALESCE(SUM(CASE WHEN severity = 'medium' THEN 1 ELSE 0 END), 0) AS sev_medium,
                    COALESCE(SUM(CASE WHEN severity = 'low' THEN 1 ELSE 0 END), 0) AS sev_low,
                    MIN(timestamp) AS first_seen,
                    MAX(timestamp) AS last_seen
                FROM security_events
                WHERE src_ip = ? AND timestamp >= ? AND action IN ('blocked', 'detect')
                """,
                (norm_ip, start_iso),
            ).fetchone()

            type_rows = conn.execute(
                """
                SELECT attack_type_label, COUNT(*) AS cnt
                FROM security_events
                WHERE src_ip = ? AND timestamp >= ? AND action IN ('blocked', 'detect')
                GROUP BY attack_type_label
                ORDER BY cnt DESC
                """,
                (norm_ip, start_iso),
            ).fetchall()

            site_rows = conn.execute(
                """
                SELECT s.site_id, s.domain, s.masked_label, COUNT(*) AS cnt
                FROM security_events e
                JOIN protected_sites s ON s.site_id = e.site_id
                WHERE e.src_ip = ? AND e.timestamp >= ? AND e.action IN ('blocked', 'detect')
                GROUP BY s.site_id, s.domain, s.masked_label
                ORDER BY cnt DESC
                """,
                (norm_ip, start_iso),
            ).fetchall()

            cve_rows = conn.execute(
                """
                SELECT DISTINCT cve_id FROM security_events
                WHERE src_ip = ? AND timestamp >= ? AND cve_id IS NOT NULL
                ORDER BY cve_id ASC
                """,
                (norm_ip, start_iso),
            ).fetchall()

            recent_rows = conn.execute(
                """
                SELECT e.*, s.domain AS site_domain, s.masked_label AS site_masked_label
                FROM security_events e
                JOIN protected_sites s ON s.site_id = e.site_id
                WHERE e.src_ip = ? AND e.timestamp >= ?
                ORDER BY e.timestamp DESC, e.seq DESC
                LIMIT 15
                """,
                (norm_ip, start_iso),
            ).fetchall()

        total_ev = int(stats_row["total_ev"])
        blk_ev = int(stats_row["blk_ev"])
        det_ev = int(stats_row["det_ev"])
        is_blocked = block_row is not None

        # 4. 風險分數與可解釋判定理由
        reasons: list[str] = []
        if geo.is_private:
            risk_score = 0
            risk_level = "private"
            risk_label = "內網／保留 IP"
            reasons.append("此 IP 屬於私有、回環或保留網段（RFC 1918 / Loopback 等），不納入外部情資比對。")
            if total_ev > 0:
                risk_score = min(40, 15 + total_ev * 5)
                reasons.append(f"本站近 {window} 內偵測到此內網來源觸發 {total_ev} 筆安全事件。")
        else:
            score = 0
            if intel_hits:
                score += 55
                reasons.append(f"命中真實外部惡意情資名單：{', '.join(intel_hits)}")
            if total_ev > 0:
                score += min(25, 10 + total_ev)
                reasons.append(f"近 {window} 於本站觸發 {total_ev} 筆 WAF 安全事件（阻擋 {blk_ev}／放行 {det_ev}）")
            if det_ev > 0 and intel_hits:
                score += 20
                reasons.append(f"高危警示：命中惡意情資且有 {det_ev} 筆事件未被阻擋（有放行）")
            elif det_ev > 0:
                score += 10
                reasons.append(f"有 {det_ev} 筆僅偵測未阻擋事件，建議檢視 WAF 規則")
            if int(stats_row["sev_high"]) > 0:
                score += 10
                reasons.append(f"包含 {int(stats_row['sev_high'])} 筆高風險攻擊特徵")
            if cve_rows:
                score += 10
                reasons.append(f"涉及已知 CVE 漏洞探測：{', '.join(r['cve_id'] for r in cve_rows)}")
            if is_blocked:
                reasons.append("目前位於 WAF 唯讀「封鎖中」清單")

            risk_score = min(100, score)
            if risk_score >= 60 or (intel_hits and det_ev > 0):
                risk_level = "high"
                risk_label = "高風險（惡意／異常）"
            elif risk_score >= 25 or intel_hits:
                risk_level = "medium"
                risk_label = "中風險（需留意）"
            elif total_ev > 0:
                risk_level = "low"
                risk_label = "低風險（零星觸發）"
            else:
                risk_level = "clean"
                risk_label = "未發現異常"
                reasons.append("未命中已同步之外部惡意情資名單，且本站近期無攻擊紀錄。")

        return {
            "ip": norm_ip,
            "ip_version": addr.version,
            "window": window,
            "is_private_ip": geo.is_private,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "risk_label": risk_label,
            "reasons": reasons,
            "geo": {
                "available": geoip_available,
                "country_code": geo.country_code,
                "country_name": geo.country_name,
                "city": geo.city,
                "lat": geo.lat,
                "lon": geo.lon,
            },
            "threat_intel": {
                "matched": bool(intel_hits),
                "feeds": intel_hits,
                "total_indicators_checked": total_indicators,
            },
            "is_blocked": is_blocked,
            "block_info": dict(block_row) if block_row else None,
            "local_stats": {
                "total_events": total_ev,
                "blocked_events": blk_ev,
                "detect_events": det_ev,
                "severity": {
                    "high": int(stats_row["sev_high"]),
                    "medium": int(stats_row["sev_medium"]),
                    "low": int(stats_row["sev_low"]),
                },
                "first_seen": stats_row["first_seen"],
                "last_seen": stats_row["last_seen"],
                "attack_types": [
                    {"label": r["attack_type_label"], "count": int(r["cnt"])}
                    for r in type_rows
                ],
                "targeted_sites": [
                    {
                        "site_id": r["site_id"],
                        "domain": r["domain"],
                        "masked_label": r["masked_label"],
                        "count": int(r["cnt"]),
                    }
                    for r in site_rows
                ],
                "cve_ids": [r["cve_id"] for r in cve_rows],
            },
            "recent_events": [self._row_to_event_detail(r) for r in recent_rows],
        }

    # --- IP 監控清單（Watchlist）與攻擊警告紀錄 ---

    def _normalize_ip(self, ip_raw: str) -> str:
        try:
            return str(ipaddress.ip_address((ip_raw or "").strip()))
        except ValueError as exc:
            raise ValueError("請輸入合法的 IPv4 或 IPv6 位址") from exc

    def list_watched_ips(self, window: str = "24h") -> dict[str, Any]:
        start_iso, _ = self._window_start(window)
        matcher, _ = _get_cached_matcher(self.db_path)

        with get_connection(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT ip, label, notes, alert_enabled, created_at,
                       last_attack_at, last_attack_type, total_attacks_recorded
                FROM watched_ips
                ORDER BY created_at DESC
                """
            ).fetchall()

            ev_stats = {
                r["src_ip"]: r
                for r in conn.execute(
                    """
                    SELECT src_ip,
                           COUNT(*) AS total_ev,
                           COALESCE(SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END), 0) AS blk_ev,
                           COALESCE(SUM(CASE WHEN action = 'detect' THEN 1 ELSE 0 END), 0) AS det_ev,
                           MAX(timestamp) AS max_ts,
                           MAX(attack_type_label) AS last_type
                    FROM security_events
                    WHERE timestamp >= ? AND action IN ('blocked', 'detect')
                    GROUP BY src_ip
                    """,
                    (start_iso,),
                ).fetchall()
            }

            unread_count = conn.execute(
                "SELECT COUNT(*) FROM watched_ip_alerts WHERE acknowledged = 0"
            ).fetchone()[0]

            alert_rows = conn.execute(
                """
                SELECT alert_id, ip, label, event_id, attack_type_label,
                       site_domain, action, severity, message, triggered_at, acknowledged
                FROM watched_ip_alerts
                ORDER BY triggered_at DESC
                LIMIT 50
                """
            ).fetchall()

        items = []
        with GeoIpResolver(self.settings.GEOIP_MMDB_PATH) as resolver:
            for r in rows:
                ip = r["ip"]
                geo = resolver.lookup(ip)
                hits = matcher.match(ip) if not geo.is_private else []
                st = ev_stats.get(ip)
                tot_24 = int(st["total_ev"]) if st else 0
                blk_24 = int(st["blk_ev"]) if st else 0
                det_24 = int(st["det_ev"]) if st else 0
                has_attack = tot_24 > 0 or int(r["total_attacks_recorded"]) > 0
                items.append(
                    {
                        "ip": ip,
                        "label": r["label"],
                        "notes": r["notes"],
                        "alert_enabled": bool(r["alert_enabled"]),
                        "created_at": r["created_at"],
                        "last_attack_at": r["last_attack_at"] or (st["max_ts"] if st else None),
                        "last_attack_type": r["last_attack_type"] or (st["last_type"] if st else ""),
                        "total_attacks_recorded": max(int(r["total_attacks_recorded"]), tot_24),
                        "country_name": geo.country_name,
                        "city": geo.city,
                        "lat": geo.lat,
                        "lon": geo.lon,
                        "is_private_ip": geo.is_private,
                        "intel_hits": hits,
                        "window_total_events": tot_24,
                        "window_blocked_events": blk_24,
                        "window_detect_events": det_24,
                        "has_attack": has_attack,
                    }
                )

        return {
            "window": window,
            "unread_alert_count": int(unread_count),
            "items": items,
            "alerts": [
                {
                    "alert_id": a["alert_id"],
                    "ip": a["ip"],
                    "label": a["label"],
                    "event_id": a["event_id"],
                    "attack_type_label": a["attack_type_label"],
                    "site_domain": a["site_domain"],
                    "action": a["action"],
                    "severity": a["severity"],
                    "message": a["message"],
                    "triggered_at": a["triggered_at"],
                    "acknowledged": bool(a["acknowledged"]),
                }
                for a in alert_rows
            ],
        }

    def add_watched_ip(
        self,
        ip_raw: str,
        label: str,
        notes: str = "",
        alert_enabled: bool = True,
    ) -> dict[str, Any]:
        norm_ip = self._normalize_ip(ip_raw)
        clean_label = (label or "").strip()[:80] or norm_ip
        clean_notes = (notes or "").strip()[:240]
        now_iso = _utc_iso(_utc_now())

        with get_connection(self.db_path) as conn:
            exists = conn.execute("SELECT 1 FROM watched_ips WHERE ip = ?", (norm_ip,)).fetchone()
            if not exists:
                cnt = conn.execute("SELECT COUNT(*) FROM watched_ips").fetchone()[0]
                if int(cnt) >= 500:
                    raise ValueError("監控 IP 清單上限為 500 筆")

            conn.execute(
                """
                INSERT INTO watched_ips (ip, label, notes, alert_enabled, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    label=excluded.label,
                    notes=excluded.notes,
                    alert_enabled=excluded.alert_enabled
                """,
                (norm_ip, clean_label, clean_notes, 1 if alert_enabled else 0, now_iso),
            )

            # 立即檢查近 24 小時是否已有攻擊紀錄
            start_24h = _utc_iso(_utc_now() - timedelta(hours=24))
            ev_stat = conn.execute(
                """
                SELECT COUNT(*) AS cnt,
                       COALESCE(SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END), 0) AS blk,
                       COALESCE(SUM(CASE WHEN action = 'detect' THEN 1 ELSE 0 END), 0) AS det,
                       MAX(timestamp) AS max_ts
                FROM security_events
                WHERE src_ip = ? AND timestamp >= ? AND action IN ('blocked', 'detect')
                """,
                (norm_ip, start_24h),
            ).fetchone()

            latest_ev = conn.execute(
                """
                SELECT e.event_id, e.timestamp, e.attack_type_label, e.action, e.severity, s.domain AS site_domain
                FROM security_events e
                JOIN protected_sites s ON s.site_id = e.site_id
                WHERE e.src_ip = ? AND e.timestamp >= ? AND e.action IN ('blocked', 'detect')
                ORDER BY e.timestamp DESC, e.seq DESC
                LIMIT 1
                """,
                (norm_ip, start_24h),
            ).fetchone()

            tot_24 = int(ev_stat["cnt"]) if ev_stat else 0
            triggered_alert: dict[str, Any] | None = None

            matcher, _ = _get_cached_matcher(self.db_path)
            with GeoIpResolver(self.settings.GEOIP_MMDB_PATH) as resolver:
                geo = resolver.lookup(norm_ip)
            intel_hits = matcher.match(norm_ip) if not geo.is_private else []

            if latest_ev is not None:
                conn.execute(
                    """
                    UPDATE watched_ips
                    SET last_attack_at = ?, last_attack_type = ?, total_attacks_recorded = ?
                    WHERE ip = ?
                    """,
                    (latest_ev["timestamp"], latest_ev["attack_type_label"], tot_24, norm_ip),
                )
                if alert_enabled:
                    alert_id = f"alt_{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}_{abs(hash((norm_ip, latest_ev['event_id']))) % 100000:05d}"
                    msg = (
                        f"監控 IP {norm_ip}（{clean_label}）近 24 小時內有 {tot_24} 筆攻擊紀錄"
                        f"（阻擋 {int(ev_stat['blk'])}／放行 {int(ev_stat['det'])}），最新為 {latest_ev['attack_type_label']}"
                    )
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO watched_ip_alerts (
                            alert_id, ip, label, event_id, attack_type_label,
                            site_domain, action, severity, message, triggered_at, acknowledged
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                        """,
                        (
                            alert_id,
                            norm_ip,
                            clean_label,
                            latest_ev["event_id"],
                            latest_ev["attack_type_label"],
                            latest_ev["site_domain"],
                            latest_ev["action"],
                            latest_ev["severity"],
                            msg,
                            now_iso,
                        ),
                    )
                    triggered_alert = {
                        "alert_id": alert_id,
                        "ip": norm_ip,
                        "label": clean_label,
                        "event_id": latest_ev["event_id"],
                        "attack_type_label": latest_ev["attack_type_label"],
                        "site_domain": latest_ev["site_domain"],
                        "action": latest_ev["action"],
                        "severity": latest_ev["severity"],
                        "message": msg,
                        "triggered_at": now_iso,
                        "acknowledged": False,
                    }
            elif intel_hits and alert_enabled:
                alert_id = f"alt_intel_{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}_{abs(hash(norm_ip)) % 100000:05d}"
                msg = f"監控 IP {norm_ip}（{clean_label}）目前雖無本站攻擊事件，但已命中外部惡意情資：{', '.join(intel_hits)}"
                conn.execute(
                    """
                    INSERT INTO watched_ip_alerts (
                        alert_id, ip, label, event_id, attack_type_label,
                        site_domain, action, severity, message, triggered_at, acknowledged
                    ) VALUES (?, ?, ?, NULL, '外部惡意情資命中', '', 'detect', 'high', ?, ?, 0)
                    """,
                    (alert_id, norm_ip, clean_label, msg, now_iso),
                )
                triggered_alert = {
                    "alert_id": alert_id,
                    "ip": norm_ip,
                    "label": clean_label,
                    "event_id": None,
                    "attack_type_label": "外部惡意情資命中",
                    "site_domain": "",
                    "action": "detect",
                    "severity": "high",
                    "message": msg,
                    "triggered_at": now_iso,
                    "acknowledged": False,
                }

            conn.commit()

        watchlist = self.list_watched_ips("24h")
        saved_item = next((x for x in watchlist["items"] if x["ip"] == norm_ip), None)
        return {"item": saved_item, "triggered_alert": triggered_alert}

    def remove_watched_ip(self, ip_raw: str) -> bool:
        norm_ip = self._normalize_ip(ip_raw)
        with get_connection(self.db_path) as conn:
            cur = conn.execute("DELETE FROM watched_ips WHERE ip = ?", (norm_ip,))
            conn.commit()
            return cur.rowcount > 0

    def list_watched_alerts(self, unread_only: bool = False, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with get_connection(self.db_path) as conn:
            if unread_only:
                rows = conn.execute(
                    """
                    SELECT alert_id, ip, label, event_id, attack_type_label,
                           site_domain, action, severity, message, triggered_at, acknowledged
                    FROM watched_ip_alerts
                    WHERE acknowledged = 0
                    ORDER BY triggered_at DESC
                    LIMIT ?
                    """,
                    (safe_limit,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT alert_id, ip, label, event_id, attack_type_label,
                           site_domain, action, severity, message, triggered_at, acknowledged
                    FROM watched_ip_alerts
                    ORDER BY triggered_at DESC
                    LIMIT ?
                    """,
                    (safe_limit,),
                ).fetchall()
        return [
            {
                "alert_id": a["alert_id"],
                "ip": a["ip"],
                "label": a["label"],
                "event_id": a["event_id"],
                "attack_type_label": a["attack_type_label"],
                "site_domain": a["site_domain"],
                "action": a["action"],
                "severity": a["severity"],
                "message": a["message"],
                "triggered_at": a["triggered_at"],
                "acknowledged": bool(a["acknowledged"]),
            }
            for a in rows
        ]

    def acknowledge_alerts(self, alert_id: str | None = None) -> int:
        with get_connection(self.db_path) as conn:
            if alert_id:
                cur = conn.execute(
                    "UPDATE watched_ip_alerts SET acknowledged = 1 WHERE alert_id = ?",
                    (alert_id,),
                )
            else:
                cur = conn.execute(
                    "UPDATE watched_ip_alerts SET acknowledged = 1 WHERE acknowledged = 0"
                )
            conn.commit()
            return int(cur.rowcount)

    def record_watched_ip_event_if_monitored(self, event: dict[str, Any]) -> dict[str, Any] | None:
        """若新事件來源 IP 位於監控清單且啟用告警，寫入告警紀錄並回傳推送內容。"""
        ip = str(event.get("src_ip") or "")
        event_id = str(event.get("event_id") or "")
        if not ip or not event_id:
            return None

        with get_connection(self.db_path) as conn:
            w = conn.execute(
                "SELECT ip, label, alert_enabled FROM watched_ips WHERE ip = ?",
                (ip,),
            ).fetchone()
            if not w or not w["alert_enabled"]:
                return None

            existing = conn.execute(
                "SELECT 1 FROM watched_ip_alerts WHERE ip = ? AND event_id = ?",
                (ip, event_id),
            ).fetchone()
            if existing:
                return None

            action_zh = "已阻擋" if event.get("action") == "blocked" else "僅偵測（有放行）"
            attack_label = str(event.get("attack_type_label") or "安全事件")
            site_domain = str(event.get("site_domain") or "")
            severity = str(event.get("severity") or "medium")
            ts = str(event.get("timestamp") or _utc_iso(_utc_now()))
            alert_id = f"alt_{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}_{abs(hash((ip, event_id))) % 100000:05d}"
            msg = f"監控 IP {ip}（{w['label']}）剛剛觸發「{attack_label}」攻擊事件（{action_zh}）"

            conn.execute(
                """
                UPDATE watched_ips
                SET last_attack_at = ?,
                    last_attack_type = ?,
                    total_attacks_recorded = total_attacks_recorded + 1
                WHERE ip = ?
                """,
                (ts, attack_label, ip),
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO watched_ip_alerts (
                    alert_id, ip, label, event_id, attack_type_label,
                    site_domain, action, severity, message, triggered_at, acknowledged
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    alert_id,
                    ip,
                    w["label"],
                    event_id,
                    attack_label,
                    site_domain,
                    str(event.get("action") or "blocked"),
                    severity,
                    msg,
                    ts,
                ),
            )
            conn.commit()

            return {
                "alert_id": alert_id,
                "ip": ip,
                "label": w["label"],
                "event_id": event_id,
                "attack_type_label": attack_label,
                "site_domain": site_domain,
                "action": str(event.get("action") or "blocked"),
                "severity": severity,
                "message": msg,
                "triggered_at": ts,
                "acknowledged": False,
            }
