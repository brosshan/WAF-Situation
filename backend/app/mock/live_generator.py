"""展示模式即時 WAF 事件產生器（維持 INV-1~INV-7 與 DB-IP/真實情資一致性）。

接上真實 WAF 日誌收集器後，請於 backend/.env 設定：
    DEMO_LIVE_SIMULATOR=false
"""

from __future__ import annotations

import json
import random
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.app.db.database import get_connection

_CATEGORIES = (
    ("path_traversal", "路徑穿越/本機檔案", "930110", "Path Traversal Attack (/../)", "high", ["/etc/passwd", "/../../.env", "/wp-config.php.bak"]),
    ("deny_403", "拒絕存取 403", "949110", "Inbound Anomaly Score Exceeded", "low", ["/.env", "/admin/login", "/.git/config"]),
    ("rate_limit", "超出限速", "912120", "DoS Protection Rate Limit Exceeded", "medium", ["/api/v1/search", "/api/v1/auth/token"]),
    ("sql_injection", "SQL 注入", "942100", "SQL Injection Attack Detected via libinjection", "high", ["/api/v1/items?id=1' OR '1'='1"]),
)

_TOOLS = ("python-requests/2.32", "curl/8.4.0", "Go-http-client/2.0", "sqlmap/1.8", "nikto/2.5")


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def insert_live_sample_event(db_path: Path, *, rng: random.Random | None = None) -> dict[str, Any] | None:
    """原子寫入 1 筆即時展示事件並同步更新 traffic_hourly_buckets，維持全部數學不變量。"""
    rand = rng or random.Random()
    now = datetime.now(timezone.utc)
    now_iso = _utc_iso(now)
    bucket_hour = _utc_iso(now.replace(minute=0, second=0, microsecond=0))

    with get_connection(db_path) as conn:
        # 僅從既有已豐富化之 57 個來源 IP 抽樣（維持真實 DB-IP 座標、情資標籤與 INV-7 口徑）
        ip_rows = conn.execute(
            """
            SELECT src_ip, is_private_ip, country_code, country_name, city, lat, lon, asn, intel_hits_json
            FROM security_events
            GROUP BY src_ip
            """
        ).fetchall()
        site_rows = conn.execute(
            "SELECT site_id, domain, masked_label FROM protected_sites WHERE enabled = 1 ORDER BY site_id ASC LIMIT 7"
        ).fetchall()
        if not ip_rows or not site_rows:
            return None

        src = rand.choice(ip_rows)
        # 若為未命中情資或已存在 detect 的 IP，允許抽到 detect；否則保持 blocked 以免誤改其他已全部阻擋狀態
        has_intel = src["intel_hits_json"] != "[]"
        if has_intel:
            prev_det = conn.execute(
                "SELECT COUNT(*) FROM security_events WHERE src_ip = ? AND action = 'detect'",
                (src["src_ip"],),
            ).fetchone()[0]
            action = "detect" if (prev_det > 0 and rand.random() < 0.25) else "blocked"
        else:
            action = "detect" if rand.random() < 0.18 else "blocked"

        site = site_rows[1] if action == "detect" and len(site_rows) > 1 else rand.choice(site_rows)
        cat_key, cat_label, rule_id, rule_name, sev, paths = rand.choice(_CATEGORIES)
        uri_path = rand.choice(paths)
        ua = rand.choice(_TOOLS)
        tool_tag = ua.split("/")[0]
        http_status = 429 if (action == "blocked" and cat_key == "rate_limit") else (403 if action == "blocked" else 200)
        cve_id = "CVE-2024-4577" if cat_key == "sql_injection" else None

        max_seq = conn.execute("SELECT COALESCE(MAX(seq), 0) FROM security_events").fetchone()[0]
        next_seq = int(max_seq) + 1
        event_id = f"evt_{now.strftime('%Y%m%d_%H%M%S')}_{next_seq:04d}"

        conn.execute(
            """
            INSERT INTO security_events (
                event_id, seq, timestamp, site_id, src_ip, is_private_ip,
                country_code, country_name, city, lat, lon, asn,
                action, severity, attack_type, attack_type_label,
                rule_id, rule_name, cve_id, http_method, uri_path, query_string,
                http_status, user_agent, tool_tag, referer, matched_snippet, intel_hits_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, '', ?, ?)
            """,
            (
                event_id,
                next_seq,
                now_iso,
                site["site_id"],
                src["src_ip"],
                int(src["is_private_ip"]),
                src["country_code"],
                src["country_name"],
                src["city"],
                src["lat"],
                src["lon"],
                src["asn"],
                action,
                sev,
                cat_key,
                cat_label,
                rule_id,
                rule_name,
                cve_id,
                "POST" if cat_key == "sql_injection" else "GET",
                uri_path,
                http_status,
                ua,
                tool_tag,
                f"Rule {rule_id}: {rule_name}",
                src["intel_hits_json"],
            ),
        )

        # 原子更新當小時統計桶（維持 INV-1 / INV-2 / INV-6）
        inc_blk = 1 if action == "blocked" else 0
        inc_det = 1 if action == "detect" else 0
        inc_4xx = 1 if action == "blocked" else 0
        inc_2xx = 1 if action == "detect" else 0
        conn.execute(
            """
            INSERT INTO traffic_hourly_buckets (
                bucket_hour, site_id, total_requests, blocked_count, detect_count,
                status_2xx, status_3xx, status_4xx, status_5xx, avg_latency_ms
            ) VALUES (?, ?, 1, ?, ?, ?, 0, ?, 0, 38.0)
            ON CONFLICT(bucket_hour, site_id) DO UPDATE SET
                total_requests = total_requests + 1,
                blocked_count = blocked_count + excluded.blocked_count,
                detect_count = detect_count + excluded.detect_count,
                status_2xx = status_2xx + excluded.status_2xx,
                status_4xx = status_4xx + excluded.status_4xx
            """,
            (bucket_hour, site["site_id"], inc_blk, inc_det, inc_2xx, inc_4xx),
        )
        conn.commit()

        return {
            "event_id": event_id,
            "seq": next_seq,
            "timestamp": now_iso,
            "site_id": site["site_id"],
            "site_domain": site["domain"],
            "site_masked_label": site["masked_label"],
            "src_ip": src["src_ip"],
            "is_private_ip": bool(src["is_private_ip"]),
            "country_code": src["country_code"],
            "country_name": src["country_name"],
            "city": src["city"],
            "lat": src["lat"],
            "lon": src["lon"],
            "asn": src["asn"],
            "action": action,
            "severity": sev,
            "attack_type": cat_key,
            "attack_type_label": cat_label,
            "rule_id": rule_id,
            "rule_name": rule_name,
            "cve_id": cve_id,
            "http_method": "POST" if cat_key == "sql_injection" else "GET",
            "uri_path": uri_path,
            "query_string": "",
            "http_status": http_status,
            "user_agent": ua,
            "tool_tag": tool_tag,
            "referer": "",
            "matched_snippet": f"Rule {rule_id}: {rule_name}",
            "intel_hits": json.loads(src["intel_hits_json"] or "[]"),
        }
