"""ModSecurity v3 / OWASP CRS v4 脫敏測試資料種子產生器（Phase 1 MVP）。

嚴格滿足 規格文件.md §3 之全部數學不變量（INV-1 ～ INV-7）：
- 近 24 小時請求數: 537
- 近 24 小時阻擋數: 214（阻擋率 39.85%）
- 僅偵測事件數: 48
- 安全事件總數: 214 + 48 = 262
- 攻擊類型: path_traversal 143 (54.6%) / deny_403 95 (36.3%) / rate_limit 21 (8.0%) / sql_injection 3 (1.1%)
- 嚴重度: high 146 / medium 21 / low 95（加總 262）
- 攻擊來源 IP: 57 個（其中 13 個命中惡意情資名單，2 個為「有放行」，11 個為「已全部阻擋」）
- 有流量的網站: 7 站（其餘 3 站 0/0/0）
- 內含 1 個私有 IP（10.0.0.5）以驗證地圖座標排除邏輯
- 內含真實 XSS 與 CSV 公式注入測試樣本以驗證前後端安全防護
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import yaml

from backend.app.db.database import get_connection


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _hour_floor(dt: datetime) -> datetime:
    dt_utc = dt.astimezone(timezone.utc)
    return dt_utc.replace(minute=0, second=0, microsecond=0)


def _load_sites_config(sites_config_path: Path) -> list[dict[str, Any]]:
    raw = yaml.safe_load(sites_config_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("sites"), list):
        raise ValueError("Invalid sites.yaml format")
    return raw["sites"]


def _build_ip_roster() -> list[dict[str, Any]]:
    """建構 57 個精確對帳的攻擊來源 IP（總事件數 = 262，命中情資 = 13）。"""
    roster: list[dict[str, Any]] = []

    def add(
        ip: str,
        count: int,
        cc: str | None,
        cn: str,
        city: str,
        lat: float | None,
        lon: float | None,
        asn: str,
        feeds: list[str],
        is_private: bool = False,
        passthrough: int = 0,
    ) -> None:
        roster.append(
            {
                "ip": ip,
                "count": count,
                "cc": cc,
                "cn": cn,
                "city": city,
                "lat": lat,
                "lon": lon,
                "asn": asn,
                "feeds": feeds,
                "is_private": is_private,
                "passthrough": passthrough,
            }
        )

    # SC 塞席爾 (2 IPs, 24 events, 皆為 Spamhaus DROP 且「有放行」)
    add("64.89.161.82", 12, "SC", "塞席爾", "Victoria", -4.6191, 55.4513, "AS328200", ["Spamhaus DROP"], passthrough=2)
    add("64.89.160.19", 12, "SC", "塞席爾", "Victoria", -4.6191, 55.4513, "AS328200", ["Spamhaus DROP"], passthrough=2)

    # NL 荷蘭 (4 IPs, 15 events, 皆命中情資且全部阻擋)
    add("89.21.67.175", 7, "NL", "荷蘭", "Amsterdam", 52.3676, 4.9041, "AS208172", ["CINS Army"])
    add("45.88.138.29", 2, "NL", "荷蘭", "Rotterdam", 51.9244, 4.4777, "AS210644", ["blocklist.de 攻擊來源"])
    add("185.220.101.44", 3, "NL", "荷蘭", "Amsterdam", 52.3676, 4.9041, "AS205100", ["CINS Army"])
    add("194.26.135.88", 3, "NL", "荷蘭", "Haarlem", 52.3874, 4.6462, "AS202425", ["blocklist.de 攻擊來源"])

    # CH 瑞士 (1 IP, 3 events, Spamhaus DROP 全部阻擋)
    add("176.65.144.34", 3, "CH", "瑞士", "Zurich", 47.3769, 8.5417, "AS208091", ["Spamhaus DROP"])

    # LU 盧森堡 (16 IPs, 132 events, 2 命中情資)
    lu_counts = [15, 12, 11, 10, 9, 9, 8, 8, 8, 7, 7, 6, 6, 6, 5, 5]  # sum = 132
    for idx, c in enumerate(lu_counts):
        feeds = ["Spamhaus DROP"] if idx == 0 else (["CINS Army"] if idx == 1 else [])
        add(
            f"104.244.72.{10 + idx}",
            c,
            "LU",
            "盧森堡",
            "Luxembourg",
            49.6116 + (idx % 4) * 0.03,
            6.1319 + (idx % 3) * 0.04,
            "AS53667",
            feeds,
        )

    # US 美國 (14 IPs, 37 events, 2 命中情資)
    us_ips = [
        ("152.53.241.191", 4, 34.0522, -118.2437, "Los Angeles", ["blocklist.de 攻擊來源"]),
        ("66.228.40.100", 3, 40.7128, -74.0060, "New York", ["CINS Army"]),
        ("74.7.243.215", 3, 39.0438, -77.4874, "Ashburn", []),
        ("74.7.242.31", 3, 39.0438, -77.4874, "Ashburn", []),
        ("74.7.244.46", 3, 39.0438, -77.4874, "Ashburn", []),
        ("74.7.175.177", 3, 37.7749, -122.4194, "San Francisco", []),
        ("74.7.227.174", 3, 47.6062, -122.3321, "Seattle", []),
        ("205.169.39.15", 3, 41.8781, -87.6298, "Chicago", []),
        ("198.235.24.101", 2, 32.7767, -96.7970, "Dallas", []),
        ("198.235.24.102", 2, 33.7490, -84.3880, "Atlanta", []),
        ("198.235.24.103", 2, 25.7617, -80.1918, "Miami", []),
        ("198.235.24.104", 2, 39.7392, -104.9903, "Denver", []),
        ("198.235.24.105", 2, 42.3601, -71.0589, "Boston", []),
        ("198.235.24.106", 2, 37.3382, -121.8863, "San Jose", []),
    ]  # sum = 37
    for ip, c, lat, lon, city, feeds in us_ips:
        add(ip, c, "US", "美國", city, lat, lon, "AS63949", feeds)

    # TW 台灣 (10 IPs, 33 events, 1 命中情資)
    tw_counts = [5, 4, 4, 4, 3, 3, 3, 3, 2, 2]  # sum = 33
    for idx, c in enumerate(tw_counts):
        feeds = ["blocklist.de 攻擊來源"] if idx == 0 else []
        add(
            f"1.160.10.{20 + idx}",
            c,
            "TW",
            "台灣",
            "Taipei",
            25.0330 + (idx % 3) * 0.08,
            121.5654 - (idx % 2) * 0.1,
            "AS3462",
            feeds,
        )

    # DE 德國 (2 IPs, 5 events, 1 命中情資)
    add("195.54.160.31", 3, "DE", "德國", "Frankfurt", 50.1109, 8.6821, "AS24940", ["blocklist.de 攻擊來源"])
    add("195.54.160.32", 2, "DE", "德國", "Munich", 48.1351, 11.5820, "AS24940", [])

    # JP 日本 (2 IPs, 3 events, 0 命中情資 → 總命中保持 13 個 IP)
    add("133.18.199.12", 2, "JP", "日本", "Tokyo", 35.6762, 139.6503, "AS4713", [])
    add("133.18.199.13", 1, "JP", "日本", "Osaka", 34.6937, 135.5023, "AS4713", [])

    # SI 斯洛維尼亞 (1 IP, 2 events)
    add("193.2.1.66", 2, "SI", "斯洛維尼亞", "Ljubljana", 46.0569, 14.5058, "AS2107", [])

    # GB 英國 (1 IP, 1 event)
    add("51.140.12.9", 1, "GB", "英國", "London", 51.5072, -0.1276, "AS8075", [])

    # 其他／內網 (4 IPs, 7 events；含 1 個私有 IP 測試地圖排除邏輯)
    add("10.0.0.5", 2, None, "內網/未知", "Private Network", None, None, "PRIVATE", [], is_private=True)
    add("192.0.2.15", 2, "SG", "新加坡", "Singapore", 1.3521, 103.8198, "AS13335", [])
    add("198.51.100.20", 2, "KR", "韓國", "Seoul", 37.5665, 126.9780, "AS4766", [])
    add("203.0.113.30", 1, "FR", "法國", "Paris", 48.8566, 2.3522, "AS16276", [])

    assert len(roster) == 57, f"Expected 57 IPs, got {len(roster)}"
    assert sum(x["count"] for x in roster) == 262, "Expected 262 events"
    assert sum(1 for x in roster if x["feeds"]) == 13, "Expected 13 intel-listed IPs"
    return roster


def _distribute_hourly(total: int, weights: list[int]) -> list[int]:
    """將總數依權重精確拆分至 24 個小時桶（加總等於 total）。"""
    weight_sum = sum(weights)
    raw = [total * w / weight_sum for w in weights]
    floors = [int(v) for v in raw]
    remainder = total - sum(floors)
    order = sorted(range(len(raw)), key=lambda i: raw[i] - floors[i], reverse=True)
    for i in range(remainder):
        floors[order[i]] += 1
    return floors


def seed_if_empty(db_path: Path, sites_config_path: Path) -> bool:
    """若資料庫尚無事件資料，則寫入對齊規格不變量的 ModSecurity/CRS 脫敏測試資料。"""
    with get_connection(db_path) as conn:
        existing = conn.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]
        if existing > 0:
            return False

        now = datetime.now(timezone.utc)
        sites = _load_sites_config(sites_config_path)

        # 1. 受保護網站
        for s in sites:
            conn.execute(
                """
                INSERT INTO protected_sites
                    (site_id, domain, masked_label, display_label, target_lat, target_lon, enabled)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    s["site_id"],
                    s["domain"],
                    s["masked_label"],
                    s["display_label"],
                    float(s["target_lat"]),
                    float(s["target_lon"]),
                    1 if s.get("enabled", True) else 0,
                ),
            )

        # 2. 建立 262 筆安全事件槽位（嚴格對齊分類 / 嚴重度 / 動作 / 站點）
        roster = _build_ip_roster()

        # 先展開 262 個 (ip_entry, action)
        event_slots: list[tuple[dict[str, Any], str]] = []
        # 2 個 SC 有放行 IP 的 detect 事件 (共 4 筆)
        for entry in roster:
            for _ in range(entry["passthrough"]):
                event_slots.append((entry, "detect"))
        # 剩餘 44 筆 detect 僅分配給未命中情資的 IP，確保其餘 11 個情資 IP 全數「已全部阻擋」
        remaining_detect = 44
        ip_blocked_quota: dict[str, int] = {}
        for entry in roster:
            total_for_ip = entry["count"] - entry["passthrough"]
            if not entry["feeds"] and remaining_detect > 0:
                take = min(total_for_ip, remaining_detect, 4)
                for _ in range(take):
                    event_slots.append((entry, "detect"))
                remaining_detect -= take
                ip_blocked_quota[entry["ip"]] = total_for_ip - take
            else:
                ip_blocked_quota[entry["ip"]] = total_for_ip
        assert remaining_detect == 0

        for entry in roster:
            for _ in range(ip_blocked_quota[entry["ip"]]):
                event_slots.append((entry, "blocked"))

        assert len(event_slots) == 262
        assert sum(1 for _, a in event_slots if a == "blocked") == 214
        assert sum(1 for _, a in event_slots if a == "detect") == 48

        # 站點配額：所有 48 筆 detect 全歸 site_02（對齊截圖 0/48/109）；214 筆 blocked 分配給其餘 6 站
        site_blocked_pool: list[str] = (
            ["site_01"] * 181
            + ["site_03"] * 12
            + ["site_04"] * 8
            + ["site_05"] * 6
            + ["site_06"] * 5
            + ["site_07"] * 2
        )
        assert len(site_blocked_pool) == 214

        # 攻擊類型配額（總計 262）
        category_pool: list[tuple[str, str, str, str]] = (
            [("path_traversal", "路徑穿越/本機檔案", "930110", "Path Traversal Attack (/../)")] * 143
            + [("deny_403", "拒絕存取 403", "949110", "Inbound Anomaly Score Exceeded")] * 95
            + [("rate_limit", "超出限速", "912120", "DoS Protection Rate Limit Exceeded")] * 21
            + [("sql_injection", "SQL 注入", "942100", "SQL Injection Attack Detected via libinjection")] * 3
        )
        # 嚴重度配額（總計 262：high=146, medium=21, low=95）
        severity_pool: list[str] = ["high"] * 146 + ["medium"] * 21 + ["low"] * 95

        # 路徑與工具模板
        paths_by_cat = {
            "path_traversal": ["/etc/passwd", "/../../.env", "/wp-config.php.bak", "/proc/self/environ", "/app/../config/secrets.yml"],
            "deny_403": ["/.env", "/admin/login", "/wp-login.php", "/.git/config", "/actuator/env"],
            "rate_limit": ["/api/v1/search", "/api/v1/auth/token", "/login", "/graphql"],
            "sql_injection": ["/api/v1/items?id=1' OR '1'='1", "/search?q=UNION SELECT NULL--", "/login?user=admin'--"],
        }
        tools = [
            "python-requests/2.32",
            "curl/8.4.0",
            "Go-http-client/2.0",
            "sqlmap/1.8",
            "nikto/2.5",
            "Mozilla/5.0 (compatible; ScannerBot/1.0)",
        ]

        # 確保最新 8 筆對應截圖「拒絕存取 403 · 美國 · 嚴重度低 · 阻擋」並均勻分佈於近 24 小時（最後一筆在 49 秒前）
        blocked_slots = [(e, a) for e, a in event_slots if a == "blocked"]
        detect_slots = [(e, a) for e, a in event_slots if a == "detect"]

        # 將 US 來源提前放在最新端，但維持總量不變
        blocked_slots.sort(key=lambda pair: 0 if pair[0]["cc"] == "US" else 1)

        combined_rows: list[dict[str, Any]] = []
        b_idx = 0
        d_idx = 0
        # 依 seq = 1..262 交錯安排，讓最新端（seq 接近 262）以阻擋事件呈現
        schedule: list[tuple[dict[str, Any], str]] = []
        # 先放 detect 與前段 blocked，最後 16 筆放 blocked（含 US 403 低風險）
        tail_blocked = blocked_slots[:16]
        body_blocked = blocked_slots[16:]
        interleaved: list[tuple[dict[str, Any], str]] = []
        while b_idx < len(body_blocked) or d_idx < len(detect_slots):
            for _ in range(4):
                if b_idx < len(body_blocked):
                    interleaved.append(body_blocked[b_idx])
                    b_idx += 1
            if d_idx < len(detect_slots):
                interleaved.append(detect_slots[d_idx])
                d_idx += 1
        schedule = interleaved + list(reversed(tail_blocked))
        assert len(schedule) == 262

        # 重新排列 category/severity 使最後 10 筆為 deny_403 / low
        cat_front = [c for c in category_pool if c[0] != "deny_403"] + [("deny_403", "拒絕存取 403", "949110", "Inbound Anomaly Score Exceeded")] * 95
        sev_front = [s for s in severity_pool if s != "low"] + ["low"] * 95

        # 時間分佈：最後一筆在 49 秒前，前段拉開到近 24 小時（讓趨勢圖右側如截圖明顯攀升）
        # 確保近 1 分鐘有 0 筆請求（對齊截圖「上一分鐘 0 次」可呈現 0；但 last_log_time 為 49s 前保持綠燈）
        blocked_site_cursor = 0
        for i, (entry, action) in enumerate(schedule):
            seq = i + 1
            cat_key, cat_label, rule_id, rule_name = cat_front[i]
            severity = sev_front[i]
            if action == "detect":
                site_id = "site_02"
            else:
                site_id = site_blocked_pool[blocked_site_cursor]
                blocked_site_cursor += 1

            # 越接近最新事件越集中於近 3 小時內
            if i >= 210:
                offset_sec = 75 + (261 - i) * 35  # 75s .. ~1800s ago
            elif i >= 120:
                offset_sec = 1900 + (209 - i) * 90  # ~32m .. ~2.8h ago
            else:
                offset_sec = 10800 + (119 - i) * 520  # 3h .. ~20h ago

            # 壓平最末筆至 49 秒前 → 綠燈（<= 120s），同時上一分鐘無額外新請求? 49s 前算 1 筆，所以設 49s 展示即時性
            if i == 261:
                offset_sec = 49
            ts = now - timedelta(seconds=offset_sec)

            path_list = paths_by_cat[cat_key]
            uri_path = path_list[i % len(path_list)]
            query_string = ""
            user_agent = tools[i % len(tools)]
            tool_tag = user_agent.split("/")[0].split(" ")[0]
            matched_snippet = f"Rule {rule_id}: {rule_name}"
            cve_id: str | None = None

            # 內嵌 CVE 標籤（供「利用漏洞」分頁呈現真實 CVE 編號）
            if cat_key == "sql_injection":
                cve_id = "CVE-2024-4577" if i % 2 == 0 else "CVE-2023-34362"
            elif cat_key == "path_traversal" and i % 40 == 0:
                cve_id = "CVE-2021-41773"
            elif cat_key == "path_traversal" and i % 55 == 0:
                cve_id = "CVE-2024-21626"

            # 內嵌 XSS 與 CSV Formula Injection 安全性測試樣本（驗證前後端絕不執行/解析）
            if i == 250:
                uri_path = "/search"
                query_string = "q=<script>alert('xss')</script>"
                user_agent = 'Mozilla/5.0 "><img src=x onerror=alert(1)>'
                matched_snippet = "XSS Probe Detected: <script>alert('xss')</script>"
            elif i == 249:
                uri_path = "/api/v1/export"
                query_string = "name=\"><svg/onload=alert(1)>"
                user_agent = "=SUM(1,1)"
                matched_snippet = "Formula/XSS Probe: =CMD|' /C calc'!A0"

            http_status = 403 if (action == "blocked" and cat_key != "rate_limit") else (429 if action == "blocked" else 200)
            event_id = f"evt_{ts.strftime('%Y%m%d_%H%M%S')}_{seq:04d}"

            combined_rows.append(
                {
                    "event_id": event_id,
                    "seq": seq,
                    "timestamp": _utc_iso(ts),
                    "site_id": site_id,
                    "src_ip": entry["ip"],
                    "is_private_ip": 1 if entry["is_private"] else 0,
                    "country_code": entry["cc"],
                    "country_name": entry["cn"],
                    "city": entry["city"],
                    "lat": entry["lat"],
                    "lon": entry["lon"],
                    "asn": entry["asn"],
                    "action": action,
                    "severity": severity,
                    "attack_type": cat_key,
                    "attack_type_label": cat_label,
                    "rule_id": rule_id,
                    "rule_name": rule_name,
                    "cve_id": cve_id,
                    "http_method": "POST" if cat_key == "sql_injection" else "GET",
                    "uri_path": uri_path,
                    "query_string": query_string,
                    "http_status": http_status,
                    "user_agent": user_agent,
                    "tool_tag": tool_tag,
                    "referer": "",
                    "matched_snippet": matched_snippet,
                    "intel_hits_json": json.dumps(entry["feeds"], ensure_ascii=False),
                }
            )

        conn.executemany(
            """
            INSERT INTO security_events (
                event_id, seq, timestamp, site_id, src_ip, is_private_ip,
                country_code, country_name, city, lat, lon, asn,
                action, severity, attack_type, attack_type_label,
                rule_id, rule_name, cve_id, http_method, uri_path, query_string,
                http_status, user_agent, tool_tag, referer, matched_snippet, intel_hits_json
            ) VALUES (
                :event_id, :seq, :timestamp, :site_id, :src_ip, :is_private_ip,
                :country_code, :country_name, :city, :lat, :lon, :asn,
                :action, :severity, :attack_type, :attack_type_label,
                :rule_id, :rule_name, :cve_id, :http_method, :uri_path, :query_string,
                :http_status, :user_agent, :tool_tag, :referer, :matched_snippet, :intel_hits_json
            )
            """,
            combined_rows,
        )

        # 3. 24 小時滾動彙總桶（總請求 = 537 / 阻擋 = 214 / 偵測 = 48 / 7 個有流量站點）
        end_hour = _hour_floor(now)
        hours = [_utc_iso(end_hour - timedelta(hours=23 - h)) for h in range(24)]
        # 權重設計：模擬截圖左側平穩、最後數小時急速爬升的趨勢曲線
        weights = [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 3, 4, 8, 18, 42, 68]
        site_totals = [
            ("site_01", 246, 181, 0, 2),
            ("site_02", 109, 0, 48, 0),
            ("site_03", 52, 12, 0, 0),
            ("site_04", 45, 8, 0, 0),
            ("site_05", 38, 6, 0, 0),
            ("site_06", 27, 5, 0, 0),
            ("site_07", 20, 2, 0, 0),
            ("site_08", 0, 0, 0, 0),
            ("site_09", 0, 0, 0, 0),
            ("site_10", 0, 0, 0, 0),
        ]
        bucket_rows = []
        for site_id, tot_req, tot_blk, tot_det, tot_5xx in site_totals:
            req_h = _distribute_hourly(tot_req, weights)
            blk_h = _distribute_hourly(tot_blk, weights)
            det_h = _distribute_hourly(tot_det, weights)
            for h_idx, bucket_hour in enumerate(hours):
                r = req_h[h_idx]
                b = min(blk_h[h_idx], r)
                d = min(det_h[h_idx], max(0, r - b))
                s5 = tot_5xx if (tot_5xx > 0 and h_idx == 23) else 0
                s4 = b
                s3 = max(0, (r - b - s5) // 10)
                s2 = max(0, r - s4 - s5 - s3)
                bucket_rows.append(
                    (
                        bucket_hour,
                        site_id,
                        r,
                        b,
                        d,
                        s2,
                        s3,
                        s4,
                        s5,
                        round(32.0 + (h_idx % 5) * 6.5, 1) if r > 0 else 0.0,
                    )
                )
        conn.executemany(
            """
            INSERT INTO traffic_hourly_buckets (
                bucket_hour, site_id, total_requests, blocked_count, detect_count,
                status_2xx, status_3xx, status_4xx, status_5xx, avg_latency_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            bucket_rows,
        )

        # 4. 唯讀「封鎖中」清單
        blocked_ip_rows = [
            ("89.21.67.175", "荷蘭", "命中 CINS Army 惡意名單", "949110", "waf_auto", _utc_iso(now - timedelta(hours=2)), _utc_iso(now + timedelta(hours=22))),
            ("176.65.144.34", "瑞士", "命中 Spamhaus DROP", "930110", "waf_auto", _utc_iso(now - timedelta(hours=4)), _utc_iso(now + timedelta(hours=20))),
            ("45.88.138.29", "荷蘭", "命中 blocklist.de 暴力破解來源", "912120", "waf_auto", _utc_iso(now - timedelta(minutes=38)), _utc_iso(now + timedelta(hours=5))),
            ("104.244.72.10", "盧森堡", "高頻路徑穿越掃描", "930110", "waf_auto", _utc_iso(now - timedelta(minutes=22)), _utc_iso(now + timedelta(hours=12))),
            ("195.54.160.31", "德國", "異常掃描器觸發限速", "912120", "waf_auto", _utc_iso(now - timedelta(minutes=14)), _utc_iso(now + timedelta(hours=6))),
        ]
        conn.executemany(
            """
            INSERT INTO blocked_ips (ip, country_name, reason, rule_id, source, blocked_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            blocked_ip_rows,
        )

        # 5. 「主機健康」快照
        host_rows = [
            ("waf-edge-01", "waf-edge-01.internal", "WAF / Nginx 反向代理主節點", 28.4, 46.2, 34.8, 0.72, "running", 3, _utc_iso(now - timedelta(seconds=10))),
            ("waf-edge-02", "waf-edge-02.internal", "WAF / Nginx 備援節點", 14.1, 39.5, 31.2, 0.34, "running", 4, _utc_iso(now - timedelta(seconds=10))),
            ("soc-collector-01", "soc-collector-01.internal", "日誌正規化與戰情中心 API", 19.6, 52.0, 41.0, 0.51, "running", 1, _utc_iso(now - timedelta(seconds=10))),
        ]
        conn.executemany(
            """
            INSERT INTO host_health_snapshots (
                host_id, hostname, role, cpu_pct, mem_pct, disk_pct, load_1m,
                waf_status, collector_lag_sec, sampled_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            host_rows,
        )

        # 6. 「資安新聞」官方通報範例（僅允許 https:// 安全連結）
        news_rows = [
            (
                "news_01",
                "CISA KEV",
                _utc_iso(now - timedelta(hours=5)),
                "CISA 將近期遭積極利用之 Web 邊緣設備漏洞納入 KEV 清單",
                "high",
                "建議盤點對外曝露之反向代理與 WAF 規則，優先套用廠商修補程式並確認阻擋模式啟用。",
                "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            ),
            (
                "news_02",
                "TWCERT/CC",
                _utc_iso(now - timedelta(hours=9)),
                "台灣漏洞公告（TVN）：常見 Web 應用程式路徑穿越與參數注入風險提醒",
                "high",
                "請檢視 OWASP CRS 核心規則集是否為最新版，並留意偵測模式站點是否出現惡意情資 IP 放行紀錄。",
                "https://www.twcert.org.tw/tw/lp-132-1.html",
            ),
            (
                "news_03",
                "Spamhaus",
                _utc_iso(now - timedelta(hours=18)),
                "Spamhaus DROP 已整併原 eDROP 網段清單說明",
                "medium",
                "情資同步管線僅需追蹤官方 drop_v4.json 與 drop_v6.json 端點即可完整覆蓋惡意分配網段。",
                "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
            ),
            (
                "news_04",
                "TWCERT/CC",
                _utc_iso(now - timedelta(hours=22)),
                "近期自動化掃描工具鎖定 /.env 與備份設定檔之偵測與緩解建議",
                "low",
                "針對未授權敏感路徑存取建議直接於邊緣 WAF 回應 403 並搭配限速策略。",
                "https://www.twcert.org.tw/tw/lp-104-1.html",
            ),
        ]
        conn.executemany(
            """
            INSERT INTO security_news (item_id, source, published_at, title, severity, summary, url)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            news_rows,
        )

        conn.commit()
    return True
