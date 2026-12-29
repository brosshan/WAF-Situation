# 概念資料結構與 API／SSE 契約參考

本文件補充 [waf-data-pipeline](../SKILL.md) 所需的資料模型草案、計算公式與 JSON 契約範例（僅為規格結構，不含可執行程式碼）。

---

## 1. 核心事件結構（`SecurityEvent` JSON 草案）

```json
{
  "event_id": "evt_20261229_104811_0001",
  "timestamp": "2026-12-29T02:48:11Z",
  "site_id": "site_example_01",
  "site_domain": "portal.example.org",
  "src_ip": "152.53.241.191",
  "is_private_ip": false,
  "geo": {
    "country_code": "US",
    "country_name": "美國",
    "city": "Los Angeles",
    "lat": 34.0522,
    "lon": -118.2437,
    "asn": "AS12345"
  },
  "action": "blocked",
  "severity": "low",
  "attack_type": "deny_403",
  "attack_type_label": "拒絕存取 403",
  "rule_id": "949110",
  "rule_name": "Inbound Anomaly Score Exceeded",
  "cve_id": null,
  "http": {
    "method": "GET",
    "uri_path": "/.env",
    "query_string": "",
    "status": 403,
    "user_agent": "curl/8.4.0",
    "tool_tag": "curl",
    "referer": ""
  },
  "matched_snippet": "Access denied with code 403",
  "intel_hits": ["Spamhaus DROP"]
}
```

## 2. 儀表板摘要回應（`GET /api/v1/dashboard/summary?window=24h`）

```json
{
  "server_time": "2026-12-29T02:49:00Z",
  "last_log_time": "2026-12-29T02:48:11Z",
  "collector_status": "healthy",
  "kpi": {
    "total_requests_24h": 537,
    "requests_last_minute": 0,
    "blocked_24h": 214,
    "block_rate_pct": 39.85,
    "attacker_ips_24h": 57,
    "active_sites_24h": 7,
    "detect_only_24h": 48
  },
  "attack_breakdown": {
    "total_security_events": 262,
    "categories": [
      { "key": "path_traversal", "label": "路徑穿越/本機檔案", "count": 143, "pct": 54.6 },
      { "key": "deny_403", "label": "拒絕存取 403", "count": 95, "pct": 36.3 },
      { "key": "rate_limit", "label": "超出限速", "count": 21, "pct": 8.0 },
      { "key": "sql_injection", "label": "SQL 注入", "count": 3, "pct": 1.1 }
    ],
    "severity": {
      "high": 146,
      "medium": 21,
      "low": 95
    }
  }
}
```

> 註：上例數值直接對應參考截圖不變量：`214 / 537 = 39.85%`、`214 + 48 = 262`、`143 + 95 + 21 + 3 = 262`、`54.6 + 36.3 + 8.0 + 1.1 = 100.0%`、`146 + 21 + 95 = 262`。

## 3. 情資比對回應（`GET /api/v1/intel/matches?window=24h`）

```json
{
  "attacker_ip_total": 57,
  "listed_ip_count": 13,
  "feed_status": {
    "last_synced_at": "2026-12-29T02:30:00Z",
    "stale": false
  },
  "items": [
    {
      "ip": "64.89.161.82",
      "country_name": "塞席爾",
      "feeds": ["Spamhaus DROP"],
      "total_events": 12,
      "blocked_events": 10,
      "pass_through_events": 2,
      "status": "has_passthrough"
    },
    {
      "ip": "89.21.67.175",
      "country_name": "荷蘭",
      "feeds": ["CINS Army"],
      "total_events": 7,
      "blocked_events": 7,
      "pass_through_events": 0,
      "status": "all_blocked"
    }
  ]
}
```

- 狀態映射規則：
  - `total_events > blocked_events` → `"has_passthrough"`（前端顯示紅色 **`有放行`**）。
  - `total_events === blocked_events && total_events > 0` → `"all_blocked"`（前端顯示綠色 **`已全部阻擋`**）。

## 4. SSE 即時串流事件類型（`GET /api/v1/stream/events`）

| SSE `event:` 名稱 | 頻率／時機 | Payload 內容 |
| :--- | :--- | :--- |
| `security_event` | 有新安全事件時即時推送 | 單筆精簡版 `SecurityEvent`（含座標與動作，供事件流與地圖飛線使用） |
| `kpi_tick` | 每 5–15 秒或數值變動時 | 最新 KPI 與 `last_log_time`、`collector_status` |
| `site_status` | 每 15–30 秒 | 變動站點的最新 `阻擋/偵測/請求` 與 `5xx` |
| `intel_alert` | 惡意名單 IP 發生新放行時 | 高優先情資命中摘要 |
| `: heartbeat` | 每 15 秒註解列 | 維持反向代理／防火牆連線存活 |

## 5. 錯誤回應統一格式

所有 REST API 失敗時建議統一回傳：

```json
{
  "error": {
    "code": "INVALID_TIME_RANGE",
    "message": "查詢時間範圍不得超過 30 天",
    "request_id": "req_abc123"
  }
}
```

## 6. 建議索引規劃（以關聯式／時序資料庫為例）

| 查詢場景 | 建議複合索引 |
| :--- | :--- |
| 最新事件流與時間區間查詢 | `(timestamp DESC, event_id DESC)` |
| 依動作／嚴重度篩選 | `(timestamp DESC, action, severity)` |
| 依站點篩選與狀態統計 | `(site_id, timestamp DESC)` |
| 依來源 IP 調查與情資彙總 | `(src_ip, timestamp DESC)` |
| 每小時趨勢與 HTTP 統計 | `UNIQUE(bucket_hour, site_id)` |
| 情資比對 | 記憶體 Radix Tree / CIDR Trie（避免 DB 逐筆掃描） |
