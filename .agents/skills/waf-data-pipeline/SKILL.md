---
name: waf-data-pipeline
description: >-
  Guides designing and implementing the WAF log ingestion, normalization, attack
  classification, DB-IP offline GeoIP lookup, threat intelligence feed syncing
  and CIDR matching (Spamhaus DROP, CINS Army, blocklist.de), 24-hour rolling
  aggregations, host health collection, and REST/SSE streaming APIs. Use when
  working on backend services, data pipelines, schemas, or API contracts for
  the WAF Security Operations Center.
---

# WAF 資安戰情中心 — 資料管線與 API 開發指引

本 Skill 指導後端資料收集、豐富化、彙總與推播 API 的設計與實作。詳細欄位結構、計算口徑與端點契約請先查閱 [api-and-schema.md](./references/api-and-schema.md)。

## 核心管線階段

### 1. 日誌採集與正規化（Ingestion & Normalization）
1. 支援從設定檔定義的來源（檔案/Syslog/API/佇列）增量讀取 WAF 日誌，保留讀取游標（offset/checkpoint）避免重啟重複計數。
2. 強制進行 **欄位正規化**：
   - 時間戳統一轉為 UTC ISO-8601。
   - 動作統一正規化為 `blocked`、`detect` 或 `allow`；遇未知動作寫入警示日誌，不可預設為 `blocked`。
   - 對 `uri_path`、`query_string`、`user_agent`、`matched_snippet` 設定合理截斷上限（例如 4 KB）以防單筆超大日誌拖垮儲存與前端。
3. 依據可設定字典映射：
   - **攻擊類型**：例如 `路徑穿越/本機檔案`、`拒絕存取 403`、`超出限速`、`SQL 注入` 等（含未知分類退回 `其他`）。
   - **嚴重度**：`high` / `medium` / `low`。
   - **工具標籤（`tool_tag`）**：從 User-Agent 識別常見掃描器或自動化客戶端（`sqlmap`、`nikto`、`nmap`、`curl`、`python-requests` 等）。
   - **CVE 編號（可選）**：若 WAF 規則內含或可對應已知 CVE，抽出 `cve_id`。

### 2. 豐富化（Enrichment）
1. **GeoIP 查詢（DB-IP MMDB）**：
   - 內網／保留 IP（RFC 1918、Loopback、Link-local）明確標記 `is_private=true`，不送入外部座標渲染。
   - 支援定期檢查並熱重載新版 `.mmdb` 檔案，記錄資料庫建置日期以供健康介面提示。
2. **威脅情資比對（Threat Intel Matching）**：
   - 支援同步 `Spamhaus DROP`、`CINS Army`、`blocklist.de` 等來源，解析單一 IP 與 CIDR 網段。
   - 在記憶體中建立 Radix Tree / Interval 索引進行微秒級比對，避免逐筆查 DB。
   - 同步失敗時保留上一版有效快取並標註過期警示，不可清空既有情資名單。

### 3. 彙總與數學不變量保障
1. 每筆正常事件寫入時（或以微批次背景任務）同步更新 `TrafficHourlyBucket` 與站點計數。
2. 所有回傳給儀表板的 API 在輸出前須符合 `AGENTS.md` §2.2 不變量（INV-1 至 INV-7）：
   - `blocked_events + detect_only_events = total_security_events`
   - `high + medium + low = total_security_events`
   - 情資比對排序：`有放行`（`total_events > blocked_events`）優先於 `已全部阻擋`，同群組再依總件數遞減。
3. 區分「真實 0 流量」與「收集器離線缺口」，保留最後收到的 log 時間供頂部心跳燈判斷。

### 4. API、推播與安全性
1. 即時事件流優先採用 **SSE（Server-Sent Events）**，附帶遞增 `id` 以支援 `Last-Event-ID` 續傳，並定期送出 `: heartbeat` 註解維持代理連線不斷線。
2. 查詢 API 一律採參數化查詢（Prepared Statements），嚴格驗證時間區間上限與分頁大小（例如單頁最大 `200` 筆）。
3. 匯出 API（CSV）強制防範 Formula Injection，並檢查 RBAC 權限與寫入稽核日誌。
4. 寫入操作 API（`POST/DELETE /api/v1/blocks`）必須通過 RBAC、輸入 IP/CIDR 格式驗證、CSRF 防護與不可竄改稽核紀錄。

## 驗證標準
- 準備含阻擋、僅偵測、正常放行、私有 IP、XSS 載荷、命中惡意情資（含部分放行與全部阻擋）的測試日誌集，驗證管線端到端輸出完全滿足 INV-1 至 INV-7。
- 模擬情資來源連線失敗，驗證服務仍正常運作且保留舊版快取並回報過期狀態。
- 驗證 SSE 斷線後帶 `Last-Event-ID` 重連能補回遺漏事件而不重複。
