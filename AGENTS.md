# AGENTS.md — WAF 資安戰情中心專案規範

本專案為 **WAF 資安戰情中心（Security Operations Center Dashboard）**。核心技術棧已定案（前端：`React + TypeScript + Vite + Apache ECharts`；後端：`Python FastAPI` 並強制安裝於專案 `venv`；儲存：`SQLite WAL`），在獲得使用者明確授權啟動 Phase 1 實作前，**不得擅自建立程式碼骨架或引入未經確認的框架與套件**。

## 1. 核心參考文件索引

| 文件 | 用途 |
| :--- | :--- |
| [規格文件.md](./規格文件.md) | 全模組功能、版面配置、指標數學不變量、API 契約與 NFR 單一真實來源 |
| [docs/架構分析與選型指南.md](./docs/架構分析與選型指南.md) | 系統資料流架構、前後端／地圖／資料庫技術選型比較與風險分析 |
| [docs/待確認需求清單.md](./docs/待確認需求清單.md) | 實作前必須與使用者對齊的關鍵決策（WAF 來源、反控範圍、保留天數等） |

## 2. 開發與設計鐵律

### 2.1 先對齊、再實作
- 動手撰寫任何程式碼前，先核對 [docs/待確認需求清單.md](./docs/待確認需求清單.md) 中的必要項目是否已確認（特別是 WAF 日誌格式、受保護網站清單、技術棧、部署環境與是否啟用封鎖反控）。
- 嚴格遵守使用者當下範圍：要求只寫文件時，禁止產出任何 `.html` / `.css` / `.js` / `.ts` / `.py` / `.go` 等程式檔案。

### 2.2 資料一致性不變量（強制）
所有統計查詢、模擬資料與測試案例皆必須同時滿足：
1. `block_rate = blocked_requests / total_requests × 100%`（分母為 0 時回傳 `0.00%`）。
2. `total_security_events = blocked_events + detect_only_events`（對應甜甜圈圖中心總數）。
3. `high_risk + medium_risk + low_risk = total_security_events`。
4. 情資比對狀態判定：`total_events > blocked_events` 一律標示紅色 `有放行`；僅在 `total_events === blocked_events && total_events > 0` 時標示綠色 `已全部阻擋`。
5. 近 24 小時 `攻擊來源 IP 數` 必須與 `情資比對` 摘要中的「攻擊 IP N 個」同口徑。

### 2.3 戰情牆資安最高紅線
- **WAF 日誌即是敵意輸入**：URI、Query String、User-Agent、Referer、Payload 片段可能包含真實 XSS／注入載荷。前端**嚴禁**使用 `innerHTML`、`outerHTML`、`dangerouslySetInnerHTML`、`v-html` 或未跳脫字串模板。
- **ECharts Tooltip XSS 防護**：Apache ECharts 的 `tooltip.formatter` **禁止**未跳脫 HTML 字串拼接，必須使用 `renderMode: 'richText'` 或對所有 WAF 欄位執行嚴格 HTML Escape。
- **外部連結與抓取防護**：`資安新聞` 與 `IP Geolocation by DB-IP` 僅允許 `http://` / `https://`，並一律加上 `rel="noopener noreferrer"`；後端同步情資與 RSS 必須走官方網域白名單（防 SSRF）、限制回應大小並禁用 XML 外部實體（防 XXE）。
- **報表匯出防護**：CSV 匯出必須防範 Formula Injection（跳脫 `=`, `+`, `-`, `@`, `\t`, `\r` 開頭欄位）。
- **高權限動作保護**：Phase 1–2 `封鎖中` 採純唯讀；未來若啟用封鎖／解除封鎖寫入操作，必須具備禁封白名單、強制 TTL、RBAC 權限、二次確認、CSRF 防護與寫入稽核日誌。
- **授權歸屬標註**：使用 DB-IP Lite 資料庫時，地圖區必須保留 **`IP Geolocation by DB-IP`** 可點擊來源標註，不得移除。

### 2.4 Python 虛擬環境隔離規範（強制）
- 所有 Python 套件安裝、測試執行與 FastAPI 服務啟動，**一律使用專案本地 `venv`（`.venv`）**，嚴禁執行全域 `pip install` 污染系統環境。
- 開發與 MVP 驗證期間，後端與前端預設僅綁定 `127.0.0.1`，並鎖定 `requirements.txt` 套件版本。

### 2.5 深色 SOC 介面與長開穩定性
- 單視窗全版面排版，禁止整頁垂直捲動；僅清單面板內部可捲動。
- 所有數值、時間、百分比、IP 與排名欄位強制套用 `tabular-nums`，防止即時跳動抖動。
- 長開 7×24 防護：即時事件流 DOM 上限預設 `100` 筆、暫停緩衝上限 `200` 筆、地圖飛線動畫物件設上限並於 `document.hidden` 時降載。

## 3. 建議未來目錄結構（選型確認後採用）

```text
/
├── AGENTS.md                  # 本專案代理開發規範
├── 規格文件.md                # 核心產品與功能規格
├── docs/                      # 架構分析、ADR 與待確認需求
├── .agents/skills/            # 專案專用 Skills（自動探索）
├── frontend/                  # 戰情中心 Web UI（依選型建立）
├── backend/                   # API、SSE/WebSocket 推播與 RBAC（依選型建立）
├── pipeline/                  # WAF 日誌收集正規化、GeoIP 與情資比對（依選型建立）
└── configs/                   # 站點清單、分類字典、遮罩設定範例（不含真實機敏資料）
```

## 4. 專案專用 Skills 觸發指引

| Skill 路徑 | 啟用時機 |
| :--- | :--- |
| `.agents/skills/waf-spec-analysis/SKILL.md` | 需求盤點、對齊 WAF 日誌格式、撰寫 ADR 技術選型決策或拆解開發任務 |
| `.agents/skills/waf-dashboard-ui/SKILL.md` | 設計、實作或檢視深色 SOC 戰情牆介面、圖表、地圖重放、XSS 與長開檢查 |
| `.agents/skills/waf-data-pipeline/SKILL.md` | 設計或實作日誌解析正規化、攻擊分類、DB-IP、威脅情資同步與 SSE/API 契約 |

## 5. 變更交付驗收標準
- 每個實作任務完成後，必須核對對應章節的 [規格文件.md](./規格文件.md) 項目。
- 確認沒有破壞 §2.2 的數學不變量。
- 確認沒有引入未轉義的動態 HTML 輸出、硬編碼密鑰或未遮罩的真實機敏網域。
- 若規格有所調整，必須同步更新 `規格文件.md` 與相關 Skill 的參考文件。
