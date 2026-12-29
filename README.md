# WAF 資安戰情中心（Security Operations Center Dashboard）

深色單視窗 **WAF 資安戰情中心**，整合即時流量 KPI、攻擊類型佔比、Top 10 排行、離線世界攻擊地圖（支援攻擊重放與監控 IP 座標定位）、即時資安事件流、站點／主機健康狀態、威脅情資比對、重大漏洞通報、離線 **IP 威脅偵測**，以及 **IP 監控與即時攻擊警告彈窗**。

> 本專案預設僅綁定本機 `127.0.0.1`，所有依賴皆隔離於專案本地 `.venv` 與 `frontend/node_modules`。

---

## 核心功能一覽

| 模組 | 功能說明 |
| :--- | :--- |
| **頂部狀態列** | 可設定機構前綴、即時日誌心跳燈（正常綠／延遲黃／異常紅）、`遮罩` 開關（預設關閉清晰顯示，截圖或展示時可一鍵開啟）、`IP 監控`（含未讀警告角標）、`IP 偵測`、`事件查詢`、`暫停/繼續`（緩衝上限 200 筆）、`全螢幕` 與校時時鐘 |
| **關鍵指標列（KPI）** | 近 24 小時請求數（含上一分鐘流量）、阻擋數（阻擋率）、攻擊來源 IP 數（點擊開明細清單）、有流量的網站數（含僅偵測事件數） |
| **攻擊類型佔比** | Apache ECharts 甜甜圈圖（中心總數 = 阻擋 + 僅偵測），搭配 `高風險` / `中風險` / `低風險` 統計列與點擊下鑽篩選 |
| **Top 10 排行** | 6 大分頁切換：`國家`、`IP`、`網站`、`路徑`、`規則`、`工具`，點擊任一列即可連動事件查詢 |
| **全球攻擊來源地圖** | 離線 `world-atlas` 世界地圖＋DB-IP 真實座標、飛線動畫、`▶ 重放攻擊來源`（`LIVE`/`REPLAY` 狀態機）、背景頁籤自動降載、**監控 IP 專屬菱形標記與一鍵飛往定位**、合法保留 `IP Geolocation by DB-IP` 歸屬標註 |
| **最新資安事件** | SSE 即時推播事件流（DOM 上限 100 筆），點擊開純文字安全轉義之事件詳情抽屜 |
| **網站與主機運維** | `網站狀態`（阻擋/偵測/請求與 `5xx` 警示）、唯讀 `封鎖中`、`HTTP` 狀態碼分布、`主機健康` |
| **24 小時趨勢** | 滾動 24 小時逐時雙折線圖（請求／阻擋），含阻擋率 Tooltip |
| **威脅情資與漏洞通報** | 4 大分頁：`情資比對`（`有放行` 紅標優先排序）、`重大漏洞`（CISA KEV + TWISA 資安告警 + TWCERT/CC TVN 檢索彈窗）、`利用漏洞`、`資安新聞`（支援 `全部` / `TWISA 告警` / `TWCERT` 篩選） |
| **IP 威脅偵測（`IP 偵測`）** | 純本機離線輸入任意 IPv4/IPv6，即時整合 DB-IP 地理定位、真實外部情資（含 CIDR）與本站 WAF 歷史紀錄，給出 `0–100` 可解釋風險評分 |
| **IP 監控與攻擊警告（`IP 監控`）** | 新增自訂監控 IP（SQLite 持久化），即時追蹤是否遭到攻擊或命中惡意情資；一旦偵測到異常即自動彈出高對比紅色警告視窗並記錄歷史告警 |

---

## 系統架構與技術棧

```mermaid
flowchart LR
    FEEDS["官方外部來源<br/>DB-IP / Spamhaus / CINS<br/>blocklist.de / Feodo<br/>CISA KEV / TWCERT / TWISA"]
    PIPE["pipeline/ 安全同步管線<br/>(SSRF 白名單 / defusedxml 防 XXE)"]
    DB[("SQLite WAL<br/>backend/data/waf_soc.db")]
    API["FastAPI 後端 (.venv)<br/>REST API + SSE + 15m 自動同步"]
    UI["React + TypeScript + Vite<br/>Apache ECharts 深色戰情牆"]

    FEEDS -->|HTTPS 白名單| PIPE
    PIPE -->|原子交易替換| DB
    DB --> API
    API -->|127.0.0.1 代理 / SSE| UI
```

| 層級 | 技術選型 |
| :--- | :--- |
| 前端 | React 19 + TypeScript + Vite + Apache ECharts 6 + `world-atlas` / `topojson-client` |
| 後端 | Python 3.12 + FastAPI + Uvicorn + `sse-starlette` + Pydantic v2（強制於專案 `.venv` 執行） |
| 資料管線 | `httpx` + `maxminddb` + `defusedxml` + `PyYAML` |
| 儲存 | SQLite（WAL 模式，參數化查詢） |

---

## 官方外部資料來源與授權說明

後端內建背景排程預設**每 15 分鐘自動同步**外部情資與通報（DB-IP `.mmdb` 預設每 7 天檢查更新一次以節省頻寬）。

| 來源名稱 | 官方網址 | 用途 | 授權／備註 |
| :--- | :--- | :--- | :--- |
| **DB-IP City Lite** | https://db-ip.com/db/download/ip-to-city-lite | 離線 IP 地理定位（`.mmdb`） | **CC BY 4.0**（介面保留 `IP Geolocation by DB-IP` 標註） |
| **Spamhaus DROP (v4/v6)** | https://www.spamhaus.org/drop/drop_v4.json<br>https://www.spamhaus.org/drop/drop_v6.json | 惡意 CIDR 網段 | 已併入原 eDROP |
| **CINS Army** | https://cinsscore.com/list/ci-badguys.txt | 活躍惡意 IP 清單 | HTTPS 同步 |
| **blocklist.de** | https://lists.blocklist.de/lists/all.txt | 攻擊來源 IP 清單 | 近 48 小時暴力破解／掃描來源 |
| **Feodo Tracker (abuse.ch)** | https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt | 殭屍網路 C2 IP 清單 | CC0 授權 |
| **CISA KEV** | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json | 官方已知遭利用漏洞目錄 | 支援勒索軟體利用篩選與本站命中關聯 |
| **TWCERT/CC（TVN & 新聞）** | https://www.twcert.org.tw/tw/rss-132-1.xml<br>https://www.twcert.org.tw/tw/rss-104-1.xml | 台灣漏洞公告與資安新聞 | `defusedxml` 解析（防 XXE） |
| **TWISA 資安告警** | https://www.twisa.org/security-alerts/ | 社團法人台灣資訊安全協會資安告警（RSS `/security-alerts/rss.xml`） | `defusedxml` 解析（防 XXE） |

---

## 快速開始（Windows 本機）

### 1. 準備環境與安裝依賴

需求：**Python 3.12+**、**Node.js 20+**

```powershell
# 建立並啟用專案本地虛擬環境（嚴禁安裝於全域 Python）
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt -r backend\requirements-dev.txt

# 選用：複製環境變數範本
Copy-Item backend\.env.example backend\.env

# 安裝前端依賴
cd frontend
npm install
cd ..
```

### 2. 首次下載真實情資與 DB-IP（建議）

```powershell
# 方式 A：雙擊批次檔
.\sync-intel.bat

# 方式 B：命令列執行
.\.venv\Scripts\python.exe -m pipeline.sync_all --enrich-events
```

### 3. 一鍵啟動戰情牆

直接雙擊 **`start-waf-soc.bat`**（會自動防重複啟動並開啟 `http://127.0.0.1:5173`），或手動分別啟動：

```powershell
# 後端 FastAPI（僅綁定 127.0.0.1:8000）
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000

# 前端 Vite（僅綁定 127.0.0.1:5173）
cd frontend
npm run dev
```

- 前端戰情牆：`http://127.0.0.1:5173`
- 後端 API 文件：`http://127.0.0.1:8000/docs`

### 4. 執行自動化測試與資安稽核

```powershell
# 後端數學不變量、SSRF/XXE/SQLi/CSV 注入測試
.\.venv\Scripts\python.exe -m pytest backend\tests -v

# Python 依賴漏洞稽核
.\.venv\Scripts\pip-audit.exe --strict

# 前端型別檢查、建置與依賴稽核
cd frontend
npm run build
npm audit --omit=dev
```

---

## 環境變數說明（`backend/.env`）

完整範本請參閱 [backend/.env.example](./backend/.env.example)：

| 變數 | 預設值 | 說明 |
| :--- | :--- | :--- |
| `APP_BRAND_PREFIX` | `企業` | 頂部系統標題前綴文字 |
| `HOST` / `PORT` | `127.0.0.1` / `8000` | 預設僅綁定本機，請勿在未加驗證與 TLS 前暴露於外網 |
| `RELOAD` | `false` | 預設關閉熱重載（OWASP A05） |
| `AUTO_SYNC_ENABLED` | `true` | 是否啟用背景自動同步外部真實情資 |
| `AUTO_SYNC_INTERVAL_MIN` | `15` | 外部情資與通報同步間隔（分鐘） |
| `DBIP_REFRESH_DAYS` | `7` | DB-IP City Lite `.mmdb` 檢查更新間隔（天） |
| `DEMO_LIVE_SIMULATOR` | `true` | 展示模式即時模擬事件；**串接真實 WAF 日誌後請設為 `false`** |
| `DEMO_LIVE_INTERVAL_SEC` | `20` | 展示模式產生間隔（秒） |

---

## 內建資安防護設計

- **嚴防 XSS（含圖表層）**：WAF 日誌內容皆以 React 純文字渲染（無 `dangerouslySetInnerHTML`）；Apache ECharts `tooltip.formatter` 強制使用 `renderMode: 'richText'` 搭配 `escapeHtml()`。
- **SSRF 與 DNS Rebinding 防護**：`pipeline/http_client.py` 強制 HTTPS、官方網域白名單、DNS 解析封鎖私有／保留 IP、逐跳驗證重新導向與檔案體積上限。
- **XXE 防護**：所有外部 RSS/XML 統一採用 `defusedxml` 解析並驗證連結僅允許 `http(s)://`，外部連結一律加註 `rel="noopener noreferrer"`。
- **防 CSV 公式注入**：報表匯出自動前置跳脫 `=`、`+`、`-`、`@`、`\t`、`\r` 開頭欄位。
- **防 SQL 注入**：後端所有 SQLite 查詢皆採 `?` 參數化綁定。
- **最小權限原則**：`封鎖中` 清單於 Phase 1–2 維持純唯讀，不開放反控寫入端點，避免誤封造成 Self-DoS。
- **安全回應標頭**：後端與前端皆套用 CSP、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY` 與 `no-referrer`。

---

## 專案目錄結構

```text
.
├── backend/                 # FastAPI API、SQLite WAL、展示資料產生器與自動化測試
├── frontend/                # React + TypeScript + Vite + Apache ECharts 深色戰情牆
├── pipeline/                # SSRF/XXE 防護之 DB-IP、威脅情資與通報同步管線
├── configs/sites.yaml       # 受保護網站設定（脫敏範例，真實網域請改用 *.local.yaml 忽略）
├── docs/                    # 架構分析與待確認需求清單
├── .agents/skills/          # Antigravity 專案專用 Skills
├── 規格文件.md               # 完整產品與功能規格（單一真實來源）
├── AGENTS.md                # 專案開發與資安規範
├── start-waf-soc.bat        # Windows 一鍵啟動器（防重複啟動）
└── sync-intel.bat           # Windows 手動立即強制同步批次檔
```

> **提醒**：`.gitignore` 已自動排除 `backend/data/`（含 `waf_soc.db` 與約 120 MB 的 `dbip-city-lite.mmdb`）、`.venv/`、`node_modules/`、`dist/`、`.env`、憑證金鑰與匯出 CSV，確保敏感資料與大型執行期檔案不會被上傳至 GitHub。
