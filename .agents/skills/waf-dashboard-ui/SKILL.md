---
name: waf-dashboard-ui
description: >-
  Guides designing, implementing, and auditing the dark-mode single-viewport
  WAF Security Operations Center dashboard UI (KPI strip, donut chart with
  severity breakdown, Top 10 rankings, world attack map with replay, real-time
  event feed, 24h trend chart, site/host status tabs, threat intel panel, and
  drill-down modals). Use when building, styling, refactoring, or reviewing any
  frontend dashboard component or layout for this project.
---

# WAF 資安戰情中心 — 深色戰情牆 UI 開發與審查指引

本 Skill 規範如何依 [規格文件.md](../../../規格文件.md) 建置與審查深色 SOC 單頁戰情中心前端介面。開始實作色彩、字體與版面比例前，請先閱讀 [design-tokens.md](./references/design-tokens.md)。

## 核心實作步驟

### 1. 版面骨架與單視窗鎖定
1. 建立固定 4 區版面：`Header` → `4-Column KPI Strip` → `Middle 3-Column (~22% / 48% / 30%)` → `Bottom 3-Column (~22% / 48% / 30%)`。
2. 外層容器鎖定視窗高度，禁止整頁垂直捲動；只有事件流、站點清單、情資比對、彈窗表格等內部清單區啟用獨立捲動（`overflow-y: auto`）。
3. 確認所有數字、IP、時間戳記、百分比與排行編號均套用 `tabular-nums`。

### 2. 面板與互動實作檢查清單
- **Header**：可設定標題前綴、log 心跳燈（綠 ≤ 2m / 黃 2–10m / 紅 > 10m 或斷線）、`事件查詢`、`暫停/繼續`（背景緩衝上限 200 筆並顯示未讀角標）、`全螢幕`（同步監聽 `Esc`）、每秒校時時鐘。
- **KPI 卡片**：嚴格呈現 4 張卡與副標；`攻擊來源 IP 數` 具明顯互動提示並可開啟 IP 清單彈窗；數字遵循 INV-1、INV-2、INV-7。
- **攻擊類型佔比**：甜甜圈圖中心總數 = `阻擋 + 僅偵測`（INV-2）；底部三格 `高/中/低風險` 加總等於中心總數（INV-3）；百分比採最大餘數法確保合計 `100.0%`（INV-4）。
- **Top 排行**：6 個分頁（`國家`、`IP`、`網站`、`路徑`、`規則`、`工具`），Top 10 橫向比例條依最大值縮放，點擊列可連動 `事件查詢`。
- **全球攻擊來源地圖**：
  - 明確區分 `LIVE` 與 `REPLAY` 雙狀態機；重放時隔離即時繪圖層，按鈕切換為 `❚❚ 停止重放`。
  - 提供 `+`、`-`、`↻`、`⛶` 右側工具鈕與左下 `▶ 重放攻擊來源`。
  - 不可將私有/未知 IP 畫在座標 `(0, 0)`。
  - **必須保留可點擊的 `IP Geolocation by DB-IP` 標註**。
- **最新資安事件**：左側紅/黃色條 + 時間 + 類型/域名 + IP · 國家 · 嚴重度 + 右側 `阻擋`/`偵測` 膠囊；DOM 上限預設 `100` 筆；點擊開 `事件詳情`。
- **下左運維面板**：4 分頁（`網站狀態`、`封鎖中`、`HTTP`、`主機健康`），`網站狀態` 顯示 `阻擋/偵測/請求` 與紅色 `5xx N`。
- **24 小時趨勢**：滾動 24 小時每小時雙折線（紫=`請求`、青=`阻擋`），X 軸每 4 小時刻度，Hover 顯示完整數值與阻擋率。
- **下右情資面板**：3 分頁（`情資比對`、`利用漏洞`、`資安新聞`），`情資比對` 強制將 **`有放行`**（紅膠囊）排在 **`已全部阻擋`**（綠膠囊）之前。
- **展示遮罩模式**：支援依設定檔/開關模糊或替換機構名稱與站點域名，便於簡報與截圖。

### 3. 前端資安與穩定性審查（必做）
1. **XSS 攻擊載荷驗證**：搜尋程式碼確認無 `innerHTML`、`outerHTML`、`dangerouslySetInnerHTML`、`v-html` 或未跳脫 HTML 字串拼接。特別檢查 **Apache ECharts `tooltip.formatter`**，必須設定 `renderMode: 'richText'` 或對所有來自 WAF 的欄位執行嚴格 HTML Escape。以含 `<script>alert(1)</script>`、`"><img src=x onerror=alert(1)>` 的模擬 URI / User-Agent 測試渲染與 Tooltip，確認皆以純文字顯示。
2. **外部連結與匯出驗證**：外部連結僅允許 `http(s)://` 且含 `rel="noopener noreferrer"`；CSV 匯出確認跳脫公式開頭字元（`=`, `+`, `-`, `@`, `\t`, `\r`）。
3. **7×24 長開檢查**：
   - 即時事件流與暫停佇列是否設上限並自動丟棄最舊項目。
   - 圖表／地圖在視窗縮放（`resize`）時是否正確自適應，且在元件卸載時釋放監聽器與動畫定時器。
   - `document.hidden === true` 時是否暫停飛線／粒子動畫。

## 驗證標準
- 在 `1920×1080` 與 `1280×720` 兩種解析度下截圖檢查，無整頁捲軸、無文字重疊或溢位破版。
- 畫面所有 KPI、甜甜圈圖、風險列、站點狀態與情資摘要均通過數學不變量檢查。
- 暫停後模擬湧入 250 筆新事件，介面維持凍結、緩衝計數停在上限 200 並正確提示，按下 `繼續` 後畫面平滑更新。
