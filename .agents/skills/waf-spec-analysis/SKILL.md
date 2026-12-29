---
name: waf-spec-analysis
description: >-
  Guides requirement analysis, WAF log source alignment, architecture decision
  records (ADRs), and work breakdown planning for the WAF Security Operations
  Center before writing implementation code. Use when analyzing requirements,
  updating 規格文件.md, answering 待確認需求清單.md, choosing a tech stack, or
  planning implementation phases.
---

# WAF 資安戰情中心 — 規格分析與規劃流程

本 Skill 用於在進入程式開發前，系統化對齊需求、WAF 日誌格式、架構決策與工作拆解（WBS），避免在資訊不足的情況下返工或誤猜核心依賴。

## 適用情境
- 開始實作 Phase 1 / 2 / 3 前的需求確認與範圍收斂。
- 使用者提供真實 WAF 日誌樣本（Nginx/ModSecurity、Coraza、SafeLine、Cloudflare、AWS WAF 等）並要求對齊規格。
- 需要撰寫或修訂 ADR（技術選型決策紀錄）、資料流設計或任務清單。

## 執行步驟

### 1. 讀取基準文件
1. 閱讀專案根目錄的 [規格文件.md](../../../規格文件.md)。
2. 閱讀 [待確認需求清單.md](../../../docs/待確認需求清單.md) 與 [架構分析與選型指南.md](../../../docs/架構分析與選型指南.md)。
3. 確認哪些決策已定案、哪些仍是「待確認」。

### 2. 對齊 WAF 日誌與動作語意
當使用者提供實際 WAF 引擎或樣本 log 時，建立欄位對應表並確認：
- **時間欄位與時區**：轉為統一 UTC ISO-8601 儲存，顯示端依設定轉換（預設 `Asia/Taipei`）。
- **動作正規化（關鍵）**：將各家動作字串對應為標準三態：`blocked`（實際阻擋）、`detect`（僅偵測/稽核未阻擋）、`allow`（正常放行）。所有未辨識動作不得靜默歸類為 `blocked`。
- **攻擊分類與嚴重度字典**：確認是否能涵蓋 `路徑穿越/本機檔案`、`拒絕存取 403`、`超出限速`、`SQL 注入` 等預設分類及 `high`/`medium`/`low` 對應規則。
- **是否含 CVE / 規則 ID / 工具特徵**：評估 `利用漏洞` 與 `Top 排行 > 工具` 是否可直接推導或需額外規則表。

### 3. 產出技術選型決策（ADR）
針對尚未決定的項目，於 `docs/adr/` 建立簡明紀錄（背景、評估選項、選定方案、取捨與影響）：
1. 前端框架 + 地圖/圖表庫（預設評估 ECharts 統一方案）。
2. 後端語言與即時推播方式（預設評估 SSE + 快照 API）。
3. 資料儲存與保留策略（SQLite WAL vs TimescaleDB vs ClickHouse/OpenSearch）。
4. 離線/連外策略（DB-IP MMDB、情資名單同步、資安新聞來源）。
5. 是否啟用封鎖/解封反控與 RBAC 驗證方式。

### 4. 拆解分階段任務（WBS）
依 [規格文件.md](../../../規格文件.md) 第 7 節路線圖拆分任務，每個任務必須標註：
- 對應的規格章節編號。
- 依賴的 API 契約或模擬資料需求。
- 可驗證的驗收條件（含數學不變量 INV-1 至 INV-7 與資安檢查）。

## 檢核與驗證
- 檢查 [待確認需求清單.md](../../../docs/待確認需求清單.md) 的「高優先」項目均已回覆或明確標註「暫採模擬資料」。
- 確認修訂後的需求未違反 `AGENTS.md` 中的資料一致性不變量與資安紅線。
- 未經使用者要求開始實作前，不要建立任何程式碼檔案。
