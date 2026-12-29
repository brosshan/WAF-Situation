import React, { useState } from 'react';
import type { IpLookupResponse, SecurityEventDetail } from '../types/api';
import { api } from '../services/api';
import { displaySite, formatTaipeiDateTime, severityLabel } from '../utils/sanitize';

interface IpLookupModalProps {
  open: boolean;
  sampleThreatIp: string | null;
  maskEnabled: boolean;
  onClose: () => void;
  onSelectEvent: (ev: SecurityEventDetail) => void;
  onOpenSearchForIp: (ip: string, window: string) => void;
  onAddToWatchlist: (ip: string) => void;
}

export const IpLookupModal: React.FC<IpLookupModalProps> = ({
  open,
  sampleThreatIp,
  maskEnabled,
  onClose,
  onSelectEvent,
  onOpenSearchForIp,
  onAddToWatchlist,
}) => {
  const [ipInput, setIpInput] = useState('');
  const [windowVal, setWindowVal] = useState('30d');
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [result, setResult] = useState<IpLookupResponse | null>(null);

  if (!open) return null;

  const runLookup = async (targetIp: string, win = windowVal) => {
    const trimmed = targetIp.trim();
    if (!trimmed) {
      setErrorMsg('請輸入要偵測的 IPv4 或 IPv6 位址');
      return;
    }
    setLoading(true);
    setErrorMsg(null);
    try {
      const data = await api.lookupIp(trimmed, win);
      setResult(data);
    } catch {
      setResult(null);
      setErrorMsg('無法完成偵測：請確認輸入的是合法 IPv4 或 IPv6 位址，且後端服務正常運行。');
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void runLookup(ipInput, windowVal);
  };

  const quickExamples = [
    ...(sampleThreatIp ? [{ label: `惡意範例 ${sampleThreatIp}`, ip: sampleThreatIp }] : []),
    { label: '正常公網 8.8.8.8', ip: '8.8.8.8' },
    { label: '內網範例 10.0.0.5', ip: '10.0.0.5' },
  ];

  return (
    <div className="modal-backdrop" onClick={onClose} role="dialog" aria-modal="true" aria-label="IP 威脅偵測">
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div>
            <strong>IP 威脅偵測（純本機離線比對）</strong>
            <span className="panel-hint" style={{ marginLeft: 10 }}>
              整合 DB-IP、Spamhaus/CINS/blocklist.de/Feodo 與本站 WAF 歷史紀錄
            </span>
          </div>
          <button type="button" className="hdr-btn" onClick={onClose}>
            關閉
          </button>
        </div>

        <div className="modal-body">
          <form className="filter-bar" onSubmit={handleSubmit}>
            <input
              className="ctrl-input tabular"
              placeholder="輸入 IPv4 或 IPv6（例如 1.10.16.1、8.8.8.8）"
              value={ipInput}
              onChange={(e) => setIpInput(e.target.value)}
              style={{ minWidth: 280, flex: 1 }}
              autoFocus
            />
            <select
              className="ctrl-select"
              value={windowVal}
              onChange={(e) => {
                setWindowVal(e.target.value);
                if (result) {
                  void runLookup(result.ip, e.target.value);
                }
              }}
            >
              <option value="24h">近 24 小時</option>
              <option value="7d">近 7 天</option>
              <option value="30d">近 30 天</option>
            </select>
            <button type="submit" className="hdr-btn active" disabled={loading}>
              {loading ? '偵測中...' : '開始偵測'}
            </button>
          </form>

          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 12 }}>
            <span className="panel-hint" style={{ alignSelf: 'center' }}>
              快速測試：
            </span>
            {quickExamples.map((ex) => (
              <button
                key={ex.ip}
                type="button"
                className="tab-btn tabular"
                style={{ borderColor: '#1e2d4a' }}
                onClick={() => {
                  setIpInput(ex.ip);
                  void runLookup(ex.ip, windowVal);
                }}
              >
                {ex.label}
              </button>
            ))}
          </div>

          {errorMsg && <div className="error-banner" style={{ margin: '0 0 12px' }}>{errorMsg}</div>}

          {!result && !errorMsg && (
            <div style={{ color: '#64748b', textAlign: 'center', padding: '28px 0' }}>
              輸入任意 IPv4 / IPv6 位址即可離線查詢是否命中惡意情資名單、地理定位及本站攻擊紀錄（不會主動發送封包）。
            </div>
          )}

          {result && (
            <>
              <div className={`lookup-verdict ${result.risk_level}`}>
                <div>
                  <div style={{ fontSize: 16, fontWeight: 700 }} className="tabular">
                    {result.ip}{' '}
                    <span className="panel-hint" style={{ fontWeight: 400, marginLeft: 6 }}>
                      IPv{result.ip_version}
                    </span>
                  </div>
                  <div style={{ fontSize: 13, marginTop: 2 }}>{result.risk_label}</div>
                </div>
                <div style={{ textAlign: 'right' }}>
                  <div className="panel-hint">風險評分</div>
                  <div className="tabular" style={{ fontSize: 28, fontWeight: 700, lineHeight: 1 }}>
                    {result.risk_score}
                  </div>
                  <button
                    type="button"
                    className="hdr-btn"
                    style={{ marginTop: 6 }}
                    onClick={() => onAddToWatchlist(result.ip)}
                  >
                    + 加入 IP 監控
                  </button>
                </div>
              </div>

              <div style={{ marginBottom: 12, fontSize: 12, color: '#cbd5e1' }}>
                {result.reasons.map((r, i) => (
                  <div key={i} style={{ marginBottom: 2 }}>
                    • {r}
                  </div>
                ))}
              </div>

              <div className="lookup-grid">
                <div className="lookup-card">
                  <div className="lookup-card-title">DB-IP 地理定位與屬性</div>
                  <div className="tabular">
                    國家／地區：{result.geo.country_name}
                    {result.geo.country_code ? ` (${result.geo.country_code})` : ''}
                  </div>
                  <div>城市：{result.geo.city || '--'}</div>
                  <div className="tabular">
                    座標：
                    {result.geo.lat !== null && result.geo.lon !== null
                      ? `${result.geo.lat}, ${result.geo.lon}`
                      : '不標記於地圖（內網／未知）'}
                  </div>
                  <div className="panel-hint" style={{ marginTop: 4 }}>
                    資料庫狀態：{result.geo.available ? 'DB-IP City Lite 離線已載入' : '未載入（降級模式）'}
                  </div>
                </div>

                <div className="lookup-card">
                  <div className="lookup-card-title">外部情資比對（含 CIDR）與封鎖狀態</div>
                  <div>
                    情資命中：{' '}
                    {result.threat_intel.matched ? (
                      <span className="pill has_passthrough">
                        {result.threat_intel.feeds.join(', ')}
                      </span>
                    ) : (
                      <span className="pill all_blocked">未命中</span>
                    )}
                  </div>
                  <div style={{ marginTop: 4 }}>
                    封鎖狀態：{' '}
                    {result.is_blocked ? (
                      <span className="pill blocked">目前封鎖中（唯讀）</span>
                    ) : (
                      <span style={{ color: '#94a3b8' }}>未在封鎖清單</span>
                    )}
                  </div>
                  <div className="panel-hint tabular" style={{ marginTop: 4 }}>
                    已比對本機同步指標：{result.threat_intel.total_indicators_checked.toLocaleString()} 筆
                  </div>
                </div>
              </div>

              <div className="lookup-card" style={{ marginBottom: 12 }}>
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    marginBottom: 6,
                    flexWrap: 'wrap',
                    gap: 8,
                  }}
                >
                  <div className="lookup-card-title" style={{ marginBottom: 0 }}>
                    本站 WAF 攻擊紀錄（近 {result.window}）
                  </div>
                  {result.local_stats.total_events > 0 && (
                    <div style={{ display: 'flex', gap: 6 }}>
                      <button
                        type="button"
                        className="hdr-btn"
                        onClick={() => onOpenSearchForIp(result.ip, result.window)}
                      >
                        於事件查詢檢視全部
                      </button>
                      <a
                        className="hdr-btn"
                        style={{ textDecoration: 'none' }}
                        href={api.exportEventsCsvUrl({ src_ip: result.ip, window: result.window })}
                        download={`waf-ip-${result.ip}.csv`}
                      >
                        匯出此 IP CSV
                      </a>
                    </div>
                  )}
                </div>

                <div className="tabular" style={{ fontSize: 12, marginBottom: 6 }}>
                  總事件 <strong>{result.local_stats.total_events}</strong> · 已阻擋{' '}
                  <strong style={{ color: '#fb7185' }}>{result.local_stats.blocked_events}</strong> · 僅偵測（放行）{' '}
                  <strong style={{ color: '#fbbf24' }}>{result.local_stats.detect_events}</strong> · 高/中/低{' '}
                  <strong>
                    {result.local_stats.severity.high}/{result.local_stats.severity.medium}/
                    {result.local_stats.severity.low}
                  </strong>
                </div>

                {result.local_stats.attack_types.length > 0 && (
                  <div style={{ fontSize: 11, color: '#94a3b8', marginBottom: 4 }}>
                    主要攻擊類型：
                    {result.local_stats.attack_types.map((t) => `${t.label}(${t.count})`).join('、')}
                  </div>
                )}

                {result.local_stats.targeted_sites.length > 0 && (
                  <div style={{ fontSize: 11, color: '#94a3b8', marginBottom: 4 }}>
                    受攻擊站點：
                    {result.local_stats.targeted_sites
                      .map((s) => `${displaySite(s.domain, s.masked_label, maskEnabled)}(${s.count})`)
                      .join('、')}
                  </div>
                )}

                {result.local_stats.cve_ids.length > 0 && (
                  <div style={{ fontSize: 11, color: '#fda4af' }}>
                    命中 CVE：{result.local_stats.cve_ids.join(', ')}
                  </div>
                )}
              </div>

              {result.recent_events.length > 0 && (
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>時間</th>
                      <th>動作</th>
                      <th>風險</th>
                      <th>攻擊類型</th>
                      <th>站點</th>
                      <th>URI（純文字）</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.recent_events.map((ev) => (
                      <tr key={ev.event_id} className="clickable" onClick={() => onSelectEvent(ev)}>
                        <td className="tabular" style={{ whiteSpace: 'nowrap' }}>
                          {formatTaipeiDateTime(ev.timestamp)}
                        </td>
                        <td>
                          <span className={`pill ${ev.action === 'blocked' ? 'blocked' : 'detect'}`}>
                            {ev.action === 'blocked' ? '阻擋' : '偵測'}
                          </span>
                        </td>
                        <td>{severityLabel(ev.severity)}</td>
                        <td>{ev.attack_type_label}</td>
                        <td className={maskEnabled ? 'site-masked' : undefined}>
                          {displaySite(ev.site_domain, ev.site_masked_label, maskEnabled)}
                        </td>
                        <td style={{ maxWidth: 260, wordBreak: 'break-all' }}>
                          {ev.uri_path}
                          {ev.query_string ? `?${ev.query_string}` : ''}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
};
