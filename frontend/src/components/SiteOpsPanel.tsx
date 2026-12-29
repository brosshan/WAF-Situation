import React, { useState } from 'react';
import type { BlockedIpItem, HostHealthItem, HttpSummary, SiteStatusItem } from '../types/api';
import { displaySite, formatTaipeiTime } from '../utils/sanitize';

type OpsTab = 'sites' | 'blocks' | 'http' | 'hosts';

interface SiteOpsPanelProps {
  sites: SiteStatusItem[];
  blocks: BlockedIpItem[];
  httpSummary: HttpSummary | null;
  hosts: HostHealthItem[];
  maskEnabled: boolean;
  onSelectSite: (siteId: string) => void;
}

export const SiteOpsPanel: React.FC<SiteOpsPanelProps> = ({
  sites,
  blocks,
  httpSummary,
  hosts,
  maskEnabled,
  onSelectSite,
}) => {
  const [tab, setTab] = useState<OpsTab>('sites');

  return (
    <section className="panel">
      <div className="panel-header">
        <div className="tab-group">
          <button
            type="button"
            className={`tab-btn ${tab === 'sites' ? 'active' : ''}`}
            onClick={() => setTab('sites')}
          >
            網站狀態
          </button>
          <button
            type="button"
            className={`tab-btn ${tab === 'blocks' ? 'active' : ''}`}
            onClick={() => setTab('blocks')}
          >
            封鎖中
          </button>
          <button
            type="button"
            className={`tab-btn ${tab === 'http' ? 'active' : ''}`}
            onClick={() => setTab('http')}
          >
            HTTP
          </button>
          <button
            type="button"
            className={`tab-btn ${tab === 'hosts' ? 'active' : ''}`}
            onClick={() => setTab('hosts')}
          >
            主機健康
          </button>
        </div>
        {tab === 'sites' && <span className="panel-hint">阻擋/偵測/請求</span>}
      </div>

      <div className="panel-body">
        <div className="scroll-list">
          {tab === 'sites' &&
            sites.map((s) => (
              <button
                key={s.site_id}
                type="button"
                className="site-row"
                onClick={() => onSelectSite(s.site_id)}
                title={s.display_label}
              >
                <span className={`site-dot ${s.health}`} />
                <span className={`site-domain ${maskEnabled ? 'site-masked' : ''}`}>
                  {displaySite(s.domain, s.masked_label, maskEnabled)}
                </span>
                <span className="site-metrics tabular">
                  {s.blocked}/{s.detect}/{s.requests}
                  {s.status_5xx > 0 && <span className="pill badge-5xx">5xx {s.status_5xx}</span>}
                </span>
              </button>
            ))}

          {tab === 'blocks' && (
            <>
              <div className="readonly-note">Phase 1–2 為純唯讀檢視（停用反控寫入以防誤封）</div>
              {blocks.map((b) => (
                <div key={b.ip} className="site-row" style={{ gridTemplateColumns: '1fr auto', cursor: 'default' }}>
                  <div style={{ minWidth: 0 }}>
                    <div className="tabular" style={{ fontWeight: 600 }}>
                      {b.ip} <span style={{ color: '#94a3b8', fontWeight: 400 }}>{b.country_name}</span>
                    </div>
                    <div style={{ fontSize: 11, color: '#64748b' }}>
                      {b.reason} {b.rule_id ? `(Rule ${b.rule_id})` : ''}
                    </div>
                  </div>
                  <span className="pill blocked tabular">至 {formatTaipeiTime(b.expires_at)}</span>
                </div>
              ))}
            </>
          )}

          {tab === 'http' && httpSummary && (
            <>
              <div className="http-grid tabular">
                <div className="http-card">
                  <div className="code">2xx</div>
                  <div className="num" style={{ color: '#10b981' }}>
                    {httpSummary.status_2xx}
                  </div>
                </div>
                <div className="http-card">
                  <div className="code">3xx</div>
                  <div className="num" style={{ color: '#22d3ee' }}>
                    {httpSummary.status_3xx}
                  </div>
                </div>
                <div className="http-card">
                  <div className="code">4xx</div>
                  <div className="num" style={{ color: '#f59e0b' }}>
                    {httpSummary.status_4xx}
                  </div>
                </div>
                <div className="http-card">
                  <div className="code">5xx</div>
                  <div className="num" style={{ color: '#f43f5e' }}>
                    {httpSummary.status_5xx}
                  </div>
                </div>
              </div>
              <div style={{ fontSize: 11, color: '#94a3b8', marginBottom: 6 }} className="tabular">
                平均回應延遲：{httpSummary.avg_latency_ms} ms
              </div>
              {httpSummary.breakdown_codes.map((item) => (
                <div
                  key={item.code}
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    padding: '3px 4px',
                    borderBottom: '1px solid rgba(30,45,74,0.35)',
                    fontSize: 11,
                  }}
                >
                  <span className="tabular">
                    HTTP {item.code} ({item.label})
                  </span>
                  <span className="tabular" style={{ fontWeight: 600 }}>
                    {item.count}
                  </span>
                </div>
              ))}
            </>
          )}

          {tab === 'hosts' &&
            hosts.map((h) => (
              <div key={h.host_id} className="host-card">
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 3 }}>
                  <strong style={{ color: '#e6edf7' }}>{h.hostname}</strong>
                  <span style={{ color: h.waf_status === 'running' ? '#10b981' : '#f43f5e' }}>
                    ● {h.waf_status === 'running' ? '正常' : h.waf_status}
                  </span>
                </div>
                <div style={{ color: '#64748b', marginBottom: 4 }}>{h.role}</div>
                <div className="tabular" style={{ color: '#cbd5e1' }}>
                  CPU {h.cpu_pct}% · RAM {h.mem_pct}% · Disk {h.disk_pct}% · Load {h.load_1m} · 延遲 {h.collector_lag_sec}s
                </div>
              </div>
            ))}
        </div>
      </div>
    </section>
  );
};
