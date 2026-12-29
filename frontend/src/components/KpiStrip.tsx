import React from 'react';
import type { KpiSummary } from '../types/api';

interface KpiStripProps {
  kpi: KpiSummary | null;
  onOpenAttackers: () => void;
  onFilterDetectOnly: () => void;
}

export const KpiStrip: React.FC<KpiStripProps> = ({ kpi, onOpenAttackers, onFilterDetectOnly }) => {
  return (
    <section className="kpi-strip" aria-label="關鍵指標">
      <div className="kpi-card cyan">
        <span className="kpi-label">近 24 小時請求數</span>
        <span className="kpi-value tabular">{kpi ? kpi.total_requests_24h.toLocaleString() : '--'}</span>
        <span className="kpi-sub tabular">上一分鐘 {kpi ? kpi.requests_last_minute : '--'} 次</span>
      </div>

      <div className="kpi-card red">
        <span className="kpi-label">近 24 小時阻擋數</span>
        <span className="kpi-value tabular">{kpi ? kpi.blocked_24h.toLocaleString() : '--'}</span>
        <span className="kpi-sub tabular">
          阻擋率 {kpi ? `${kpi.block_rate_pct.toFixed(2)}%` : '--'}
        </span>
      </div>

      <button type="button" className="kpi-card amber clickable" onClick={onOpenAttackers} style={{ width: '100%' }}>
        <span className="kpi-label">攻擊來源 IP 數</span>
        <span className="kpi-value tabular">{kpi ? kpi.attacker_ips_24h.toLocaleString() : '--'}</span>
        <span className="kpi-sub">點擊查看清單</span>
      </button>

      <button type="button" className="kpi-card green clickable" onClick={onFilterDetectOnly} style={{ width: '100%' }}>
        <span className="kpi-label">有流量的網站</span>
        <span className="kpi-value tabular">{kpi ? kpi.active_sites_24h.toLocaleString() : '--'}</span>
        <span className="kpi-sub tabular">僅偵測事件 {kpi ? kpi.detect_only_24h : '--'} 件</span>
      </button>
    </section>
  );
};
