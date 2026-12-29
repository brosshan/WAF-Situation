import React from 'react';
import type { SecurityEventDetail } from '../types/api';
import { displaySite, formatTaipeiDateTime, severityLabel } from '../utils/sanitize';

interface EventDetailModalProps {
  event: SecurityEventDetail | null;
  maskEnabled: boolean;
  onClose: () => void;
  onFilterByIp: (ip: string) => void;
  onFilterByRule: (ruleId: string) => void;
}

export const EventDetailModal: React.FC<EventDetailModalProps> = ({
  event,
  maskEnabled,
  onClose,
  onFilterByIp,
  onFilterByRule,
}) => {
  if (!event) return null;
  const siteText = displaySite(event.site_domain, event.site_masked_label, maskEnabled);

  return (
    <div className="modal-backdrop" onClick={onClose} role="dialog" aria-modal="true" aria-label="事件詳情">
      <div className="modal-card narrow" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div>
            <strong>事件詳情</strong>
            <span className="panel-hint tabular" style={{ marginLeft: 10 }}>
              {event.event_id}
            </span>
          </div>
          <button type="button" className="hdr-btn" onClick={onClose}>
            關閉
          </button>
        </div>

        <div className="modal-body">
          <div style={{ display: 'flex', gap: 8, marginBottom: 14, flexWrap: 'wrap' }}>
            <span className={`pill ${event.action === 'blocked' ? 'blocked' : 'detect'}`}>
              {event.action === 'blocked' ? '阻擋' : '僅偵測'}
            </span>
            <span className="pill" style={{ background: '#15223d', color: '#e6edf7' }}>
              嚴重度{severityLabel(event.severity)}
            </span>
            <span className="pill" style={{ background: '#15223d', color: '#22d3ee' }}>
              {event.attack_type_label}
            </span>
            {event.cve_id && (
              <span className="pill has_passthrough tabular">{event.cve_id}</span>
            )}
          </div>

          <div className="detail-grid">
            <div className="detail-field">
              <label>事件時間（Asia/Taipei）</label>
              <div className="tabular">{formatTaipeiDateTime(event.timestamp)}</div>
            </div>
            <div className="detail-field">
              <label>目標網站</label>
              <div className={maskEnabled ? 'site-masked' : undefined}>{siteText}</div>
            </div>
            <div className="detail-field">
              <label>來源 IP / 國家</label>
              <div className="tabular">
                {event.src_ip} · {event.country_name}
                {event.city ? ` (${event.city})` : ''}
              </div>
            </div>
            <div className="detail-field">
              <label>ASN / 惡意情資命中</label>
              <div>
                {event.asn || '--'} ·{' '}
                {event.intel_hits.length > 0 ? event.intel_hits.join(', ') : '未命中'}
              </div>
            </div>
            <div className="detail-field">
              <label>WAF 規則</label>
              <div className="tabular">
                {event.rule_id} — {event.rule_name}
              </div>
            </div>
            <div className="detail-field">
              <label>HTTP 狀態 / 方法</label>
              <div className="tabular">
                {event.http_method} · HTTP {event.http_status}
              </div>
            </div>
          </div>

          <div className="detail-field" style={{ marginBottom: 10 }}>
            <label>URI Path &amp; Query String（純文字安全轉義顯示）</label>
            <pre className="code-pre">
              {event.uri_path}
              {event.query_string ? `?${event.query_string}` : ''}
            </pre>
          </div>

          <div className="detail-field" style={{ marginBottom: 10 }}>
            <label>User-Agent（純文字安全轉義顯示）</label>
            <pre className="code-pre">{event.user_agent}</pre>
          </div>

          <div className="detail-field" style={{ marginBottom: 14 }}>
            <label>命中特徵摘要</label>
            <pre className="code-pre">{event.matched_snippet}</pre>
          </div>

          <div style={{ display: 'flex', gap: 8 }}>
            <button type="button" className="hdr-btn" onClick={() => onFilterByIp(event.src_ip)}>
              查看同 IP 事件
            </button>
            <button type="button" className="hdr-btn" onClick={() => onFilterByRule(event.rule_id)}>
              查看同規則事件
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
