import React from 'react';
import type { WatchedAlertItem } from '../types/api';
import { formatTaipeiDateTime, severityLabel } from '../utils/sanitize';

interface AttackAlertPopupProps {
  alerts: WatchedAlertItem[];
  maskEnabled: boolean;
  onAcknowledgeCurrent: (alertId: string) => void;
  onAcknowledgeAll: () => void;
  onOpenWatchlist: () => void;
  onViewEvent: (eventId: string) => void;
}

export const AttackAlertPopup: React.FC<AttackAlertPopupProps> = ({
  alerts,
  maskEnabled,
  onAcknowledgeCurrent,
  onAcknowledgeAll,
  onOpenWatchlist,
  onViewEvent,
}) => {
  if (alerts.length === 0) return null;
  const current = alerts[0];
  const isDetect = current.action !== 'blocked';

  return (
    <div className="modal-backdrop alert-backdrop" role="alertdialog" aria-modal="true" aria-label="監控 IP 攻擊警告">
      <div className="modal-card narrow alert-popup-card">
        <div className="alert-popup-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <span className="alert-icon">⚠</span>
            <div>
              <strong style={{ fontSize: 16, color: '#ffe4e6' }}>監控 IP 攻擊警告</strong>
              {alerts.length > 1 && (
                <span className="panel-hint tabular" style={{ marginLeft: 10, color: '#fda4af' }}>
                  尚有 {alerts.length} 則待確認警告
                </span>
              )}
            </div>
          </div>
          <span className={`pill ${isDetect ? 'detect' : 'blocked'}`}>
            {isDetect ? '僅偵測（有放行）' : '已阻擋'}
          </span>
        </div>

        <div className="modal-body">
          <div className="alert-message-box">{current.message}</div>

          <div className="detail-grid" style={{ marginTop: 12 }}>
            <div className="detail-field">
              <label>監控 IP / 備註名稱</label>
              <div className="tabular" style={{ fontWeight: 700, color: '#fda4af' }}>
                {current.ip}（{current.label}）
              </div>
            </div>
            <div className="detail-field">
              <label>觸發時間（Asia/Taipei）</label>
              <div className="tabular">{formatTaipeiDateTime(current.triggered_at)}</div>
            </div>
            <div className="detail-field">
              <label>攻擊類型 / 嚴重度</label>
              <div>
                {current.attack_type_label} · 嚴重度{severityLabel(current.severity)}
              </div>
            </div>
            <div className="detail-field">
              <label>目標網站</label>
              <div className={maskEnabled && current.site_domain ? 'site-masked' : undefined}>
                {current.site_domain || '--'}
              </div>
            </div>
          </div>

          <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end', flexWrap: 'wrap', marginTop: 12 }}>
            {current.event_id && (
              <button
                type="button"
                className="hdr-btn"
                onClick={() => onViewEvent(current.event_id!)}
              >
                查看事件詳情
              </button>
            )}
            <button type="button" className="hdr-btn" onClick={onOpenWatchlist}>
              前往 IP 監控清單
            </button>
            {alerts.length > 1 && (
              <button type="button" className="hdr-btn" onClick={onAcknowledgeAll}>
                全部已知悉
              </button>
            )}
            <button
              type="button"
              className="hdr-btn alert-ack-btn"
              onClick={() => onAcknowledgeCurrent(current.alert_id)}
            >
              確認已知悉
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
