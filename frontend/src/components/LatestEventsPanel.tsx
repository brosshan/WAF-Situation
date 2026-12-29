import React from 'react';
import type { SecurityEventDetail } from '../types/api';
import { displaySite, formatTaipeiTime, severityLabel } from '../utils/sanitize';

interface LatestEventsPanelProps {
  events: SecurityEventDetail[];
  maskEnabled: boolean;
  onSelectEvent: (event: SecurityEventDetail) => void;
}

export const LatestEventsPanel: React.FC<LatestEventsPanelProps> = ({
  events,
  maskEnabled,
  onSelectEvent,
}) => {
  return (
    <section className="panel">
      <div className="panel-header">
        <span className="panel-title">最新資安事件</span>
        <span className="panel-hint">點一列看詳情</span>
      </div>
      <div className="panel-body">
        <div className="scroll-list">
          {events.length === 0 ? (
            <div style={{ color: '#64748b', textAlign: 'center', marginTop: 24 }}>暫無最新事件</div>
          ) : (
            events.map((ev) => {
              const siteText = displaySite(ev.site_domain, ev.site_masked_label, maskEnabled);
              const isBlocked = ev.action === 'blocked';
              return (
                <button
                  key={ev.event_id}
                  type="button"
                  className="event-row"
                  onClick={() => onSelectEvent(ev)}
                >
                  <span className={`event-stripe ${isBlocked ? 'blocked' : 'detect'}`} />
                  <span className="event-time tabular">{formatTaipeiTime(ev.timestamp)}</span>
                  <span className="event-main">
                    <span className="event-title">
                      {ev.attack_type_label}{' '}
                      <span className={maskEnabled ? 'site-masked' : undefined}>{siteText}</span>
                    </span>
                    <span className="event-sub tabular">
                      {ev.src_ip} · {ev.country_name} · 嚴重度{severityLabel(ev.severity)}
                    </span>
                  </span>
                  <span className={`pill ${isBlocked ? 'blocked' : 'detect'}`}>
                    {isBlocked ? '阻擋' : '偵測'}
                  </span>
                </button>
              );
            })
          )}
        </div>
      </div>
    </section>
  );
};
