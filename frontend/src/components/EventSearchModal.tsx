import React, { useEffect, useState } from 'react';
import type { EventSearchFilters, SecurityEventDetail } from '../types/api';
import { api } from '../services/api';
import { displaySite, formatTaipeiDateTime, severityLabel } from '../utils/sanitize';

interface EventSearchModalProps {
  open: boolean;
  initialFilters: EventSearchFilters;
  maskEnabled: boolean;
  onClose: () => void;
  onSelectEvent: (ev: SecurityEventDetail) => void;
}

export const EventSearchModal: React.FC<EventSearchModalProps> = ({
  open,
  initialFilters,
  maskEnabled,
  onClose,
  onSelectEvent,
}) => {
  const [filters, setFilters] = useState<EventSearchFilters>({ window: '24h', page: 1, size: 30 });
  const [rows, setRows] = useState<SecurityEventDetail[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (open) {
      setFilters({ window: '24h', page: 1, size: 30, ...initialFilters });
    }
  }, [open, initialFilters]);

  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    setLoading(true);
    api
      .events(filters)
      .then((res) => {
        if (!cancelled) {
          setRows(res.items);
          setTotal(res.total);
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [open, filters]);

  if (!open) return null;

  const page = filters.page ?? 1;
  const size = filters.size ?? 30;
  const maxPage = Math.max(1, Math.ceil(total / size));

  return (
    <div className="modal-backdrop" onClick={onClose} role="dialog" aria-modal="true" aria-label="事件查詢">
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div>
            <strong>事件查詢</strong>
            <span className="panel-hint tabular" style={{ marginLeft: 10 }}>
              符合條件：{total} 筆
            </span>
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            <a
              className="hdr-btn"
              style={{ textDecoration: 'none' }}
              href={api.exportEventsCsvUrl(filters)}
              download="waf-events-export.csv"
            >
              匯出 CSV（防公式注入）
            </a>
            <button type="button" className="hdr-btn" onClick={onClose}>
              關閉
            </button>
          </div>
        </div>

        <div className="modal-body">
          <div className="filter-bar">
            <select
              className="ctrl-select"
              value={filters.window ?? '24h'}
              onChange={(e) => setFilters((f) => ({ ...f, window: e.target.value, page: 1 }))}
            >
              <option value="1h">近 1 小時</option>
              <option value="6h">近 6 小時</option>
              <option value="24h">近 24 小時</option>
              <option value="7d">近 7 天</option>
              <option value="30d">近 30 天</option>
            </select>

            <select
              className="ctrl-select"
              value={filters.action ?? ''}
              onChange={(e) => setFilters((f) => ({ ...f, action: e.target.value || undefined, page: 1 }))}
            >
              <option value="">全部動作</option>
              <option value="blocked">已阻擋</option>
              <option value="detect">僅偵測</option>
            </select>

            <select
              className="ctrl-select"
              value={filters.severity ?? ''}
              onChange={(e) =>
                setFilters((f) => ({ ...f, severity: e.target.value || undefined, page: 1 }))
              }
            >
              <option value="">全部風險</option>
              <option value="high">高風險</option>
              <option value="medium">中風險</option>
              <option value="low">低風險</option>
            </select>

            <input
              className="ctrl-input"
              placeholder="關鍵字（IP / URI / UA / 規則）"
              value={filters.q ?? ''}
              onChange={(e) => setFilters((f) => ({ ...f, q: e.target.value || undefined, page: 1 }))}
              style={{ minWidth: 220 }}
            />

            <button
              type="button"
              className="hdr-btn"
              onClick={() => setFilters({ window: '24h', page: 1, size: 30 })}
            >
              清除篩選
            </button>
          </div>

          {loading ? (
            <div style={{ padding: 20, color: '#94a3b8' }}>載入中...</div>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>時間</th>
                  <th>動作</th>
                  <th>風險</th>
                  <th>攻擊類型</th>
                  <th>站點</th>
                  <th>來源 IP / 國家</th>
                  <th>URI（純文字）</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((ev) => (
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
                    <td className="tabular">
                      {ev.src_ip} · {ev.country_name}
                    </td>
                    <td style={{ maxWidth: 280, wordBreak: 'break-all' }}>
                      {ev.uri_path}
                      {ev.query_string ? `?${ev.query_string}` : ''}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}

          <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 12 }}>
            <span className="panel-hint tabular">
              第 {page} / {maxPage} 頁
            </span>
            <div style={{ display: 'flex', gap: 6 }}>
              <button
                type="button"
                className="hdr-btn"
                disabled={page <= 1}
                onClick={() => setFilters((f) => ({ ...f, page: Math.max(1, (f.page ?? 1) - 1) }))}
              >
                上一頁
              </button>
              <button
                type="button"
                className="hdr-btn"
                disabled={page >= maxPage}
                onClick={() =>
                  setFilters((f) => ({ ...f, page: Math.min(maxPage, (f.page ?? 1) + 1) }))
                }
              >
                下一頁
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
