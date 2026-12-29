import React, { useMemo, useState } from 'react';
import type { AttackerIpItem } from '../types/api';
import { formatTaipeiTime } from '../utils/sanitize';

interface AttackerIpModalProps {
  open: boolean;
  items: AttackerIpItem[];
  onClose: () => void;
  onSelectIp: (ip: string) => void;
}

export const AttackerIpModal: React.FC<AttackerIpModalProps> = ({
  open,
  items,
  onClose,
  onSelectIp,
}) => {
  const [keyword, setKeyword] = useState('');
  const [onlyListed, setOnlyListed] = useState(false);
  const [onlyPassthrough, setOnlyPassthrough] = useState(false);

  const filtered = useMemo(() => {
    const kw = keyword.trim().toLowerCase();
    return items.filter((it) => {
      if (onlyListed && it.intel_hits.length === 0) return false;
      if (onlyPassthrough && it.pass_through_events <= 0) return false;
      if (kw && !`${it.ip} ${it.country_name} ${it.top_attack_type}`.toLowerCase().includes(kw)) {
        return false;
      }
      return true;
    });
  }, [items, keyword, onlyListed, onlyPassthrough]);

  if (!open) return null;

  return (
    <div className="modal-backdrop" onClick={onClose} role="dialog" aria-modal="true" aria-label="攻擊來源 IP 清單">
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div>
            <strong>攻擊來源 IP 清單</strong>
            <span className="panel-hint tabular" style={{ marginLeft: 10 }}>
              共 {filtered.length} / {items.length} 個 IP
            </span>
          </div>
          <button type="button" className="hdr-btn" onClick={onClose}>
            關閉
          </button>
        </div>

        <div className="modal-body">
          <div className="filter-bar">
            <input
              className="ctrl-input"
              placeholder="搜尋 IP / 國家 / 類型..."
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
            />
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: 5, fontSize: 12 }}>
              <input
                type="checkbox"
                checked={onlyListed}
                onChange={(e) => setOnlyListed(e.target.checked)}
              />
              僅看惡意情資名單
            </label>
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: 5, fontSize: 12 }}>
              <input
                type="checkbox"
                checked={onlyPassthrough}
                onChange={(e) => setOnlyPassthrough(e.target.checked)}
              />
              僅看有放行
            </label>
          </div>

          <table className="data-table">
            <thead>
              <tr>
                <th>來源 IP</th>
                <th>國家 / ASN</th>
                <th>總事件</th>
                <th>阻擋 / 放行</th>
                <th>主要類型</th>
                <th>情資命中</th>
                <th>狀態</th>
                <th>最後活動</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((it) => (
                <tr key={it.ip} className="clickable" onClick={() => onSelectIp(it.ip)}>
                  <td className="tabular" style={{ fontWeight: 600 }}>
                    {it.ip}
                  </td>
                  <td>
                    {it.country_name} <span className="panel-hint">{it.asn || ''}</span>
                  </td>
                  <td className="tabular">{it.total_events}</td>
                  <td className="tabular">
                    {it.blocked_events} / {it.pass_through_events}
                  </td>
                  <td>{it.top_attack_type}</td>
                  <td>{it.intel_hits.length > 0 ? it.intel_hits.join(', ') : '--'}</td>
                  <td>
                    {it.pass_through_events > 0 ? (
                      <span className="pill has_passthrough">有放行</span>
                    ) : (
                      <span className="pill all_blocked">已全部阻擋</span>
                    )}
                  </td>
                  <td className="tabular">{formatTaipeiTime(it.last_seen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
