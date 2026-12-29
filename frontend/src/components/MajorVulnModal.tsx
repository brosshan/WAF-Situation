import React, { useEffect, useState } from 'react';
import type { MajorVulnItem, MajorVulnsResponse } from '../types/api';
import { api } from '../services/api';
import { formatTaipeiTime, isSafeHttpUrl } from '../utils/sanitize';

interface MajorVulnModalProps {
  open: boolean;
  initialItem: MajorVulnItem | null;
  onClose: () => void;
}

export const MajorVulnModal: React.FC<MajorVulnModalProps> = ({ open, initialItem, onClose }) => {
  const [keyword, setKeyword] = useState('');
  const [ransomwareOnly, setRansomwareOnly] = useState(false);
  const [data, setData] = useState<MajorVulnsResponse | null>(null);
  const [selected, setSelected] = useState<MajorVulnItem | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (open) {
      setSelected(initialItem);
    }
  }, [open, initialItem]);

  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    setLoading(true);
    api
      .majorVulns({ limit: 50, q: keyword.trim() || undefined, ransomware_only: ransomwareOnly })
      .then((res) => {
        if (!cancelled) setData(res);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [open, keyword, ransomwareOnly]);

  if (!open) return null;

  return (
    <div
      className="modal-backdrop"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="重大漏洞資安訊息"
    >
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div>
            <strong>重大漏洞資安訊息（CISA KEV ＋ TWCERT/CC TVN）</strong>
            {data && (
              <span className="panel-hint tabular" style={{ marginLeft: 10 }}>
                收錄 {data.total_catalog_count.toLocaleString()} 筆（勒索軟體已知利用 {data.ransomware_count} 筆）
              </span>
            )}
          </div>
          <button type="button" className="hdr-btn" onClick={onClose}>
            關閉
          </button>
        </div>

        <div className="modal-body">
          {selected && (
            <div className="lookup-card" style={{ marginBottom: 14, borderColor: 'rgba(244,63,94,0.45)' }}>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  gap: 8,
                  marginBottom: 6,
                  flexWrap: 'wrap',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <strong className="tabular" style={{ fontSize: 15 }}>
                    {selected.cve_id}
                  </strong>
                  {selected.known_ransomware === 'Known' && (
                    <span className="pill has_passthrough">勒索利用</span>
                  )}
                  {selected.local_hits > 0 && (
                    <span className="pill blocked tabular">本站近 30d 命中 {selected.local_hits} 件</span>
                  )}
                </div>
                {isSafeHttpUrl(selected.ref_url) && (
                  <a
                    href={selected.ref_url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="hdr-btn"
                    style={{ textDecoration: 'none' }}
                  >
                    檢視 NVD 官方詳情 ↗
                  </a>
                )}
              </div>
              <div style={{ fontWeight: 600, marginBottom: 4 }}>{selected.title}</div>
              <div style={{ fontSize: 12, color: '#cbd5e1', marginBottom: 6 }}>{selected.summary}</div>
              <div className="panel-hint tabular">
                廠商／產品：{selected.vendor_project} {selected.product} · 列入 KEV：{selected.date_added} · 修補期限：
                {selected.due_date || '--'}
              </div>
            </div>
          )}

          <div className="filter-bar">
            <input
              className="ctrl-input"
              placeholder="搜尋 CVE / 廠商 / 產品 / 漏洞關鍵字..."
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
              style={{ minWidth: 260 }}
            />
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: 5, fontSize: 12 }}>
              <input
                type="checkbox"
                checked={ransomwareOnly}
                onChange={(e) => setRansomwareOnly(e.target.checked)}
              />
              僅看已知勒索軟體利用
            </label>
          </div>

          {loading ? (
            <div style={{ padding: 16, color: '#94a3b8' }}>載入重大漏洞資料中...</div>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>列入日期</th>
                  <th>CVE 編號</th>
                  <th>廠商／產品</th>
                  <th>漏洞名稱</th>
                  <th>標記</th>
                </tr>
              </thead>
              <tbody>
                {data?.items.map((item) => (
                  <tr key={item.cve_id} className="clickable" onClick={() => setSelected(item)}>
                    <td className="tabular" style={{ whiteSpace: 'nowrap' }}>
                      {item.date_added}
                    </td>
                    <td className="tabular" style={{ fontWeight: 600, whiteSpace: 'nowrap' }}>
                      {item.cve_id}
                    </td>
                    <td>
                      {item.vendor_project} {item.product}
                    </td>
                    <td>{item.title}</td>
                    <td style={{ whiteSpace: 'nowrap' }}>
                      {item.known_ransomware === 'Known' && (
                        <span className="pill has_passthrough" style={{ marginRight: 4 }}>
                          勒索
                        </span>
                      )}
                      {item.local_hits > 0 && (
                        <span className="pill blocked tabular">命中 {item.local_hits}</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}

          {data?.twisa_items && data.twisa_items.length > 0 && (
            <div style={{ marginTop: 16 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                <div className="lookup-card-title" style={{ marginBottom: 0 }}>
                  TWISA 資安告警（社團法人台灣資訊安全協會）
                </div>
                <a
                  href="https://www.twisa.org/security-alerts/"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="dbip-link"
                >
                  前往 TWISA 資安告警專頁 ↗
                </a>
              </div>
              {data.twisa_items.map((n) => (
                <div key={n.item_id} className="news-item">
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 2 }}>
                    <span className="pill has_passthrough" style={{ fontSize: 10, padding: '0 6px' }}>
                      {n.source}
                    </span>
                    <span className="panel-hint tabular">{formatTaipeiTime(n.published_at)}</span>
                  </div>
                  {isSafeHttpUrl(n.url) ? (
                    <a href={n.url} target="_blank" rel="noopener noreferrer" className="news-link">
                      {n.title}
                    </a>
                  ) : (
                    <span className="news-link">{n.title}</span>
                  )}
                  <div style={{ fontSize: 11, color: '#64748b', marginTop: 2 }}>{n.summary}</div>
                </div>
              ))}
            </div>
          )}

          {data && data.tvn_items.length > 0 && (
            <div style={{ marginTop: 16 }}>
              <div className="lookup-card-title">台灣漏洞公告（TWCERT/CC TVN 最新）</div>
              {data.tvn_items.map((n) => (
                <div key={n.item_id} className="news-item">
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 2 }}>
                    <span className="panel-hint">{n.source}</span>
                    <span className="panel-hint tabular">{formatTaipeiTime(n.published_at)}</span>
                  </div>
                  {isSafeHttpUrl(n.url) ? (
                    <a href={n.url} target="_blank" rel="noopener noreferrer" className="news-link">
                      {n.title}
                    </a>
                  ) : (
                    <span className="news-link">{n.title}</span>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
