import React, { useEffect, useState } from 'react';
import type { WatchedAlertItem, WatchedIpItem, WatchlistResponse } from '../types/api';
import { api } from '../services/api';
import { formatTaipeiDateTime, formatTaipeiTime } from '../utils/sanitize';

interface WatchlistModalProps {
  open: boolean;
  onClose: () => void;
  onAlertTriggered: (alert: WatchedAlertItem) => void;
  onInspectIp: (ip: string) => void;
  onSearchIp: (ip: string) => void;
  onLocateIp: (item: WatchedIpItem) => void;
  onWatchlistChanged: (items: WatchedIpItem[]) => void;
  onUnreadCountChange: (count: number) => void;
}

export const WatchlistModal: React.FC<WatchlistModalProps> = ({
  open,
  onClose,
  onAlertTriggered,
  onInspectIp,
  onSearchIp,
  onLocateIp,
  onWatchlistChanged,
  onUnreadCountChange,
}) => {
  const [data, setData] = useState<WatchlistResponse | null>(null);
  const [ipInput, setIpInput] = useState('');
  const [labelInput, setLabelInput] = useState('');
  const [notesInput, setNotesInput] = useState('');
  const [alertEnabled, setAlertEnabled] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [okMsg, setOkMsg] = useState<string | null>(null);

  const loadList = async () => {
    try {
      const res = await api.watchlist('24h');
      setData(res);
      onWatchlistChanged(res.items);
      onUnreadCountChange(res.unread_alert_count);
    } catch {
      setErrorMsg('無法載入監控 IP 清單');
    }
  };

  useEffect(() => {
    if (open) {
      setErrorMsg(null);
      setOkMsg(null);
      void loadList();
    }
  }, [open]);

  if (!open) return null;

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setOkMsg(null);
    if (!ipInput.trim()) {
      setErrorMsg('請輸入要加入監控的 IPv4 或 IPv6 位址');
      return;
    }
    setSubmitting(true);
    try {
      const res = await api.addWatchedIp({
        ip: ipInput.trim(),
        label: labelInput.trim(),
        notes: notesInput.trim(),
        alert_enabled: alertEnabled,
      });
      setIpInput('');
      setLabelInput('');
      setNotesInput('');
      await loadList();
      if (res.triggered_alert) {
        onAlertTriggered(res.triggered_alert);
        setOkMsg(`已加入監控：${res.item?.ip ?? ''}（偵測到攻擊／情資異常，已彈出警告視窗！）`);
      } else {
        setOkMsg(`已加入監控：${res.item?.ip ?? ''}（目前未發現攻擊紀錄，將持續即時監看）`);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '新增監控 IP 失敗');
    } finally {
      setSubmitting(false);
    }
  };

  const handleDelete = async (ip: string) => {
    setErrorMsg(null);
    try {
      await api.deleteWatchedIp(ip);
      await loadList();
    } catch {
      setErrorMsg('移除監控 IP 失敗');
    }
  };

  const handleAckAll = async () => {
    try {
      await api.ackWatchAlerts();
      await loadList();
    } catch {
      setErrorMsg('標記已讀失敗');
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose} role="dialog" aria-modal="true" aria-label="IP 監控清單">
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div>
            <strong>IP 監控清單與攻擊警告紀錄</strong>
            <span className="panel-hint tabular" style={{ marginLeft: 10 }}>
              監控中 {data?.items.length ?? 0} 筆 · 未讀警告 {data?.unread_alert_count ?? 0} 則
            </span>
          </div>
          <button type="button" className="hdr-btn" onClick={onClose}>
            關閉
          </button>
        </div>

        <div className="modal-body">
          <form className="filter-bar" onSubmit={handleAdd}>
            <input
              className="ctrl-input tabular"
              placeholder="輸入 IPv4 / IPv6（例 1.10.16.1）"
              value={ipInput}
              onChange={(e) => setIpInput(e.target.value)}
              style={{ width: 210 }}
            />
            <input
              className="ctrl-input"
              placeholder="備註名稱（例：核心對外閘道）"
              value={labelInput}
              onChange={(e) => setLabelInput(e.target.value)}
              style={{ width: 190 }}
            />
            <input
              className="ctrl-input"
              placeholder="說明（選填）"
              value={notesInput}
              onChange={(e) => setNotesInput(e.target.value)}
              style={{ flex: 1, minWidth: 140 }}
            />
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: 5, fontSize: 12 }}>
              <input
                type="checkbox"
                checked={alertEnabled}
                onChange={(e) => setAlertEnabled(e.target.checked)}
              />
              攻擊時跳出警告視窗
            </label>
            <button type="submit" className="hdr-btn active" disabled={submitting}>
              {submitting ? '加入中...' : '新增監控 IP'}
            </button>
          </form>

          {errorMsg && <div className="error-banner" style={{ margin: '0 0 10px' }}>{errorMsg}</div>}
          {okMsg && (
            <div
              style={{
                background: 'rgba(16,185,129,0.12)',
                border: '1px solid rgba(16,185,129,0.45)',
                color: '#6ee7b7',
                padding: '8px 12px',
                borderRadius: 6,
                marginBottom: 10,
                fontSize: 12,
              }}
            >
              {okMsg}
            </div>
          )}

          <div className="lookup-card-title">目前監控中的 IP（自動追蹤近 24h 攻擊與外部情資）</div>
          {data && data.items.length === 0 ? (
            <div style={{ color: '#64748b', padding: '14px 0 18px', fontSize: 12 }}>
              尚未新增監控 IP。輸入任一 IP 加入後，一旦偵測到攻擊或命中惡意情資，系統會自動記錄並彈出警告視窗。
            </div>
          ) : (
            <table className="data-table" style={{ marginBottom: 16 }}>
              <thead>
                <tr>
                  <th>IP / 備註</th>
                  <th>國家</th>
                  <th>攻擊狀態</th>
                  <th>近 24h（阻擋/放行）</th>
                  <th>外部情資</th>
                  <th>最後攻擊</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                {data?.items.map((it) => (
                  <tr key={it.ip}>
                    <td>
                      <div className="tabular" style={{ fontWeight: 600 }}>
                        {it.ip}
                      </div>
                      <div className="panel-hint">
                        {it.label}
                        {it.notes ? ` · ${it.notes}` : ''}
                      </div>
                    </td>
                    <td>{it.country_name}</td>
                    <td>
                      {it.has_attack ? (
                        <span className="pill has_passthrough">有攻擊紀錄</span>
                      ) : (
                        <span className="pill all_blocked">目前正常</span>
                      )}
                    </td>
                    <td className="tabular">
                      {it.window_total_events}（{it.window_blocked_events}/{it.window_detect_events}）
                    </td>
                    <td>
                      {it.intel_hits.length > 0 ? (
                        <span className="pill blocked">{it.intel_hits.join(', ')}</span>
                      ) : (
                        <span className="panel-hint">未命中</span>
                      )}
                    </td>
                    <td className="tabular">{it.last_attack_at ? formatTaipeiTime(it.last_attack_at) : '--'}</td>
                    <td style={{ whiteSpace: 'nowrap' }}>
                      <div style={{ display: 'flex', gap: 4 }}>
                        <button
                          type="button"
                          className="tab-btn"
                          disabled={it.is_private_ip || it.lat === null || it.lon === null}
                          title={
                            it.is_private_ip || it.lat === null || it.lon === null
                              ? '內網或未知座標無法標記於地圖'
                              : '在地圖上定位並放大顯示此監控 IP'
                          }
                          onClick={() => onLocateIp(it)}
                        >
                          定位
                        </button>
                        <button type="button" className="tab-btn" onClick={() => onInspectIp(it.ip)}>
                          偵測
                        </button>
                        <button type="button" className="tab-btn" onClick={() => onSearchIp(it.ip)}>
                          查事件
                        </button>
                        <button
                          type="button"
                          className="tab-btn"
                          style={{ color: '#fb7185' }}
                          onClick={() => void handleDelete(it.ip)}
                        >
                          移除
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}

          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              marginBottom: 6,
            }}
          >
            <div className="lookup-card-title" style={{ marginBottom: 0 }}>
              歷史警告紀錄（最新 50 則）
            </div>
            {data && data.unread_alert_count > 0 && (
              <button type="button" className="hdr-btn" onClick={() => void handleAckAll()}>
                全部標記已讀
              </button>
            )}
          </div>

          {data && data.alerts.length === 0 ? (
            <div style={{ color: '#64748b', fontSize: 12 }}>尚無警告紀錄。</div>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>觸發時間</th>
                  <th>狀態</th>
                  <th>IP / 標籤</th>
                  <th>攻擊類型</th>
                  <th>警告訊息</th>
                </tr>
              </thead>
              <tbody>
                {data?.alerts.map((al) => (
                  <tr key={al.alert_id}>
                    <td className="tabular" style={{ whiteSpace: 'nowrap' }}>
                      {formatTaipeiDateTime(al.triggered_at)}
                    </td>
                    <td>
                      <span className={`pill ${al.acknowledged ? 'all_blocked' : 'has_passthrough'}`}>
                        {al.acknowledged ? '已讀' : '未讀'}
                      </span>
                    </td>
                    <td className="tabular" style={{ whiteSpace: 'nowrap' }}>
                      {al.ip} <span className="panel-hint">({al.label})</span>
                    </td>
                    <td style={{ whiteSpace: 'nowrap' }}>{al.attack_type_label}</td>
                    <td>{al.message}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
};
