import React, { useEffect, useState } from 'react';
import type { NewsSyncSchedule } from '../types/api';
import { formatTaipeiDateTime, isSafeHttpUrl } from '../utils/sanitize';

interface NewsScheduleModalProps {
  open: boolean;
  schedule: NewsSyncSchedule | null;
  syncing: boolean;
  onClose: () => void;
  onSave: (payload: { enabled: boolean; interval_min: number }) => Promise<void>;
  onTriggerSync: () => Promise<void>;
}

const DEFAULT_PRESETS = [15, 30, 60, 120, 360, 720, 1440];

export function formatIntervalLabel(minutes: number): string {
  if (minutes % 60 === 0) {
    const hours = minutes / 60;
    return `${hours} 小時`;
  }
  return `${minutes} 分鐘`;
}

export const NewsScheduleModal: React.FC<NewsScheduleModalProps> = ({
  open,
  schedule,
  syncing,
  onClose,
  onSave,
  onTriggerSync,
}) => {
  const [enabled, setEnabled] = useState(true);
  const [intervalMin, setIntervalMin] = useState<string>('60');
  const [saving, setSaving] = useState(false);
  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  useEffect(() => {
    if (open && schedule) {
      setEnabled(schedule.enabled);
      setIntervalMin(String(schedule.interval_min));
      setFeedback(null);
    }
  }, [open, schedule]);

  if (!open) return null;

  const presets = schedule?.preset_intervals_min?.length
    ? schedule.preset_intervals_min
    : DEFAULT_PRESETS;
  const parsedInterval = Number(intervalMin);

  const handleSave = async () => {
    if (!Number.isInteger(parsedInterval) || parsedInterval < 5 || parsedInterval > 1440) {
      setFeedback({ kind: 'err', text: '抓取間隔請輸入 5 至 1440 之間的整數（分鐘）。' });
      return;
    }
    setSaving(true);
    setFeedback(null);
    try {
      await onSave({ enabled, interval_min: parsedInterval });
      setFeedback({
        kind: 'ok',
        text: enabled
          ? `已儲存排程：每 ${formatIntervalLabel(parsedInterval)} 自動抓取一次。`
          : '已儲存排程：自動抓取已暫停（仍可手動立即抓取）。',
      });
    } catch (err) {
      setFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : '儲存排程設定失敗',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleSyncNow = async () => {
    setFeedback(null);
    try {
      await onTriggerSync();
      setFeedback({ kind: 'ok', text: '已完成一次立即抓取並更新最新新聞與漏洞資料。' });
    } catch (err) {
      setFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : '立即抓取失敗',
      });
    }
  };

  return (
    <div
      className="modal-backdrop"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="資安新聞與重大漏洞抓取排程設定"
    >
      <div className="modal-card narrow" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div>
            <strong>資安新聞與重大漏洞 — 自動抓取排程設定</strong>
            <span className="panel-hint" style={{ marginLeft: 10 }}>
              與 15 分鐘威脅情資 IP 名單同步分離
            </span>
          </div>
          <button type="button" className="hdr-btn" onClick={onClose}>
            關閉
          </button>
        </div>

        <div className="modal-body">
          <div className="lookup-card" style={{ marginBottom: 12 }}>
            <div className="lookup-card-title">涵蓋資料來源</div>
            <div style={{ fontSize: 12, color: '#cbd5e1' }}>
              TWISA 資安告警 · TWCERT/CC 資安新聞 · TWCERT/CC TVN 漏洞公告 · CISA KEV 重大漏洞目錄
            </div>
            <div className="detail-grid" style={{ marginTop: 10, marginBottom: 0 }}>
              <div className="detail-field">
                <label>上次成功抓取</label>
                <span className="tabular" style={{ color: '#e2e8f0' }}>
                  {schedule?.last_synced_at ? formatTaipeiDateTime(schedule.last_synced_at) : '尚未紀錄'}
                </span>
              </div>
              <div className="detail-field">
                <label>下次排程時間</label>
                <span className="tabular" style={{ color: '#22d3ee' }}>
                  {!schedule?.enabled
                    ? '已暫停自動抓取'
                    : schedule.is_syncing || syncing
                    ? '正在抓取中...'
                    : schedule.next_sync_at
                    ? formatTaipeiDateTime(schedule.next_sync_at)
                    : '啟動排程後計算'}
                </span>
              </div>
            </div>
          </div>

          <div className="lookup-card" style={{ marginBottom: 12 }}>
            <div className="lookup-card-title">抓取頻率設定（持久化儲存）</div>

            <label
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: 8,
                fontSize: 13,
                color: '#e2e8f0',
                cursor: 'pointer',
                marginBottom: 10,
              }}
            >
              <input
                type="checkbox"
                checked={enabled}
                onChange={(e) => setEnabled(e.target.checked)}
              />
              啟用背景自動抓取（建議每 1 小時一次）
            </label>

            <div style={{ marginBottom: 8, fontSize: 11, color: '#94a3b8' }}>快速選擇常用間隔：</div>
            <div className="preset-btn-group">
              {presets.map((m) => (
                <button
                  key={m}
                  type="button"
                  className={`preset-btn tabular ${Number(intervalMin) === m ? 'active' : ''}`}
                  onClick={() => setIntervalMin(String(m))}
                >
                  每 {formatIntervalLabel(m)}
                </button>
              ))}
            </div>

            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: 8,
                marginTop: 12,
                flexWrap: 'wrap',
              }}
            >
              <label htmlFor="news-interval-input" style={{ fontSize: 12, color: '#cbd5e1' }}>
                自訂間隔（分鐘）：
              </label>
              <input
                id="news-interval-input"
                type="number"
                min={5}
                max={1440}
                step={1}
                className="ctrl-input tabular"
                style={{ width: 96 }}
                value={intervalMin}
                onChange={(e) => setIntervalMin(e.target.value)}
              />
              <span className="panel-hint tabular">
                範圍 5–1440 分鐘（
                {Number.isFinite(parsedInterval) && parsedInterval >= 5 && parsedInterval <= 1440
                  ? `約每 ${formatIntervalLabel(parsedInterval)}`
                  : '請輸入有效數值'}
                ）
              </span>
            </div>

            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: 8,
                marginTop: 14,
                flexWrap: 'wrap',
              }}
            >
              <button
                type="button"
                className="hdr-btn schedule-primary-btn"
                disabled={saving}
                onClick={() => void handleSave()}
              >
                {saving ? '儲存中...' : '儲存排程設定'}
              </button>
              <button
                type="button"
                className="hdr-btn"
                disabled={syncing || Boolean(schedule?.is_syncing)}
                onClick={() => void handleSyncNow()}
              >
                {syncing || schedule?.is_syncing ? '抓取中...' : '立即抓取一次'}
              </button>
            </div>

            {feedback && (
              <div
                className={`schedule-feedback ${feedback.kind}`}
                style={{ marginTop: 10 }}
              >
                {feedback.text}
              </div>
            )}
          </div>

          <div className="lookup-card">
            <div className="lookup-card-title">各來源最近同步狀態</div>
            <table className="data-table">
              <thead>
                <tr>
                  <th>來源</th>
                  <th>狀態</th>
                  <th>筆數</th>
                  <th>最後同步時間</th>
                </tr>
              </thead>
              <tbody>
                {schedule?.sources?.length ? (
                  schedule.sources.map((src) => (
                    <tr key={src.source_key}>
                      <td>
                        {isSafeHttpUrl(src.source_url) ? (
                          <a
                            href={src.source_url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="news-link"
                          >
                            {src.display_name}
                          </a>
                        ) : (
                          src.display_name
                        )}
                        {src.last_error && (
                          <div style={{ fontSize: 11, color: '#fda4af', marginTop: 2 }}>
                            {src.last_error}
                          </div>
                        )}
                      </td>
                      <td>
                        <span
                          className={`pill ${
                            src.status === 'ok' ? 'all_blocked' : 'has_passthrough'
                          }`}
                        >
                          {src.status === 'ok' ? '正常' : src.status === 'error' ? '異常' : '待同步'}
                        </span>
                      </td>
                      <td className="tabular">{src.record_count.toLocaleString()}</td>
                      <td className="tabular" style={{ whiteSpace: 'nowrap' }}>
                        {src.last_synced_at ? formatTaipeiDateTime(src.last_synced_at) : '--'}
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={4} style={{ color: '#64748b', textAlign: 'center' }}>
                      尚無同步紀錄，可點擊「立即抓取一次」進行初始同步。
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
};
