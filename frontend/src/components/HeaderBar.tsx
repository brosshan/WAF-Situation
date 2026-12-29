import React, { useEffect, useRef, useState } from 'react';
import { formatTaipeiDateTime, formatTaipeiTime } from '../utils/sanitize';

interface HeaderBarProps {
  brandPrefix: string;
  serverTime: string | null;
  lastLogTime: string | null;
  collectorStatus: 'healthy' | 'delayed' | 'offline';
  sseConnected: boolean;
  maskEnabled: boolean;
  paused: boolean;
  bufferedCount: number;
  isFullscreen: boolean;
  onToggleMask: () => void;
  onOpenWatchlist: () => void;
  unreadAlertCount: number;
  onOpenIpLookup: () => void;
  onOpenSearch: () => void;
  onTogglePause: () => void;
  onToggleFullscreen: () => void;
}

export const HeaderBar: React.FC<HeaderBarProps> = ({
  brandPrefix,
  serverTime,
  lastLogTime,
  collectorStatus,
  sseConnected,
  maskEnabled,
  paused,
  bufferedCount,
  isFullscreen,
  onToggleMask,
  onOpenWatchlist,
  unreadAlertCount,
  onOpenIpLookup,
  onOpenSearch,
  onTogglePause,
  onToggleFullscreen,
}) => {
  const offsetMsRef = useRef(0);
  const [clockNow, setClockNow] = useState(() => new Date());

  useEffect(() => {
    if (!serverTime) return;
    const ms = new Date(serverTime).getTime();
    if (!Number.isNaN(ms)) {
      offsetMsRef.current = ms - Date.now();
    }
  }, [serverTime]);

  useEffect(() => {
    const id = window.setInterval(() => {
      setClockNow(new Date(Date.now() + offsetMsRef.current));
    }, 1000);
    return () => window.clearInterval(id);
  }, []);

  const effectiveStatus = !sseConnected ? 'offline' : collectorStatus;
  const timeText = formatTaipeiTime(lastLogTime);
  const statusText = !sseConnected
    ? '連線中斷 / 重連中'
    : collectorStatus === 'healthy'
      ? `最後一筆 log ${timeText}`
      : collectorStatus === 'delayed'
        ? `log 延遲 · 最後一筆 ${timeText}`
        : `逾時無新 log · 最後一筆 ${timeText}`;

  return (
    <header className="soc-header">
      <div className="soc-header-left">
        <div className="soc-brand">
          <span className={maskEnabled ? 'soc-brand-masked' : undefined}>{brandPrefix}</span>
          {!maskEnabled && ' '}
          資安戰情中心
        </div>
        <div className="heartbeat-pill tabular" title="日誌收集狀態">
          <span className={`hb-dot ${effectiveStatus}`} />
          <span>{statusText}</span>
        </div>
      </div>

      <div className="soc-header-right">
        <button
          type="button"
          className={`hdr-btn ${maskEnabled ? 'mask-on' : ''}`}
          onClick={onToggleMask}
          title="切換展示遮罩模式（預設關閉，截圖或展示時可開啟）"
        >
          {maskEnabled ? '遮罩：開' : '遮罩：關'}
        </button>
        <button type="button" className="hdr-btn" onClick={onOpenWatchlist} style={{ position: 'relative' }}>
          IP 監控
          {unreadAlertCount > 0 && (
            <span className="nav-badge tabular">{unreadAlertCount}</span>
          )}
        </button>
        <button type="button" className="hdr-btn" onClick={onOpenIpLookup}>
          IP 偵測
        </button>
        <button type="button" className="hdr-btn" onClick={onOpenSearch}>
          事件查詢
        </button>
        <button
          type="button"
          className={`hdr-btn tabular ${paused ? 'active' : ''}`}
          onClick={onTogglePause}
        >
          {paused ? (bufferedCount > 0 ? `繼續 (+${bufferedCount})` : '繼續') : '暫停'}
        </button>
        <button type="button" className="hdr-btn" onClick={onToggleFullscreen}>
          {isFullscreen ? '退出全螢幕' : '全螢幕'}
        </button>
        <div className="hdr-clock tabular">{formatTaipeiDateTime(clockNow)}</div>
      </div>
    </header>
  );
};
