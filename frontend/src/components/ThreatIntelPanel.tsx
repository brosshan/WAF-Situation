import React, { useState } from 'react';
import type {
  CveSummaryItem,
  IntelMatchesResponse,
  MajorVulnItem,
  MajorVulnsResponse,
  NewsSyncSchedule,
  SecurityNewsItem,
} from '../types/api';
import { formatTaipeiTime, isSafeHttpUrl } from '../utils/sanitize';
import { formatIntervalLabel } from './NewsScheduleModal';

type IntelTab = 'matches' | 'major' | 'cves' | 'news';
type NewsFilter = 'all' | 'twisa' | 'twcert';

interface ThreatIntelPanelProps {
  intel: IntelMatchesResponse | null;
  majorVulns: MajorVulnsResponse | null;
  cves: CveSummaryItem[];
  news: SecurityNewsItem[];
  newsSchedule: NewsSyncSchedule | null;
  syncingNews: boolean;
  onSelectIp: (ip: string) => void;
  onOpenMajorVuln: (item: MajorVulnItem | null) => void;
  onOpenNewsSchedule: () => void;
  onTriggerNewsSync: () => void;
}

export const ThreatIntelPanel: React.FC<ThreatIntelPanelProps> = ({
  intel,
  majorVulns,
  cves,
  news,
  newsSchedule,
  syncingNews,
  onSelectIp,
  onOpenMajorVuln,
  onOpenNewsSchedule,
  onTriggerNewsSync,
}) => {
  const [tab, setTab] = useState<IntelTab>('matches');
  const [newsFilter, setNewsFilter] = useState<NewsFilter>('all');

  const scheduleBadgeText = newsSchedule
    ? newsSchedule.enabled
      ? `每 ${formatIntervalLabel(newsSchedule.interval_min)} ⚙`
      : '已暫停 ⚙'
    : '排程 ⚙';

  const isNewsBusy = syncingNews || Boolean(newsSchedule?.is_syncing);

  const filteredNews = news.filter((n) => {
    if (newsFilter === 'twisa') return n.source.includes('TWISA');
    if (newsFilter === 'twcert') return n.source.includes('TWCERT');
    return true;
  });

  return (
    <section className="panel">
      <div className="panel-header">
        <div className="tab-group">
          <button
            type="button"
            className={`tab-btn ${tab === 'matches' ? 'active' : ''}`}
            onClick={() => setTab('matches')}
          >
            情資比對
          </button>
          <button
            type="button"
            className={`tab-btn ${tab === 'major' ? 'active' : ''}`}
            onClick={() => setTab('major')}
          >
            重大漏洞
          </button>
          <button
            type="button"
            className={`tab-btn ${tab === 'cves' ? 'active' : ''}`}
            onClick={() => setTab('cves')}
          >
            利用漏洞
          </button>
          <button
            type="button"
            className={`tab-btn ${tab === 'news' ? 'active' : ''}`}
            onClick={() => setTab('news')}
          >
            資安新聞
          </button>
        </div>
        {tab === 'matches' && intel && (
          <span className="panel-hint tabular">
            {intel.listed_ip_count}/{intel.attacker_ip_total} 在名單
          </span>
        )}
        {tab === 'major' && (
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 4, flexShrink: 0 }}>
            <button
              type="button"
              className="tab-btn tabular"
              title="設定重大漏洞與新聞自動抓取間隔"
              onClick={onOpenNewsSchedule}
            >
              {scheduleBadgeText}
            </button>
            <button type="button" className="tab-btn" onClick={() => onOpenMajorVuln(null)}>
              檢視全部
            </button>
          </div>
        )}
        {tab === 'news' && (
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 4, flexShrink: 0 }}>
            <button
              type="button"
              className="tab-btn tabular"
              title="設定資安新聞與重大漏洞自動抓取間隔"
              onClick={onOpenNewsSchedule}
            >
              {scheduleBadgeText}
            </button>
            <button
              type="button"
              className="tab-btn"
              disabled={isNewsBusy}
              onClick={onTriggerNewsSync}
            >
              {isNewsBusy ? '抓取中...' : '立即抓取'}
            </button>
          </div>
        )}
      </div>

      <div className="panel-body">
        {tab === 'matches' && intel?.feed_status.mode === 'live_synced' && (
          <div
            className="intel-summary tabular"
            style={{ color: intel.feed_status.stale ? '#f59e0b' : '#34d399' }}
          >
            已同步 {(intel.feed_status.total_indicators ?? 0).toLocaleString()} 筆 ·{' '}
            {formatTaipeiTime(intel.feed_status.last_synced_at)}
            {intel.feed_status.auto_sync_enabled
              ? `（每 ${intel.feed_status.auto_sync_interval_min ?? 15} 分鐘自動更新）`
              : ''}
            {intel.feed_status.stale ? ' · 部分來源異常' : ''}
          </div>
        )}

        {tab === 'major' && majorVulns && (
          <div className="intel-summary tabular" style={{ color: '#94a3b8' }}>
            CISA KEV {majorVulns.total_catalog_count.toLocaleString()} 筆 · TWISA 告警{' '}
            {majorVulns.twisa_items?.length ?? 0} 則
            {newsSchedule
              ? newsSchedule.enabled
                ? ` · 每 ${formatIntervalLabel(newsSchedule.interval_min)}抓取`
                : ' · 自動抓取已暫停'
              : ''}
            {newsSchedule?.last_synced_at
              ? ` · 上次 ${formatTaipeiTime(newsSchedule.last_synced_at)}`
              : ''}
          </div>
        )}

        {tab === 'news' && (
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 6,
              marginBottom: 6,
              flexShrink: 0,
            }}
          >
            <div className="tab-group">
              <button
                type="button"
                className={`tab-btn ${newsFilter === 'all' ? 'active' : ''}`}
                onClick={() => setNewsFilter('all')}
              >
                全部
              </button>
              <button
                type="button"
                className={`tab-btn ${newsFilter === 'twisa' ? 'active' : ''}`}
                onClick={() => setNewsFilter('twisa')}
              >
                TWISA 告警
              </button>
              <button
                type="button"
                className={`tab-btn ${newsFilter === 'twcert' ? 'active' : ''}`}
                onClick={() => setNewsFilter('twcert')}
              >
                TWCERT
              </button>
            </div>
            <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8, flexShrink: 0 }}>
              {newsSchedule && (
                <span className="panel-hint tabular">
                  {newsSchedule.enabled
                    ? `每 ${formatIntervalLabel(newsSchedule.interval_min)}`
                    : '已暫停'}
                  {newsSchedule.last_synced_at
                    ? ` · ${formatTaipeiTime(newsSchedule.last_synced_at)}`
                    : ''}
                </span>
              )}
              <a
                href="https://www.twisa.org/security-alerts/"
                target="_blank"
                rel="noopener noreferrer"
                className="dbip-link"
                style={{ whiteSpace: 'nowrap' }}
              >
                TWISA 官網 ↗
              </a>
            </div>
          </div>
        )}

        <div className="scroll-list">
          {tab === 'matches' &&
            intel?.items.map((item) => (
              <button
                key={item.ip}
                type="button"
                className="intel-row"
                onClick={() => onSelectIp(item.ip)}
              >
                <div className="intel-top">
                  <span className={`pill ${item.status}`}>
                    {item.status === 'has_passthrough' ? '有放行' : '已全部阻擋'}
                  </span>
                  <span className="tabular" style={{ fontWeight: 600 }}>
                    {item.ip}
                  </span>
                  <span style={{ color: '#94a3b8', fontSize: 11 }}>{item.country_name}</span>
                </div>
                <div className="intel-sub tabular">
                  {item.feeds.join(', ')} | {item.total_events} 件，阻擋 {item.blocked_events}
                </div>
              </button>
            ))}

          {tab === 'major' && (
            <>
              {majorVulns?.twisa_items?.slice(0, 4).map((t) => (
                <div key={t.item_id} className="intel-row" style={{ cursor: 'default' }}>
                  <div className="intel-top">
                    <span className="pill has_passthrough">TWISA 告警</span>
                    <span className="tabular" style={{ color: '#64748b', fontSize: 11 }}>
                      {formatTaipeiTime(t.published_at)}
                    </span>
                  </div>
                  {isSafeHttpUrl(t.url) ? (
                    <a href={t.url} target="_blank" rel="noopener noreferrer" className="news-link">
                      {t.title}
                    </a>
                  ) : (
                    <span className="news-link">{t.title}</span>
                  )}
                </div>
              ))}
              {majorVulns?.items.length ? (
                majorVulns.items.map((v) => (
                  <button
                    key={v.cve_id}
                    type="button"
                    className="intel-row"
                    onClick={() => onOpenMajorVuln(v)}
                  >
                    <div className="intel-top">
                      {v.known_ransomware === 'Known' ? (
                        <span className="pill has_passthrough">勒索利用</span>
                      ) : (
                        <span className="pill detect">重大漏洞</span>
                      )}
                      <span className="tabular" style={{ fontWeight: 600 }}>
                        {v.cve_id}
                      </span>
                      <span className="tabular" style={{ color: '#64748b', fontSize: 11 }}>
                        {v.date_added}
                      </span>
                    </div>
                    <div className="intel-sub">
                      {v.vendor_project} {v.product} — {v.title}
                      {v.local_hits > 0 ? `（本站命中 ${v.local_hits} 件）` : ''}
                    </div>
                  </button>
                ))
              ) : (
                <div style={{ color: '#64748b', textAlign: 'center', marginTop: 18 }}>
                  尚未同步重大漏洞目錄
                </div>
              )}
            </>
          )}

          {tab === 'cves' &&
            cves.map((c) => (
              <div key={c.cve_id} className="intel-row" style={{ cursor: 'default' }}>
                <div className="intel-top">
                  <span className={`pill ${c.status}`}>
                    {c.status === 'has_passthrough' ? '有放行' : '已全部阻擋'}
                  </span>
                  <strong className="tabular">{c.cve_id}</strong>
                  <span className="tabular" style={{ color: '#f59e0b', fontSize: 11 }}>
                    CVSS {c.cvss_score}
                  </span>
                </div>
                <div className="intel-sub">
                  {c.summary} · {c.total_events} 件，阻擋 {c.blocked_events}（{formatTaipeiTime(c.last_seen)}）
                </div>
              </div>
            ))}

          {tab === 'news' &&
            filteredNews.map((n) => (
              <div key={n.item_id} className="news-item">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 2 }}>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                    {n.source.includes('TWISA') ? (
                      <span className="pill has_passthrough" style={{ fontSize: 10, padding: '0 6px' }}>
                        {n.source}
                      </span>
                    ) : (
                      <span style={{ fontSize: 11, color: '#94a3b8' }}>{n.source}</span>
                    )}
                  </span>
                  <span style={{ fontSize: 11, color: '#64748b' }} className="tabular">
                    {formatTaipeiTime(n.published_at)}
                  </span>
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
      </div>
    </section>
  );
};
