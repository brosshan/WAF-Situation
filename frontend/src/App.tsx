import React, { useCallback, useEffect, useRef, useState } from 'react';
import type {
  AttackerIpItem,
  BlockedIpItem,
  CveSummaryItem,
  DashboardSummary,
  EventSearchFilters,
  HostHealthItem,
  HourlyTrendPoint,
  HttpSummary,
  IntelMatchesResponse,
  MajorVulnItem,
  MajorVulnsResponse,
  MapData,
  NewsSyncSchedule,
  RankingDim,
  RankingItem,
  SecurityEventDetail,
  SecurityNewsItem,
  SiteStatusItem,
  WatchedAlertItem,
  WatchedIpItem,
} from './types/api';
import { api } from './services/api';
import { HeaderBar } from './components/HeaderBar';
import { KpiStrip } from './components/KpiStrip';
import { AttackBreakdownPanel } from './components/AttackBreakdownPanel';
import { TopRankingsPanel } from './components/TopRankingsPanel';
import { GlobalAttackMap } from './components/GlobalAttackMap';
import { LatestEventsPanel } from './components/LatestEventsPanel';
import { SiteOpsPanel } from './components/SiteOpsPanel';
import { HourlyTrendPanel } from './components/HourlyTrendPanel';
import { ThreatIntelPanel } from './components/ThreatIntelPanel';
import { EventDetailModal } from './components/EventDetailModal';
import { AttackerIpModal } from './components/AttackerIpModal';
import { EventSearchModal } from './components/EventSearchModal';
import { IpLookupModal } from './components/IpLookupModal';
import { MajorVulnModal } from './components/MajorVulnModal';
import { NewsScheduleModal } from './components/NewsScheduleModal';
import { WatchlistModal } from './components/WatchlistModal';
import { AttackAlertPopup } from './components/AttackAlertPopup';

const MAX_EVENT_DOM_ITEMS = 100;
const MAX_PAUSE_BUFFER_ITEMS = 200;

export const App: React.FC = () => {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [rankingDim, setRankingDim] = useState<RankingDim>('country');
  const [rankings, setRankings] = useState<RankingItem[]>([]);
  const [mapData, setMapData] = useState<MapData | null>(null);
  const [trends, setTrends] = useState<HourlyTrendPoint[]>([]);
  const [latestEvents, setLatestEvents] = useState<SecurityEventDetail[]>([]);
  const [sites, setSites] = useState<SiteStatusItem[]>([]);
  const [httpSummary, setHttpSummary] = useState<HttpSummary | null>(null);
  const [blocks, setBlocks] = useState<BlockedIpItem[]>([]);
  const [hosts, setHosts] = useState<HostHealthItem[]>([]);
  const [intel, setIntel] = useState<IntelMatchesResponse | null>(null);
  const [majorVulns, setMajorVulns] = useState<MajorVulnsResponse | null>(null);
  const [cves, setCves] = useState<CveSummaryItem[]>([]);
  const [news, setNews] = useState<SecurityNewsItem[]>([]);
  const [newsSchedule, setNewsSchedule] = useState<NewsSyncSchedule | null>(null);
  const [newsScheduleOpen, setNewsScheduleOpen] = useState(false);
  const [syncingNews, setSyncingNews] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // 控制狀態：預設關閉展示遮罩模式（截圖或外賓展示時可手動開啟）
  const [maskEnabled, setMaskEnabled] = useState(false);
  const [paused, setPaused] = useState(false);
  const pausedRef = useRef(false);
  const bufferRef = useRef<SecurityEventDetail[]>([]);
  const [bufferedCount, setBufferedCount] = useState(0);
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [sseConnected, setSseConnected] = useState(true);

  // 彈窗狀態
  const [selectedEvent, setSelectedEvent] = useState<SecurityEventDetail | null>(null);
  const [attackersOpen, setAttackersOpen] = useState(false);
  const [attackerIps, setAttackerIps] = useState<AttackerIpItem[]>([]);
  const [searchOpen, setSearchOpen] = useState(false);
  const [searchFilters, setSearchFilters] = useState<EventSearchFilters>({});
  const [ipLookupOpen, setIpLookupOpen] = useState(false);
  const [majorVulnOpen, setMajorVulnOpen] = useState(false);
  const [selectedMajorVuln, setSelectedMajorVuln] = useState<MajorVulnItem | null>(null);
  const [watchlistOpen, setWatchlistOpen] = useState(false);
  const [watchedIps, setWatchedIps] = useState<WatchedIpItem[]>([]);
  const [mapFocus, setMapFocus] = useState<{ lon: number; lat: number; nonce: number } | null>(null);
  const [unreadAlertCount, setUnreadAlertCount] = useState(0);
  const [popupAlerts, setPopupAlerts] = useState<WatchedAlertItem[]>([]);

  useEffect(() => {
    pausedRef.current = paused;
  }, [paused]);

  const loadSnapshot = useCallback(async () => {
    try {
      const [s, r, m, t, ev, st, h, b, hs, it, mv, cv, nw] = await Promise.all([
        api.summary('24h'),
        api.rankings(rankingDim, 10, '24h'),
        api.mapData('24h'),
        api.hourlyTrends('24h'),
        api.events({ window: '24h', page: 1, size: MAX_EVENT_DOM_ITEMS }),
        api.sitesStatus('24h'),
        api.httpSummary('24h'),
        api.blocks(),
        api.hostsHealth(),
        api.intelMatches('24h'),
        api.majorVulns({ limit: 20 }),
        api.intelCves('24h'),
        api.intelNews(40),
      ]);
      setSummary(s);
      setRankings(r.items);
      setMapData(m);
      setTrends(t.points);
      setLatestEvents(ev.items.slice(0, MAX_EVENT_DOM_ITEMS));
      setSites(st.items);
      setHttpSummary(h);
      setBlocks(b.items);
      setHosts(hs.items);
      setIntel(it);
      setMajorVulns(mv);
      setCves(cv.items);
      setNews(nw.items);
      api
        .watchlist('24h')
        .then((wl) => {
          setWatchedIps(wl.items);
          setUnreadAlertCount(wl.unread_alert_count);
        })
        .catch(() => {});
      api
        .newsSchedule()
        .then(setNewsSchedule)
        .catch(() => {});
      setErrorMsg(null);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '無法連線至戰情中心後端 API');
    }
  }, [rankingDim]);

  useEffect(() => {
    void loadSnapshot();
  }, [loadSnapshot]);

  // 切換 Top 排行分頁時即時更新
  useEffect(() => {
    api
      .rankings(rankingDim, 10, '24h')
      .then((r) => setRankings(r.items))
      .catch(() => {});
  }, [rankingDim]);

  // 監聽 Fullscreen 狀態（包含 Esc 鍵退出）
  useEffect(() => {
    const onFs = () => setIsFullscreen(Boolean(document.fullscreenElement));
    document.addEventListener('fullscreenchange', onFs);
    return () => document.removeEventListener('fullscreenchange', onFs);
  }, []);

  // 每 60 秒背景刷新情資／重大漏洞／資安新聞／排程狀態（自動承接後端排程更新）
  useEffect(() => {
    const id = window.setInterval(() => {
      if (pausedRef.current) return;
      void Promise.all([
        api.intelMatches('24h').then(setIntel),
        api.majorVulns({ limit: 20 }).then(setMajorVulns),
        api.intelCves('24h').then((cv) => setCves(cv.items)),
        api.intelNews(40).then((nw) => setNews(nw.items)),
        api.newsSchedule().then(setNewsSchedule),
      ]).catch(() => {});
    }, 60000);
    return () => window.clearInterval(id);
  }, []);

  const handleTriggerNewsSync = useCallback(async () => {
    setSyncingNews(true);
    try {
      const res = await api.syncNewsNow();
      setNewsSchedule(res.schedule);
      await Promise.all([
        api.majorVulns({ limit: 20 }).then(setMajorVulns),
        api.intelNews(40).then((nw) => setNews(nw.items)),
      ]);
    } finally {
      setSyncingNews(false);
    }
  }, []);

  const handleSaveNewsSchedule = useCallback(
    async (payload: { enabled: boolean; interval_min: number }) => {
      const updated = await api.updateNewsSchedule(payload);
      setNewsSchedule(updated);
    },
    []
  );

  // SSE 即時串流（含暫停緩衝上限 200 筆與連線狀態追蹤）
  useEffect(() => {
    const es = new EventSource('/api/v1/stream/events');
    es.onopen = () => setSseConnected(true);
    es.onerror = () => setSseConnected(false);

    es.addEventListener('kpi_tick', (e: MessageEvent) => {
      setSseConnected(true);
      if (pausedRef.current) return;
      try {
        const data = JSON.parse(e.data) as {
          server_time: string;
          last_log_time: string | null;
          collector_status: 'healthy' | 'delayed' | 'offline';
          kpi: DashboardSummary['kpi'];
        };
        setSummary((prev) =>
          prev
            ? {
                ...prev,
                server_time: data.server_time,
                last_log_time: data.last_log_time,
                collector_status: data.collector_status,
                kpi: data.kpi,
              }
            : prev
        );
      } catch {
        // 忽略無效 SSE payload
      }
    });

    es.addEventListener('security_event', (e: MessageEvent) => {
      try {
        const ev = JSON.parse(e.data) as SecurityEventDetail;
        if (pausedRef.current) {
          bufferRef.current = [ev, ...bufferRef.current].slice(0, MAX_PAUSE_BUFFER_ITEMS);
          setBufferedCount(bufferRef.current.length);
        } else {
          setLatestEvents((prev) => [ev, ...prev].slice(0, MAX_EVENT_DOM_ITEMS));
          void Promise.all([
            api.summary('24h').then(setSummary),
            api.sitesStatus('24h').then((st) => setSites(st.items)),
            api.intelMatches('24h').then(setIntel),
            api.hourlyTrends('24h').then((tr) => setTrends(tr.points)),
          ]).catch(() => {});
        }
      } catch {
        // 忽略無效 SSE payload
      }
    });

    es.addEventListener('watch_alert', (e: MessageEvent) => {
      try {
        const alert = JSON.parse(e.data) as WatchedAlertItem;
        setUnreadAlertCount((c) => c + 1);
        setPopupAlerts((prev) =>
          prev.some((a) => a.alert_id === alert.alert_id) ? prev : [...prev, alert]
        );
        api
          .watchlist('24h')
          .then((wl) => setWatchedIps(wl.items))
          .catch(() => {});
      } catch {
        // 忽略無效 SSE payload
      }
    });

    return () => {
      es.close();
    };
  }, []);

  const handleTogglePause = () => {
    if (paused) {
      if (bufferRef.current.length > 0) {
        const flushed = bufferRef.current;
        bufferRef.current = [];
        setBufferedCount(0);
        setLatestEvents((prev) => [...flushed, ...prev].slice(0, MAX_EVENT_DOM_ITEMS));
      }
      setPaused(false);
    } else {
      setPaused(true);
    }
  };

  const handleToggleFullscreen = async () => {
    if (!document.fullscreenElement) {
      await document.documentElement.requestFullscreen?.();
    } else {
      await document.exitFullscreen?.();
    }
  };

  const openSearchWith = useCallback((filters: EventSearchFilters) => {
    setSelectedEvent(null);
    setAttackersOpen(false);
    setSearchFilters(filters);
    setSearchOpen(true);
  }, []);

  const handleOpenAttackers = async () => {
    setAttackersOpen(true);
    try {
      const res = await api.attackerIps('24h');
      setAttackerIps(res.items);
    } catch {
      setAttackerIps([]);
    }
  };

  const handleSelectRankItem = (dim: RankingDim, item: RankingItem) => {
    if (dim === 'country') openSearchWith({ country: item.key });
    else if (dim === 'ip') openSearchWith({ src_ip: item.key });
    else if (dim === 'site') openSearchWith({ site_id: item.key });
    else if (dim === 'path') openSearchWith({ q: item.key });
    else if (dim === 'rule') openSearchWith({ rule_id: item.key });
    else openSearchWith({ tool: item.key });
  };

  const handleSelectCategory = useCallback(
    (attack_type: string) => openSearchWith({ attack_type }),
    [openSearchWith]
  );

  const handleSelectSeverity = useCallback(
    (severity: string) => openSearchWith({ severity }),
    [openSearchWith]
  );

  if (errorMsg && !summary) {
    return (
      <div className="soc-shell">
        <div className="error-banner">無法載入戰情中心資料：{errorMsg}（請確認後端 FastAPI 已於 127.0.0.1:8000 啟動）</div>
      </div>
    );
  }

  return (
    <div className="soc-shell">
      <HeaderBar
        brandPrefix={summary?.brand_prefix ?? '企業'}
        serverTime={summary?.server_time ?? null}
        lastLogTime={summary?.last_log_time ?? null}
        collectorStatus={summary?.collector_status ?? 'healthy'}
        sseConnected={sseConnected}
        maskEnabled={maskEnabled}
        paused={paused}
        bufferedCount={bufferedCount}
        isFullscreen={isFullscreen}
        onToggleMask={() => setMaskEnabled((m) => !m)}
        onOpenWatchlist={() => setWatchlistOpen(true)}
        unreadAlertCount={unreadAlertCount}
        onOpenIpLookup={() => setIpLookupOpen(true)}
        onOpenSearch={() => openSearchWith({})}
        onTogglePause={handleTogglePause}
        onToggleFullscreen={handleToggleFullscreen}
      />

      <KpiStrip
        kpi={summary?.kpi ?? null}
        onOpenAttackers={handleOpenAttackers}
        onFilterDetectOnly={() => openSearchWith({ action: 'detect' })}
      />

      <main className="soc-middle">
        <div className="soc-left-stack">
          <AttackBreakdownPanel
            total={summary?.attack_breakdown.total_security_events ?? 0}
            categories={summary?.attack_breakdown.categories ?? []}
            severity={summary?.attack_breakdown.severity ?? { high: 0, medium: 0, low: 0 }}
            onSelectCategory={handleSelectCategory}
            onSelectSeverity={handleSelectSeverity}
          />
          <TopRankingsPanel
            activeDim={rankingDim}
            items={rankings}
            maskEnabled={maskEnabled}
            onChangeDim={setRankingDim}
            onSelectItem={handleSelectRankItem}
          />
        </div>

        <GlobalAttackMap mapData={mapData} watchedIps={watchedIps} focusTarget={mapFocus} />

        <LatestEventsPanel
          events={latestEvents}
          maskEnabled={maskEnabled}
          onSelectEvent={setSelectedEvent}
        />
      </main>

      <section className="soc-bottom">
        <SiteOpsPanel
          sites={sites}
          blocks={blocks}
          httpSummary={httpSummary}
          hosts={hosts}
          maskEnabled={maskEnabled}
          onSelectSite={(site_id) => openSearchWith({ site_id })}
        />

        <HourlyTrendPanel points={trends} />

        <ThreatIntelPanel
          intel={intel}
          majorVulns={majorVulns}
          cves={cves}
          news={news}
          newsSchedule={newsSchedule}
          syncingNews={syncingNews}
          onSelectIp={(src_ip) => openSearchWith({ src_ip })}
          onOpenMajorVuln={(item) => {
            setSelectedMajorVuln(item);
            setMajorVulnOpen(true);
          }}
          onOpenNewsSchedule={() => setNewsScheduleOpen(true)}
          onTriggerNewsSync={() => {
            void handleTriggerNewsSync().catch(() => {});
          }}
        />
      </section>

      <EventDetailModal
        event={selectedEvent}
        maskEnabled={maskEnabled}
        onClose={() => setSelectedEvent(null)}
        onFilterByIp={(src_ip) => openSearchWith({ src_ip })}
        onFilterByRule={(rule_id) => openSearchWith({ rule_id })}
      />

      <AttackerIpModal
        open={attackersOpen}
        items={attackerIps}
        onClose={() => setAttackersOpen(false)}
        onSelectIp={(src_ip) => openSearchWith({ src_ip })}
      />

      <EventSearchModal
        open={searchOpen}
        initialFilters={searchFilters}
        maskEnabled={maskEnabled}
        onClose={() => setSearchOpen(false)}
        onSelectEvent={(ev) => {
          setSearchOpen(false);
          setSelectedEvent(ev);
        }}
      />

      <IpLookupModal
        open={ipLookupOpen}
        sampleThreatIp={intel?.items[0]?.ip ?? null}
        maskEnabled={maskEnabled}
        onClose={() => setIpLookupOpen(false)}
        onSelectEvent={(ev) => {
          setIpLookupOpen(false);
          setSelectedEvent(ev);
        }}
        onOpenSearchForIp={(src_ip, win) => {
          setIpLookupOpen(false);
          openSearchWith({ src_ip, window: win });
        }}
        onAddToWatchlist={(ip) => {
          void api
            .addWatchedIp({ ip, label: ip, alert_enabled: true })
            .then((res) => {
              setIpLookupOpen(false);
              api
                .watchlist('24h')
                .then((wl) => setWatchedIps(wl.items))
                .catch(() => {});
              if (res.triggered_alert) {
                setUnreadAlertCount((c) => c + 1);
                setPopupAlerts((prev) => [...prev, res.triggered_alert!]);
              } else {
                setWatchlistOpen(true);
              }
            })
            .catch(() => {});
        }}
      />

      <MajorVulnModal
        open={majorVulnOpen}
        initialItem={selectedMajorVuln}
        onClose={() => setMajorVulnOpen(false)}
      />

      <NewsScheduleModal
        open={newsScheduleOpen}
        schedule={newsSchedule}
        syncing={syncingNews}
        onClose={() => setNewsScheduleOpen(false)}
        onSave={handleSaveNewsSchedule}
        onTriggerSync={handleTriggerNewsSync}
      />

      <WatchlistModal
        open={watchlistOpen}
        onClose={() => setWatchlistOpen(false)}
        onAlertTriggered={(alert) => {
          setPopupAlerts((prev) =>
            prev.some((a) => a.alert_id === alert.alert_id) ? prev : [...prev, alert]
          );
        }}
        onInspectIp={() => {
          setWatchlistOpen(false);
          setIpLookupOpen(true);
        }}
        onSearchIp={(src_ip) => {
          setWatchlistOpen(false);
          openSearchWith({ src_ip, window: '30d' });
        }}
        onLocateIp={(item) => {
          if (item.lat !== null && item.lon !== null) {
            setWatchlistOpen(false);
            setMapFocus({ lon: item.lon, lat: item.lat, nonce: Date.now() });
          }
        }}
        onWatchlistChanged={setWatchedIps}
        onUnreadCountChange={setUnreadAlertCount}
      />

      <AttackAlertPopup
        alerts={popupAlerts}
        maskEnabled={maskEnabled}
        onAcknowledgeCurrent={(alertId) => {
          void api.ackWatchAlerts(alertId).catch(() => {});
          setPopupAlerts((prev) => prev.filter((a) => a.alert_id !== alertId));
          setUnreadAlertCount((c) => Math.max(0, c - 1));
        }}
        onAcknowledgeAll={() => {
          void api.ackWatchAlerts().catch(() => {});
          setPopupAlerts([]);
          setUnreadAlertCount(0);
        }}
        onOpenWatchlist={() => {
          setPopupAlerts([]);
          setWatchlistOpen(true);
        }}
        onViewEvent={(eventId) => {
          setPopupAlerts([]);
          void api
            .eventDetail(eventId)
            .then((ev) => setSelectedEvent(ev))
            .catch(() => {});
        }}
      />
    </div>
  );
};
