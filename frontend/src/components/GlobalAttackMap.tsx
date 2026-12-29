import React, { useEffect, useRef, useState } from 'react';
import * as echarts from 'echarts';
import { feature } from 'topojson-client';
import type { Topology, GeometryCollection } from 'topojson-specification';
import worldTopology from 'world-atlas/countries-110m.json';
import type { MapData, MapReplayItem, WatchedIpItem } from '../types/api';
import { api } from '../services/api';
import { escapeHtml, formatTaipeiTime } from '../utils/sanitize';

let worldRegistered = false;
function ensureWorldMapRegistered() {
  if (worldRegistered) return;
  const topo = worldTopology as unknown as Topology<{ countries: GeometryCollection }>;
  const geoJson = feature(topo, topo.objects.countries);
  echarts.registerMap('world', geoJson as unknown as Parameters<typeof echarts.registerMap>[1]);
  worldRegistered = true;
}

interface GlobalAttackMapProps {
  mapData: MapData | null;
  watchedIps: WatchedIpItem[];
  focusTarget?: { lon: number; lat: number; nonce: number } | null;
}

const DEFAULT_CENTER: [number, number] = [25, 22];
const DEFAULT_ZOOM = 1.15;

export const GlobalAttackMap: React.FC<GlobalAttackMapProps> = ({
  mapData,
  watchedIps,
  focusTarget,
}) => {
  const chartRef = useRef<HTMLDivElement | null>(null);
  const instanceRef = useRef<echarts.ECharts | null>(null);
  const [zoom, setZoom] = useState(DEFAULT_ZOOM);
  const [center, setCenter] = useState<[number, number]>(DEFAULT_CENTER);
  const [expanded, setExpanded] = useState(false);
  const [isHidden, setIsHidden] = useState(() => document.hidden);

  useEffect(() => {
    if (!focusTarget) return;
    setMode('LIVE');
    setCenter([focusTarget.lon, focusTarget.lat]);
    setZoom(2.6);
  }, [focusTarget]);

  const plottableWatched = watchedIps.filter(
    (w): w is WatchedIpItem & { lat: number; lon: number } =>
      !w.is_private_ip && w.lat !== null && w.lon !== null
  );

  // LIVE / REPLAY 明確狀態機
  const [mode, setMode] = useState<'LIVE' | 'REPLAY'>('LIVE');
  const [replayItems, setReplayItems] = useState<MapReplayItem[]>([]);
  const [replayIdx, setReplayIdx] = useState(0);

  useEffect(() => {
    const onVis = () => setIsHidden(document.hidden);
    document.addEventListener('visibilitychange', onVis);
    return () => document.removeEventListener('visibilitychange', onVis);
  }, []);

  useEffect(() => {
    const el = chartRef.current;
    if (!el) return;
    ensureWorldMapRegistered();
    const chart = echarts.init(el);
    instanceRef.current = chart;
    const handleResize = () => chart.resize();
    window.addEventListener('resize', handleResize);
    const observer = new ResizeObserver(() => chart.resize());
    observer.observe(el);
    return () => {
      observer.disconnect();
      window.removeEventListener('resize', handleResize);
      chart.dispose();
      instanceRef.current = null;
    };
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => instanceRef.current?.resize(), 60);
    return () => window.clearTimeout(timer);
  }, [expanded]);

  // REPLAY 定時推進
  useEffect(() => {
    if (mode !== 'REPLAY' || replayItems.length === 0) return;
    const id = window.setInterval(() => {
      setReplayIdx((prev) => {
        if (prev + 1 >= replayItems.length) {
          setMode('LIVE');
          return 0;
        }
        return prev + 1;
      });
    }, 350);
    return () => window.clearInterval(id);
  }, [mode, replayItems.length]);

  // 渲染地圖圖層
  useEffect(() => {
    const chart = instanceRef.current;
    if (!chart || !mapData) return;

    const target = mapData.target;
    const animate = !isHidden;

    if (mode === 'REPLAY' && replayItems.length > 0) {
      const slice = replayItems.slice(Math.max(0, replayIdx - 10), replayIdx + 1);
      const current = replayItems[replayIdx];
      chart.setOption(
        {
          backgroundColor: 'transparent',
          tooltip: {
            trigger: 'item',
            renderMode: 'richText',
            backgroundColor: '#101b33',
            borderColor: '#1e2d4a',
            textStyle: { color: '#e6edf7', fontSize: 12 },
            formatter: (params: unknown) => {
              const p = params as { data?: { info?: string } };
              return p.data?.info ? escapeHtml(p.data.info) : '';
            },
          },
          geo: {
            map: 'world',
            roam: true,
            zoom,
            center: [25, 22],
            itemStyle: { areaColor: '#132447', borderColor: '#253d6e', borderWidth: 0.6 },
            emphasis: { itemStyle: { areaColor: '#1d3464' }, label: { show: false } },
          },
          series: [
            {
              type: 'lines',
              coordinateSystem: 'geo',
              zlevel: 2,
              effect: { show: animate, period: 1.8, trailLength: 0.35, symbol: 'circle', symbolSize: 4 },
              lineStyle: { width: 1.4, curveness: 0.25, opacity: 0.72 },
              data: slice.map((ev) => ({
                coords: [
                  [ev.lon, ev.lat],
                  [ev.target_lon, ev.target_lat],
                ],
                lineStyle: { color: ev.action === 'blocked' ? '#f43f5e' : '#f59e0b' },
                info: `${ev.country_name} (${ev.src_ip})\n${ev.attack_type_label} · ${ev.action === 'blocked' ? '已阻擋' : '僅偵測'}`,
              })),
            },
            {
              type: 'effectScatter',
              coordinateSystem: 'geo',
              zlevel: 3,
              rippleEffect: { brushType: 'stroke', scale: 4 },
              symbolSize: 8,
              data: current
                ? [
                    {
                      name: current.country_name,
                      value: [current.lon, current.lat, 1],
                      itemStyle: { color: current.action === 'blocked' ? '#f43f5e' : '#f59e0b' },
                      info: `${current.country_name} · ${current.src_ip}\n${formatTaipeiTime(current.timestamp)}`,
                    },
                  ]
                : [],
            },
            {
              type: 'effectScatter',
              coordinateSystem: 'geo',
              zlevel: 4,
              rippleEffect: { brushType: 'stroke', scale: 3.5 },
              symbolSize: 10,
              label: {
                show: true,
                position: 'bottom',
                formatter: target.label,
                color: '#22d3ee',
                fontSize: 11,
                backgroundColor: 'rgba(5,10,20,0.75)',
                padding: [2, 5],
                borderRadius: 3,
              },
              data: [
                {
                  name: target.label,
                  value: [target.lon, target.lat, 1],
                  itemStyle: { color: '#22d3ee' },
                  info: `${target.label}（保護目標）`,
                },
              ],
            },
          ],
        },
        true
      );
      return;
    }

    // LIVE 總覽模式（控制飛線數量上限 <= 16 以利 7x24 穩定性）
    const topArcs = mapData.sources.slice(0, 16);
    chart.setOption(
      {
        backgroundColor: 'transparent',
        tooltip: {
          trigger: 'item',
          renderMode: 'richText',
          backgroundColor: '#101b33',
          borderColor: '#1e2d4a',
          textStyle: { color: '#e6edf7', fontSize: 12 },
          formatter: (params: unknown) => {
            const p = params as { data?: { info?: string } };
            return p.data?.info ? escapeHtml(p.data.info) : '';
          },
        },
          geo: {
            map: 'world',
            roam: true,
            zoom,
            center,
            itemStyle: { areaColor: '#132447', borderColor: '#253d6e', borderWidth: 0.6 },
            emphasis: { itemStyle: { areaColor: '#1d3464' }, label: { show: false } },
          },
          series: [
            {
              type: 'lines',
              coordinateSystem: 'geo',
              zlevel: 1,
              effect: { show: animate, period: 5, trailLength: 0.25, symbol: 'circle', symbolSize: 3 },
              lineStyle: { width: 0.9, curveness: 0.22, opacity: 0.32 },
              data: topArcs.map((s) => ({
                coords: [
                  [s.lon, s.lat],
                  [target.lon, target.lat],
                ],
                lineStyle: { color: s.dominant_action === 'detect' ? '#f59e0b' : '#f43f5e' },
                info: `${s.country_name}${s.city ? ` · ${s.city}` : ''}\n事件: ${s.total_events}（阻擋 ${s.blocked_events} / 偵測 ${s.detect_events}）`,
              })),
            },
            {
              type: 'lines',
              coordinateSystem: 'geo',
              zlevel: 3,
              effect: { show: animate, period: 2.6, trailLength: 0.3, symbol: 'diamond', symbolSize: 5 },
              lineStyle: { width: 1.7, curveness: 0.26, opacity: 0.85, color: '#e879f9' },
              data: plottableWatched
                .filter((w) => w.has_attack || w.intel_hits.length > 0)
                .map((w) => ({
                  coords: [
                    [w.lon, w.lat],
                    [target.lon, target.lat],
                  ],
                  info: `★ 監控 IP：${w.ip} (${w.label})\n${w.country_name}${w.city ? ` · ${w.city}` : ''}\n近 24h 事件: ${w.window_total_events}（阻擋 ${w.window_blocked_events} / 放行 ${w.window_detect_events}）`,
                })),
            },
            {
              type: 'effectScatter',
              coordinateSystem: 'geo',
              zlevel: 2,
              rippleEffect: { brushType: 'stroke', scale: animate ? 3 : 1, period: 4 },
              data: mapData.sources.map((s) => ({
                name: s.country_name,
                value: [s.lon, s.lat, s.total_events],
                symbolSize: Math.min(14, Math.max(5, 4 + Math.sqrt(s.total_events))),
                itemStyle: { color: s.dominant_action === 'detect' ? '#f59e0b' : '#f43f5e' },
                info: `${s.country_name}${s.city ? ` · ${s.city}` : ''}\nIP 數: ${s.ip_count} | 事件: ${s.total_events}\n阻擋: ${s.blocked_events} / 僅偵測: ${s.detect_events}\n主要類型: ${s.top_attack_type}`,
              })),
            },
            {
              type: 'effectScatter',
              coordinateSystem: 'geo',
              zlevel: 4,
              symbol: 'diamond',
              symbolSize: 13,
              rippleEffect: { brushType: 'stroke', scale: animate ? 3.8 : 1, period: 2.8 },
              label: {
                show: true,
                position: 'top',
                formatter: (params: unknown) => {
                  const p = params as { name?: string };
                  const raw = String(p.name ?? '');
                  return raw.length > 16 ? `${raw.slice(0, 15)}…` : raw;
                },
                color: '#f5d0fe',
                fontSize: 11,
                backgroundColor: 'rgba(15,23,42,0.86)',
                borderColor: 'rgba(232,121,249,0.55)',
                borderWidth: 1,
                padding: [2, 5],
                borderRadius: 3,
              },
              data: plottableWatched.map((w) => {
                const alertState = w.has_attack || w.intel_hits.length > 0;
                const color = alertState ? '#e879f9' : '#34d399';
                const statusZh = w.has_attack
                  ? '有攻擊紀錄'
                  : w.intel_hits.length > 0
                    ? '命中惡意情資'
                    : '目前正常';
                return {
                  name: `★ ${w.label}`,
                  value: [w.lon, w.lat, w.window_total_events],
                  itemStyle: { color, borderColor: '#050a14', borderWidth: 1 },
                  label: {
                    color: alertState ? '#f5d0fe' : '#a7f3d0',
                    borderColor: alertState ? 'rgba(232,121,249,0.6)' : 'rgba(52,211,153,0.6)',
                  },
                  info: `★ 監控 IP：${w.ip} (${w.label})\n狀態：${statusZh}\n位置：${w.country_name}${w.city ? ` · ${w.city}` : ''}\n情資：${w.intel_hits.length > 0 ? w.intel_hits.join(', ') : '未命中'}\n近 24h：${w.window_total_events}（阻擋 ${w.window_blocked_events} / 放行 ${w.window_detect_events}）`,
                };
              }),
            },
            {
              type: 'effectScatter',
              coordinateSystem: 'geo',
              zlevel: 3,
              rippleEffect: { brushType: 'stroke', scale: animate ? 3.5 : 1, period: 3.5 },
              symbolSize: 10,
              label: {
                show: true,
                position: 'bottom',
                formatter: target.label,
                color: '#22d3ee',
                fontSize: 11,
                backgroundColor: 'rgba(5,10,20,0.78)',
                padding: [2, 6],
                borderRadius: 3,
              },
              data: [
                {
                  name: target.label,
                  value: [target.lon, target.lat, 1],
                  itemStyle: { color: '#22d3ee' },
                  info: `${target.label}（台灣概略座標）`,
                },
              ],
            },
          ],
        },
        true
      );
  }, [mapData, zoom, center, mode, replayItems, replayIdx, isHidden, watchedIps]);

  const handleToggleReplay = async () => {
    if (mode === 'REPLAY') {
      setMode('LIVE');
      setReplayIdx(0);
      return;
    }
    try {
      const res = await api.mapReplay('24h', 80);
      if (res.items.length > 0) {
        setReplayItems(res.items);
        setReplayIdx(0);
        setMode('REPLAY');
      }
    } catch {
      setMode('LIVE');
    }
  };

  return (
    <section className={`panel ${expanded ? 'map-expanded' : ''}`}>
      <div className="panel-header">
        <span className="panel-title">全球攻擊來源</span>
        <div className="map-legend">
          <span>
            紅色=已阻擋，黃色=僅偵測
            {plottableWatched.length > 0 ? `，菱形=監控 IP (${plottableWatched.length})` : ''}
          </span>
          <a
            href="https://db-ip.com"
            target="_blank"
            rel="noopener noreferrer"
            className="dbip-link"
          >
            IP Geolocation by DB-IP
          </a>
        </div>
      </div>

      <div className="map-container">
        <div ref={chartRef} style={{ width: '100%', height: '100%' }} />

        <div className="map-controls">
          <button
            type="button"
            className="map-ctrl-btn"
            aria-label="放大"
            onClick={() => setZoom((z) => Math.min(4, +(z + 0.35).toFixed(2)))}
          >
            +
          </button>
          <button
            type="button"
            className="map-ctrl-btn"
            aria-label="縮小"
            onClick={() => setZoom((z) => Math.max(0.85, +(z - 0.35).toFixed(2)))}
          >
            −
          </button>
          <button
            type="button"
            className="map-ctrl-btn"
            aria-label="重置視角"
            onClick={() => {
              setZoom(DEFAULT_ZOOM);
              setCenter(DEFAULT_CENTER);
            }}
          >
            ↻
          </button>
          <button
            type="button"
            className="map-ctrl-btn"
            aria-label="展開地圖"
            onClick={() => setExpanded((e) => !e)}
          >
            ⛶
          </button>
        </div>

        <div className="map-replay-bar">
          <button
            type="button"
            className={`replay-btn ${mode === 'REPLAY' ? 'playing' : ''}`}
            onClick={handleToggleReplay}
          >
            {mode === 'REPLAY' ? '❚❚ 停止重放' : '▶ 重放攻擊來源'}
          </button>
          {mode === 'REPLAY' && replayItems[replayIdx] && (
            <span className="replay-meta tabular">
              {replayIdx + 1}/{replayItems.length} · {formatTaipeiTime(replayItems[replayIdx].timestamp)}
            </span>
          )}
          {mode === 'LIVE' && mapData && mapData.excluded_private_events > 0 && (
            <span className="replay-meta tabular">已排除內網事件 {mapData.excluded_private_events} 筆</span>
          )}
        </div>
      </div>
    </section>
  );
};
