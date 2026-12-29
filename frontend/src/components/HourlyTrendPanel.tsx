import React, { useEffect, useRef } from 'react';
import * as echarts from 'echarts';
import type { HourlyTrendPoint } from '../types/api';
import { escapeHtml, formatTaipeiHour } from '../utils/sanitize';

interface HourlyTrendPanelProps {
  points: HourlyTrendPoint[];
}

export const HourlyTrendPanel: React.FC<HourlyTrendPanelProps> = ({ points }) => {
  const chartRef = useRef<HTMLDivElement | null>(null);
  const instanceRef = useRef<echarts.ECharts | null>(null);

  useEffect(() => {
    const el = chartRef.current;
    if (!el) return;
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
    const chart = instanceRef.current;
    if (!chart) return;
    const labels = points.map((p) => formatTaipeiHour(p.bucket_hour));
    chart.setOption({
      grid: { top: 18, right: 16, bottom: 24, left: 42 },
      tooltip: {
        trigger: 'axis',
        renderMode: 'richText',
        backgroundColor: '#101b33',
        borderColor: '#1e2d4a',
        textStyle: { color: '#e6edf7', fontSize: 12 },
        formatter: (params: unknown) => {
          const list = Array.isArray(params) ? params : [params];
          const first = list[0] as { dataIndex?: number } | undefined;
          const idx = first?.dataIndex ?? -1;
          const pt = points[idx];
          if (!pt) return '';
          return escapeHtml(
            `${formatTaipeiHour(pt.bucket_hour)}\n請求: ${pt.requests}\n阻擋: ${pt.blocked}\n僅偵測: ${pt.detect}\n阻擋率: ${pt.block_rate_pct.toFixed(2)}%`
          );
        },
      },
      xAxis: {
        type: 'category',
        boundaryGap: false,
        data: labels,
        axisLine: { lineStyle: { color: '#1e2d4a' } },
        axisLabel: { color: '#94a3b8', fontSize: 11, interval: 3 },
      },
      yAxis: {
        type: 'value',
        min: 0,
        axisLabel: { color: '#94a3b8', fontSize: 11 },
        splitLine: { lineStyle: { color: 'rgba(30,45,74,0.55)' } },
      },
      series: [
        {
          name: '請求',
          type: 'line',
          smooth: true,
          showSymbol: false,
          lineStyle: { color: '#a855f7', width: 2 },
          areaStyle: {
            color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
              { offset: 0, color: 'rgba(168,85,247,0.22)' },
              { offset: 1, color: 'rgba(168,85,247,0.01)' },
            ]),
          },
          data: points.map((p) => p.requests),
        },
        {
          name: '阻擋',
          type: 'line',
          smooth: true,
          showSymbol: false,
          lineStyle: { color: '#22d3ee', width: 2 },
          areaStyle: {
            color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
              { offset: 0, color: 'rgba(34,211,238,0.20)' },
              { offset: 1, color: 'rgba(34,211,238,0.01)' },
            ]),
          },
          data: points.map((p) => p.blocked),
        },
      ],
    });
  }, [points]);

  return (
    <section className="panel">
      <div className="panel-header">
        <span className="panel-title">24 小時趨勢</span>
        <div className="map-legend">
          <span style={{ color: '#c084fc' }}>● 請求</span>
          <span style={{ color: '#22d3ee' }}>● 阻擋</span>
          <span style={{ color: '#64748b' }}>(每小時)</span>
        </div>
      </div>
      <div className="panel-body" style={{ paddingTop: 4 }}>
        <div ref={chartRef} style={{ width: '100%', height: '100%' }} />
      </div>
    </section>
  );
};
