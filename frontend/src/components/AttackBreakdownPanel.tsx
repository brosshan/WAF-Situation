import React, { useEffect, useRef } from 'react';
import * as echarts from 'echarts';
import type { CategorySlice } from '../types/api';
import { escapeHtml } from '../utils/sanitize';

const CATEGORY_COLORS = ['#f43f5e', '#f59e0b', '#22d3ee', '#a855f7', '#3b82f6', '#10b981'];

interface AttackBreakdownPanelProps {
  total: number;
  categories: CategorySlice[];
  severity: { high: number; medium: number; low: number };
  onSelectCategory: (attackType: string) => void;
  onSelectSeverity: (severity: string) => void;
}

export const AttackBreakdownPanel: React.FC<AttackBreakdownPanelProps> = ({
  total,
  categories,
  severity,
  onSelectCategory,
  onSelectSeverity,
}) => {
  const chartRef = useRef<HTMLDivElement | null>(null);
  const instanceRef = useRef<echarts.ECharts | null>(null);
  const onSelectCategoryRef = useRef(onSelectCategory);
  onSelectCategoryRef.current = onSelectCategory;

  useEffect(() => {
    const el = chartRef.current;
    if (!el) return;
    const chart = echarts.init(el);
    instanceRef.current = chart;

    const handleResize = () => chart.resize();
    window.addEventListener('resize', handleResize);
    const observer = new ResizeObserver(() => chart.resize());
    observer.observe(el);

    chart.on('click', (params: echarts.ECElementEvent) => {
      const data = params.data as { key?: string } | null | undefined;
      if (data && typeof data === 'object' && data.key) {
        onSelectCategoryRef.current(data.key);
      }
    });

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
    chart.setOption(
      {
        title: {
          text: String(total),
          subtext: '件',
          left: 'center',
          top: '33%',
          itemGap: 2,
          textStyle: { fontSize: 22, fontWeight: 700, color: '#e6edf7' },
          subtextStyle: { fontSize: 11, color: '#94a3b8' },
        },
        tooltip: {
          trigger: 'item',
          renderMode: 'richText',
          backgroundColor: '#101b33',
          borderColor: '#1e2d4a',
          textStyle: { color: '#e6edf7', fontSize: 12 },
          formatter: (params: unknown) => {
            const p = params as {
              data?: { name: string; value: number; pct: number; blk: number; det: number };
            };
            const d = p.data;
            if (!d) return '';
            return `${escapeHtml(d.name)}\n件數: ${d.value} (${d.pct.toFixed(1)}%)\n阻擋: ${d.blk} / 僅偵測: ${d.det}`;
          },
        },
        series: [
          {
            name: '攻擊類型',
            type: 'pie',
            radius: ['62%', '86%'],
            center: ['50%', '50%'],
            avoidLabelOverlap: false,
            label: { show: false },
            labelLine: { show: false },
            itemStyle: { borderColor: '#0b1324', borderWidth: 2 },
            data: categories.map((c, idx) => ({
              key: c.key,
              name: c.label,
              value: c.count,
              pct: c.pct,
              blk: c.blocked_count,
              det: c.detect_count,
              itemStyle: { color: CATEGORY_COLORS[idx % CATEGORY_COLORS.length] },
            })),
          },
        ],
      },
      true
    );
    chart.resize();
  }, [categories, total]);

  return (
    <section className="panel">
      <div className="panel-header">
        <span className="panel-title">攻擊類型佔比</span>
        <span className="panel-hint">全部事件</span>
      </div>
      <div className="panel-body">
        <div className="donut-row">
          <div ref={chartRef} className="donut-chart" />
          <div className="cat-legend">
            {categories.map((c, idx) => (
              <button
                key={c.key}
                type="button"
                className="cat-item"
                onClick={() => onSelectCategory(c.key)}
                title={`${c.label}：${c.count} 件`}
              >
                <span className="cat-name">
                  <span
                    className="cat-dot"
                    style={{ background: CATEGORY_COLORS[idx % CATEGORY_COLORS.length] }}
                  />
                  {c.label}
                </span>
                <span className="tabular" style={{ color: '#cbd5e1', flexShrink: 0 }}>
                  {c.pct.toFixed(1)}%
                </span>
              </button>
            ))}
          </div>
        </div>

        <div className="severity-strip">
          <button type="button" className="sev-box high" onClick={() => onSelectSeverity('high')}>
            <span>高風險</span>
            <strong className="tabular">{severity.high}</strong>
          </button>
          <button type="button" className="sev-box medium" onClick={() => onSelectSeverity('medium')}>
            <span>中風險</span>
            <strong className="tabular">{severity.medium}</strong>
          </button>
          <button type="button" className="sev-box low" onClick={() => onSelectSeverity('low')}>
            <span>低風險</span>
            <strong className="tabular">{severity.low}</strong>
          </button>
        </div>
      </div>
    </section>
  );
};
