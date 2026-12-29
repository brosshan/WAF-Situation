import React from 'react';
import type { RankingDim, RankingItem } from '../types/api';

const TABS: Array<{ key: RankingDim; label: string }> = [
  { key: 'country', label: '國家' },
  { key: 'ip', label: 'IP' },
  { key: 'site', label: '網站' },
  { key: 'path', label: '路徑' },
  { key: 'rule', label: '規則' },
  { key: 'tool', label: '工具' },
];

interface TopRankingsPanelProps {
  activeDim: RankingDim;
  items: RankingItem[];
  maskEnabled: boolean;
  onChangeDim: (dim: RankingDim) => void;
  onSelectItem: (dim: RankingDim, item: RankingItem) => void;
}

export const TopRankingsPanel: React.FC<TopRankingsPanelProps> = ({
  activeDim,
  items,
  maskEnabled,
  onChangeDim,
  onSelectItem,
}) => {
  const maxVal = items.length > 0 ? Math.max(...items.map((i) => i.count), 1) : 1;

  return (
    <section className="panel">
      <div className="panel-header">
        <span className="panel-title">Top 排行</span>
        <div className="tab-group">
          {TABS.map((t) => (
            <button
              key={t.key}
              type="button"
              className={`tab-btn ${activeDim === t.key ? 'active' : ''}`}
              onClick={() => onChangeDim(t.key)}
            >
              {t.label}
            </button>
          ))}
        </div>
      </div>
      <div className="panel-body">
        <div className="scroll-list">
          {items.length === 0 ? (
            <div style={{ color: '#64748b', textAlign: 'center', marginTop: 24 }}>
              近 24 小時無排行資料
            </div>
          ) : (
            items.map((item) => {
              const label =
                activeDim === 'site' && maskEnabled && item.masked_label ? item.masked_label : item.label;
              const widthPct = Math.max(4, Math.round((item.count / maxVal) * 100));
              return (
                <button
                  key={`${activeDim}-${item.key}`}
                  type="button"
                  className="rank-row"
                  onClick={() => onSelectItem(activeDim, item)}
                  title={item.label}
                >
                  <span className="rank-num tabular">{String(item.rank).padStart(2, '0')}</span>
                  <span
                    className={`rank-label ${activeDim === 'site' && maskEnabled ? 'site-masked' : ''}`}
                  >
                    {label}
                  </span>
                  <span className="rank-track">
                    <span className="rank-bar" style={{ width: `${widthPct}%`, display: 'block' }} />
                  </span>
                  <span className="rank-val tabular">{item.count}</span>
                </button>
              );
            })
          )}
        </div>
      </div>
    </section>
  );
};
