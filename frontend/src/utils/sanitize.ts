/**
 * XSS 防護、安全連結驗證、遮罩與台灣時區格式化工具。
 */

const HTML_ESCAPE_MAP: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
};

/** 嚴格轉義所有來自 WAF 日誌或外部來源之字串，專供 ECharts Tooltip HTML 安全渲染。 */
export function escapeHtml(value: unknown): string {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => HTML_ESCAPE_MAP[ch] ?? ch);
}

/** 僅允許 http:// 或 https:// 外部連結，阻擋 javascript: / data: 等危險協定。 */
export function isSafeHttpUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

export function displaySite(domain: string, maskedLabel: string, maskEnabled: boolean): string {
  return maskEnabled ? maskedLabel : domain;
}

const taipeiDateTimeFmt = new Intl.DateTimeFormat('zh-TW', {
  timeZone: 'Asia/Taipei',
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hour12: false,
});

const taipeiTimeFmt = new Intl.DateTimeFormat('zh-TW', {
  timeZone: 'Asia/Taipei',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hour12: false,
});

const taipeiHourFmt = new Intl.DateTimeFormat('zh-TW', {
  timeZone: 'Asia/Taipei',
  hour: '2-digit',
  minute: '2-digit',
  hour12: false,
});

export function formatTaipeiDateTime(isoOrDate: string | Date): string {
  const d = typeof isoOrDate === 'string' ? new Date(isoOrDate) : isoOrDate;
  if (Number.isNaN(d.getTime())) return '--';
  return taipeiDateTimeFmt.format(d);
}

export function formatTaipeiTime(isoOrDate: string | Date | null): string {
  if (!isoOrDate) return '--:--:--';
  const d = typeof isoOrDate === 'string' ? new Date(isoOrDate) : isoOrDate;
  if (Number.isNaN(d.getTime())) return '--:--:--';
  return taipeiTimeFmt.format(d);
}

export function formatTaipeiHour(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '--:--';
  return taipeiHourFmt.format(d);
}

export function severityLabel(severity: string): string {
  if (severity === 'high') return '高';
  if (severity === 'medium') return '中';
  return '低';
}
