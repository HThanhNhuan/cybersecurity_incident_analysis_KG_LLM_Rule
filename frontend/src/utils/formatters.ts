/**
 * Display-only formatting helpers for the SigmaGen Demonstrator UI.
 *
 * SCIENTIFIC NULL RULE:
 * null !== 0
 * undefined !== 0
 * Zero is a legitimate scientific value and must never be converted to '—'.
 */

export function formatTimestamp(iso?: string | null): string {
  if (!iso || typeof iso !== 'string') return '—';
  try {
    const d = new Date(iso);
    if (isNaN(d.getTime())) return iso;
    // Format: YYYY-MM-DD HH:mm:ss UTC
    return d.toISOString().replace('T', ' ').substring(0, 19) + ' UTC';
  } catch {
    return iso;
  }
}

export function formatDuration(ms?: number | null): string {
  if (ms === null || ms === undefined) return '—';
  if (ms === 0) return '0ms';
  if (ms < 1000) return `${Math.round(ms)}ms`;
  if (ms < 60000) return `${(ms / 1000).toFixed(2)}s`;
  const minutes = Math.floor(ms / 60000);
  const seconds = Math.floor((ms % 60000) / 1000);
  return `${minutes}m ${seconds}s`;
}

export function formatCount(val?: number | null): string {
  if (val === null || val === undefined) return '—';
  return val.toLocaleString('en-US');
}

export function formatScientificMetric(val?: number | null, decimals: number = 4): string {
  if (val === null || val === undefined) return '—';
  return val.toFixed(decimals);
}

export function formatPercent(val?: number | null, decimals: number = 1): string {
  if (val === null || val === undefined) return '—';
  const pct = val <= 1 && val >= 0 ? val * 100 : val;
  return `${pct.toFixed(decimals)}%`;
}

export function formatNullable(val?: unknown, fallback: string = '—'): string {
  if (val === null || val === undefined || val === '') return fallback;
  return String(val);
}

