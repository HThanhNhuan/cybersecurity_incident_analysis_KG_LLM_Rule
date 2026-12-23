/**
 * Local storage manager for recently inspected Generation Run IDs.
 * Strictly persists run identifiers only (string[]).
 * No business data, execution traces, evidence, or responses are cached.
 */

const STORAGE_KEY = 'recent_run_ids';
const MAX_RECENT_IDS = 20;

export function getRecentRunIds(): string[] {
  if (typeof window === 'undefined' || !window.localStorage) {
    return [];
  }
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return parsed.filter((id): id is string => typeof id === 'string' && id.trim().length > 0);
    }
    return [];
  } catch {
    return [];
  }
}

export function addRecentRunId(id: string): string[] {
  if (!id || typeof id !== 'string') return getRecentRunIds();
  const trimmed = id.trim();
  if (!trimmed) return getRecentRunIds();

  const current = getRecentRunIds();
  // Deduplicate and place at front (most recent first)
  const updated = [trimmed, ...current.filter((item) => item !== trimmed)].slice(0, MAX_RECENT_IDS);

  if (typeof window !== 'undefined' && window.localStorage) {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(updated));
    } catch {
      // Storage unavailable or quota exceeded; failsafe
    }
  }

  return updated;
}

export function removeRecentRunId(id: string): string[] {
  if (!id) return getRecentRunIds();
  const current = getRecentRunIds();
  const updated = current.filter((item) => item !== id.trim());

  if (typeof window !== 'undefined' && window.localStorage) {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(updated));
    } catch {
      // Failsafe
    }
  }

  return updated;
}

export function clearRecentRunIds(): void {
  if (typeof window !== 'undefined' && window.localStorage) {
    try {
      window.localStorage.removeItem(STORAGE_KEY);
    } catch {
      // Failsafe
    }
  }
}

