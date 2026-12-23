import type {
  Aw08TabDefinition,
  Aw08TabId,
  NumericInspectionResult,
  PillVariant,
  SafeRatioResult,
} from '@/types/aw08Research';

export const AW08_TABS: readonly Aw08TabDefinition[] = [
  { id: 'tab01', code: 'T01', label: 'Experiment Registry', subtitle: 'RQ Map & CTI Extraction' },
  { id: 'tab02', code: 'T02', label: 'Knowledge Graph', subtitle: 'ER, Topology & Explorer' },
  { id: 'tab03', code: 'T03', label: 'LLM & Grounding', subtitle: 'Pilot, Stability & Repair' },
  { id: 'tab04', code: 'T04', label: 'Baselines & Ablation', subtitle: 'Retrieval, KG-4A & 4.4B' },
  { id: 'tab05', code: 'T05', label: 'Rule Engineering', subtitle: 'Rule-5, Robustness & Parity' },
  { id: 'tab06', code: 'T06', label: 'Evidence & Reproducibility', subtitle: 'Audit, Hashes & Invariants' },
] as const;

export const AW08_TAB_LABELS: Record<Aw08TabId, string> = {
  tab01: 'T01 · Experiment Registry',
  tab02: 'T02 · Knowledge Graph',
  tab03: 'T03 · LLM & Grounding',
  tab04: 'T04 · Baselines & Ablation',
  tab05: 'T05 · Rule Engineering',
  tab06: 'T06 · Evidence & Reproducibility',
};

/** Exact status-to-pill lookup map (prevents substring UNAVAILABLE -> AVAILABLE bugs). */
export const STATUS_CLASS_MAP: Readonly<Record<string, PillVariant>> = {
  RECALCULATION_CONFIRMED: 'ok',
  VERIFIED_MATCH: 'ok',
  VERIFIED: 'ok',
  VERIFIED_AGAINST_MANUSCRIPT: 'ok',
  PRIMARY_EVIDENCE: 'ok',
  HISTORICAL_RECORDED: 'ok',
  OFFICIAL_ELIGIBLE: 'ok',
  PARITY_VERIFIED_WITH_CANONICAL_TS: 'ok',
  MATCH: 'ok',
  PERMITTED: 'ok',
  BLOCKED: 'ok',
  AVAILABLE: 'ok',
  TRUE_POSITIVE: 'ok',
  TRUE_NEGATIVE: 'ok',
  SAME_CONTEXT_SAME_RULE: 'ok',
  COMPLETED: 'ok',
  OPERATIONAL: 'ok',

  DERIVED_FROM_SOURCE_COUNTS: 'info',
  FINGERPRINT_COMPUTED: 'info',
  FORMALLY_ESTABLISHED: 'info',
  INFERENCE: 'info',
  DIAGNOSTIC_ONLY: 'info',
  DIFFERENT_CONTEXT_SAME_RULE: 'info',
  PROPOSED_THESIS_RQ: 'info',
  SUPPORTING_EVIDENCE: 'info',
  THESIS_ERRATA_STAGED: 'info',
  EXECUTED_CONTROLLED_ABLATION: 'info',
  REFERENCE: 'info',

  RECORDED_ONLY: 'warn',
  PARTIALLY_EVALUATED: 'warn',
  INCOMPLETE_EXECUTION: 'warn',
  DEFERRED: 'warn',
  DEFERRED_EXPERIMENT: 'warn',
  PARTIAL: 'warn',
  UNRESOLVED: 'warn',
  PENDING_THESIS_CONFIRMATION: 'warn',
  PENDING_THESIS_RECONCILIATION: 'warn',
  EXECUTED_CONTROLLED_AND_INCOMPLETE_PILOT: 'warn',
  HISTORICAL_ALIAS_REVOKED: 'warn',
  NEEDS_REVISION: 'warn',
  DISCREPANCY_PRESERVED: 'warn',

  RECALCULATION_DISCREPANT: 'danger',
  NOT_ELIGIBLE: 'danger',
  WITHHELD: 'danger',
  UNAVAILABLE: 'danger',
  GROUND_TRUTH_UNAVAILABLE: 'danger',
  FAILED: 'danger',
  GENERATION_FAILED: 'danger',
  FALSE_POSITIVE: 'danger',
  MISSED_POSITIVE: 'danger',
  BOTH_ARMS_FAILED: 'danger',
  HASH_MISSING: 'danger',
  MISMATCH: 'danger',

  NOT_RECORDED: 'muted',
  NOT_APPLICABLE: 'muted',
  NOT_EVALUATED: 'muted',
  CONCEPTUAL_NOT_EXECUTED: 'muted',
  UNKNOWN: 'muted',
};

export function badgeClass(status: string | null | undefined): PillVariant {
  if (typeof status !== 'string') return 'muted';
  const norm = status.trim().toUpperCase().replace(/\s+/g, '_');
  return STATUS_CLASS_MAP[norm] ?? 'muted';
}

export interface NumericOpts {
  min?: number;
  max?: number;
  missingDisplay?: string;
}

export function inspectNumericState(val: unknown, opts: NumericOpts = {}): NumericInspectionResult {
  const missingDisplay = opts.missingDisplay ?? 'MISSING';
  if (val === null || val === undefined || typeof val === 'boolean') {
    return { ok: false, value: null, reason: 'null_or_bool', display: missingDisplay };
  }
  if (typeof val === 'string') {
    const trimmed = val.trim();
    if (!trimmed) {
      return { ok: false, value: null, reason: 'blank_string', display: missingDisplay };
    }
    const parsed = Number(trimmed);
    if (!Number.isFinite(parsed)) {
      return { ok: false, value: null, reason: 'non_finite_string', display: 'INVALID' };
    }
    val = parsed;
  }
  if (typeof val !== 'number' || !Number.isFinite(val)) {
    return { ok: false, value: null, reason: 'non_finite', display: Number.isNaN(val) ? 'INVALID' : missingDisplay };
  }
  const min = opts.min ?? -Infinity;
  const max = opts.max ?? Infinity;
  if (val < min || val > max) {
    return { ok: false, value: null, reason: 'out_of_range', display: `OUT_OF_RANGE (${val})` };
  }
  return { ok: true, value: val, reason: 'ok', display: String(val) };
}

export function safeRatio(num: unknown, den: unknown): SafeRatioResult {
  const n = inspectNumericState(num);
  const d = inspectNumericState(den);
  if (!n.ok || !d.ok || n.value === null || d.value === null) {
    return { ok: false, value: null, reason: 'invalid_operand', display: 'MISSING' };
  }
  if (d.value === 0) {
    return { ok: false, value: null, reason: 'zero_denominator', display: 'N/A (0 denom)' };
  }
  const res = n.value / d.value;
  if (!Number.isFinite(res)) {
    return { ok: false, value: null, reason: 'non_finite_ratio', display: 'INVALID' };
  }
  return { ok: true, value: res, reason: 'ok', display: res.toFixed(4) };
}

export function fmtNum(v: unknown, decimals = 4, opts: NumericOpts = {}): string {
  const st = inspectNumericState(v, opts);
  if (!st.ok || st.value === null) return st.display;
  return st.value.toFixed(decimals);
}

export function fmtPct(v: unknown, decimals = 1, opts: NumericOpts = {}): string {
  const st = inspectNumericState(v, { min: opts.min ?? 0, max: opts.max ?? 1, ...opts });
  if (!st.ok || st.value === null) return st.display;
  return `${(st.value * 100).toFixed(decimals)}%`;
}

export function fmtInt(v: unknown, opts: NumericOpts = {}): string {
  const st = inspectNumericState(v, opts);
  if (!st.ok || st.value === null) return st.display;
  return Math.round(st.value).toLocaleString('en-US');
}

export function isValidTabId(raw: unknown): raw is Aw08TabId {
  return typeof raw === 'string' && AW08_TABS.some((t) => t.id === raw);
}

export function clampChartUnitFraction(val: unknown): number | null {
  const st = inspectNumericState(val, { min: 0, max: 1 });
  return st.ok ? st.value : null;
}

export function formatKeyLabel(key: string): string {
  return key.replace(/_/g, ' ').toUpperCase();
}

export function formatKvValue(val: unknown): string {
  if (val === null || val === undefined) return 'null (not recorded)';
  if (Array.isArray(val)) return val.length ? val.map((x) => String(x)).join(', ') : '[]';
  if (typeof val === 'object') return JSON.stringify(val);
  return String(val);
}
