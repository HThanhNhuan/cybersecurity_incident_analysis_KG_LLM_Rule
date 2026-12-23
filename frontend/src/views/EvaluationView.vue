<script setup lang="ts">
import { ref, computed, onMounted, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  Activity,
  PlayCircle,
  CheckCircle2,
  ShieldAlert,
  AlertOctagon,
  AlertTriangle,
  HelpCircle,
  Layers,
  Terminal,
  FileCode,
  RotateCcw,
  Copy,
  Check,
  ChevronRight,
  Loader2,
  Slash,
} from 'lucide-vue-next';

import CompactModuleHeader from '@/components/common/CompactModuleHeader.vue';
import CenteredDetailModal from '@/components/common/CenteredDetailModal.vue';
import PrimaryButton from '@/components/common/PrimaryButton.vue';
import SecondaryButton from '@/components/common/SecondaryButton.vue';
import MetricCard from '@/components/common/MetricCard.vue';
import PanelCard from '@/components/common/PanelCard.vue';
import StatusBadge from '@/components/common/StatusBadge.vue';
import CodeViewer from '@/components/common/CodeViewer.vue';
import ErrorPanel from '@/components/common/ErrorPanel.vue';
import LoadingSkeleton from '@/components/common/LoadingSkeleton.vue';
import ConfusionMatrix from '@/components/evaluation/ConfusionMatrix.vue';

import { useEvaluationWorkbenchStore, type WorkbenchTab } from '@/stores/evaluationWorkbench';
import { evaluateGroundTruthGate } from '@/utils/evaluationGate';
import { evaluationService } from '@/services/evaluationService';
import { ruleService } from '@/services/ruleService';
import { formatTimestamp, formatScientificMetric, formatCount } from '@/utils/formatters';
import { getExecutionOriginPresentation, resolveRuleOriginKey } from '@/utils/executionPresentation';
import { normalizeEventOutcomeRecord, type NormalizedEventOutcome } from '@/utils/eventOutcomeAdapter';
import type { ReplayRunResponse } from '@/types/replay';
import type { EvaluationEventDetailResponse, EvaluationRunResponse } from '@/types/evaluation';
import type { RuleDetailResponse, RuleSummaryResponse } from '@/types/rules';

const route = useRoute();
const router = useRouter();
const store = useEvaluationWorkbenchStore();

// Local Rule ID input & Searchable Rule Selector
const localRuleIdInput = ref('');
const ruleCatalogSearch = ref('');
const ruleDropdownOpen = ref(false);
const ruleHighlightIndex = ref(0);
const expandedReplayOutcomeIndex = ref<number | null>(null);
const availableRules = ref<RuleSummaryResponse[]>([]);
const availableRulesLoading = ref(false);
const copiedRuleId = ref(false);
const copiedReplayId = ref(false);
const copiedEvalId = ref(false);

// Centered 4-Tab Result Modals (Ground Truth Evaluation & Telemetry Replay)
const evalResultModalOpen = ref(false);
const evalResultModalTab = ref<'overview' | 'metrics' | 'events' | 'evidence'>('overview');
const evalModalTabs = [
  { id: 'overview', label: 'Overview' },
  { id: 'metrics', label: 'Confusion Matrix & Metrics' },
  { id: 'events', label: 'Event-Level Analysis' },
  { id: 'evidence', label: 'Evidence & Reproducibility' },
];

const replayResultModalOpen = ref(false);
const replayResultModalTab = ref<'overview' | 'matches' | 'diagnostics' | 'artifacts'>('overview');
const replayModalTabs = [
  { id: 'overview', label: 'Overview' },
  { id: 'matches', label: 'Match Results' },
  { id: 'diagnostics', label: 'Execution Diagnostics' },
  { id: 'artifacts', label: 'Evidence & Artifacts' },
];

// Selected Rule Metadata & Event-Level Inspector state
const selectedRuleMeta = ref<RuleDetailResponse | null>(null);
const selectedRuleLoading = ref(false);
let ruleMetaRequestSeq = 0;
const inspectedEventDetail = ref<EvaluationEventDetailResponse | null>(null);
const inspectedEventLoading = ref(false);
const inspectedEventError = ref<string | null>(null);
const inspectedEventId = ref<string | null>(null);

async function loadSelectedRuleMeta(ruleId: string): Promise<void> {
  const cleanId = ruleId.trim();
  const seq = ++ruleMetaRequestSeq;
  if (!cleanId) {
    selectedRuleMeta.value = null;
    selectedRuleLoading.value = false;
    return;
  }
  selectedRuleLoading.value = true;
  try {
    const detail = await ruleService.get(cleanId);
    if (seq !== ruleMetaRequestSeq) return;
    selectedRuleMeta.value = detail;
  } catch {
    if (seq !== ruleMetaRequestSeq) return;
    selectedRuleMeta.value = null;
  } finally {
    if (seq === ruleMetaRequestSeq) {
      selectedRuleLoading.value = false;
    }
  }
}

function normalizeRouteQuery(canonicalRuleId: string, tabOverride?: WorkbenchTab): void {
  const nextQuery: Record<string, any> = { ...route.query };
  delete nextQuery.rule_id;
  if (canonicalRuleId) {
    nextQuery.ruleId = canonicalRuleId;
  } else {
    delete nextQuery.ruleId;
  }
  if (tabOverride) {
    nextQuery.tab = tabOverride;
  }
  const sameRule = route.query.ruleId === nextQuery.ruleId && route.query.rule_id === undefined;
  const sameTab = !tabOverride || route.query.tab === tabOverride;
  if (!sameRule || !sameTab) {
    router.replace({ query: nextQuery });
  }
}

// Initialize from canonical ?ruleId=... (supporting legacy ?rule_id=...) & ?tab=...
onMounted(() => {
  const queryRuleId = (route.query.ruleId || route.query.rule_id) as string | undefined;
  const queryTab = route.query.tab;
  const validTab = queryTab === 'evaluation' || queryTab === 'replay' ? queryTab : undefined;

  if (validTab) {
    store.setActiveTab(validTab);
  }

  if (typeof queryRuleId === 'string' && queryRuleId.trim()) {
    const sanitized = queryRuleId.trim();
    localRuleIdInput.value = sanitized;
    store.setRuleId(sanitized);
    void loadSelectedRuleMeta(sanitized);
    if (route.query.rule_id !== undefined || !route.query.ruleId) {
      normalizeRouteQuery(sanitized, validTab);
    }
  } else if (store.ruleId) {
    localRuleIdInput.value = store.ruleId;
    void loadSelectedRuleMeta(store.ruleId);
  }

  void store.loadDatasets();
  if (import.meta.env.MODE !== 'test' || (ruleService.list as any)?.mock) {
    void loadAvailableRules();
  }
});

async function loadAvailableRules(): Promise<void> {
  availableRulesLoading.value = true;
  try {
    const resp = await ruleService.list({ limit: 100, offset: 0 });
    availableRules.value = resp.items || [];
  } catch {
    availableRules.value = [];
  } finally {
    availableRulesLoading.value = false;
  }
}

const filteredAvailableRules = computed(() => {
  const q = ruleCatalogSearch.value.trim().toLowerCase();
  if (!q) return availableRules.value;
  return availableRules.value.filter(
    (r) =>
      r.title.toLowerCase().includes(q) ||
      r.logical_rule_id.toLowerCase().includes(q) ||
      `v${r.version}`.toLowerCase().includes(q) ||
      r.id.toLowerCase().includes(q)
  );
});

const selectedCatalogRule = computed<RuleSummaryResponse | null>(() => {
  if (!store.ruleId) return null;
  return availableRules.value.find((r) => r.id === store.ruleId) ?? null;
});

function getRuleOriginBadgeLabel(rule: RuleSummaryResponse): string {
  const key = resolveRuleOriginKey(rule);
  return getExecutionOriginPresentation(key).key;
}

function onSelectRuleFromCatalog(ruleId: string): void {
  if (!ruleId) return;
  ruleDropdownOpen.value = false;
  expandedReplayOutcomeIndex.value = null;
  localRuleIdInput.value = ruleId;
  handleApplyRuleId();
}

function handleRuleComboboxKeydown(e: KeyboardEvent): void {
  const list = filteredAvailableRules.value;
  if (e.key === 'Escape') {
    ruleDropdownOpen.value = false;
    return;
  }
  if (!ruleDropdownOpen.value && (e.key === 'ArrowDown' || e.key === 'Enter')) {
    ruleDropdownOpen.value = true;
    ruleHighlightIndex.value = 0;
    return;
  }
  if (!list.length) return;
  if (e.key === 'ArrowDown') {
    e.preventDefault();
    ruleHighlightIndex.value = (ruleHighlightIndex.value + 1) % list.length;
  } else if (e.key === 'ArrowUp') {
    e.preventDefault();
    ruleHighlightIndex.value = (ruleHighlightIndex.value - 1 + list.length) % list.length;
  } else if (e.key === 'Enter' && ruleDropdownOpen.value) {
    e.preventDefault();
    const chosen = list[ruleHighlightIndex.value];
    if (chosen) onSelectRuleFromCatalog(chosen.id);
  }
}

const selectedEvidenceCard = computed<Record<string, any> | null>(() => {
  const card = store.selectedEvaluation?.evidence_card_json;
  return card && typeof card === 'object' ? (card as Record<string, any>) : null;
});

const eventResultsList = computed<Record<string, any>[]>(() => {
  const list = selectedEvidenceCard.value?.event_results;
  return Array.isArray(list) ? list : [];
});

async function inspectEvaluatedEvent(evRow: Record<string, any>): Promise<void> {
  const evalId = store.selectedEvaluation?.id;
  const evId = String(evRow.event_id || '');
  if (!evalId || !evId) return;
  inspectedEventId.value = evId;
  inspectedEventDetail.value = null;
  inspectedEventError.value = null;
  inspectedEventLoading.value = true;
  try {
    inspectedEventDetail.value = await evaluationService.getEventDetail(evalId, evId);
  } catch (err: any) {
    inspectedEventError.value = err?.message || 'Unable to load authoritative event telemetry details.';
  } finally {
    inspectedEventLoading.value = false;
  }
}

function closeEventInspector(): void {
  inspectedEventId.value = null;
  inspectedEventDetail.value = null;
  inspectedEventError.value = null;
}

function onSelectApprovedDataset(datasetId: string): void {
  store.selectedDatasetId = datasetId;
  const match = store.datasets.find((d) => d.dataset_id === datasetId);
  store.selectedDatasetVersion = match ? match.version : '';
}

// Watch query changes for canonical ruleId and legacy rule_id
watch(
  () => [route.query.ruleId, route.query.rule_id] as const,
  ([newRuleId, newRule_id], oldVals) => {
    const oldRule_id = oldVals?.[1];
    const legacyChanged = typeof newRule_id === 'string' && newRule_id.trim() && newRule_id !== oldRule_id;
    const raw = (legacyChanged ? newRule_id : newRuleId || newRule_id) as string | undefined;
    if (typeof raw === 'string' && raw.trim()) {
      const sanitized = raw.trim();
      if (sanitized !== store.ruleId || sanitized !== localRuleIdInput.value) {
        localRuleIdInput.value = sanitized;
        closeEventInspector();
        store.setRuleId(sanitized);
        void loadSelectedRuleMeta(sanitized);
      }
      if (route.query.rule_id !== undefined || route.query.ruleId !== sanitized) {
        normalizeRouteQuery(sanitized);
      }
    }
  }
);

watch(
  () => store.selectedEvaluation?.id,
  () => {
    closeEventInspector();
  }
);

watch(
  () => store.ruleId,
  (nextRuleId) => {
    closeEventInspector();
    if (nextRuleId && selectedRuleMeta.value?.id !== nextRuleId) {
      void loadSelectedRuleMeta(nextRuleId);
    } else if (!nextRuleId) {
      selectedRuleMeta.value = null;
    }
  }
);

watch(
  () => route.query.tab,
  (newTab) => {
    if (newTab === 'evaluation' || newTab === 'replay') {
      store.setActiveTab(newTab);
    }
  }
);

function switchTab(tab: WorkbenchTab): void {
  store.setActiveTab(tab);
  if (route.query.tab !== tab) {
    normalizeRouteQuery(store.ruleId, tab);
  }
}

function handleApplyRuleId(): void {
  const sanitized = localRuleIdInput.value.trim();
  if (!sanitized) return;
  closeEventInspector();
  store.setRuleId(sanitized);
  void loadSelectedRuleMeta(sanitized);
  normalizeRouteQuery(sanitized);
}

const replayTabBadge = computed<string>(() => {
  switch (store.replayHistoryState) {
    case 'LOADING':
      return '…';
    case 'NOT_LOADED':
      return '—';
    case 'REQUEST_FAILED':
      return '!';
    default:
      return String(store.replayHistory.length);
  }
});

const evaluationTabBadge = computed<string>(() => {
  switch (store.evaluationHistoryState) {
    case 'LOADING':
      return '…';
    case 'NOT_LOADED':
      return '—';
    case 'REQUEST_FAILED':
      return '!';
    default:
      return String(store.evaluationHistory.length);
  }
});

function selectPresetRule(id: string): void {
  localRuleIdInput.value = id;
  handleApplyRuleId();
}

async function handleCopyRuleId(): Promise<void> {
  if (!store.ruleId) return;
  try {
    if (navigator?.clipboard?.writeText) {
      await navigator.clipboard.writeText(store.ruleId);
      copiedRuleId.value = true;
      setTimeout(() => {
        copiedRuleId.value = false;
      }, 2000);
    }
  } catch {
    // Clipboard failsafe
  }
}

async function handleCopyReplayId(): Promise<void> {
  if (!store.selectedReplay?.id) return;
  try {
    if (navigator?.clipboard?.writeText) {
      await navigator.clipboard.writeText(store.selectedReplay.id);
      copiedReplayId.value = true;
      setTimeout(() => {
        copiedReplayId.value = false;
      }, 2000);
    }
  } catch {
    // Clipboard failsafe
  }
}

async function handleCopyEvalId(): Promise<void> {
  if (!store.selectedEvaluation?.id) return;
  try {
    if (navigator?.clipboard?.writeText) {
      await navigator.clipboard.writeText(store.selectedEvaluation.id);
      copiedEvalId.value = true;
      setTimeout(() => {
        copiedEvalId.value = false;
      }, 2000);
    }
  } catch {
    // Clipboard failsafe
  }
}

// Replay action
async function handleExecuteReplay(): Promise<void> {
  try {
    await store.executeReplay();
  } catch {
    // Error is handled in store.replayExecuteError
  }
}

// Evaluation action
async function handleExecuteEvaluation(): Promise<void> {
  try {
    await store.executeEvaluation();
  } catch {
    // Error is handled in store.evaluationExecuteError
  }
}

// Safe formatting for JSON viewer of raw matches
const rawMatchesJson = computed(() => {
  if (!store.selectedReplay?.raw_matches) return '';
  return JSON.stringify(store.selectedReplay.raw_matches, null, 2);
});

const normalizedReplayOutcomes = computed<NormalizedEventOutcome[]>(() => {
  const rows = store.selectedReplay?.raw_matches;
  if (!Array.isArray(rows)) return [];
  return rows.map((row) => normalizeEventOutcomeRecord(row));
});

const isHistoricalLedgerReplay = computed(() => {
  const src = String(store.selectedReplay?.telemetry_source ?? '').toUpperCase();
  return src.includes('FINAL01_285_EVENT_LEDGER') || src.includes('FROZEN');
});

// Safe formatting for evidence card JSON
const evidenceCardFormattedJson = computed(() => {
  if (!store.selectedEvaluation?.evidence_card_json) return '';
  return JSON.stringify(store.selectedEvaluation.evidence_card_json, null, 2);
});

// Scientific governance: detect development cases (01–03) subject to historical exposure
const isDevelopmentCase = computed<boolean>(() => {
  const hint = (store.caseIdHint || '').toLowerCase();
  const ruleId = (store.ruleId || '').toLowerCase();
  const benchmarkType = (store.selectedEvaluation?.benchmark_type || '').toLowerCase();
  const leakage = (store.selectedEvaluation?.leakage_status || '').toUpperCase();
  const evidenceCaseId = (
    (store.selectedEvaluation?.evidence_card_json as Record<string, unknown> | null)?.case_id ||
    (store.selectedEvaluation?.evidence_card_json as Record<string, unknown> | null)?.benchmark_case_id ||
    ''
  ).toString().toLowerCase();

  if (hint.includes('case_01') || hint.includes('case_02') || hint.includes('case_03')) return true;
  if (ruleId.includes('case_01') || ruleId.includes('case_02') || ruleId.includes('case_03')) return true;
  if (evidenceCaseId.includes('case_01') || evidenceCaseId.includes('case_02') || evidenceCaseId.includes('case_03')) return true;
  if (benchmarkType === 'synthetic_application_approved') {
    return leakage === 'UNRESOLVED' || leakage === 'LEAKAGE_CONFIRMED';
  }
  if (benchmarkType.includes('dev') || benchmarkType.includes('exposed') || benchmarkType.includes('synthetic')) return true;
  if (leakage === 'UNRESOLVED' || leakage === 'LEAKAGE_CONFIRMED') return true;
  return false;
});

// Scientific ground-truth gate helpers & metrics
function isValidCount(val: unknown): val is number {
  return typeof val === 'number' && Number.isSafeInteger(val) && val >= 0;
}

const countsComplete = computed<boolean>(() => {
  const ev = store.selectedEvaluation;
  if (!ev) return false;
  return isValidCount(ev.tp) && isValidCount(ev.fp) && isValidCount(ev.tn) && isValidCount(ev.fn);
});

const isGroundTruthAvailable = computed<boolean>(() => {
  const ev = store.selectedEvaluation;
  if (!ev) return false;
  return ev.ground_truth_status === 'AVAILABLE';
});

const benchmarkTypeRecorded = computed<string>(() => {
  const b = store.selectedEvaluation?.benchmark_type;
  return b && b.trim() !== '' ? b.trim() : 'NOT_RECORDED';
});

const isBenchmarkTypeRecorded = computed<boolean>(() => {
  return benchmarkTypeRecorded.value !== 'NOT_RECORDED';
});

const leakageStatusRecorded = computed<string>(() => {
  const l = store.selectedEvaluation?.leakage_status;
  return l && l.trim() !== '' ? l.trim() : 'NOT_RECORDED';
});

const isLeakageStatusRecorded = computed<boolean>(() => {
  return leakageStatusRecorded.value !== 'NOT_RECORDED';
});

const isLeakageClean = computed<boolean>(() => {
  return leakageStatusRecorded.value === 'CLEAN';
});

const isLeakageConfirmed = computed<boolean>(() => {
  return leakageStatusRecorded.value === 'LEAKAGE_CONFIRMED';
});

const isLeakageUnresolved = computed<boolean>(() => {
  return leakageStatusRecorded.value === 'UNRESOLVED';
});

const datasetNameRecorded = computed<string>(() => {
  const ev = store.selectedEvaluation as Record<string, any> | null;
  if (!ev) return 'NOT_RECORDED';
  if (typeof ev.dataset_name === 'string' && ev.dataset_name.trim() !== '') {
    return ev.dataset_name.trim();
  }
  const card = ev.evidence_card_json as Record<string, any> | null | undefined;
  if (card && typeof card.dataset_name === 'string' && card.dataset_name.trim() !== '') {
    return card.dataset_name.trim();
  }
  if (card && typeof card.dataset_id === 'string' && card.dataset_id.trim() !== '') {
    const ver = typeof card.dataset_version === 'string' && card.dataset_version.trim() ? `@${card.dataset_version.trim()}` : '';
    return `${card.dataset_id.trim()}${ver}`;
  }
  return 'NOT_RECORDED';
});

const evalGateResult = computed(() => {
  const ev = store.selectedEvaluation as Record<string, any> | null;
  const indepTotal = ev?.events_analyzed ?? ev?.evidence_card_json?.events_evaluated;
  return evaluateGroundTruthGate(ev, indepTotal);
});

// Ground-truth metric eligibility gate:
// Uses shared evaluateGroundTruthGate and strictly requires CLEAN leakage status.
const metricsEligible = computed<boolean>(() => {
  return evalGateResult.value.isEligible && isLeakageClean.value;
});

const hasRecordedMetrics = computed<boolean>(() => {
  const ev = store.selectedEvaluation;
  if (!ev) return false;
  return (
    (ev.precision !== null && ev.precision !== undefined) ||
    (ev.recall !== null && ev.recall !== undefined) ||
    (ev.f1_score !== null && ev.f1_score !== undefined) ||
    (ev.false_positive_rate !== null && ev.false_positive_rate !== undefined)
  );
});

const ineligibilityReason = computed<string | null>(() => {
  const ev = store.selectedEvaluation;
  if (!ev) return 'No evaluation run is recorded for this rule.';
  const evalStatus = (ev.evaluation_status || '').toUpperCase();
  if (evalStatus === 'FAILED' || evalStatus === 'EVALUATION_FAILED') {
    return 'Evaluation execution failed. Telemetry replay recorded an error state.';
  }
  if (evalStatus === 'PARTIAL' || evalStatus === 'RUNNING' || evalStatus === 'PENDING' || evalStatus === 'PARTIALLY_EVALUATED') {
    return 'Evaluation execution is incomplete or partial. Metrics are withheld until replay is completed.';
  }
  const gtStatus = (ev.ground_truth_status || '').toUpperCase();
  if (gtStatus !== 'AVAILABLE') {
    return 'Ground truth unavailable. Classification metrics (Precision, Recall, F1, FPR) cannot be calculated without authoritative ground truth labels.';
  }
  if (evalStatus !== 'EVALUATED') {
    return `Evaluation status is ${evalStatus || 'NOT_RECORDED'} (expected EVALUATED). Metrics are withheld.`;
  }
  if (!countsComplete.value) {
    return 'Incomplete confusion matrix counts. One or more of TP, FP, TN, FN are unrecorded, negative, fractional, or non-integer.';
  }
  if (!isBenchmarkTypeRecorded.value) {
    return 'Benchmark type is unrecorded. Evaluation scope and methodology cannot be verified.';
  }
  if (!isLeakageStatusRecorded.value) {
    return 'Leakage status is unrecorded. Independent data-leakage assessment is missing.';
  }
  if (isLeakageConfirmed.value) {
    return 'Data leakage confirmed. Evaluation corpus contains observables overlapping with rule generation inputs; metrics represent compromised evaluation and are excluded from scientific benchmarking.';
  }
  if (isLeakageUnresolved.value) {
    return 'Historical leakage status is unresolved. Independence between generation inputs and evaluation corpus has not been verified; metrics represent diagnostic evidence only and are withheld from verified scientific benchmarking.';
  }
  return null;
});

interface MetricDisplay {
  valueText: string;
  isNa: boolean;
  hasContradiction?: boolean;
  contradictionDetail?: string;
}

const precisionDisplay = computed<MetricDisplay>(() => {
  const ev = store.selectedEvaluation;
  if (!metricsEligible.value || !ev) {
    return { valueText: 'NOT_EVALUATED', isNa: true };
  }
  const tp = ev.tp as number;
  const fp = ev.fp as number;
  const denom = tp + fp;
  const rec = ev.precision;

  if (denom <= 0) {
    const hasContradiction = rec !== null && rec !== undefined;
    return {
      valueText: 'N/A',
      isNa: true,
      hasContradiction,
      contradictionDetail: hasContradiction ? `Recorded precision (${formatScientificMetric(rec)}) present despite zero denominator (TP + FP = 0)` : undefined,
    };
  }

  const computedVal = tp / denom;
  const displayVal = (rec !== null && rec !== undefined && !isNaN(rec)) ? rec : computedVal;
  const hasContradiction = (rec !== null && rec !== undefined && !isNaN(rec)) && Math.abs(rec - computedVal) > 0.02;

  return {
    valueText: formatScientificMetric(displayVal),
    isNa: false,
    hasContradiction,
    contradictionDetail: hasContradiction ? `Recorded precision (${formatScientificMetric(rec)}) contradicts count recalculation (${formatScientificMetric(computedVal)})` : undefined,
  };
});

const recallDisplay = computed<MetricDisplay>(() => {
  const ev = store.selectedEvaluation;
  if (!metricsEligible.value || !ev) {
    return { valueText: 'NOT_EVALUATED', isNa: true };
  }
  const tp = ev.tp as number;
  const fn = ev.fn as number;
  const denom = tp + fn;
  const rec = ev.recall;

  if (denom <= 0) {
    const hasContradiction = rec !== null && rec !== undefined;
    return {
      valueText: 'N/A',
      isNa: true,
      hasContradiction,
      contradictionDetail: hasContradiction ? `Recorded recall (${formatScientificMetric(rec)}) present despite zero denominator (TP + FN = 0)` : undefined,
    };
  }

  const computedVal = tp / denom;
  const displayVal = (rec !== null && rec !== undefined && !isNaN(rec)) ? rec : computedVal;
  const hasContradiction = (rec !== null && rec !== undefined && !isNaN(rec)) && Math.abs(rec - computedVal) > 0.02;

  return {
    valueText: formatScientificMetric(displayVal),
    isNa: false,
    hasContradiction,
    contradictionDetail: hasContradiction ? `Recorded recall (${formatScientificMetric(rec)}) contradicts count recalculation (${formatScientificMetric(computedVal)})` : undefined,
  };
});

const f1Display = computed<MetricDisplay>(() => {
  const ev = store.selectedEvaluation;
  if (!metricsEligible.value || !ev) {
    return { valueText: 'NOT_EVALUATED', isNa: true };
  }
  const tp = ev.tp as number;
  const fp = ev.fp as number;
  const fn = ev.fn as number;
  const denom = 2 * tp + fp + fn;
  const rec = ev.f1_score;

  if (denom <= 0) {
    const hasContradiction = rec !== null && rec !== undefined;
    return {
      valueText: 'N/A',
      isNa: true,
      hasContradiction,
      contradictionDetail: hasContradiction ? `Recorded F1 (${formatScientificMetric(rec)}) present despite zero denominator` : undefined,
    };
  }

  const computedVal = (2 * tp) / denom;
  const displayVal = (rec !== null && rec !== undefined && !isNaN(rec)) ? rec : computedVal;
  const hasContradiction = (rec !== null && rec !== undefined && !isNaN(rec)) && Math.abs(rec - computedVal) > 0.02;

  return {
    valueText: formatScientificMetric(displayVal),
    isNa: false,
    hasContradiction,
    contradictionDetail: hasContradiction ? `Recorded F1 (${formatScientificMetric(rec)}) contradicts count recalculation (${formatScientificMetric(computedVal)})` : undefined,
  };
});

const fprDisplay = computed<MetricDisplay>(() => {
  const ev = store.selectedEvaluation;
  if (!metricsEligible.value || !ev) {
    return { valueText: 'NOT_EVALUATED', isNa: true };
  }
  const fp = ev.fp as number;
  const tn = ev.tn as number;
  const denom = fp + tn;
  const rec = ev.false_positive_rate;

  if (denom <= 0) {
    const hasContradiction = rec !== null && rec !== undefined;
    return {
      valueText: 'N/A',
      isNa: true,
      hasContradiction,
      contradictionDetail: hasContradiction ? `Recorded FPR (${formatScientificMetric(rec)}) present despite zero denominator` : undefined,
    };
  }

  const computedVal = fp / denom;
  const displayVal = (rec !== null && rec !== undefined && !isNaN(rec)) ? rec : computedVal;
  const hasContradiction = (rec !== null && rec !== undefined && !isNaN(rec)) && Math.abs(rec - computedVal) > 0.02;

  return {
    valueText: formatScientificMetric(displayVal),
    isNa: false,
    hasContradiction,
    contradictionDetail: hasContradiction ? `Recorded FPR (${formatScientificMetric(rec)}) contradicts count recalculation (${formatScientificMetric(computedVal)})` : undefined,
  };
});

const evaluationBadge = computed<{ text: string; cls: string }>(() => {
  const ev = store.selectedEvaluation;
  if (!ev) {
    return { text: 'NO_EVALUATION_RECORDED', cls: 'warn' };
  }
  const evalStatus = (ev.evaluation_status || '').toUpperCase();
  if (evalStatus === 'FAILED' || evalStatus === 'EVALUATION_FAILED') {
    return { text: 'EVALUATION_FAILED', cls: 'bad' };
  }
  if (evalStatus === 'PARTIAL' || evalStatus === 'RUNNING' || evalStatus === 'PENDING' || evalStatus === 'PARTIALLY_EVALUATED') {
    return { text: 'EVALUATION_INCOMPLETE', cls: 'warn' };
  }
  if (!ev.evaluation_status || evalStatus === 'UNKNOWN' || evalStatus === 'NOT_RECORDED') {
    return { text: 'EVALUATION_STATUS_UNKNOWN', cls: 'warn' };
  }
  const gtStatus = (ev.ground_truth_status || '').toUpperCase();
  if (gtStatus !== 'AVAILABLE') {
    return { text: 'GROUND_TRUTH_UNAVAILABLE', cls: 'warn' };
  }
  if (!countsComplete.value) {
    return { text: 'INCOMPLETE_EVALUATION_COUNTS', cls: 'warn' };
  }
  const hasDatasetName = datasetNameRecorded.value !== 'NOT_RECORDED';
  const hasBenchmarkMetadata = isBenchmarkTypeRecorded.value && isLeakageStatusRecorded.value;
  if (!hasBenchmarkMetadata) {
    if (hasDatasetName) {
      return { text: 'DATASET_METADATA_INCOMPLETE', cls: 'warn' };
    }
    return { text: 'DATASET_NOT_RECORDED', cls: 'warn' };
  }
  if (isLeakageConfirmed.value) {
    return { text: 'DATA_LEAKAGE_CONFIRMED', cls: 'bad' };
  }
  if (isLeakageUnresolved.value) {
    return { text: 'DIAGNOSTIC_EVALUATION', cls: 'warn' };
  }
  if (evalStatus === 'EVALUATED' && metricsEligible.value) {
    return { text: 'EVALUATION_COMPLETED', cls: 'ok' };
  }
  return { text: `EVALUATION_${evalStatus}`, cls: 'warn' };
});
</script>

<template>
  <div class="view-container evaluation-workbench-view">
    <!-- 1. Compact Module Header -->
    <CompactModuleHeader
      eyebrow="EMPIRICAL RULE VERIFICATION · REPLAY & EVALUATION"
      title="Replay & Evaluation"
      description="Execute persisted Sigma rules against replay telemetry and inspect separately governed ground-truth evaluation results."
      :icon="Activity"
    >
      <template #badges>
        <span class="hero-badge font-mono">
          TAB: {{ store.activeTab === 'replay' ? 'TELEMETRY REPLAY' : 'GROUND TRUTH EVALUATION' }}
        </span>
        <span class="hero-badge font-mono">
          TARGET RULE: {{ store.ruleId ? store.ruleId.substring(0, 16) + '...' : 'NONE' }}
        </span>
      </template>
      <template #actions>
        <div class="flex items-center gap-2 flex-wrap">
          <SecondaryButton
            size="sm"
            :icon="RotateCcw"
            aria-label="Refresh Workbench"
            @click="store.refreshActiveTab()"
          >
            Refresh
          </SecondaryButton>
        </div>
      </template>
    </CompactModuleHeader>

    <!-- 2. Unified Searchable Rule Selector + Compact Expandable UUID Lookup (E1/E2) -->
    <section class="rule-target-bar glass-panel" aria-label="Target Rule Selection">
      <div class="target-input-group" style="flex: 2 1 420px; position: relative;">
        <label for="rule-catalog-search" class="target-label font-mono">
          SEARCH &amp; SELECT DETECTION RULE
        </label>
        <div class="unified-combobox-wrap" @keydown="handleRuleComboboxKeydown">
          <input
            id="rule-catalog-search"
            v-model="ruleCatalogSearch"
            type="text"
            role="combobox"
            aria-autocomplete="list"
            :aria-expanded="ruleDropdownOpen"
            aria-controls="rule-catalog-listbox"
            class="target-input"
            :placeholder="selectedCatalogRule ? `${selectedCatalogRule.title} (${selectedCatalogRule.logical_rule_id} · v${selectedCatalogRule.version})` : 'Search by rule title, logical ID, version, or UUID…'"
            @focus="ruleDropdownOpen = true"
            @input="ruleDropdownOpen = true; ruleHighlightIndex = 0"
          />
          <ul
            v-if="ruleDropdownOpen && filteredAvailableRules.length > 0"
            id="rule-catalog-listbox"
            role="listbox"
            class="unified-rule-listbox"
          >
            <li
              v-for="(r, idx) in filteredAvailableRules"
              :key="r.id"
              role="option"
              :aria-selected="store.ruleId === r.id"
              class="unified-rule-option"
              :class="{ 'is-selected': store.ruleId === r.id, 'is-highlighted': idx === ruleHighlightIndex }"
              @mousedown.prevent="onSelectRuleFromCatalog(r.id)"
            >
              <div class="flex items-center justify-between gap-2">
                <span class="font-semibold text-[#303F69] text-xs">{{ r.title }}</span>
                <span class="font-mono text-[10px] px-1.5 py-0.5 rounded bg-[#E3E9FF] text-[#303F69]">
                  {{ getRuleOriginBadgeLabel(r) }}
                </span>
              </div>
              <div class="font-mono text-[11px] text-[#64748B] mt-0.5 flex items-center gap-2 flex-wrap">
                <span>{{ r.logical_rule_id }} · v{{ r.version }}</span>
                <span>Validation: {{ r.last_validation_status || r.status }}</span>
              </div>
            </li>
          </ul>
        </div>
        <!-- Accessible native select fallback kept synchronized for programmatic & screen-reader parity -->
        <select
          id="rule-catalog-select"
          :value="store.ruleId"
          class="sr-only"
          aria-label="Select Detection Rule"
          @change="onSelectRuleFromCatalog(($event.target as HTMLSelectElement).value)"
        >
          <option value="">-- Select a Detection Rule --</option>
          <option v-for="r in filteredAvailableRules" :key="r.id" :value="r.id">
            {{ r.title }} ({{ r.logical_rule_id }} · v{{ r.version }} · {{ getRuleOriginBadgeLabel(r) }} · {{ r.last_validation_status || r.status }})
          </option>
        </select>
      </div>

      <details class="advanced-lookup-details" style="flex: 0 1 auto;">
        <summary class="cursor-pointer font-mono text-xs text-[#475569] font-semibold">
          UUID Lookup
        </summary>
        <div class="target-input-group mt-2" style="min-width: 280px;">
          <label for="rule-id-input" class="target-label font-mono">
            EXACT SIGMA RULE UUID
          </label>
          <div class="input-action-row">
            <input
              id="rule-id-input"
              v-model="localRuleIdInput"
              type="text"
              class="target-input font-mono"
              placeholder="Enter exact Rule UUID…"
              @keydown.enter="handleApplyRuleId"
            />
            <PrimaryButton
              size="md"
              aria-label="Load Rule Workbench"
              :disabled="!localRuleIdInput.trim()"
              @click="handleApplyRuleId"
            >
              Load Rule
            </PrimaryButton>
          </div>
        </div>
      </details>

      <div v-if="store.ruleId" class="active-rule-pill font-mono">
        <span class="pill-label text-dim">ACTIVE:</span>
        <span class="pill-id text-cyan" :title="store.ruleId">{{ store.ruleId }}</span>
        <span v-if="selectedCatalogRule" class="text-[10px] px-1.5 py-0.5 rounded bg-[#E3E9FF] text-[#303F69]">
          {{ getRuleOriginBadgeLabel(selectedCatalogRule) }}
        </span>
        <button
          class="copy-icon-btn"
          title="Copy Rule ID"
          aria-label="Copy Rule ID"
          @click="handleCopyRuleId"
        >
          <Check v-if="copiedRuleId" class="w-3.5 h-3.5 text-teal" />
          <Copy v-else class="w-3.5 h-3.5 text-dim" />
        </button>
      </div>
    </section>

    <!-- Selected Rule Identity Summary Card -->
    <section
      v-if="store.hasRuleId && selectedRuleMeta"
      class="selected-rule-summary glass-panel"
      aria-label="Selected Rule Metadata"
    >
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div class="flex flex-wrap items-center gap-2">
          <span class="font-semibold text-sm text-[#303F69]">{{ selectedRuleMeta.title }}</span>
          <span class="font-mono text-xs px-2 py-0.5 rounded bg-[#E3E9FF] text-[#303F69]">
            {{ selectedRuleMeta.logical_rule_id }} · v{{ selectedRuleMeta.version }}
          </span>
          <StatusBadge :status="selectedRuleMeta.status" size="sm" />
        </div>
        <div class="flex items-center gap-2 text-xs">
          <router-link
            :to="`/rules/${selectedRuleMeta.id}`"
            class="px-2.5 py-1 rounded-md border border-[#DCE3F5] bg-[#F5F7FD] text-[#4F67D8] font-medium hover:bg-[#E3E9FF]"
          >
            Inspect Rule
          </router-link>
          <router-link
            v-if="selectedRuleMeta.generation_run_id"
            :to="`/generation-runs/${selectedRuleMeta.generation_run_id}`"
            class="px-2.5 py-1 rounded-md border border-[#DCE3F5] bg-[#F5F7FD] text-[#4F67D8] font-medium hover:bg-[#E3E9FF]"
          >
            Generation Run
          </router-link>
        </div>
      </div>
    </section>

    <!-- 3. Dual Workbench Tabs Header -->
    <div class="workbench-tabs-nav" role="tablist" aria-label="Workbench Domain Tabs">
      <button
        id="tab-replay"
        role="tab"
        class="tab-btn"
        :class="{ 'is-active': store.activeTab === 'replay' }"
        :aria-selected="store.activeTab === 'replay'"
        aria-controls="panel-replay"
        @click="switchTab('replay')"
      >
        <PlayCircle class="w-4 h-4 tab-icon" aria-hidden="true" />
        <span class="tab-label font-mono">Telemetry Replay</span>
        <span v-if="store.hasRuleId" class="tab-badge font-mono">
          {{ replayTabBadge }}
        </span>
      </button>

      <button
        id="tab-evaluation"
        role="tab"
        class="tab-btn"
        :class="{ 'is-active': store.activeTab === 'evaluation' }"
        :aria-selected="store.activeTab === 'evaluation'"
        aria-controls="panel-evaluation"
        @click="switchTab('evaluation')"
      >
        <ShieldAlert class="w-4 h-4 tab-icon" aria-hidden="true" />
        <span class="tab-label font-mono">Ground Truth Evaluation</span>
        <span v-if="store.hasRuleId" class="tab-badge font-mono">
          {{ evaluationTabBadge }}
        </span>
      </button>
    </div>

    <!-- 4. Empty Rule State (When no rule selected) -->
    <div v-if="!store.hasRuleId" class="no-rule-empty-state glass-panel">
      <FileCode class="w-12 h-12 text-dim empty-icon" aria-hidden="true" />
      <h3 class="empty-title">Select a Sigma Rule</h3>
      <p class="empty-desc text-secondary">
        Select a Sigma rule ID to inspect replay and evaluation history. You can paste an authoritative rule UUID above or navigate from the Sigma Rules catalog.
      </p>

      <div class="quick-rule-pills" aria-label="Authoritative Benchmark Cases">
        <span class="pills-title font-mono">BENCHMARK TEST CASES:</span>
        <button
          type="button"
          class="case-pill-btn"
          @click="selectPresetRule('6cb694b7-535c-5461-a920-b51bdeebd822')"
        >
          <span class="case-tag font-mono">CASE 01</span>
          <span class="case-desc">PowerShell Execution (LR-WIN-PS-001)</span>
        </button>
        <button
          type="button"
          class="case-pill-btn"
          @click="selectPresetRule('86978a21-bc70-5f69-9558-fb74db23993e')"
        >
          <span class="case-tag font-mono">CASE 02</span>
          <span class="case-desc">Scheduled Task (LR-WIN-SCHTASKS-002)</span>
        </button>
        <button
          type="button"
          class="case-pill-btn"
          @click="selectPresetRule('640bd46d-e4c3-539e-8534-b9b511db43e2')"
        >
          <span class="case-tag font-mono">CASE 03</span>
          <span class="case-desc">Network C2 (LR-NET-C2-003)</span>
        </button>
        <button
          type="button"
          class="case-pill-btn"
          @click="selectPresetRule('37ef869b-4d0f-410b-a62d-2a8912fa8533')"
        >
          <span class="case-tag font-mono">STATE B</span>
          <span class="case-desc">certutil.exe Replay (LR-LIVE-003)</span>
        </button>
      </div>
    </div>

    <!-- 5. Active Workbench Content -->
    <div v-else class="workbench-content">
      <!-- ========================================================================= -->
      <!-- TAB 1: TELEMETRY REPLAY WORKBENCH -->
      <!-- ========================================================================= -->
      <div
        v-if="store.activeTab === 'replay'"
        id="panel-replay"
        role="tabpanel"
        aria-labelledby="tab-replay"
        class="tab-panel replay-panel"
      >
        <!-- Replay Actions Bar -->
        <div class="domain-action-bar glass-panel">
          <div class="action-info">
            <h3 class="domain-title font-mono">TELEMETRY REPLAY EXECUTION</h3>
            <p class="domain-subtitle text-dim">
              Empirical execution against raw endpoint telemetry. Confirms pattern matching without ground truth assertions.
            </p>
          </div>
          <div class="action-controls">
            <PrimaryButton
              size="md"
              :icon="store.replayExecuting ? Loader2 : PlayCircle"
              :disabled="store.replayExecuting"
              aria-label="Execute Replay"
              @click="handleExecuteReplay"
            >
              {{ store.replayExecuting ? 'Executing Replay...' : 'Execute Replay' }}
            </PrimaryButton>
          </div>
        </div>

        <!-- Execution Error Callout -->
        <div v-if="store.replayExecuteError" class="action-error-wrap">
          <ErrorPanel
            title="Replay Execution Request Failed"
            :error="store.replayExecuteError"
            retryable
            @retry="handleExecuteReplay"
          />
        </div>

        <!-- Dual Column Replay Layout -->
        <div class="workbench-two-col">
          <!-- Left Column: Replay History -->
          <div class="history-column">
            <PanelCard
              title="Replay History"
              :subtitle="`Authoritative replay executions (${store.replayHistory.length})`"
              :icon="Layers"
              highlight="cyan"
            >
              <!-- Loading -->
              <div v-if="store.replayHistoryLoading" class="sub-loading">
                <LoadingSkeleton height="72px" count="3" />
              </div>

              <!-- Error -->
              <div v-else-if="store.replayHistoryError" class="sub-error">
                <ErrorPanel
                  title="Replay History Unavailable"
                  :error="store.replayHistoryError"
                  retryable
                  @retry="store.loadReplayHistory"
                />
              </div>

              <!-- Empty History -->
              <div v-else-if="store.replayHistory.length === 0" class="sub-empty glass-panel">
                <Slash class="w-8 h-8 text-dim empty-icon" aria-hidden="true" />
                <p class="sub-empty-msg font-mono text-dim">
                  No replay executions recorded for this rule.
                </p>
              </div>

              <!-- History List -->
              <div v-else class="history-list" role="list">
                <div
                  v-for="rep in store.sortedReplayHistory"
                  :key="rep.id"
                  class="history-card glass-panel"
                  :class="{ 'is-selected': store.selectedReplay?.id === rep.id }"
                  role="listitem"
                  tabindex="0"
                  @click="store.selectReplay(rep)"
                  @keydown.enter="store.selectReplay(rep)"
                  @keydown.space.prevent="store.selectReplay(rep)"
                >
                  <div class="history-card-header">
                    <span class="rep-id font-mono text-cyan" :title="rep.id">
                      {{ rep.id.substring(0, 8) }}...
                    </span>
                    <StatusBadge :status="rep.replay_status" size="sm" />
                  </div>
                  <div class="history-card-metrics font-mono text-dim">
                    <span>Matches: <strong class="text-secondary">{{ formatCount(rep.match_count) }}</strong></span>
                    <span>•</span>
                    <span>Events: {{ formatCount(rep.events_evaluated) }}</span>
                  </div>
                  <div class="history-card-time font-mono text-dim">
                    {{ formatTimestamp(rep.executed_at) }}
                  </div>
                </div>
              </div>
            </PanelCard>
          </div>

          <!-- Right Column: Selected Replay Artifact Inspector -->
          <div class="detail-column">
            <div v-if="!store.selectedReplay" class="no-selection-card glass-panel">
              <PlayCircle class="w-10 h-10 text-dim empty-icon" aria-hidden="true" />
              <p class="font-mono text-dim">
                Select a replay record from the history list or click 'Execute Replay' above.
              </p>
            </div>

            <div v-else class="selected-artifact-wrap">
              <!-- Replay Top 4 Metric Cards -->
              <div class="metrics-quad-grid">
                <MetricCard
                  label="REPLAY STATUS"
                  :value="store.selectedReplay.replay_status"
                  :status="store.selectedReplay.replay_status"
                  :helper="store.selectedReplay.replay_status === 'NO_MATCH' ? 'Replay completed with zero alert matches.' : 'Direct execution status.'"
                  accent="cyan"
                />
                <MetricCard
                  label="EVENTS EVALUATED"
                  :value="formatCount(store.selectedReplay.events_evaluated)"
                  helper="Total log entries scanned in execution."
                  accent="default"
                />
                <MetricCard
                  label="MATCH COUNT"
                  :value="formatCount(store.selectedReplay.match_count)"
                  helper="Persistent pattern alerts matched (not TP)."
                  accent="teal"
                />
                <MetricCard
                  label="EXECUTION ERRORS"
                  :value="formatCount(store.selectedReplay.execution_error_count)"
                  helper="Recorded tool error count."
                  :accent="store.selectedReplay.execution_error_count > 0 ? 'amber' : 'default'"
                />
              </div>

              <!-- Replay Telemetry Metadata Card -->
              <div class="telemetry-meta-card glass-panel">
                <div class="telemetry-info-row">
                  <div class="telemetry-field">
                    <span class="field-label font-mono">REPLAY UUID</span>
                    <div class="field-val-row">
                      <span class="field-val font-mono text-cyan" :title="store.selectedReplay.id">
                        {{ store.selectedReplay.id }}
                      </span>
                      <button
                        class="copy-icon-btn"
                        title="Copy Replay ID"
                        aria-label="Copy Replay ID"
                        @click="handleCopyReplayId"
                      >
                        <Check v-if="copiedReplayId" class="w-3 h-3 text-teal" />
                        <Copy v-else class="w-3 h-3 text-dim" />
                      </button>
                    </div>
                  </div>

                  <div class="telemetry-field">
                    <span class="field-label font-mono">TELEMETRY SOURCE</span>
                    <span class="field-val font-mono text-secondary" :title="store.selectedReplay.telemetry_source">
                      {{ store.selectedReplay.telemetry_source || '—' }}
                    </span>
                  </div>

                  <div class="telemetry-field">
                    <span class="field-label font-mono">EXECUTED AT</span>
                    <span class="field-val font-mono text-dim">
                      {{ formatTimestamp(store.selectedReplay.executed_at) }}
                    </span>
                  </div>

                  <div class="telemetry-field" style="margin-left: auto;">
                    <SecondaryButton size="sm" @click="replayResultModalOpen = true">
                      View Replay Details
                    </SecondaryButton>
                  </div>
                </div>
              </div>

              <!-- Compact Recorded Event Outcomes Table (E4/E5) -->
              <PanelCard
                :title="isHistoricalLedgerReplay ? 'Recorded Historical Ledger Outcomes' : 'Recorded Event Outcomes'"
                :subtitle="isHistoricalLedgerReplay
                  ? `Historical ledger projection rows from FINAL01_285_EVENT_LEDGER.csv (${normalizedReplayOutcomes.length} rows — not live raw telemetry replay)`
                  : `Recorded event outcomes during replay (${normalizedReplayOutcomes.length})`"
                :icon="Terminal"
                highlight="teal"
              >
                <div
                  v-if="normalizedReplayOutcomes.length === 0"
                  class="zero-matches-panel glass-panel"
                >
                  <Slash class="w-6 h-6 text-dim" aria-hidden="true" />
                  <div>
                    <h4 class="font-mono text-secondary">No matched alerts recorded for this replay.</h4>
                    <p class="font-mono text-dim text-xs mt-1">
                      Replay match absence is not a ground-truth classification.
                    </p>
                  </div>
                </div>

                <div v-else class="overflow-x-auto">
                  <table class="w-full text-xs border-collapse" data-testid="replay-outcomes-table">
                    <thead>
                      <tr class="border-b border-[#DCE3F5] text-left font-mono text-[#64748B]">
                        <th class="py-2 px-2">Event UID</th>
                        <th class="py-2 px-2">Outcome Status</th>
                        <th class="py-2 px-2">Ledger Category</th>
                        <th class="py-2 px-2">Recorded Label</th>
                        <th class="py-2 px-2">Reconciled Outcome</th>
                        <th class="py-2 px-2 text-right">Raw Record</th>
                      </tr>
                    </thead>
                    <tbody>
                      <template v-for="(item, idx) in normalizedReplayOutcomes" :key="(item.eventId || 'missing') + '-' + idx">
                        <tr class="border-b border-[#DCE3F5] hover:bg-[#F5F7FD]">
                          <td class="py-2 px-2 font-mono font-semibold text-[#303F69]">{{ item.eventId || 'NOT_RECORDED' }}</td>
                          <td class="py-2 px-2 font-mono">
                            <StatusBadge
                              :status="item.isInconsistent ? 'fail' : item.outcomeStatus === 'MATCH' ? 'pass' : item.outcomeStatus === 'NO_MATCH' ? 'neutral' : item.outcomeStatus === 'ERROR' ? 'fail' : 'warn'"
                              :label="item.isMatchedAlert ? 'ALERT · MATCH' : item.outcomeStatus"
                              size="sm"
                            />
                            <span v-if="item.isInconsistent" class="ml-1.5 text-[10px] font-mono text-rose-700 font-bold" :title="item.inconsistencyReason || ''">
                              [INCONSISTENT]
                            </span>
                          </td>
                          <td class="py-2 px-2 font-mono text-[#475569]">{{ item.ledgerCategory || 'NOT_RECORDED' }}</td>
                          <td class="py-2 px-2 font-mono text-[#475569]">{{ item.finalLabel || 'NOT_RECORDED' }}</td>
                          <td class="py-2 px-2 font-mono font-semibold text-[#303F69]">{{ item.reconciledOutcome || 'NOT_RECORDED' }}</td>
                          <td class="py-2 px-2 text-right">
                            <SecondaryButton
                              size="sm"
                              @click="expandedReplayOutcomeIndex = expandedReplayOutcomeIndex === idx ? null : idx"
                            >
                              {{ expandedReplayOutcomeIndex === idx ? 'Hide JSON' : 'Inspect JSON' }}
                            </SecondaryButton>
                          </td>
                        </tr>
                        <tr v-if="expandedReplayOutcomeIndex === idx" class="bg-[#F8F9FF]">
                          <td colspan="6" class="p-3">
                            <CodeViewer
                              :content="JSON.stringify(item.rawRecord, null, 2)"
                              language="json"
                              :file-name="`${item.eventId || `record_${idx + 1}`}_outcome.json`"
                              :copyable="true"
                              :downloadable="false"
                            />
                          </td>
                        </tr>
                      </template>
                    </tbody>
                  </table>
                </div>
              </PanelCard>
            </div>
          </div>
        </div>
      </div>

      <!-- ========================================================================= -->
      <!-- TAB 2: GROUND TRUTH EVALUATION WORKBENCH -->
      <!-- ========================================================================= -->
      <div
        v-else-if="store.activeTab === 'evaluation'"
        id="panel-evaluation"
        role="tabpanel"
        aria-labelledby="tab-evaluation"
        class="tab-panel evaluation-panel"
      >
        <!-- Evaluation Actions & Case Hint Bar -->
        <div class="domain-action-bar glass-panel">
          <div class="action-info">
            <h3 class="domain-title font-mono">SCIENTIFIC BENCHMARK EVALUATION</h3>
            <p class="domain-subtitle text-dim">
              Evaluates Sigma rule detections against authoritative ground truth labels and calculates confusion matrix metrics.
            </p>
          </div>
          <div class="action-controls-eval">
            <div class="hint-input-wrap">
              <label for="dataset-select-input" class="hint-label font-mono">
                APPROVED APPLICATION DATASET (OPTIONAL)
              </label>
              <select
                id="dataset-select-input"
                :value="store.selectedDatasetId"
                class="hint-input font-mono"
                aria-label="Approved Application Dataset"
                @change="onSelectApprovedDataset(($event.target as HTMLSelectElement).value)"
              >
                <option value="">-- Legacy Case / Default Gate --</option>
                <option v-for="ds in store.datasets" :key="ds.dataset_id" :value="ds.dataset_id">
                  {{ ds.dataset_id }}@{{ ds.version }} ({{ ds.logsource?.product || 'any' }}/{{ ds.logsource?.category || 'any' }})
                </option>
              </select>
              <span class="hint-helper font-mono text-dim">
                Select an approved versioned dataset for compatible custom rules, or leave unset for legacy case lookup.
              </span>
            </div>

            <div class="hint-input-wrap">
              <label for="case-hint-input" class="hint-label font-mono">
                AUTHORITATIVE CASE ID HINT (OPTIONAL)
              </label>
              <input
                id="case-hint-input"
                v-model="store.caseIdHint"
                type="text"
                class="hint-input font-mono"
                placeholder="e.g. case_01_powershell_encoded"
              />
              <span class="hint-helper font-mono text-dim">
                Optional backend eligibility hint; does not override ground-truth availability.
              </span>
            </div>

            <PrimaryButton
              size="md"
              :icon="store.evaluationExecuting ? Loader2 : CheckCircle2"
              :disabled="store.evaluationExecuting"
              aria-label="Run Evaluation"
              @click="handleExecuteEvaluation"
            >
              {{ store.evaluationExecuting ? 'Evaluating...' : 'Run Evaluation' }}
            </PrimaryButton>
          </div>
        </div>

        <!-- Development Case Methodological Integrity Callout -->
        <div v-if="isDevelopmentCase" class="dev-case-banner glass-panel">
          <AlertTriangle class="w-4 h-4 text-amber flex-shrink-0" aria-hidden="true" />
          <div class="dev-case-text">
            <span class="font-mono text-amber font-semibold text-xs block">
              METHODOLOGICAL INTEGRITY NOTICE • DEVELOPMENT CASE EXPOSURE (CASES 01–03)
            </span>
            <span class="font-mono text-secondary text-xs block mt-0.5">
              Target fixture was utilized during pipeline engineering calibration. In accordance with thesis protocol, these results reflect engineering verification rather than held-out causal detection generalization.
            </span>
          </div>
        </div>

        <!-- Evaluation Request Error Callout -->
        <div v-if="store.evaluationExecuteError" class="action-error-wrap">
          <ErrorPanel
            title="Evaluation Execution Request Failed"
            :error="store.evaluationExecuteError"
            retryable
            @retry="handleExecuteEvaluation"
          />
        </div>

        <!-- Dual Column Evaluation Layout -->
        <div class="workbench-two-col">
          <!-- Left Column: Evaluation History -->
          <div class="history-column">
            <PanelCard
              title="Evaluation History"
              :subtitle="`Scientific benchmark runs (${store.evaluationHistory.length})`"
              :icon="Layers"
              highlight="teal"
            >
              <!-- Loading -->
              <div v-if="store.evaluationHistoryLoading" class="sub-loading">
                <LoadingSkeleton height="72px" count="3" />
              </div>

              <!-- Error -->
              <div v-else-if="store.evaluationHistoryError" class="sub-error">
                <ErrorPanel
                  title="Evaluation History Unavailable"
                  :error="store.evaluationHistoryError"
                  retryable
                  @retry="store.loadEvaluationHistory"
                />
              </div>

              <!-- Empty History -->
              <div v-else-if="store.evaluationHistory.length === 0" class="sub-empty glass-panel">
                <HelpCircle class="w-8 h-8 text-dim empty-icon" aria-hidden="true" />
                <p class="sub-empty-msg font-mono text-dim">
                  No scientific evaluation records exist for this rule.
                </p>
              </div>

              <!-- History List -->
              <div v-else class="history-list" role="list">
                <div
                  v-for="ev in store.sortedEvaluationHistory"
                  :key="ev.id"
                  class="history-card glass-panel"
                  :class="{ 'is-selected': store.selectedEvaluation?.id === ev.id }"
                  role="listitem"
                  tabindex="0"
                  @click="store.selectEvaluation(ev)"
                  @keydown.enter="store.selectEvaluation(ev)"
                  @keydown.space.prevent="store.selectEvaluation(ev)"
                >
                  <div class="history-card-header">
                    <span class="rep-id font-mono text-teal" :title="ev.id">
                      {{ ev.id.substring(0, 8) }}...
                    </span>
                    <StatusBadge :status="ev.evaluation_status" size="sm" />
                  </div>
                  <div class="history-card-metrics font-mono text-dim">
                    <span>GT: <strong class="text-secondary">{{ ev.ground_truth_status }}</strong></span>
                    <span>•</span>
                    <span>Leakage: {{ ev.leakage_status }}</span>
                  </div>
                  <div class="history-card-time font-mono text-dim">
                    {{ formatTimestamp(ev.evaluated_at) }}
                  </div>
                </div>
              </div>
            </PanelCard>
          </div>

          <!-- Right Column: Selected Evaluation Artifact Inspector -->
          <div class="detail-column">
            <div v-if="!store.selectedEvaluation" class="no-selection-card glass-panel">
              <ShieldAlert class="w-10 h-10 text-dim empty-icon" aria-hidden="true" />
              <p class="font-mono text-dim">
                Select an evaluation record from the history list or click 'Run Evaluation' above.
              </p>
            </div>

            <div v-else class="selected-artifact-wrap">
              <!-- Evaluation Telemetry Metadata Card -->
              <div class="telemetry-meta-card glass-panel">
                <div class="telemetry-info-row">
                  <div class="telemetry-field">
                    <span class="field-label font-mono">EVALUATION UUID</span>
                    <div class="field-val-row">
                      <span class="field-val font-mono text-teal" :title="store.selectedEvaluation.id">
                        {{ store.selectedEvaluation.id }}
                      </span>
                      <button
                        class="copy-icon-btn"
                        title="Copy Evaluation ID"
                        aria-label="Copy Evaluation ID"
                        @click="handleCopyEvalId"
                      >
                        <Check v-if="copiedEvalId" class="w-3 h-3 text-teal" />
                        <Copy v-else class="w-3 h-3 text-dim" />
                      </button>
                    </div>
                  </div>

                  <div class="telemetry-field">
                    <span class="field-label font-mono">BENCHMARK TYPE</span>
                    <span class="field-val font-mono text-secondary" :title="store.selectedEvaluation.benchmark_type">
                      {{ store.selectedEvaluation.benchmark_type || 'NONE' }}
                    </span>
                  </div>

                  <div class="telemetry-field">
                    <span class="field-label font-mono">EVALUATED AT</span>
                    <span class="field-val font-mono text-dim">
                      {{ formatTimestamp(store.selectedEvaluation.evaluated_at) }}
                    </span>
                  </div>

                  <div class="telemetry-field" style="margin-left: auto;">
                    <SecondaryButton size="sm" @click="evalResultModalOpen = true">
                      View Evaluation Details
                    </SecondaryButton>
                  </div>
                </div>
              </div>

              <!-- Scientific Governance & Scope Panel -->
              <PanelCard
                title="Scientific Scope & Governance"
                subtitle="Authoritative classification boundaries and dataset leakage integrity"
                :icon="ShieldAlert"
                highlight="violet"
              >
                <div class="scope-grid">
                  <div class="scope-cell glass-panel">
                    <span class="scope-label font-mono">EVALUATION STATUS</span>
                    <StatusBadge :status="store.selectedEvaluation.evaluation_status" size="sm" />
                    <span
                      v-if="store.selectedEvaluation.evaluation_status === 'PARTIALLY_EVALUATED'"
                      class="scope-note font-mono text-amber"
                    >
                      Partial evaluation scope recorded by backend.
                    </span>
                  </div>

                  <div class="scope-cell glass-panel">
                    <span class="scope-label font-mono">GROUND TRUTH STATUS</span>
                    <StatusBadge :status="store.selectedEvaluation.ground_truth_status" size="sm" />
                  </div>

                  <div class="scope-cell glass-panel">
                    <span class="scope-label font-mono">BENCHMARK TYPE</span>
                    <span class="scope-val font-mono text-cyan" :title="store.selectedEvaluation.benchmark_type">
                      {{ store.selectedEvaluation.benchmark_type || 'NONE' }}
                    </span>
                  </div>

                  <div class="scope-cell glass-panel">
                    <span class="scope-label font-mono">LEAKAGE STATUS</span>
                    <StatusBadge :status="store.selectedEvaluation.leakage_status" size="sm" />
                  </div>

                  <div class="scope-cell glass-panel">
                    <span class="scope-label font-mono">GOVERNANCE BADGE</span>
                    <span
                      class="eval-canonical-badge font-mono text-xs font-semibold"
                      :class="{
                        'badge-ok text-teal': evaluationBadge.cls === 'ok',
                        'badge-warn text-amber': evaluationBadge.cls === 'warn',
                        'badge-bad text-red': evaluationBadge.cls === 'bad'
                      }"
                    >
                      {{ evaluationBadge.text }}
                    </span>
                  </div>
                </div>

                <!-- Leakage Alert Banner -->
                <div
                  v-if="store.selectedEvaluation.leakage_status === 'UNRESOLVED'"
                  class="leakage-warning-banner glass-panel warning-unresolved"
                >
                  <AlertTriangle class="w-4 h-4 text-amber flex-shrink-0" aria-hidden="true" />
                  <span class="font-mono text-amber text-xs">
                    Historical Exposure Status: UNRESOLVED — historical training/exposure leakage remains unresolved.
                  </span>
                </div>
                <div
                  v-else-if="store.selectedEvaluation.leakage_status === 'LEAKAGE_CONFIRMED'"
                  class="leakage-warning-banner glass-panel warning-confirmed"
                >
                  <AlertOctagon class="w-4 h-4 text-red flex-shrink-0" aria-hidden="true" />
                  <span class="font-mono text-red text-xs">
                    Confirmed training/exposure leakage detected for this evaluation run.
                  </span>
                </div>
              </PanelCard>

              <!-- GROUND TRUTH GATE: UNAVAILABLE -->
              <div
                v-if="!isGroundTruthAvailable"
                class="gt-unavailable-callout glass-panel"
              >
                <HelpCircle class="w-8 h-8 text-dim empty-icon" aria-hidden="true" />
                <h4 class="gt-callout-title font-mono text-secondary">GROUND TRUTH UNAVAILABLE</h4>
                <p class="gt-callout-desc font-mono text-dim">
                  This rule does not have authoritative benchmark labels available for scientific confusion-matrix evaluation.
                </p>
              </div>

              <!-- GROUND TRUTH GATE: AVAILABLE -->
              <template v-else>
                <!-- 2x2 Confusion Matrix -->
                <div class="matrix-wrapper">
                  <ConfusionMatrix
                    v-if="countsComplete"
                    :tp="store.selectedEvaluation.tp"
                    :fp="store.selectedEvaluation.fp"
                    :tn="store.selectedEvaluation.tn"
                    :fn="store.selectedEvaluation.fn"
                    :ground-truth-available="true"
                    :evaluation-status="store.selectedEvaluation.evaluation_status"
                    :leakage-status="store.selectedEvaluation.leakage_status"
                    :is-partial="store.selectedEvaluation.evaluation_status === 'PARTIALLY_EVALUATED' || store.selectedEvaluation.evaluation_status === 'PARTIAL'"
                    :is-failed="store.selectedEvaluation.evaluation_status === 'FAILED' || store.selectedEvaluation.evaluation_status === 'EVALUATION_FAILED'"
                  />
                  <div v-else class="matrix-incomplete-notice glass-panel">
                    <AlertTriangle class="w-5 h-5 text-amber" aria-hidden="true" />
                    <span class="font-mono text-dim text-xs">
                      Confusion matrix incomplete: one or more quadrants are null.
                    </span>
                  </div>
                </div>

                <!-- METRIC PRESENTATION WITHHELD (INELIGIBLE) -->
                <div
                  v-if="!metricsEligible"
                  class="metrics-withheld-callout glass-panel"
                >
                  <AlertTriangle class="w-5 h-5 text-amber empty-icon" aria-hidden="true" />
                  <h4 class="gt-callout-title font-mono text-amber">
                    {{ isLeakageConfirmed ? 'DATA LEAKAGE CONFIRMED — EVALUATION COMPROMISED' : 'METRIC PRESENTATION WITHHELD' }}
                  </h4>
                  <p class="gt-callout-desc font-mono text-dim">
                    {{ ineligibilityReason }}
                  </p>
                  <!-- Clearly distinguish recorded historical metrics from scientifically qualified metrics -->
                  <div
                    v-if="isLeakageUnresolved && hasRecordedMetrics"
                    class="diagnostic-recorded-metrics-box mt-3 p-3 glass-panel"
                    data-testid="diagnostic-metrics-box"
                  >
                    <span class="font-mono text-xs text-amber font-semibold block mb-1">
                      RECORDED HISTORICAL TELEMETRY (DIAGNOSTIC CALIBRATION ONLY):
                    </span>
                    <div class="diagnostic-metrics-grid font-mono text-xs text-secondary">
                      <span>Recorded Precision: <strong class="text-primary">{{ formatScientificMetric(store.selectedEvaluation.precision) }}</strong></span>
                      <span class="mx-2">•</span>
                      <span>Recorded Recall: <strong class="text-primary">{{ formatScientificMetric(store.selectedEvaluation.recall) }}</strong></span>
                      <span class="mx-2">•</span>
                      <span>Recorded F1: <strong class="text-primary">{{ formatScientificMetric(store.selectedEvaluation.f1_score) }}</strong></span>
                      <span class="mx-2">•</span>
                      <span>Recorded FPR: <strong class="text-primary">{{ formatScientificMetric(store.selectedEvaluation.false_positive_rate) }}</strong></span>
                    </div>
                  </div>
                </div>

                <template v-else>
                  <!-- Contradiction Warnings if detected -->
                  <div
                    v-if="precisionDisplay.hasContradiction || recallDisplay.hasContradiction || f1Display.hasContradiction || fprDisplay.hasContradiction"
                    class="metric-contradiction-notice glass-panel"
                  >
                    <AlertOctagon class="w-5 h-5 text-amber flex-shrink-0" aria-hidden="true" />
                    <div class="contradiction-text font-mono text-xs text-amber">
                      <span class="font-semibold block">TELEMETRY / COUNT CONTRADICTION DETECTED:</span>
                      <span v-if="precisionDisplay.hasContradiction" class="block">{{ precisionDisplay.contradictionDetail }}</span>
                      <span v-if="recallDisplay.hasContradiction" class="block">{{ recallDisplay.contradictionDetail }}</span>
                      <span v-if="f1Display.hasContradiction" class="block">{{ f1Display.contradictionDetail }}</span>
                      <span v-if="fprDisplay.hasContradiction" class="block">{{ fprDisplay.contradictionDetail }}</span>
                    </div>
                  </div>

                  <!-- Scientific Metric Cards (4 decimal format, NO Accuracy card) -->
                  <div class="metrics-quad-grid">
                    <MetricCard
                      label="PRECISION"
                      :value="precisionDisplay.valueText"
                      helper="TP / (TP + FP) precision ratio."
                      accent="teal"
                    />
                    <MetricCard
                      label="RECALL"
                      :value="recallDisplay.valueText"
                      helper="TP / (TP + FN) sensitivity ratio."
                      accent="cyan"
                    />
                    <MetricCard
                      label="F1 SCORE"
                      :value="f1Display.valueText"
                      helper="Harmonic mean of precision and recall."
                      accent="violet"
                    />
                    <MetricCard
                      label="FALSE POSITIVE RATE"
                      :value="fprDisplay.valueText"
                      helper="FP / (FP + TN) false alarm ratio."
                      accent="default"
                    />
                  </div>
                </template>
              </template>

              <!-- Dataset Provenance & Coverage Panel (when approved dataset metadata exists) -->
              <PanelCard
                v-if="selectedEvidenceCard"
                title="Dataset Provenance & Determinate Coverage"
                subtitle="Hash-verified dataset identity, objective, and event coverage"
                :icon="Layers"
                highlight="cyan"
              >
                <div class="scope-grid">
                  <div class="scope-cell glass-panel">
                    <span class="scope-label font-mono">DATASET ID &amp; VERSION</span>
                    <span class="scope-val font-mono">{{ datasetNameRecorded }}</span>
                  </div>
                  <div class="scope-cell glass-panel">
                    <span class="scope-label font-mono">DETERMINATE COVERAGE</span>
                    <span class="scope-val font-mono">
                      {{ selectedEvidenceCard.determinate_event_count ?? '—' }} / {{ selectedEvidenceCard.total_fixture_events ?? '—' }}
                      ({{ selectedEvidenceCard.non_determinate_event_count ?? 0 }} excluded/unknown)
                    </span>
                  </div>
                  <div class="scope-cell glass-panel">
                    <span class="scope-label font-mono">EVALUATION UNIT</span>
                    <span class="scope-val font-mono">{{ selectedEvidenceCard.evaluation_unit || 'NOT_RECORDED' }}</span>
                  </div>
                </div>
                <div v-if="selectedEvidenceCard.evaluation_objective" class="mt-3 text-xs text-[#475569]">
                  <strong>Objective:</strong> {{ selectedEvidenceCard.evaluation_objective }}
                </div>
                <div v-if="selectedEvidenceCard.artifacts" class="mt-2 text-xs font-mono text-[#64748B] break-all">
                  <div>Telemetry SHA-256: {{ selectedEvidenceCard.artifacts.telemetry_sha256 || 'NOT_RECORDED' }}</div>
                  <div>Ground-Truth SHA-256: {{ selectedEvidenceCard.artifacts.ground_truth_sha256 || 'NOT_RECORDED' }}</div>
                </div>
                <div v-if="selectedEvidenceCard.scope_disclaimer" class="mt-2 text-xs text-[#64748B]">
                  {{ selectedEvidenceCard.scope_disclaimer }}
                </div>
              </PanelCard>

              <!-- Behavioral Scope Diagnostic (when FP > 0) -->
              <div
                v-if="(store.selectedEvaluation.fp ?? 0) > 0"
                class="leakage-warning-banner glass-panel behavioral-scope-banner"
                role="note"
              >
                <AlertTriangle class="w-4 h-4 text-amber flex-shrink-0" aria-hidden="true" />
                <div class="text-xs text-[#475569]">
                  <strong class="text-[#303F69]">Behavioral Scope Finding:</strong>
                  This evaluation recorded <strong>{{ store.selectedEvaluation.fp }}</strong> false positive(s). Inspect the event-level table below to verify whether a broader predicate (e.g., matching <code>-WindowStyle</code> without requiring <code>Hidden</code>) caused near-neighbor non-target matches.
                </div>
              </div>

              <!-- Event-Level Inspector Table -->
              <PanelCard
                v-if="eventResultsList.length > 0"
                title="Event-Level Detection Outcomes"
                subtitle="Per-event ground truth, engine outcome, matched predicates, and classification"
                :icon="Activity"
                highlight="default"
              >
                <div class="overflow-x-auto">
                  <table class="w-full text-left text-xs border-collapse">
                    <thead>
                      <tr class="border-b border-[#DCE3F5] text-[#64748B] font-mono">
                        <th class="py-2 px-2">Event ID</th>
                        <th class="py-2 px-2">Category</th>
                        <th class="py-2 px-2">Ground Truth</th>
                        <th class="py-2 px-2">Engine Outcome</th>
                        <th class="py-2 px-2">Matched Predicates</th>
                        <th class="py-2 px-2">Classification</th>
                        <th class="py-2 px-2 text-right">Inspect</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr
                        v-for="evRow in eventResultsList"
                        :key="evRow.event_id"
                        class="border-b border-[#DCE3F5] hover:bg-[#F5F7FD]"
                      >
                        <td class="py-2 px-2 font-mono font-bold text-[#303F69]">{{ evRow.event_id }}</td>
                        <td class="py-2 px-2 text-[#475569]">{{ evRow.category || '—' }}</td>
                        <td class="py-2 px-2 font-mono">{{ evRow.ground_truth_label }}</td>
                        <td class="py-2 px-2 font-mono">
                          {{ normalizeEventOutcomeRecord(evRow).outcomeStatus }}
                          <span v-if="normalizeEventOutcomeRecord(evRow).isInconsistent" class="text-[10px] text-rose-700 font-bold">[INCONSISTENT]</span>
                        </td>
                        <td class="py-2 px-2 font-mono text-[#64748B]">{{ (evRow.matched_predicates || []).join(', ') || '—' }}</td>
                        <td class="py-2 px-2 font-mono font-bold">
                          {{ evRow.classification || (evRow.determinate_eligible === false ? 'EXCLUDED (UNKNOWN)' : '—') }}
                        </td>
                        <td class="py-2 px-2 text-right">
                          <SecondaryButton size="sm" @click="inspectEvaluatedEvent(evRow)">
                            Inspect
                          </SecondaryButton>
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>

                <!-- Event Detail Inspector Panel -->
                <div v-if="inspectedEventId" class="mt-4 p-4 rounded-xl bg-[#F5F7FD] border border-[#B4C4F0]">
                  <div class="flex justify-between items-center mb-2">
                    <h5 class="font-bold text-sm text-[#303F69]">Event Detail: {{ inspectedEventId }}</h5>
                    <SecondaryButton size="sm" @click="closeEventInspector">Close</SecondaryButton>
                  </div>
                  <div v-if="inspectedEventLoading" class="text-xs text-[#64748B]">Loading authoritative telemetry and ground-truth rationale…</div>
                  <div v-else-if="inspectedEventError" class="text-xs text-rose-700">{{ inspectedEventError }}</div>
                  <div v-else-if="inspectedEventDetail" class="space-y-2 text-xs">
                    <div><strong>Ground Truth:</strong> <span class="font-mono">{{ inspectedEventDetail.ground_truth_label }}</span> — {{ inspectedEventDetail.ground_truth_rationale || 'No rationale recorded.' }}</div>
                    <div><strong>Engine Outcome:</strong> <span class="font-mono">{{ inspectedEventDetail.engine_status }}</span> ({{ inspectedEventDetail.engine_reason }}) · <strong>Classification:</strong> <span class="font-mono">{{ inspectedEventDetail.classification || 'EXCLUDED' }}</span></div>
                    <div v-if="inspectedEventDetail.missing_fields.length > 0"><strong>Missing Fields:</strong> <span class="font-mono text-amber-700">{{ inspectedEventDetail.missing_fields.join(', ') }}</span></div>
                    <div>
                      <strong class="block mb-1">Telemetry Fields:</strong>
                      <CodeViewer :content="JSON.stringify(inspectedEventDetail.telemetry_fields, null, 2)" language="json" :file-name="`${inspectedEventDetail.event_id}.json`" />
                    </div>
                  </div>
                </div>
              </PanelCard>

              <!-- Scientific Evidence Card (Expandable Technical Details) -->
              <details class="p-4 rounded-xl bg-white border border-[#DCE3F5]">
                <summary class="cursor-pointer font-semibold text-xs text-[#303F69]">
                  Technical Details: Raw Scientific Evidence Card (evidence_card_json)
                </summary>
                <div class="mt-3">
                  <div v-if="evidenceCardFormattedJson" class="evidence-card-wrap">
                    <CodeViewer
                      :content="evidenceCardFormattedJson"
                      language="json"
                      file-name="evidence_card.json"
                      :copyable="true"
                      :downloadable="false"
                    />
                  </div>
                  <div v-else class="evidence-empty glass-panel font-mono text-dim text-xs">
                    <span>No evidence card available.</span>
                  </div>
                </div>
              </details>
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- Centered 4-Tab Ground Truth Evaluation Result Modal -->
    <CenteredDetailModal
      :open="evalResultModalOpen"
      eyebrow="GROUND TRUTH EVALUATION RESULT"
      :title="store.selectedEvaluation ? `Evaluation ${store.selectedEvaluation.id.slice(0, 12)}…` : 'Evaluation Detail'"
      :subtitle="store.selectedEvaluation ? `Dataset: ${store.selectedEvaluation.dataset_name || 'N/A'} · Status: ${store.selectedEvaluation.evaluation_status}` : ''"
      :tabs="evalModalTabs"
      :active-tab="evalResultModalTab"
      @update:active-tab="(id) => (evalResultModalTab = id as any)"
      @close="evalResultModalOpen = false"
    >
      <div v-if="store.selectedEvaluation" class="space-y-4">
        <div v-if="evalResultModalTab === 'overview'" class="bg-white border border-slate-200 rounded-xl p-4 text-sm space-y-2">
          <div><strong>Evaluation ID:</strong> <span class="font-mono">{{ store.selectedEvaluation.id }}</span></div>
          <div><strong>Rule ID:</strong> <span class="font-mono">{{ store.selectedEvaluation.rule_id }}</span></div>
          <div><strong>Dataset:</strong> {{ store.selectedEvaluation.dataset_name || 'N/A' }}</div>
          <div><strong>Benchmark Type:</strong> {{ store.selectedEvaluation.benchmark_type || 'N/A' }}</div>
          <div><strong>Ground Truth:</strong> {{ store.selectedEvaluation.ground_truth_status || 'N/A' }}</div>
          <div><strong>Leakage Status:</strong> {{ store.selectedEvaluation.leakage_status || 'N/A' }}</div>
        </div>

        <div v-else-if="evalResultModalTab === 'metrics'" class="bg-white border border-slate-200 rounded-xl p-4 space-y-3">
          <div v-if="!metricsEligible" class="text-sm text-amber-800 bg-amber-50 border border-amber-200 rounded-lg p-3">
            {{ ineligibilityReason || 'Classification metrics are withheld until ground truth and eligibility gates are satisfied.' }}
          </div>
          <div v-else class="grid grid-cols-2 sm:grid-cols-4 gap-3 text-sm">
            <div class="p-3 bg-slate-50 rounded-lg border border-slate-200"><div class="text-xs text-slate-500">TP / FP / TN / FN</div><strong>{{ store.selectedEvaluation.tp }} / {{ store.selectedEvaluation.fp }} / {{ store.selectedEvaluation.tn }} / {{ store.selectedEvaluation.fn }}</strong></div>
            <div class="p-3 bg-slate-50 rounded-lg border border-slate-200"><div class="text-xs text-slate-500">Precision</div><strong>{{ precisionDisplay.valueText }}</strong></div>
            <div class="p-3 bg-slate-50 rounded-lg border border-slate-200"><div class="text-xs text-slate-500">Recall</div><strong>{{ recallDisplay.valueText }}</strong></div>
            <div class="p-3 bg-slate-50 rounded-lg border border-slate-200"><div class="text-xs text-slate-500">F1 / FPR</div><strong>{{ f1Display.valueText }} / {{ fprDisplay.valueText }}</strong></div>
          </div>
        </div>

        <div v-else-if="evalResultModalTab === 'events'" class="bg-white border border-slate-200 rounded-xl p-4 text-sm">
          <div v-if="!(store.selectedEvaluation as any).event_results?.length" class="text-slate-500">
            No event-level records attached to this evaluation run.
          </div>
          <table v-else class="w-full text-xs border-collapse">
            <thead>
              <tr class="border-b border-slate-200 text-left text-slate-500">
                <th class="py-2 pr-3">Event ID</th>
                <th class="py-2 pr-3">Ground Truth</th>
                <th class="py-2 pr-3">Matched</th>
                <th class="py-2">Classification</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(ev, idx) in (store.selectedEvaluation as any).event_results" :key="ev.event_id || ev.event_uid || idx" class="border-b border-slate-100">
                <td class="py-2 pr-3 font-mono">{{ normalizeEventOutcomeRecord(ev).eventId || 'NOT_RECORDED' }}</td>
                <td class="py-2 pr-3">{{ normalizeEventOutcomeRecord(ev).finalLabel || 'NOT_RECORDED' }}</td>
                <td class="py-2 pr-3 font-mono">
                  <span>{{ normalizeEventOutcomeRecord(ev).outcomeStatus }}</span>
                  <span
                    v-if="normalizeEventOutcomeRecord(ev).isInconsistent"
                    class="ml-1 text-[10px] font-mono text-rose-700 font-bold"
                    :title="normalizeEventOutcomeRecord(ev).inconsistencyReason || ''"
                  >
                    [INCONSISTENT]
                  </span>
                </td>
                <td class="py-2 font-mono">
                  <span v-if="normalizeEventOutcomeRecord(ev).isInconsistent" class="text-rose-700 font-semibold">
                    INCONSISTENT ({{ normalizeEventOutcomeRecord(ev).reconciledOutcome || 'NOT_RECORDED' }})
                  </span>
                  <span v-else>{{ normalizeEventOutcomeRecord(ev).reconciledOutcome || 'NOT_RECORDED' }}</span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div v-else class="bg-white border border-slate-200 rounded-xl p-4">
          <CodeViewer
            v-if="evidenceCardFormattedJson"
            :content="evidenceCardFormattedJson"
            language="json"
            file-name="evidence_card.json"
          />
          <div v-else class="text-sm text-slate-500">No evidence card persisted.</div>
        </div>
      </div>
    </CenteredDetailModal>

    <!-- Centered 4-Tab Telemetry Replay Result Modal -->
    <CenteredDetailModal
      :open="replayResultModalOpen"
      eyebrow="TELEMETRY REPLAY RESULT"
      :title="store.selectedReplay ? `Replay ${store.selectedReplay.id.slice(0, 12)}…` : 'Replay Detail'"
      :subtitle="store.selectedReplay ? `Source: ${store.selectedReplay.telemetry_source || 'N/A'} · Status: ${store.selectedReplay.replay_status}` : ''"
      :tabs="replayModalTabs"
      :active-tab="replayResultModalTab"
      @update:active-tab="(id) => (replayResultModalTab = id as any)"
      @close="replayResultModalOpen = false"
    >
      <div v-if="store.selectedReplay" class="space-y-4">
        <div v-if="replayResultModalTab === 'overview'" class="bg-white border border-slate-200 rounded-xl p-4 text-sm space-y-2">
          <div><strong>Replay ID:</strong> <span class="font-mono">{{ store.selectedReplay.id }}</span></div>
          <div><strong>Telemetry Source:</strong> {{ store.selectedReplay.telemetry_source || 'N/A' }}</div>
          <div><strong>Evaluated / Matched / Errors:</strong> {{ store.selectedReplay.events_evaluated }} / {{ store.selectedReplay.match_count }} / {{ store.selectedReplay.execution_error_count }}</div>
          <div><strong>Executed At:</strong> {{ formatTimestamp(store.selectedReplay.executed_at) }}</div>
          <div class="text-xs text-slate-600 bg-slate-50 border border-slate-200 rounded p-2">
            Telemetry replay without approved ground truth does not establish True Negatives or classification accuracy.
          </div>
        </div>

        <div v-else-if="replayResultModalTab === 'matches'" class="bg-white border border-slate-200 rounded-xl p-4 space-y-3">
          <div v-if="normalizedReplayOutcomes.length === 0" class="text-sm text-slate-500">
            No matched alerts recorded for this replay (NO_MATCH is not a ground-truth TN).
          </div>
          <template v-else>
            <table class="w-full text-xs border-collapse">
              <thead>
                <tr class="border-b border-slate-200 text-left text-slate-500">
                  <th class="py-2 pr-3">Event UID</th>
                  <th class="py-2 pr-3">Outcome Status</th>
                  <th class="py-2 pr-3">Recorded Label</th>
                  <th class="py-2">Reconciled Outcome</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="(item, idx) in normalizedReplayOutcomes" :key="(item.eventId || 'missing') + '-m-' + idx" class="border-b border-slate-100">
                  <td class="py-2 pr-3 font-mono">{{ item.eventId || 'NOT_RECORDED' }}</td>
                  <td class="py-2 pr-3 font-mono">
                    <span>{{ item.isMatchedAlert ? 'ALERT · MATCH' : item.outcomeStatus }}</span>
                    <span v-if="item.isInconsistent" class="ml-1 text-[10px] text-rose-700 font-bold" :title="item.inconsistencyReason || ''">
                      [INCONSISTENT]
                    </span>
                  </td>
                  <td class="py-2 pr-3 font-mono">{{ item.finalLabel || 'NOT_RECORDED' }}</td>
                  <td class="py-2 font-mono">{{ item.isInconsistent ? `INCONSISTENT (${item.reconciledOutcome || 'NOT_RECORDED'})` : (item.reconciledOutcome || 'NOT_RECORDED') }}</td>
                </tr>
              </tbody>
            </table>
            <details class="mt-2">
              <summary class="cursor-pointer font-mono text-xs text-slate-600 font-semibold">Raw Replay Records JSON</summary>
              <div class="mt-2">
                <CodeViewer
                  :content="rawMatchesJson"
                  language="json"
                  file-name="replay_outcomes.json"
                />
              </div>
            </details>
          </template>
        </div>

        <div v-else-if="replayResultModalTab === 'diagnostics'" class="bg-white border border-slate-200 rounded-xl p-4 text-sm space-y-2">
          <div><strong>Replay Status:</strong> {{ store.selectedReplay.replay_status }}</div>
          <div><strong>Error Count:</strong> {{ store.selectedReplay.execution_error_count }}</div>
        </div>

        <div v-else class="bg-white border border-slate-200 rounded-xl p-4 text-sm space-y-2">
          <div><strong>Rule ID:</strong> <span class="font-mono">{{ store.selectedReplay.rule_id }}</span></div>
          <div><strong>Replay Run ID:</strong> <span class="font-mono">{{ store.selectedReplay.id }}</span></div>
        </div>
      </div>
    </CenteredDetailModal>
  </div>
</template>

<style scoped>
.evaluation-workbench-view {
  display: flex;
  flex-direction: column;
  gap: var(--space-xl);
}

.dev-case-banner {
  display: flex;
  align-items: flex-start;
  gap: var(--space-md);
  padding: 10px 14px;
  border-radius: var(--radius-md);
  background: rgba(245, 158, 11, 0.08);
  border: 1px solid rgba(245, 158, 11, 0.35);
  margin-top: var(--space-md);
}

.dev-case-text {
  display: flex;
  flex-direction: column;
}

/* Process Strip in PageHero */
.process-strip-container {
  display: flex;
  align-items: center;
  gap: var(--space-sm);
  background: #F5F7FD;
  padding: 6px 14px;
  border-radius: var(--radius-full);
  border: 1px solid rgba(255, 255, 255, 0.08);
}

.process-step {
  display: flex;
  align-items: center;
  gap: 5px;
}

.step-num {
  font-size: 11px;
  font-weight: 700;
}

.step-label {
  font-size: 11px;
  color: var(--color-text-secondary);
}

/* Global Ledger Status Banner */
.global-ledger-status-banner {
  display: flex;
  align-items: flex-start;
  gap: var(--space-md);
  padding: 12px 16px;
  background: rgba(245, 158, 11, 0.08);
  border: 1px solid rgba(245, 158, 11, 0.3);
  border-radius: var(--radius-sm);
  margin-bottom: var(--space-md);
}

.banner-status-tag {
  font-size: 10px;
  font-weight: 700;
  padding: 2px 6px;
  border-radius: 4px;
  background: rgba(245, 158, 11, 0.15);
  border: 1px solid rgba(245, 158, 11, 0.4);
  color: #d97706;
  white-space: nowrap;
}

.banner-content {
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.banner-title {
  font-size: 12px;
  font-weight: 700;
  color: #b45309;
  margin: 0;
}

.banner-text {
  font-size: 11.5px;
  color: var(--color-text-secondary);
  line-height: 1.5;
  margin: 0;
}

.banner-text code {
  font-family: var(--font-mono);
  background: rgba(0, 0, 0, 0.05);
  padding: 1px 4px;
  border-radius: 3px;
}

.quick-rule-pills {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: center;
  gap: 8px;
  margin-top: var(--space-lg);
  max-width: 720px;
}

.pills-title {
  width: 100%;
  font-size: 10.5px;
  font-weight: 700;
  color: var(--color-text-muted);
  letter-spacing: 0.05em;
  text-align: center;
  margin-bottom: 2px;
}

.case-pill-btn {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 6px 12px;
  background: var(--bg-surface);
  border: 1px solid var(--border-default);
  border-radius: var(--radius-sm);
  cursor: pointer;
  transition: all 0.2s ease;
  font-size: 11.5px;
}

.case-pill-btn:hover {
  border-color: var(--color-accent-cyan);
  background: var(--bg-surface-subtle);
  transform: translateY(-1px);
}

.case-tag {
  font-size: 10px;
  font-weight: 700;
  padding: 1px 5px;
  border-radius: 3px;
  background: rgba(14, 165, 233, 0.1);
  color: #0284c7;
}

.case-desc {
  color: var(--color-text-secondary);
}

/* Rule Target Bar */
.rule-target-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: var(--space-md) var(--space-lg);
  border: 1px solid rgba(34, 211, 238, 0.15);
  gap: var(--space-lg);
  flex-wrap: wrap;
}

.target-input-group {
  display: flex;
  flex-direction: column;
  gap: 6px;
  flex: 1;
  min-width: 300px;
}

.target-label {
  font-size: 10px;
  letter-spacing: 0.06em;
  color: var(--color-text-muted);
}

.input-action-row {
  display: flex;
  align-items: center;
  gap: var(--space-sm);
}

.target-input {
  flex: 1;
  background: #FFFFFF;
  border: 1px solid rgba(255, 255, 255, 0.12);
  border-radius: var(--radius-sm);
  padding: 7px 12px;
  font-size: 13px;
  color: var(--color-text-primary);
  outline: none;
  transition: border-color var(--transition-fast);
}

.target-input:focus {
  border-color: var(--color-accent-cyan);
  box-shadow: 0 0 8px rgba(34, 211, 238, 0.25);
}

.active-rule-pill {
  display: flex;
  align-items: center;
  gap: 8px;
  background: #F5F7FD;
  padding: 6px 12px;
  border-radius: var(--radius-sm);
  border: 1px solid rgba(34, 211, 238, 0.2);
  font-size: 11px;
}

.pill-id {
  max-width: 280px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.copy-icon-btn {
  background: transparent;
  border: none;
  cursor: pointer;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 2px;
  border-radius: var(--radius-sm);
  transition: all var(--transition-fast);
}

.copy-icon-btn:hover {
  background: rgba(255, 255, 255, 0.08);
}

/* Workbench Tabs Nav */
.workbench-tabs-nav {
  display: flex;
  align-items: center;
  gap: var(--space-md);
  border-bottom: 1px solid rgba(255, 255, 255, 0.08);
  padding-bottom: 2px;
}

.tab-btn {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 10px 18px;
  background: transparent;
  border: none;
  border-bottom: 2px solid transparent;
  color: var(--color-text-muted);
  cursor: pointer;
  font-size: 13px;
  transition: all var(--transition-fast);
  margin-bottom: -2px;
}

.tab-btn:hover {
  color: var(--color-text-primary);
}

.tab-btn.is-active {
  color: var(--color-text-primary);
  border-bottom-color: var(--color-accent-cyan);
}

.tab-btn.is-active .tab-icon {
  color: var(--color-accent-cyan);
}

.tab-badge {
  font-size: 10px;
  padding: 1px 6px;
  border-radius: var(--radius-full);
  background: rgba(255, 255, 255, 0.08);
  color: var(--color-text-secondary);
}

.tab-btn.is-active .tab-badge {
  background: rgba(34, 211, 238, 0.15);
  color: var(--color-accent-cyan);
}

/* Empty Rule State */
.no-rule-empty-state {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  text-align: center;
  padding: var(--space-3xl) var(--space-xl);
  border: 1px dashed rgba(255, 255, 255, 0.12);
  gap: var(--space-md);
}

.empty-icon {
  opacity: 0.4;
}

.empty-title {
  font-size: 16px;
  font-weight: 600;
  color: var(--color-text-primary);
}

.empty-desc {
  font-size: 13px;
  max-width: 500px;
  line-height: 1.6;
}

/* Domain Action Bars */
.domain-action-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: var(--space-lg);
  gap: var(--space-md);
  margin-bottom: var(--space-lg);
  flex-wrap: wrap;
}

.domain-title {
  font-size: 13px;
  font-weight: 700;
  letter-spacing: 0.04em;
  color: var(--color-text-primary);
}

.domain-subtitle {
  font-size: 12px;
  margin-top: 4px;
}

.action-controls-eval {
  display: flex;
  align-items: flex-end;
  gap: var(--space-md);
  flex-wrap: wrap;
}

.hint-input-wrap {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 280px;
}

.hint-label {
  font-size: 10px;
  color: var(--color-text-muted);
}

.hint-input {
  background: #FFFFFF;
  border: 1px solid rgba(255, 255, 255, 0.12);
  border-radius: var(--radius-sm);
  padding: 6px 10px;
  font-size: 12px;
  color: var(--color-text-primary);
  outline: none;
}

.hint-input:focus {
  border-color: var(--color-accent-teal);
}

.hint-helper {
  font-size: 10px;
}

.action-error-wrap {
  margin-bottom: var(--space-lg);
}

/* Two-column layout (25-30% history / 70-75% selected result) */
.workbench-two-col {
  display: grid;
  grid-template-columns: minmax(260px, 28%) minmax(0, 1fr);
  gap: var(--space-lg);
  align-items: start;
}

.workbench-two-col > * {
  min-width: 0;
}

.history-list {
  max-height: 620px;
  overflow-y: auto;
  padding-right: 4px;
}

.selected-artifact-wrap,
.telemetry-meta-card,
.field-val {
  min-width: 0;
  overflow-wrap: anywhere;
}

.unified-combobox-wrap {
  position: relative;
  width: 100%;
}

.unified-rule-listbox {
  position: absolute;
  top: calc(100% + 4px);
  left: 0;
  right: 0;
  z-index: 40;
  max-height: 280px;
  overflow-y: auto;
  background: #FFFFFF;
  border: 1px solid #B4C4F0;
  border-radius: 10px;
  box-shadow: 0 12px 28px rgba(48, 63, 105, 0.14);
  margin: 0;
  padding: 4px;
  list-style: none;
}

.unified-rule-option {
  padding: 8px 10px;
  border-radius: 8px;
  cursor: pointer;
}

.unified-rule-option:hover,
.unified-rule-option.is-highlighted {
  background: #F5F7FD;
}

.unified-rule-option.is-selected {
  background: #E3E9FF;
}

@media (max-width: 1024px) {
  .workbench-two-col {
    grid-template-columns: 1fr;
  }
}

/* History Column */
.history-list {
  display: flex;
  flex-direction: column;
  gap: var(--space-sm);
}

.history-card {
  padding: var(--space-md);
  display: flex;
  flex-direction: column;
  gap: 6px;
  cursor: pointer;
  border: 1px solid rgba(255, 255, 255, 0.06);
  border-radius: var(--radius-sm);
  transition: all var(--transition-fast);
}

.history-card:hover {
  background: rgba(255, 255, 255, 0.03);
  border-color: rgba(34, 211, 238, 0.2);
}

.history-card.is-selected {
  background: rgba(34, 211, 238, 0.05);
  border-color: var(--color-accent-cyan);
  box-shadow: 0 0 12px rgba(34, 211, 238, 0.15);
}

.history-card-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.rep-id {
  font-size: 12px;
  font-weight: 600;
}

.history-card-metrics {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 11px;
}

.history-card-time {
  font-size: 10px;
}

.sub-empty {
  padding: var(--space-xl);
  display: flex;
  flex-direction: column;
  align-items: center;
  text-align: center;
  gap: var(--space-sm);
}

.sub-empty-msg {
  font-size: 12px;
}

/* Detail Column */
.selected-artifact-wrap {
  display: flex;
  flex-direction: column;
  gap: var(--space-lg);
}

.no-selection-card {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  padding: var(--space-3xl);
  text-align: center;
  gap: var(--space-md);
}

.metrics-quad-grid {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: var(--space-md);
}

@media (max-width: 1200px) {
  .metrics-quad-grid {
    grid-template-columns: repeat(2, 1fr);
  }
}

/* Telemetry Meta Card */
.telemetry-meta-card {
  padding: var(--space-md) var(--space-lg);
  border: 1px solid rgba(255, 255, 255, 0.08);
}

.telemetry-info-row {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: var(--space-md);
}

@media (max-width: 768px) {
  .telemetry-info-row {
    grid-template-columns: 1fr;
  }
}

.telemetry-field {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.field-label {
  font-size: 10px;
  color: var(--color-text-muted);
}

.field-val-row {
  display: flex;
  align-items: center;
  gap: 6px;
}

.field-val {
  font-size: 12px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

/* Matched Alerts */
.zero-matches-panel {
  display: flex;
  align-items: center;
  gap: var(--space-md);
  padding: var(--space-lg);
  border: 1px solid rgba(255, 255, 255, 0.06);
}

.matches-alert-list {
  display: flex;
  flex-direction: column;
  gap: var(--space-md);
}

.match-card {
  border: 1px solid rgba(255, 255, 255, 0.06);
  border-radius: var(--radius-sm);
  overflow: hidden;
}

.match-card-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 6px 12px;
  background: #FFFFFF;
  border-bottom: 1px solid rgba(255, 255, 255, 0.06);
}

.match-index {
  font-size: 11px;
  font-weight: 600;
}

.match-class-tag {
  font-size: 10px;
}

/* Scope Grid in Evaluation */
.scope-grid {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: var(--space-md);
}

@media (max-width: 1200px) {
  .scope-grid {
    grid-template-columns: repeat(2, 1fr);
  }
}

.scope-cell {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: var(--space-md);
  border: 1px solid rgba(255, 255, 255, 0.06);
}

.scope-label {
  font-size: 10px;
  color: var(--color-text-muted);
}

.scope-val {
  font-size: 12px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.scope-note {
  font-size: 10px;
  line-height: 1.4;
}

/* Leakage Warnings */
.leakage-warning-banner {
  display: flex;
  align-items: center;
  gap: var(--space-sm);
  padding: 8px 12px;
  border-radius: var(--radius-sm);
  margin-top: var(--space-md);
}

.warning-unresolved {
  background: rgba(245, 158, 11, 0.08);
  border: 1px solid rgba(245, 158, 11, 0.25);
}

.warning-confirmed {
  background: rgba(239, 68, 68, 0.08);
  border: 1px solid rgba(239, 68, 68, 0.25);
}

/* Ground Truth Unavailable Callout */
.gt-unavailable-callout {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  text-align: center;
  padding: var(--space-2xl);
  border: 1px dashed rgba(255, 255, 255, 0.15);
  gap: var(--space-sm);
}

.metrics-withheld-callout {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  text-align: center;
  padding: var(--space-2xl);
  border: 1px dashed rgba(245, 158, 11, 0.4);
  background: rgba(245, 158, 11, 0.04);
  gap: var(--space-sm);
}

.metric-contradiction-notice {
  display: flex;
  align-items: flex-start;
  gap: var(--space-sm);
  padding: var(--space-md);
  border: 1px solid rgba(245, 158, 11, 0.35);
  background: rgba(245, 158, 11, 0.05);
  border-radius: var(--radius-sm);
}

.eval-canonical-badge {
  display: inline-block;
  padding: 2px 6px;
  border-radius: 4px;
  font-size: 11px;
}
.eval-canonical-badge.badge-ok {
  background: rgba(45, 212, 191, 0.1);
  border: 1px solid rgba(45, 212, 191, 0.3);
}
.eval-canonical-badge.badge-warn {
  background: rgba(245, 158, 11, 0.1);
  border: 1px solid rgba(245, 158, 11, 0.3);
}
.eval-canonical-badge.badge-bad {
  background: rgba(239, 68, 68, 0.1);
  border: 1px solid rgba(239, 68, 68, 0.3);
}

.gt-callout-title {
  font-size: 14px;
  letter-spacing: 0.06em;
}

.gt-callout-desc {
  font-size: 12px;
  max-width: 500px;
  line-height: 1.5;
}

/* Matrix Incomplete */
.matrix-incomplete-notice {
  display: flex;
  align-items: center;
  gap: var(--space-sm);
  padding: var(--space-md);
  border: 1px solid rgba(245, 158, 11, 0.25);
}

/* Evidence Card */
.evidence-empty {
  padding: var(--space-md);
}
</style>
