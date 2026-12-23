<script setup lang="ts">
import { computed } from 'vue';
import { 
  BarChart2, 
  AlertTriangle, 
  Clock, 
  CheckCircle2, 
  ShieldX, 
  HelpCircle,
  Database
} from 'lucide-vue-next';
import ConfusionMatrix from '@/components/evaluation/ConfusionMatrix.vue';
import type { EvaluationRunResponse } from '@/types/evaluation';
import type { RuleDetailResponse } from '@/types/rules';
import { evaluateGroundTruthGate, type GroundTruthGateResult } from '@/utils/evaluationGate';

export interface EvaluationRecord {
  id: string;
  rule_id: string;
  evaluation_status?: string;
  status?: string;
  ground_truth_status?: string;
  benchmark_type?: string;
  leakage_status?: string;
  dataset_name?: string;
  tp?: number | null;
  fp?: number | null;
  tn?: number | null;
  fn?: number | null;
  precision?: number | null;
  recall?: number | null;
  f1_score?: number | null;
  false_positive_rate?: number | null;
  evidence_card_json?: Record<string, unknown> | null;
  evaluated_at?: string;
  created_at?: string;
  events_analyzed?: number;
}

const props = defineProps<{
  evaluations: EvaluationRecord[] | EvaluationRunResponse[] | null;
  loading?: boolean;
  rule: RuleDetailResponse | null;
  selectedId?: string | null;
  evaluation?: any | null;
  gateResult?: GroundTruthGateResult | null;
  independentTotal?: number | null;
}>();

const emit = defineEmits<{
  (e: 'select-evaluation', id: string): void;
}>();

const matchingEvaluations = computed<EvaluationRecord[]>(() => {
  if (!props.evaluations || !props.rule?.id) return [];
  return (props.evaluations as EvaluationRecord[]).filter((e) => e.rule_id === props.rule?.id);
});

function parseTimestampMs(tsStr?: string): number {
  if (!tsStr) return -1;
  const parsed = Date.parse(tsStr);
  return isNaN(parsed) ? -1 : parsed;
}

const currentEvaluation = computed<EvaluationRecord | null>(() => {
  if (matchingEvaluations.value.length === 0) return null;
  if (props.selectedId) {
    const found = matchingEvaluations.value.find((e) => e.id === props.selectedId);
    if (found) return found;
  }
  if (matchingEvaluations.value.length === 1) return matchingEvaluations.value[0];

  const sorted = [...matchingEvaluations.value].sort((a, b) => {
    const timeA = parseTimestampMs(a.evaluated_at || a.created_at);
    const timeB = parseTimestampMs(b.evaluated_at || b.created_at);
    if (timeA > 0 && timeB > 0) return timeB - timeA;
    if (timeA > 0 && timeB <= 0) return -1;
    if (timeB > 0 && timeA <= 0) return 1;
    return 0;
  });
  return sorted[0] || null;
});

// Single Canonical Ground-Truth Gate (B4 Directive & MF-02 Shared Decision)
const gateResult = computed<GroundTruthGateResult>(() => {
  if (props.gateResult) return props.gateResult;
  const independentTotal = props.independentTotal !== undefined
    ? props.independentTotal
    : (currentEvaluation.value?.events_analyzed ??
       (currentEvaluation.value?.evidence_card_json?.events_evaluated as number | undefined));
  return evaluateGroundTruthGate(currentEvaluation.value, independentTotal);
});

const metricsEligible = computed<boolean>(() => gateResult.value.isEligible);
const ineligibilityReason = computed<string | null>(() => gateResult.value.ineligibilityReason);
const countsComplete = computed<boolean>(() => gateResult.value.countsComplete);
const isGroundTruthAvailable = computed<boolean>(() => gateResult.value.isGroundTruthAvailable);
const benchmarkType = computed<string>(() => currentEvaluation.value?.benchmark_type || 'NOT_RECORDED');
function resolveEvalDatasetName(ev: EvaluationRecord | null | undefined): string | null {
  if (!ev) return null;
  if (typeof ev.dataset_name === 'string' && ev.dataset_name.trim()) return ev.dataset_name.trim();
  const card = ev.evidence_card_json;
  if (card && typeof card.dataset_name === 'string' && card.dataset_name.trim()) return card.dataset_name.trim();
  if (card && typeof card.dataset_id === 'string' && card.dataset_id.trim()) {
    const ver = typeof card.dataset_version === 'string' && card.dataset_version.trim() ? `@${card.dataset_version.trim()}` : '';
    return `${card.dataset_id.trim()}${ver}`;
  }
  return null;
}

const currentDatasetName = computed<string | null>(() => resolveEvalDatasetName(currentEvaluation.value));

const leakageStatus = computed<string>(() => currentEvaluation.value?.leakage_status || 'NOT_RECORDED');

const isExecutionFailed = computed<boolean>(() => {
  const s = (currentEvaluation.value?.evaluation_status ?? currentEvaluation.value?.status ?? '').toUpperCase();
  return s === 'FAILED' || s === 'ERROR' || s === 'EVALUATION_FAILED';
});

const isExecutionIncomplete = computed<boolean>(() => {
  const s = (currentEvaluation.value?.evaluation_status ?? currentEvaluation.value?.status ?? '').toUpperCase();
  return s === 'PARTIALLY_EVALUATED' || s === 'RUNNING' || s === 'IN_PROGRESS' || s === 'PENDING' || s === 'INCOMPLETE';
});

const anyDiscrepancy = computed<boolean>(() => {
  return (
    gateResult.value.precision.discrepancy ||
    gateResult.value.recall.discrepancy ||
    gateResult.value.f1.discrepancy ||
    gateResult.value.fpr.discrepancy
  );
});

// Authoritative vs derived event counts (B4)
const totalEvents = computed<number | string>(() => {
  if (gateResult.value.matrixSum !== null) {
    return gateResult.value.matrixSum;
  }
  return 'INCOMPLETE';
});

const independentEvents = computed<number | string>(() => {
  if (gateResult.value.independentEventsEvaluated !== null) {
    return gateResult.value.independentEventsEvaluated;
  }
  return 'NOT_RECORDED';
});

function formatPct(val?: number | null): string {
  if (val === null || val === undefined || isNaN(val)) return 'N/A';
  return `${(val * 100).toFixed(1)}%`;
}

function formatWhen(iso?: string | null): string {
  if (!iso) return 'NOT_RECORDED';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? 'NOT_RECORDED' : d.toLocaleString();
}

interface MetricDisplay {
  valueText: string;
  isNa: boolean;
  hasContradiction?: boolean;
  contradictionDetail?: string;
}

const precisionDisplay = computed<MetricDisplay>(() => {
  if (!metricsEligible.value || !currentEvaluation.value) {
    return { valueText: 'NOT_EVALUATED', isNa: true };
  }
  const prec = gateResult.value.precision;
  if (prec.isZeroDenominator) {
    return {
      valueText: 'N/A',
      isNa: true,
      hasContradiction: prec.recordedValue !== null,
      contradictionDetail: prec.recordedValue !== null
        ? `Recorded precision (${formatPct(prec.recordedValue)}) present despite zero denominator (TP + FP = 0)`
        : undefined,
    };
  }
  if (prec.discrepancy) {
    return {
      valueText: formatPct(prec.recordedValue),
      isNa: false,
      hasContradiction: true,
      contradictionDetail: `Recorded precision (${formatPct(prec.recordedValue)}) contradicts count recalculation (${formatPct(prec.value)})`,
    };
  }
  return {
    valueText: formatPct(prec.recordedValue ?? prec.value),
    isNa: false,
  };
});

const recallDisplay = computed<MetricDisplay>(() => {
  if (!metricsEligible.value || !currentEvaluation.value) {
    return { valueText: 'NOT_EVALUATED', isNa: true };
  }
  const rec = gateResult.value.recall;
  if (rec.isZeroDenominator) {
    return {
      valueText: 'N/A',
      isNa: true,
      hasContradiction: rec.recordedValue !== null,
      contradictionDetail: rec.recordedValue !== null
        ? `Recorded recall (${formatPct(rec.recordedValue)}) present despite zero denominator (TP + FN = 0)`
        : undefined,
    };
  }
  if (rec.discrepancy) {
    return {
      valueText: formatPct(rec.recordedValue),
      isNa: false,
      hasContradiction: true,
      contradictionDetail: `Recorded recall (${formatPct(rec.recordedValue)}) contradicts count recalculation (${formatPct(rec.value)})`,
    };
  }
  return {
    valueText: formatPct(rec.recordedValue ?? rec.value),
    isNa: false,
  };
});

const f1Display = computed<MetricDisplay>(() => {
  if (!metricsEligible.value || !currentEvaluation.value) {
    return { valueText: 'NOT_EVALUATED', isNa: true };
  }
  const f1 = gateResult.value.f1;
  if (f1.isZeroDenominator) {
    return {
      valueText: 'N/A',
      isNa: true,
      hasContradiction: f1.recordedValue !== null,
      contradictionDetail: f1.recordedValue !== null
        ? `Recorded F1 (${formatPct(f1.recordedValue)}) present despite zero denominator`
        : undefined,
    };
  }
  if (f1.discrepancy) {
    return {
      valueText: formatPct(f1.recordedValue),
      isNa: false,
      hasContradiction: true,
      contradictionDetail: `Recorded F1 (${formatPct(f1.recordedValue)}) contradicts count recalculation (${formatPct(f1.value)})`,
    };
  }
  return {
    valueText: formatPct(f1.recordedValue ?? f1.value),
    isNa: false,
  };
});

const fprDisplay = computed<MetricDisplay>(() => {
  if (!metricsEligible.value || !currentEvaluation.value) {
    return { valueText: 'NOT_EVALUATED', isNa: true };
  }
  const fpr = gateResult.value.fpr;
  if (fpr.isZeroDenominator) {
    return {
      valueText: 'N/A',
      isNa: true,
      hasContradiction: fpr.recordedValue !== null,
      contradictionDetail: fpr.recordedValue !== null
        ? `Recorded FPR (${formatPct(fpr.recordedValue)}) present despite zero denominator (FP + TN = 0)`
        : undefined,
    };
  }
  if (fpr.discrepancy) {
    return {
      valueText: formatPct(fpr.recordedValue),
      isNa: false,
      hasContradiction: true,
      contradictionDetail: `Recorded FPR (${formatPct(fpr.recordedValue)}) contradicts count recalculation (${formatPct(fpr.value)})`,
    };
  }
  return {
    valueText: formatPct(fpr.recordedValue ?? fpr.value),
    isNa: false,
  };
});
</script>

<template>
  <div class="tab-evaluation-scorecard space-y-4" data-testid="tab-evaluation-scorecard">
    <!-- Loading State -->
    <div v-if="loading" class="sf-card p-8 text-center" role="status">
      <Clock class="w-6 h-6 animate-spin text-cyan mx-auto mb-2" />
      <p class="text-sm text-dim">Loading empirical evaluation scorecard…</p>
    </div>

    <!-- Empty Evaluations State -->
    <div v-else-if="!evaluations || matchingEvaluations.length === 0" class="sf-card p-8 text-center" data-testid="scorecard-empty-state">
      <BarChart2 class="w-8 h-8 text-amber mx-auto mb-2" />
      <h4 class="text-base font-semibold text-slate-800 mb-1">No Evaluation Runs Recorded</h4>
      <p class="text-sm text-dim max-w-md mx-auto mb-4">
        No controlled benchmark evaluation has been recorded for this rule. Review Phase 4 for syntax verification status or execute empirical evaluation.
      </p>
      <RouterLink :to="`/evaluation?ruleId=${encodeURIComponent(rule?.id || '')}`" class="sf-btn-primary inline-flex items-center gap-2">
        <BarChart2 class="w-4 h-4" />
        <span>Open Evaluation Lab</span>
      </RouterLink>
    </div>

    <!-- Populated State -->
    <div v-else-if="currentEvaluation" class="space-y-4">
      <!-- Evaluation Run Selector & Scope Bar -->
      <div class="eval-selector-bar sf-card flex items-center justify-between flex-wrap gap-3 p-3">
        <div class="flex items-center gap-2">
          <Database class="w-4 h-4 text-cyan" />
          <span class="text-xs font-semibold text-slate-700">Evaluation Run:</span>
          <select
            v-if="matchingEvaluations.length > 1"
            :value="currentEvaluation.id"
            @change="emit('select-evaluation', ($event.target as HTMLSelectElement).value)"
            class="sf-select text-xs font-mono py-1 px-2 border rounded border-slate-300 bg-white"
            data-testid="eval-run-select"
          >
            <option v-for="e in matchingEvaluations" :key="e.id" :value="e.id">
              {{ resolveEvalDatasetName(e) || 'Controlled Benchmark' }} — {{ e.evaluation_status || e.status }} [{{ e.id.slice(0, 8) }}]
            </option>
          </select>
          <span v-else class="text-xs font-mono font-semibold text-slate-800">
            {{ currentDatasetName || 'Controlled Benchmark' }} [{{ currentEvaluation.id.slice(0, 8) }}]
          </span>
        </div>

        <div class="flex items-center gap-2">
          <span v-if="metricsEligible" class="sf-chip ok font-mono text-xs" data-testid="gate-status-pill">
            <CheckCircle2 class="w-3.5 h-3.5" />
            <span>GROUND_TRUTH_GATE: PASSED</span>
          </span>
          <span v-else class="sf-chip warn font-mono text-xs" data-testid="gate-status-pill">
            <AlertTriangle class="w-3.5 h-3.5" />
            <span>GROUND_TRUTH_GATE: WITHHELD</span>
          </span>
          <span class="text-xs text-slate-500 font-mono">{{ formatWhen(currentEvaluation.evaluated_at || currentEvaluation.created_at) }}</span>
        </div>
      </div>

      <!-- Count Contradiction Alert (B4) -->
      <div v-if="gateResult.hasCountContradiction" class="eval-alert p-3 rounded-lg border border-rose-200 bg-rose-50 text-xs text-rose-800 flex items-start gap-2">
        <AlertTriangle class="w-4 h-4 flex-shrink-0 mt-0.5 text-rose-600" />
        <div>
          <strong class="block font-semibold mb-0.5">Authoritative Count Contradiction Detected:</strong>
          <span>{{ gateResult.contradictionReason }}</span>
        </div>
      </div>

      <!-- Execution Failed Alert -->
      <div v-if="isExecutionFailed" class="eval-alert p-3 rounded-lg border border-rose-200 bg-rose-50 text-xs text-rose-900 flex items-start gap-2.5 mb-3" data-testid="eval-failed-alert">
        <AlertTriangle class="w-4 h-4 flex-shrink-0 mt-0.5 text-rose-600" />
        <div>
          <strong class="text-rose-900 block font-semibold mb-0.5">Evaluation Execution Failed</strong>
          <span>Telemetry replay failed during evaluation run. Review execution error logs.</span>
        </div>
      </div>

      <!-- Execution Incomplete Alert -->
      <div v-else-if="isExecutionIncomplete" class="eval-alert p-3 rounded-lg border border-amber-200 bg-amber-50 text-xs text-amber-900 flex items-start gap-2.5 mb-3" data-testid="eval-incomplete-alert">
        <Clock class="w-4 h-4 flex-shrink-0 mt-0.5 text-amber-600" />
        <div>
          <strong class="text-amber-900 block font-semibold mb-0.5">Evaluation Execution Incomplete</strong>
          <span>Telemetry replay is in progress or partial. Metrics are withheld until replay is completed.</span>
        </div>
      </div>

      <!-- Metric Discrepancy Contradiction Notice -->
      <div v-if="anyDiscrepancy" class="eval-alert p-3 rounded-lg border border-amber-200 bg-amber-50 text-xs text-amber-900 flex items-start gap-2.5 mb-3" data-testid="metrics-contradiction-notice">
        <AlertTriangle class="w-4 h-4 flex-shrink-0 mt-0.5 text-amber-600" />
        <div>
          <strong class="text-amber-900 block font-semibold mb-0.5">Metric Discrepancy Detected</strong>
          <span>One or more recorded metrics diverge from confusion matrix recalculation by &gt;0.02.</span>
        </div>
      </div>

      <!-- Incomplete Counts Alert -->
      <div v-if="!countsComplete && isGroundTruthAvailable && !isExecutionFailed && !isExecutionIncomplete" class="eval-alert p-3 rounded-lg border border-amber-200 bg-amber-50 text-xs text-amber-900 flex items-start gap-2.5 mb-3" data-testid="eval-counts-incomplete-alert">
        <AlertTriangle class="w-4 h-4 flex-shrink-0 mt-0.5 text-amber-600" />
        <div>
          <strong class="text-amber-900 block font-semibold mb-0.5">Incomplete Confusion Matrix Counts</strong>
          <span>One or more confusion matrix counts (TP, FP, TN, FN) are missing. Scientific rates are marked N/A.</span>
        </div>
      </div>

      <!-- Leakage Status Banner -->
      <div v-if="leakageStatus === 'LEAKAGE_CONFIRMED'" class="eval-alert p-3 rounded-lg border border-rose-200 bg-rose-50 text-xs text-rose-900 flex items-start gap-2.5 mb-3" data-testid="leakage-status-banner">
        <AlertTriangle class="w-4 h-4 flex-shrink-0 mt-0.5 text-rose-600" />
        <div>
          <strong class="text-rose-900 block font-semibold mb-0.5">Data Leakage Confirmed</strong>
          <span>Evaluation benchmark dataset contains overlapping training telemetry. This is a compromised evaluation.</span>
        </div>
      </div>
      <div v-else-if="leakageStatus === 'UNRESOLVED'" class="eval-alert p-3 rounded-lg border border-amber-200 bg-amber-50 text-xs text-amber-900 flex items-start gap-2.5 mb-3" data-testid="leakage-status-banner">
        <AlertTriangle class="w-4 h-4 flex-shrink-0 mt-0.5 text-amber-600" />
        <div>
          <strong class="text-amber-900 block font-semibold mb-0.5">Leakage Status Unresolved</strong>
          <span>Data-leakage provenance check is unverified. Benchmark results represent diagnostic evidence only.</span>
        </div>
      </div>

      <!-- Ground-Truth Gate Ineligibility Warning Notice -->
      <div 
        v-if="!metricsEligible" 
        class="eval-alert p-3.5 rounded-lg border border-amber-200 bg-amber-50 text-xs text-amber-900 flex items-start gap-2.5"
        data-testid="metrics-ineligible-notice"
      >
        <AlertTriangle class="w-4 h-4 flex-shrink-0 mt-0.5 text-amber-600" />
        <div class="space-y-1">
          <div class="font-semibold text-amber-900 flex items-center gap-1.5">
            <span>Ground-Truth Eligibility Gate Enforced</span>
            <span class="font-mono text-[10px] uppercase px-1.5 py-0.5 bg-amber-200/60 rounded">APP-4.4E Scientific Contract</span>
          </div>
          <p class="text-amber-800 leading-relaxed">{{ ineligibilityReason }}</p>
          <div class="text-[11px] text-amber-700 font-mono pt-1">
            Status: {{ currentEvaluation.evaluation_status || currentEvaluation.status || 'NOT_RECORDED' }} | 
            GT Status: {{ currentEvaluation.ground_truth_status || 'NOT_RECORDED' }} | 
            Benchmark: {{ benchmarkType }}
          </div>
        </div>
      </div>

      <!-- Primary Metrics Grid (4 Metric Cards) -->
      <div class="grid grid-cols-2 md:grid-cols-4 gap-3">
        <!-- Precision Card -->
        <div class="sf-card p-3.5 flex flex-col justify-between" :class="{ 'opacity-75': !metricsEligible }">
          <div class="flex items-center justify-between mb-1">
            <span class="text-xs font-mono text-slate-500">PRECISION</span>
            <span class="text-[10px] font-mono text-slate-400">TP / (TP + FP)</span>
          </div>
          <div class="my-1.5">
            <span 
              class="text-2xl font-bold font-mono tracking-tight" 
              :class="precisionDisplay.isNa ? 'text-slate-400' : 'text-cyan'"
              data-testid="metric-precision"
            >
              {{ precisionDisplay.valueText }}
            </span>
          </div>
          <div class="text-[11px] text-slate-500 font-mono flex items-center justify-between pt-1 border-t border-slate-100">
            <span>Positive Predictive</span>
            <span v-if="precisionDisplay.hasContradiction" class="text-rose-600 font-semibold" :title="precisionDisplay.contradictionDetail">
              DISCREPANCY
            </span>
            <span v-else-if="metricsEligible && !precisionDisplay.isNa" class="text-emerald-600">VERIFIED</span>
            <span v-else class="text-slate-400">WITHHELD</span>
          </div>
        </div>

        <!-- Recall Card -->
        <div class="sf-card p-3.5 flex flex-col justify-between" :class="{ 'opacity-75': !metricsEligible }">
          <div class="flex items-center justify-between mb-1">
            <span class="text-xs font-mono text-slate-500">RECALL</span>
            <span class="text-[10px] font-mono text-slate-400">TP / (TP + FN)</span>
          </div>
          <div class="my-1.5">
            <span 
              class="text-2xl font-bold font-mono tracking-tight" 
              :class="recallDisplay.isNa ? 'text-slate-400' : 'text-cyan'"
              data-testid="metric-recall"
            >
              {{ recallDisplay.valueText }}
            </span>
          </div>
          <div class="text-[11px] text-slate-500 font-mono flex items-center justify-between pt-1 border-t border-slate-100">
            <span>Sensitivity / TPR</span>
            <span v-if="recallDisplay.hasContradiction" class="text-rose-600 font-semibold" :title="recallDisplay.contradictionDetail">
              DISCREPANCY
            </span>
            <span v-else-if="metricsEligible && !recallDisplay.isNa" class="text-emerald-600">VERIFIED</span>
            <span v-else class="text-slate-400">WITHHELD</span>
          </div>
        </div>

        <!-- F1 Score Card -->
        <div class="sf-card p-3.5 flex flex-col justify-between" :class="{ 'opacity-75': !metricsEligible }">
          <div class="flex items-center justify-between mb-1">
            <span class="text-xs font-mono text-slate-500">F1-SCORE</span>
            <span class="text-[10px] font-mono text-slate-400">Harmonic Mean</span>
          </div>
          <div class="my-1.5">
            <span 
              class="text-2xl font-bold font-mono tracking-tight" 
              :class="f1Display.isNa ? 'text-slate-400' : 'text-cyan'"
              data-testid="metric-f1"
            >
              {{ f1Display.valueText }}
            </span>
          </div>
          <div class="text-[11px] text-slate-500 font-mono flex items-center justify-between pt-1 border-t border-slate-100">
            <span>Balanced Measure</span>
            <span v-if="f1Display.hasContradiction" class="text-rose-600 font-semibold" :title="f1Display.contradictionDetail">
              DISCREPANCY
            </span>
            <span v-else-if="metricsEligible && !f1Display.isNa" class="text-emerald-600">VERIFIED</span>
            <span v-else class="text-slate-400">WITHHELD</span>
          </div>
        </div>

        <!-- False Positive Rate Card -->
        <div class="sf-card p-3.5 flex flex-col justify-between" :class="{ 'opacity-75': !metricsEligible }">
          <div class="flex items-center justify-between mb-1">
            <span class="text-xs font-mono text-slate-500">FALSE POSITIVE RATE</span>
            <span class="text-[10px] font-mono text-slate-400">FP / (FP + TN)</span>
          </div>
          <div class="my-1.5">
            <span 
              class="text-2xl font-bold font-mono tracking-tight" 
              :class="fprDisplay.isNa ? 'text-slate-400' : 'text-cyan'"
              data-testid="metric-fpr"
            >
              {{ fprDisplay.valueText }}
            </span>
          </div>
          <div class="text-[11px] text-slate-500 font-mono flex items-center justify-between pt-1 border-t border-slate-100">
            <span>Fall-out Rate</span>
            <span v-if="fprDisplay.hasContradiction" class="text-rose-600 font-semibold" :title="fprDisplay.contradictionDetail">
              DISCREPANCY
            </span>
            <span v-else-if="metricsEligible && !fprDisplay.isNa" class="text-emerald-600">VERIFIED</span>
            <span v-else class="text-slate-400">WITHHELD</span>
          </div>
        </div>
      </div>

      <!-- 2x2 Confusion Matrix Card (Preserves ConfusionMatrix Component) -->
      <div class="sf-card p-4">
        <div class="flex items-center justify-between mb-3">
          <div class="flex items-center gap-2">
            <BarChart2 class="w-4 h-4 text-cyan" />
            <h4 class="text-sm font-semibold text-slate-800">Controlled Replay Contingency Matrix (2×2)</h4>
          </div>
          <span class="text-xs text-slate-500 font-mono">
            Matrix Total: <strong class="text-slate-800">{{ totalEvents }}</strong>
            <span v-if="gateResult.independentEventsEvaluated !== null" class="ml-2 text-slate-400">
              (Independent Evaluated: {{ independentEvents }})
            </span>
          </span>
        </div>

        <ConfusionMatrix
          :tp="currentEvaluation.tp ?? null"
          :fp="currentEvaluation.fp ?? null"
          :tn="currentEvaluation.tn ?? null"
          :fn="currentEvaluation.fn ?? null"
          :precision="currentEvaluation.precision ?? null"
          :recall="currentEvaluation.recall ?? null"
          :f1Score="currentEvaluation.f1_score ?? null"
          :falsePositiveRate="currentEvaluation.false_positive_rate ?? null"
          :isExecutionSuccessful="countsComplete"
          :isExecutionFailed="false"
          :isExecutionIncomplete="!countsComplete"
          :ground-truth-available="isGroundTruthAvailable"
          :hasExecutionStatus="true"
          :executionStatus="currentEvaluation.evaluation_status || currentEvaluation.status || 'EVALUATED'"
          :datasetName="currentDatasetName || undefined"
        />
      </div>

      <!-- Provenance and Audit Facts Card -->
      <div class="sf-card p-4" data-testid="evaluation-provenance-card">
        <h4 class="text-xs font-semibold text-slate-700 uppercase tracking-wider mb-2 font-mono">
          Authoritative Evaluation Audit Facts
        </h4>
        <div class="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs font-mono">
          <div class="p-2 bg-slate-50 rounded border border-slate-200">
            <span class="text-slate-500 block text-[10px]">BENCHMARK TYPE</span>
            <span class="font-semibold text-slate-800 truncate block" data-testid="eval-benchmark-type">
              {{ benchmarkType }}
            </span>
          </div>
          <div class="p-2 bg-slate-50 rounded border border-slate-200">
            <span class="text-slate-500 block text-[10px]">GROUND TRUTH STATUS</span>
            <span class="font-semibold text-slate-800 truncate block" data-testid="eval-ground-truth-status">
              {{ currentEvaluation.ground_truth_status || 'NOT_RECORDED' }}
            </span>
          </div>
          <div class="p-2 bg-slate-50 rounded border border-slate-200">
            <span class="text-slate-500 block text-[10px]">LEAKAGE AUDIT STATUS</span>
            <span class="font-semibold text-slate-800 truncate block" data-testid="eval-leakage-status">
              {{ leakageStatus }}
            </span>
          </div>
          <div class="p-2 bg-slate-50 rounded border border-slate-200">
            <span class="text-slate-500 block text-[10px]">DATASET IDENTIFIER</span>
            <span class="font-semibold text-slate-800 truncate block" data-testid="eval-dataset-name" :title="currentDatasetName || undefined">
              {{ currentDatasetName || 'DATASET_NOT_RECORDED' }}
            </span>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.eval-alert.info {
  background: rgba(14, 165, 233, 0.08);
  border-color: rgba(14, 165, 233, 0.25);
  color: #0369A1;
}
</style>
