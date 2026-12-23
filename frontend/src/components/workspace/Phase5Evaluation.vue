<script setup lang="ts">
/**
 * Phase 5: Detection Evaluation & Telemetry Replay (Downstream Workflow).
 * Controlled telemetry benchmark replay, confusion matrix scorecard, and empirical metrics.
 * 
 * SCIENTIFIC GROUND-TRUTH GATE (APP-4.4E / E3-B1 / AW-07 CANONICAL):
 * Exposes Precision, Recall, F1 and FPR ONLY when:
 *   ground_truth_status === "AVAILABLE"
 *   AND evaluation_status === "EVALUATED"
 *   AND tp, fp, tn, fn are all present as valid nonnegative integers
 *   AND benchmark_type is recorded
 *   AND leakage_status is recorded
 */
import { ref, computed } from 'vue';
import { 
  Play, 
  ExternalLink, 
  Layers, 
  BarChart2, 
  ArrowLeft, 
  RotateCcw,
  Clock,
  HelpCircle,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  CheckCircle2,
  Terminal,
  Scale,
  BookOpen
} from 'lucide-vue-next';

import PhaseExplanation from './PhaseExplanation.vue';
import { derivePhase5EvaluationState, isRetainedE2Run } from '@/utils/e2Presentation';
import TabReplayExecution from '@/components/evaluation/TabReplayExecution.vue';
import TabEvaluationScorecard from '@/components/evaluation/TabEvaluationScorecard.vue';
import TabBehavioralRobustness from '@/components/evaluation/TabBehavioralRobustness.vue';
import TabMethodologyLimitations from '@/components/evaluation/TabMethodologyLimitations.vue';
import { evaluateGroundTruthGate, type GroundTruthGateResult } from '@/utils/evaluationGate';

import type { EvaluationRunResponse } from '@/types/evaluation';
import type { ReplayRunResponse } from '@/types/replay';
import type { RuleDetailResponse } from '@/types/rules';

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
  run?: Record<string, any> | null;
  rule: RuleDetailResponse | null;
  evaluations: EvaluationRecord[] | EvaluationRunResponse[] | null;
  evaluationsLoading?: boolean;
  evaluationsState?: string;
  replays?: ReplayRunResponse[] | null;
  replaysLoading?: boolean;
  replaysState?: string;
  e2Investigation?: Record<string, any> | null;
}>();

const isE2 = computed(() => isRetainedE2Run(props.run) || Boolean(props.e2Investigation));
const phase5State = computed(() =>
  derivePhase5EvaluationState({
    run: props.run,
    rule: props.rule,
    evaluations: props.evaluations as any[],
    evaluationsState: props.evaluationsState,
  })
);

const emit = defineEmits<{
  (e: 'navigate-phase', phase: number): void;
}>();

export type EvaluationWorkbenchTab = 'replay' | 'scorecard' | 'robustness' | 'methodology';

// Default active tab to 'scorecard' to immediately present the canonical gate and metrics
const activeTab = ref<EvaluationWorkbenchTab>('scorecard');

// Selected evaluation ID for Tab B switching
const selectedEvaluationId = ref<string | null>(null);

function setTab(tab: EvaluationWorkbenchTab): void {
  activeTab.value = tab;
}

function onSelectEvaluation(id: string): void {
  selectedEvaluationId.value = id;
}

// Filter evaluations strictly matching this rule's ID
const matchingEvaluations = computed<EvaluationRecord[]>(() => {
  if (!props.evaluations || !props.rule?.id) return [];
  return (props.evaluations as EvaluationRecord[]).filter((e) => e.rule_id === props.rule?.id);
});

// Filter replays strictly matching this rule's ID
const matchingReplays = computed<ReplayRunResponse[]>(() => {
  if (!props.replays || !props.rule?.id) return [];
  return props.replays.filter((r) => r.rule_id === props.rule?.id);
});

function parseTimestampMs(tsStr?: string): number {
  if (!tsStr) return -1;
  const parsed = Date.parse(tsStr);
  return isNaN(parsed) ? -1 : parsed;
}

// Select the active evaluation record (user-selected or newest by timestamp)
const currentEvaluation = computed<EvaluationRecord | null>(() => {
  if (matchingEvaluations.value.length === 0) return null;
  if (selectedEvaluationId.value) {
    const found = matchingEvaluations.value.find((e) => e.id === selectedEvaluationId.value);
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

const isEvaluated = computed(() => {
  return currentEvaluation.value !== null || matchingReplays.value.length > 0;
});

// Normalized raw execution status string
const rawStatus = computed<string | null>(() => {
  if (!currentEvaluation.value) return null;
  const s = currentEvaluation.value.evaluation_status ?? currentEvaluation.value.status;
  return s && s.trim() !== '' ? s.trim() : null;
});

const executionStatus = computed<string>(() => {
  return rawStatus.value ? rawStatus.value.toUpperCase() : 'NOT_RECORDED';
});

const hasExecutionStatus = computed<boolean>(() => {
  return rawStatus.value !== null;
});

const isExecutionSuccessful = computed<boolean>(() => {
  return (
    executionStatus.value === 'EVALUATED' ||
    executionStatus.value === 'COMPLETED' ||
    executionStatus.value === 'SUCCESS'
  );
});

const isExecutionFailed = computed<boolean>(() => {
  return executionStatus.value === 'FAILED' || executionStatus.value === 'ERROR';
});

const isExecutionIncomplete = computed<boolean>(() => {
  return (
    executionStatus.value === 'PARTIALLY_EVALUATED' ||
    executionStatus.value === 'RUNNING' ||
    executionStatus.value === 'IN_PROGRESS' ||
    executionStatus.value === 'PENDING' ||
    executionStatus.value === 'INCOMPLETE'
  );
});

// Single Canonical Ground-Truth Gate (B4 Directive & MF-02 Shared Decision)
const independentTotal = computed<number | null | undefined>(() => {
  return currentEvaluation.value?.events_analyzed ??
    (currentEvaluation.value?.evidence_card_json?.events_evaluated as number | undefined);
});

const gateResult = computed<GroundTruthGateResult>(() => {
  return evaluateGroundTruthGate(currentEvaluation.value, independentTotal.value);
});

const countsComplete = computed<boolean>(() => gateResult.value.countsComplete);
const isGroundTruthAvailable = computed<boolean>(() => gateResult.value.isGroundTruthAvailable);
const benchmarkType = computed<string>(() => currentEvaluation.value?.benchmark_type || 'NOT_RECORDED');
const isBenchmarkTypeRecorded = computed<boolean>(() => gateResult.value.isBenchmarkTypeRecorded);
const leakageStatus = computed<string>(() => currentEvaluation.value?.leakage_status || 'NOT_RECORDED');
const isLeakageStatusRecorded = computed<boolean>(() => gateResult.value.isLeakageStatusRecorded);
const metricsEligible = computed<boolean>(() => gateResult.value.isEligible);
const ineligibilityReason = computed<string | null>(() => gateResult.value.ineligibilityReason);

const hasConfirmedPreflightEvidence = computed(() => {
  if (props.e2Investigation?.feasibility?.deterministic_feasible === false) return true;
  if (props.e2Investigation?.provider_telemetry?.abstention_origin === 'PREFLIGHT_FEASIBILITY') return true;
  const step8 = Array.isArray(props.run?.steps)
    ? props.run.steps.find((s: any) => s.stage_name === 'DRAFT_GENERATED')
    : null;
  return step8?.step_metadata?.abstention_origin === 'PREFLIGHT_FEASIBILITY';
});

const recordedAbstentionOrFailureReason = computed(() => {
  return (
    props.run?.error_code ||
    props.run?.safe_error_message ||
    props.e2Investigation?.feasibility?.feasibility_status ||
    'REASON_NOT_RECORDED'
  );
});

const evaluationBadge = computed<{ text: string; cls: string; icon: any }>(() => {
  if (!currentEvaluation.value) {
    if (!props.rule && (props.e2Investigation || props.run?.generation_architecture === 'task03j_e2_brgdg_v1')) {
      return { text: phase5State.value.label, cls: 'warn', icon: AlertTriangle };
    }
    if (matchingReplays.value.length > 0) {
      return { text: 'REPLAY COMPLETED', cls: 'ok', icon: CheckCircle2 };
    }
    return { text: 'NO EVALUATION RECORDED', cls: 'warn', icon: AlertTriangle };
  }
  if (isExecutionFailed.value) {
    return { text: 'EVALUATION FAILED', cls: 'bad', icon: AlertTriangle };
  }
  if (isExecutionIncomplete.value) {
    return { text: 'EVALUATION INCOMPLETE', cls: 'warn', icon: Clock };
  }
  if (!hasExecutionStatus.value) {
    return { text: 'EVALUATION STATUS UNKNOWN', cls: 'warn', icon: AlertTriangle };
  }
  if (
    currentEvaluation.value.ground_truth_status === 'GROUND_TRUTH_UNAVAILABLE' ||
    executionStatus.value === 'GROUND_TRUTH_UNAVAILABLE'
  ) {
    return { text: 'GROUND TRUTH UNAVAILABLE', cls: 'warn', icon: HelpCircle };
  }
  if (!countsComplete.value) {
    return { text: 'INCOMPLETE EVALUATION COUNTS', cls: 'warn', icon: AlertTriangle };
  }
  if (isExecutionSuccessful.value) {
    return { text: 'EVALUATION COMPLETED', cls: 'ok', icon: CheckCircle2 };
  }
  return { text: `EVALUATION: ${executionStatus.value}`, cls: 'warn', icon: AlertTriangle };
});

const explanationNextStep = computed(() => {
  if (!isEvaluated.value) {
    return 'Telemetry benchmark evaluation has not been recorded for this rule. Review Phase 4 for verification status or launch benchmark replay in Evaluation Lab.';
  }
  if (isExecutionFailed.value) {
    return 'Evaluation replay execution failed. Inspect replay logs and diagnose failure cause before citing detection performance.';
  }
  if (isExecutionIncomplete.value) {
    return 'Evaluation benchmark replay is currently in progress or partial. Await full test corpus completion before drawing conclusions.';
  }
  if (!metricsEligible.value) {
    return 'Evaluation completed under constrained benchmark conditions. Metrics are withheld in accordance with ground-truth eligibility gates.';
  }
  return 'Controlled benchmark evaluation complete. Review confusion matrix and empirical detection metrics, or return to Dashboard.';
});

const lifecycleStatus = computed(() => {
  if (!isEvaluated.value) {
    return {
      dotClass: 'amber',
      text: 'Evaluation pending — rule unexecuted on telemetry'
    };
  }
  if (isExecutionFailed.value || executionStatus.value === 'REJECTED' || executionStatus.value === 'EVALUATION_REJECTED') {
    return {
      dotClass: 'rose',
      text: 'Lifecycle halted — evaluation run failed'
    };
  }
  if (isExecutionIncomplete.value) {
    return {
      dotClass: 'amber',
      text: 'Lifecycle in progress — evaluation incomplete'
    };
  }
  if (!hasExecutionStatus.value) {
    return {
      dotClass: 'amber',
      text: 'Lifecycle pending — incomplete evaluation evidence'
    };
  }
  if (!isGroundTruthAvailable.value || executionStatus.value === 'GROUND_TRUTH_UNAVAILABLE') {
    return {
      dotClass: 'amber',
      text: 'Ground truth unavailable — evaluation metrics not available'
    };
  }
  if (!countsComplete.value) {
    return {
      dotClass: 'amber',
      text: 'Lifecycle pending — incomplete evaluation evidence'
    };
  }
  if (metricsEligible.value) {
    return {
      dotClass: 'cyan',
      text: 'Controlled benchmark evaluation complete'
    };
  }
  return {
    dotClass: 'amber',
    text: `Evaluation status: ${executionStatus.value}`
  };
});
</script>

<template>
  <div class="phase-container" data-testid="phase-5-evaluation">
    <!-- Phase 5 Header Bar with Status Badge -->
    <div class="phase-header-bar sf-card">
      <div class="phase-header-title-group">
        <span class="sf-meta phase-num-pill font-mono">PHASE 05</span>
        <h3 class="phase-h3">Empirical Detection Evaluation &amp; Telemetry Replay</h3>
        <span class="sf-chip sf-meta phase-stage-chip font-mono">Downstream Replay Workflow</span>
      </div>
      <div class="phase-header-status-badge">
        <span class="sf-chip font-mono" :class="evaluationBadge.cls" data-testid="p5-status-badge">
          <component :is="evaluationBadge.icon" class="w-3.5 h-3.5 inline-icon" aria-hidden="true" />
          <span>{{ evaluationBadge.text }}</span>
        </span>
      </div>
    </div>

    <!-- 4-Tab Navigation Bar -->
    <div v-if="isEvaluated" class="workbench-tab-bar sf-card flex items-center gap-1.5 p-1.5">
      <button
        type="button"
        class="tab-btn font-mono text-xs font-semibold py-2 px-3 rounded flex items-center gap-2 transition-all cursor-pointer border-0"
        :class="activeTab === 'replay' ? 'bg-cyan text-white shadow-sm' : 'bg-transparent text-slate-600 hover:bg-slate-100'"
        data-testid="tab-btn-replay"
        @click="setTab('replay')"
      >
        <Terminal class="w-3.5 h-3.5" />
        <span>Tab A: Telemetry Replay ({{ matchingReplays.length }})</span>
      </button>

      <button
        type="button"
        class="tab-btn font-mono text-xs font-semibold py-2 px-3 rounded flex items-center gap-2 transition-all cursor-pointer border-0"
        :class="activeTab === 'scorecard' ? 'bg-cyan text-white shadow-sm' : 'bg-transparent text-slate-600 hover:bg-slate-100'"
        data-testid="tab-btn-scorecard"
        @click="setTab('scorecard')"
      >
        <BarChart2 class="w-3.5 h-3.5" />
        <span>Tab B: Evaluation Scorecard ({{ matchingEvaluations.length }})</span>
      </button>

      <button
        type="button"
        class="tab-btn font-mono text-xs font-semibold py-2 px-3 rounded flex items-center gap-2 transition-all cursor-pointer border-0"
        :class="activeTab === 'robustness' ? 'bg-cyan text-white shadow-sm' : 'bg-transparent text-slate-600 hover:bg-slate-100'"
        data-testid="tab-btn-robustness"
        @click="setTab('robustness')"
      >
        <Scale class="w-3.5 h-3.5" />
        <span>Tab C: Behavioral Robustness</span>
      </button>

      <button
        type="button"
        class="tab-btn font-mono text-xs font-semibold py-2 px-3 rounded flex items-center gap-2 transition-all cursor-pointer border-0"
        :class="activeTab === 'methodology' ? 'bg-cyan text-white shadow-sm' : 'bg-transparent text-slate-600 hover:bg-slate-100'"
        data-testid="tab-btn-methodology"
        @click="setTab('methodology')"
      >
        <BookOpen class="w-3.5 h-3.5" />
        <span>Tab D: Scientific Limitations</span>
      </button>
    </div>

    <!-- Loading State -->
    <div v-if="evaluationsLoading || replaysLoading" class="sf-card p-8 text-center" role="status">
      <Clock class="w-6 h-6 animate-spin text-cyan mx-auto mb-2" />
      <p class="text-sm text-dim">Loading empirical evaluation and telemetry replay records…</p>
    </div>

    <!-- Evaluated State: Active Tab Content -->
    <div v-else-if="isEvaluated">
      <!-- Tab A: Replay Execution -->
      <TabReplayExecution
        v-if="activeTab === 'replay'"
        :replays="matchingReplays"
        :loading="replaysLoading"
        :rule="rule"
      />

      <!-- Standard Labeled 2x2 Confusion Matrix (R4 Phase 5) -->
      <div
        v-if="activeTab === 'scorecard' && currentEvaluation && countsComplete"
        class="sf-card p-4 mb-3"
        data-testid="phase5-confusion-matrix"
      >
        <div class="flex items-center justify-between gap-2 mb-2.5">
          <h4 class="text-xs font-bold uppercase tracking-wide text-slate-700">Confusion Matrix (Determinate Outcomes)</h4>
          <span class="text-xs font-mono text-slate-500">
            Determinate: {{ (currentEvaluation.tp ?? 0) + (currentEvaluation.fp ?? 0) + (currentEvaluation.tn ?? 0) + (currentEvaluation.fn ?? 0) }}
          </span>
        </div>
        <div class="overflow-x-auto">
          <table class="w-full text-xs border-collapse" style="border: 1px solid #DCE3F5;">
            <thead>
              <tr style="background: #F5F7FD;">
                <th class="p-2 text-left text-slate-500 font-semibold border border-slate-200">Actual \ Predicted</th>
                <th class="p-2 text-center text-slate-700 font-semibold border border-slate-200">Predicted Positive</th>
                <th class="p-2 text-center text-slate-700 font-semibold border border-slate-200">Predicted Negative</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <th class="p-2 text-left text-slate-700 font-semibold border border-slate-200" style="background: #F8F9FF;">Actual Positive</th>
                <td class="p-2.5 text-center font-mono font-bold text-emerald-700 bg-emerald-50/70 border border-slate-200">TP: {{ currentEvaluation.tp }}</td>
                <td class="p-2.5 text-center font-mono font-bold text-rose-700 bg-rose-50/70 border border-slate-200">FN: {{ currentEvaluation.fn }}</td>
              </tr>
              <tr>
                <th class="p-2 text-left text-slate-700 font-semibold border border-slate-200" style="background: #F8F9FF;">Actual Negative</th>
                <td class="p-2.5 text-center font-mono font-bold text-amber-700 bg-amber-50/70 border border-slate-200">FP: {{ currentEvaluation.fp }}</td>
                <td class="p-2.5 text-center font-mono font-bold text-slate-700 bg-slate-50 border border-slate-200">TN: {{ currentEvaluation.tn }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- Separate Benign Robustness Evaluation Callout (DEMO-01: never pooled with Primary SIED_V1) -->
      <div
        v-if="activeTab === 'scorecard' && e2Investigation?.benign_robustness_summary"
        class="sf-card benign-robustness-card"
        data-testid="phase5-separate-benign-robustness"
      >
        <div class="benign-header">
          <h4 class="benign-title">
            Separate Benign Robustness Evaluation ({{ e2Investigation.benign_robustness_summary.population }})
          </h4>
          <span class="benign-scope-pill font-mono">
            Not Pooled with Primary SIED_V1
          </span>
        </div>
        <div class="benign-grid">
          <div class="benign-stat">
            <div class="benign-stat-label">Evaluated</div>
            <div class="benign-stat-value font-mono">{{ e2Investigation.benign_robustness_summary.evaluated }}</div>
          </div>
          <div class="benign-stat benign-stat-warn">
            <div class="benign-stat-label">False Positives (FP)</div>
            <div class="benign-stat-value benign-val-warn font-mono">{{ e2Investigation.benign_robustness_summary.fp }}</div>
          </div>
          <div class="benign-stat">
            <div class="benign-stat-label">True Negatives (TN)</div>
            <div class="benign-stat-value font-mono">{{ e2Investigation.benign_robustness_summary.tn }}</div>
          </div>
          <div class="benign-stat benign-stat-warn">
            <div class="benign-stat-label">Benign FPR</div>
            <div class="benign-stat-value benign-val-warn font-mono">
              {{ e2Investigation.benign_robustness_summary.fpr !== null ? `${(e2Investigation.benign_robustness_summary.fpr * 100).toFixed(1)}%` : 'N/A' }}
            </div>
          </div>
        </div>
      </div>

      <!-- Tab B: Evaluation Scorecard (Preserves canonical Ground-Truth Gate) -->
      <TabEvaluationScorecard
        v-if="activeTab === 'scorecard'"
        :evaluations="matchingEvaluations"
        :loading="evaluationsLoading"
        :rule="rule"
        :selected-id="selectedEvaluationId"
        :evaluation="currentEvaluation"
        :gate-result="gateResult"
        :independent-total="independentTotal"
        @select-evaluation="onSelectEvaluation"
      />

      <!-- Tab C: Behavioral Robustness & Invariants -->
      <TabBehavioralRobustness
        v-else-if="activeTab === 'robustness'"
        :evaluation="currentEvaluation"
        :rule="rule"
        :gate-result="gateResult"
        :independent-total="independentTotal"
      />

      <!-- Tab D: Scientific Methodology & 9 Capability Drawers -->
      <TabMethodologyLimitations
        v-else-if="activeTab === 'methodology'"
        :evaluation="currentEvaluation"
        :rule="rule"
      />
    </div>

    <!-- Unevaluated / API State Card (Elevated Above the Fold) -->
    <div v-else class="unevaluated-state-card sf-card" data-testid="rule-unevaluated-notice">
      <div class="unevaluated-icon-wrap">
        <Layers class="w-8 h-8 text-amber" />
      </div>
      <div class="unevaluated-badge-wrap mb-2">
        <span v-if="!rule && run?.status === 'ABSTAINED' && hasConfirmedPreflightEvidence" class="sf-chip warn font-mono text-xs">
          PREFLIGHT_ABSTAINED
        </span>
        <span v-else-if="!rule && run?.status === 'ABSTAINED'" class="sf-chip warn font-mono text-xs">
          ABSTAINED
        </span>
        <span v-else-if="!rule && run?.status === 'FAILED'" class="sf-chip bad font-mono text-xs">
          GENERATION_FAILED
        </span>
        <span v-else-if="evaluationsState === 'NO_ACTIVE_RULE' && replaysState === 'NO_ACTIVE_RULE'" class="sf-chip warn font-mono text-xs">
          UPSTREAM_RULE_MISSING
        </span>
        <span v-else-if="evaluationsState === 'REQUEST_FAILURE' || replaysState === 'REQUEST_FAILURE'" class="sf-chip bad font-mono text-xs">
          API_REQUEST_FAILURE
        </span>
        <span v-else-if="evaluationsState === 'MALFORMED' || replaysState === 'MALFORMED'" class="sf-chip bad font-mono text-xs">
          PAYLOAD_MALFORMED
        </span>
        <span v-else class="sf-chip warn font-mono text-xs">
          NO EVALUATION RECORDED
        </span>
      </div>
      <h3 class="sf-h3 text-slate-900 mb-2">
        <span v-if="!rule && run?.status === 'ABSTAINED'">Evaluation Skipped — Pipeline Abstained</span>
        <span v-else-if="!rule && run?.status === 'FAILED'">Evaluation Unavailable — Generation Failed</span>
        <span v-else-if="evaluationsState === 'NO_ACTIVE_RULE' && replaysState === 'NO_ACTIVE_RULE'">No Rule in Upstream Pipeline</span>
        <span v-else-if="evaluationsState === 'REQUEST_FAILURE' || replaysState === 'REQUEST_FAILURE'">API Request Failure</span>
        <span v-else-if="evaluationsState === 'MALFORMED' || replaysState === 'MALFORMED'">Data Contract Error</span>
        <span v-else>Rule Unevaluated on Telemetry</span>
      </h3>
      <p class="unevaluated-lead text-dim max-w-xl mx-auto mb-6 text-sm">
        <span v-if="!rule && run?.status === 'ABSTAINED' && hasConfirmedPreflightEvidence">
          This run ended in confirmed preflight abstention ({{ recordedAbstentionOrFailureReason }}). No Sigma rule was synthesized, so downstream telemetry evaluation did not execute.
        </span>
        <span v-else-if="!rule && run?.status === 'ABSTAINED'">
          This run ended in abstention ({{ recordedAbstentionOrFailureReason }}). No Sigma rule was synthesized, so downstream telemetry evaluation did not execute.
        </span>
        <span v-else-if="!rule && run?.status === 'FAILED'">
          Upstream verification or generation failed ({{ recordedAbstentionOrFailureReason }}). No Sigma rule was produced for downstream evaluation.
        </span>
        <span v-else-if="evaluationsState === 'NO_ACTIVE_RULE' && replaysState === 'NO_ACTIVE_RULE'">
          Phase 5 evaluation is inactive because no Sigma detection rule was generated or verified for this investigation run. Review Phases 1–4 to inspect upstream analysis.
        </span>
        <span v-else-if="evaluationsState === 'REQUEST_FAILURE' || replaysState === 'REQUEST_FAILURE'">
          Failed to fetch evaluation or telemetry replay data from backend API endpoint. Check backend connectivity or network logs.
        </span>
        <span v-else-if="evaluationsState === 'MALFORMED' || replaysState === 'MALFORMED'">
          Received malformed or mismatched evaluation/replay records from API. Review data boundary schemas.
        </span>
        <span v-else>
          No empirical telemetry evaluation is recorded for this rule. Review Phase 4 for its separately recorded Sigma syntax and conformance status.
        </span>
      </p>

      <div class="unevaluated-action-group flex items-center justify-center gap-3">
        <RouterLink 
          v-if="rule?.id"
          :to="`/evaluation?ruleId=${encodeURIComponent(rule?.id || '')}`" 
          class="sf-btn-primary flex items-center gap-2"
        >
          <Play class="w-4 h-4" />
          <span>Launch Benchmark Evaluation</span>
        </RouterLink>

        <button 
          type="button" 
          class="sf-btn-secondary"
          @click="emit('navigate-phase', 4)"
        >
          Return to Rule Verification
        </button>
      </div>
    </div>

    <!-- Methodology Summary & Scientific Boundary (Positioned Below Primary Results) -->
    <PhaseExplanation
      :phaseNumber="5"
      phaseTitle="Controlled Benchmark Evaluation &amp; Telemetry Replay"
      stageMapping="Downstream Telemetry Evaluation Workflow (Independent of Stage 12 Generation Marker)"
      input="Validated Sigma YAML rule from Phase 4 and recorded telemetry benchmark corpus."
      method="Empirical SIEM replay engine matches transpiled rule criteria against recorded events. When authoritative ground truth is available, events are classified into True Positive (TP), False Positive (FP), True Negative (TN), or False Negative (FN), calculating Precision, Recall, and F1-Score."
      output="Quantitative detection scorecard, 2x2 confusion matrix with explicit scientific denominators, and event classification counts."
      evidence="Persisted evaluation run records, benchmark type, ground-truth status, leakage audit status, and confusion matrix cell counts."
      limitations="Evaluation metrics reflect performance solely against the specific benchmark corpus. In-the-wild zero-day evasions, renamed binaries, and novel obfuscation techniques outside the corpus define the detection boundary."
      :nextStep="explanationNextStep"
    />

    <!-- Phase Actions Navigation Footer -->
    <div class="phase-actions-footer">
      <button 
        type="button" 
        class="sf-btn-secondary flex items-center gap-2"
        @click="emit('navigate-phase', 4)"
      >
        <ArrowLeft class="w-4 h-4" />
        <span>Back to Rule Verification</span>
      </button>

      <div class="footer-status-pill" data-testid="lifecycle-status-pill">
        <span class="status-dot" :class="lifecycleStatus.dotClass"></span>
        <span class="text-xs text-dim" data-testid="lifecycle-status-text">{{ lifecycleStatus.text }}</span>
      </div>

      <RouterLink to="/dashboard" class="sf-btn-secondary flex items-center gap-2">
        <RotateCcw class="w-4 h-4" />
        <span>Return to Dashboard</span>
      </RouterLink>
    </div>
  </div>
</template>

<style scoped>
.phase-container {
  display: flex;
  flex-direction: column;
  gap: 1.25rem;
  width: 100%;
}

.phase-header-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px;
  padding: 12px 18px;
  background: var(--bg-surface, #FFFFFF);
  border: 1px solid var(--border-subtle, #E2E8F0);
  border-radius: var(--radius-md, 8px);
  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
}

.phase-header-title-group {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px 12px;
}

.phase-num-pill {
  color: var(--accent-primary, #0EA5E9);
  background: rgba(14, 165, 233, 0.08);
  border: 1px solid rgba(14, 165, 233, 0.25);
  padding: 2px 8px;
  border-radius: 4px;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.05em;
}

.phase-h3 {
  font-size: 15px;
  font-weight: 700;
  color: var(--text-main, #0F172A);
  margin: 0;
}

.phase-stage-chip {
  font-size: 11px;
  color: var(--text-dim, #64748B);
  background: rgba(100, 116, 139, 0.08);
}

.workbench-tab-bar {
  background: var(--bg-surface, #FFFFFF);
  border: 1px solid var(--border-subtle, #E2E8F0);
  border-radius: var(--radius-md, 8px);
  overflow-x: auto;
}

.tab-btn {
  white-space: nowrap;
}

.unevaluated-state-card {
  padding: 3rem 1.5rem;
  text-align: center;
  background: var(--bg-surface, #FFFFFF);
  border: 1px solid var(--border-subtle, #E2E8F0);
  border-radius: var(--radius-lg, 12px);
}

.unevaluated-icon-wrap {
  display: inline-flex;
  padding: 12px;
  border-radius: 50%;
  background: rgba(245, 158, 11, 0.1);
  margin-bottom: 12px;
}

.phase-actions-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px;
  padding-top: 1rem;
  border-top: 1px solid var(--border-subtle, #E2E8F0);
}

.footer-status-pill {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 4px 12px;
  background: rgba(248, 250, 252, 0.8);
  border: 1px solid var(--border-subtle, #E2E8F0);
  border-radius: 9999px;
}

.status-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
}

.status-dot.cyan {
  background: #0EA5E9;
  box-shadow: 0 0 8px rgba(14, 165, 233, 0.4);
}

.status-dot.amber {
  background: #F59E0B;
}

.status-dot.rose {
  background: #F43F5E;
}

.benign-robustness-card {
  padding: 16px;
  margin-bottom: 12px;
}

.benign-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 10px;
}

.benign-title {
  margin: 0;
  font-size: 12px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: #334155;
}

.benign-scope-pill {
  font-size: 11px;
  font-weight: 600;
  color: #B45309;
  background: #FEF3C7;
  padding: 2px 8px;
  border-radius: 9999px;
}

.benign-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 10px;
}

.benign-stat {
  padding: 10px 12px;
  border-radius: 8px;
  background: #F8FAFC;
  border: 1px solid #E2E8F0;
}

.benign-stat-warn {
  background: #FFFBEB;
  border-color: #FDE68A;
}

.benign-stat-label {
  font-size: 11px;
  color: #64748B;
}

.benign-stat-value {
  font-size: 14px;
  font-weight: 700;
  color: #1E293B;
  margin-top: 2px;
}

.benign-val-warn {
  color: #B45309;
}
</style>
