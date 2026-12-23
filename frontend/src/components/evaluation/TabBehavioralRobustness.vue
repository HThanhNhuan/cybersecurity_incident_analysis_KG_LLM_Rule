<script setup lang="ts">
import { computed } from 'vue';
import { Layers, ShieldCheck, Scale, AlertTriangle } from 'lucide-vue-next';
import type { RuleDetailResponse } from '@/types/rules';
import { evaluateGroundTruthGate, type GroundTruthGateResult } from '@/utils/evaluationGate';

const props = defineProps<{
  evaluation: any | null;
  rule: RuleDetailResponse | null;
  gateResult?: GroundTruthGateResult | null;
  independentTotal?: number | null;
}>();

// Single Canonical Ground-Truth Gate (B4 Directive & MF-02 Shared Decision)
const independentTotal = computed<number | null | undefined>(() => {
  if (props.independentTotal !== undefined) return props.independentTotal;
  return props.evaluation?.events_analyzed ??
    (props.evaluation?.evidence_card_json?.events_evaluated as number | undefined);
});

const gateResult = computed<GroundTruthGateResult>(() => {
  if (props.gateResult) return props.gateResult;
  return evaluateGroundTruthGate(props.evaluation, independentTotal.value);
});
const metricsEligible = computed(() => gateResult.value.isEligible);

const baselineSummary = computed(() => {
  const card = props.evaluation?.evidence_card_json;
  if (card && typeof card === 'object' && card.baseline_summary) {
    return card.baseline_summary;
  }
  return null;
});

const ablationSummary = computed(() => {
  const card = props.evaluation?.evidence_card_json;
  if (card && typeof card === 'object' && card.ablation_summary) {
    return card.ablation_summary;
  }
  return null;
});

function formatMetricVal(val: unknown): string {
  if (!metricsEligible.value) {
    return 'WITHHELD (GT_GATE)';
  }
  if (typeof val === 'number') {
    return `${(val * 100).toFixed(1)}%`;
  }
  return 'NOT_RECORDED';
}
</script>

<template>
  <div class="tab-behavioral-robustness space-y-4" data-testid="tab-behavioral-robustness">
    <!-- Mandatory Scientific Neutrality Note (P2) -->
    <div class="eval-alert info p-3 rounded-lg border border-cyan/20 bg-cyan/5 text-xs text-slate-700">
      <div class="flex items-start gap-2">
        <Scale class="w-4 h-4 text-cyan flex-shrink-0 mt-0.5" />
        <div>
          <strong class="text-slate-800 block mb-0.5">Scientific Evaluation Standards (Neutral Evidence Representation):</strong>
          Baseline and ablation measurements record comparative performance across controlled case procedures. Metric differences reflect specific experimental configurations and test corpora; they do not presume universal superiority or establish generalizable empirical claims. Cross-experiment statistical analyses are reserved for the dedicated Research Dashboard.
        </div>
      </div>
    </div>

    <!-- Ground-Truth Gate Enforcement in Tab C (B4) -->
    <div v-if="!metricsEligible" class="eval-alert warn p-3 rounded-lg border border-amber-200 bg-amber-50 text-xs text-amber-900" data-testid="robustness-gate-notice">
      <div class="flex items-start gap-2">
        <AlertTriangle class="w-4 h-4 text-amber-600 flex-shrink-0 mt-0.5" />
        <div>
          <strong class="text-amber-900 block mb-0.5">Ground-Truth Gate Enforced:</strong>
          <span>{{ gateResult.ineligibilityReason }} Comparative baseline and ablation classification metrics are withheld in accordance with the canonical gate.</span>
        </div>
      </div>
    </div>

    <!-- Section 1: Baseline Comparison Scorecard -->
    <div class="sf-card p-4">
      <div class="flex items-center justify-between mb-3">
        <div class="flex items-center gap-2">
          <Scale class="w-4 h-4 text-cyan" />
          <h4 class="text-sm font-semibold text-slate-800">Controlled Baseline Comparisons</h4>
        </div>
        <span class="sf-chip info font-mono text-[11px]">HISTORICAL_CASE_REFERENCE</span>
      </div>

      <div v-if="baselineSummary" class="grid grid-cols-1 md:grid-cols-3 gap-3">
        <!-- Baseline A -->
        <div class="p-3 rounded border border-slate-200 bg-white">
          <div class="text-xs font-semibold text-slate-700 mb-1">Baseline A: Minimal IOC</div>
          <div class="text-[11px] text-slate-500 mb-2">Exact command name / static indicators</div>
          <div class="space-y-1 font-mono text-xs">
            <div class="flex justify-between">
              <span class="text-slate-500">Precision:</span>
              <span class="font-semibold" :class="{ 'text-slate-400': !metricsEligible }">{{ formatMetricVal(baselineSummary.BASELINE_A_MINIMAL_IOC?.precision) }}</span>
            </div>
            <div class="flex justify-between">
              <span class="text-slate-500">Recall:</span>
              <span class="font-semibold" :class="{ 'text-slate-400': !metricsEligible }">{{ formatMetricVal(baselineSummary.BASELINE_A_MINIMAL_IOC?.recall) }}</span>
            </div>
            <div class="flex justify-between">
              <span class="text-slate-500">F1-Score:</span>
              <span class="font-semibold" :class="{ 'text-slate-400': !metricsEligible }">{{ formatMetricVal(baselineSummary.BASELINE_A_MINIMAL_IOC?.f1_score) }}</span>
            </div>
          </div>
        </div>

        <!-- Baseline B -->
        <div class="p-3 rounded border border-slate-200 bg-white">
          <div class="text-xs font-semibold text-slate-700 mb-1">Baseline B: Ungrounded Ticket LLM</div>
          <div class="text-[11px] text-slate-500 mb-2">Raw ticket without knowledge graph enrichment</div>
          <div class="space-y-1 font-mono text-xs">
            <div class="flex justify-between">
              <span class="text-slate-500">Precision:</span>
              <span class="font-semibold" :class="{ 'text-slate-400': !metricsEligible }">{{ formatMetricVal(baselineSummary.BASELINE_B_UNGROUNDED_TICKET?.precision) }}</span>
            </div>
            <div class="flex justify-between">
              <span class="text-slate-500">Recall:</span>
              <span class="font-semibold" :class="{ 'text-slate-400': !metricsEligible }">{{ formatMetricVal(baselineSummary.BASELINE_B_UNGROUNDED_TICKET?.recall) }}</span>
            </div>
            <div class="flex justify-between">
              <span class="text-slate-500">F1-Score:</span>
              <span class="font-semibold" :class="{ 'text-slate-400': !metricsEligible }">{{ formatMetricVal(baselineSummary.BASELINE_B_UNGROUNDED_TICKET?.f1_score) }}</span>
            </div>
          </div>
        </div>

        <!-- Baseline C -->
        <div class="p-3 rounded border border-slate-200 bg-white">
          <div class="text-xs font-semibold text-slate-700 mb-1">Baseline C: Standard SigmaHQ Rule</div>
          <div class="text-[11px] text-slate-500 mb-2">Community baseline rule for scenario behavior</div>
          <div class="space-y-1 font-mono text-xs">
            <div class="flex justify-between">
              <span class="text-slate-500">Precision:</span>
              <span class="font-semibold" :class="{ 'text-slate-400': !metricsEligible }">{{ formatMetricVal(baselineSummary.BASELINE_C_SIGMAHQ?.precision) }}</span>
            </div>
            <div class="flex justify-between">
              <span class="text-slate-500">Recall:</span>
              <span class="font-semibold" :class="{ 'text-slate-400': !metricsEligible }">{{ formatMetricVal(baselineSummary.BASELINE_C_SIGMAHQ?.recall) }}</span>
            </div>
            <div class="flex justify-between">
              <span class="text-slate-500">F1-Score:</span>
              <span class="font-semibold" :class="{ 'text-slate-400': !metricsEligible }">{{ formatMetricVal(baselineSummary.BASELINE_C_SIGMAHQ?.f1_score) }}</span>
            </div>
          </div>
        </div>
      </div>

      <div v-else class="p-6 text-center text-slate-400 bg-slate-50/50 rounded border border-dashed border-slate-200 text-xs font-mono">
        No baseline comparison summaries recorded in this evaluation record.
      </div>
    </div>

    <!-- Section 2: Knowledge Graph Ablation Tiers -->
    <div class="sf-card p-4">
      <div class="flex items-center justify-between mb-3">
        <div class="flex items-center gap-2">
          <Layers class="w-4 h-4 text-violet-600" />
          <h4 class="text-sm font-semibold text-slate-800">Knowledge Graph Ablation Tiers (Controlled Paired Trials)</h4>
        </div>
        <span class="sf-chip info font-mono text-[11px]">HISTORICAL_CASE_REFERENCE</span>
      </div>

      <div v-if="ablationSummary" class="space-y-2 font-mono text-xs">
        <div
          v-for="(data, tierKey) in ablationSummary"
          :key="tierKey"
          class="flex items-center justify-between p-2.5 rounded border border-slate-200 bg-white"
        >
          <div class="flex items-center gap-2">
            <span class="font-semibold text-slate-700">{{ tierKey }}</span>
            <span class="text-slate-400 text-[11px]">[{{ data?.configuration || 'CONTROLLED_PROVIDER' }}]</span>
          </div>
          <div class="flex items-center gap-4 text-slate-600">
            <span>Prec: <strong :class="metricsEligible ? 'text-slate-800' : 'text-slate-400'">{{ formatMetricVal(data?.precision) }}</strong></span>
            <span>Rec: <strong :class="metricsEligible ? 'text-slate-800' : 'text-slate-400'">{{ formatMetricVal(data?.recall) }}</strong></span>
            <span>F1: <strong :class="metricsEligible ? 'text-slate-800' : 'text-slate-400'">{{ formatMetricVal(data?.f1_score) }}</strong></span>
          </div>
        </div>
      </div>

      <div v-else class="p-6 text-center text-slate-400 bg-slate-50/50 rounded border border-dashed border-slate-200 text-xs font-mono">
        No ablation tier comparisons recorded in this evaluation record.
      </div>
    </div>

    <!-- Section 3: Behavioral Invariants Audit -->
    <div class="sf-card p-4">
      <div class="flex items-center justify-between mb-3">
        <div class="flex items-center gap-2">
          <ShieldCheck class="w-4 h-4 text-emerald-600" />
          <h4 class="text-sm font-semibold text-slate-800">Behavioral Invariant Status</h4>
        </div>
        <span class="sf-chip ok font-mono text-[11px]">SYSTEM_INVARIANTS_ENFORCED</span>
      </div>

      <div class="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
        <div class="p-3 rounded border border-slate-200 bg-white">
          <div class="font-semibold text-slate-700 mb-1">AST Determinism</div>
          <div class="text-slate-500 text-[11px]">pySigma condition tree produces deterministic evaluation across identical event streams.</div>
        </div>

        <div class="p-3 rounded border border-slate-200 bg-white">
          <div class="font-semibold text-slate-700 mb-1">Field Normalization</div>
          <div class="text-slate-500 text-[11px]">MDE telemetry field mappings (ProcessCommandLine, FolderPath) preserved without mutation.</div>
        </div>

        <div class="p-3 rounded border border-slate-200 bg-white">
          <div class="font-semibold text-slate-700 mb-1">Zero Database Writes</div>
          <div class="text-slate-500 text-[11px]">Evaluation workbench operates strictly in read-only mode against persisted SQLite records.</div>
        </div>
      </div>
    </div>
  </div>
</template>
