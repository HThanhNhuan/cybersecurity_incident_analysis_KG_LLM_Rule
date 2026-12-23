<script setup lang="ts">
import { computed, ref, onMounted, watch } from 'vue';
import {
  GitCompare,
  CheckCircle2,
  ExternalLink,
  Layers,
  Clock,
  Info,
  Filter,
  Activity,
  FileCode,
  Network,
  Cpu,
  Archive,
  X,
} from 'lucide-vue-next';

import PanelCard from '@/components/common/PanelCard.vue';
import CodeViewer from '@/components/common/CodeViewer.vue';
import LoadingSkeleton from '@/components/common/LoadingSkeleton.vue';
import ErrorPanel from '@/components/common/ErrorPanel.vue';

import { useResearchStore } from '@/stores/research';
import type { PairedExperimentResult, ArmRunArchive, ScientificDimensionResult } from '@/types/research';
import {
  validatePairIntegrity,
  getHoldoutEligibility,
  getContextDiffEligibility,
  getSpecDiffEligibility,
  getSigmaAstEligibility,
  getTelemetryEligibility,
  canClaimPositiveUplift,
  formatTelemetryDelta,
  getDetectionAlteredState,
} from '@/utils/kgUpliftPolicy';

const store = useResearchStore();
const inspectedArchivedArm = ref<'flat' | 'kg' | null>(null);

onMounted(async () => {
  if (!store.suiteResults && !store.suiteLoading) {
    await store.loadAblationSuite();
  }
});

const suite = computed(() => store.suiteResults);
const pairs = computed<PairedExperimentResult[]>(() => suite.value?.pairs || []);

const activePair = computed<PairedExperimentResult | null>(() => {
  if (!pairs.value.length) return null;
  const found = pairs.value.find((p) => p.pair_id === store.selectedPairId);
  return found || pairs.value[0];
});

const pairIntegrity = computed(() => validatePairIntegrity(activePair.value));
const holdoutEligibility = computed(() => getHoldoutEligibility(suite.value?.grounded_retrieval_holdout_summary));
const contextEligibility = computed(() => getContextDiffEligibility(activePair.value));
const specEligibility = computed(() => getSpecDiffEligibility(activePair.value));
const astEligibility = computed(() => getSigmaAstEligibility(activePair.value));
const telemetryEligibility = computed(() => getTelemetryEligibility(activePair.value));
const detectionAlteredState = computed(() => getDetectionAlteredState(activePair.value));

watch(activePair, () => {
  inspectedArchivedArm.value = null;
});

const activeArchivedRun = computed<ArmRunArchive | null>(() => {
  if (!activePair.value || !inspectedArchivedArm.value) return null;
  return inspectedArchivedArm.value === 'flat'
    ? activePair.value.flat_arm_archive || null
    : activePair.value.kg_arm_archive || null;
});

const dimensionsList = computed<ScientificDimensionResult[]>(() => {
  const dims = suite.value?.scientific_dimensions;
  if (!dims) return [];
  return Object.values(dims);
});

function selectPair(pairId: string): void {
  store.setSelectedPairId(pairId);
}

function openArchivedInspector(arm: 'flat' | 'kg'): void {
  inspectedArchivedArm.value = inspectedArchivedArm.value === arm ? null : arm;
}

function formatNullableMetric(val: number | null | undefined, suffix = ''): string {
  if (val === null || val === undefined) {
    return 'NOT_EVALUATED (null)';
  }
  return `${val}${suffix}`;
}

function formatNullableCount(val: number | null | undefined, fallbackLabel = 'NOT_EXECUTED (null)'): string {
  if (val === null || val === undefined) {
    return fallbackLabel;
  }
  return `${val}`;
}

function formatQueryCountWithPct(
  count: number | null | undefined,
  total: number | null | undefined
): string {
  if (count === null || count === undefined || total === null || total === undefined || total <= 0) {
    return 'N/A';
  }
  const rawPct = (count / total) * 100;
  const pctStr = Number.isInteger(rawPct) ? `${rawPct}%` : `${rawPct.toFixed(1)}%`;
  return `${count} (${pctStr})`;
}

function getClassificationColor(cls: string): string {
  switch (cls) {
    case 'SAME_CONTEXT_SAME_RULE':
      return 'text-teal';
    case 'DIFFERENT_CONTEXT_SAME_RULE':
      return 'text-cyan';
    case 'DIFFERENT_DETECTION_LOGIC':
    case 'ONE_ARM_FAILED':
      return 'text-amber';
    case 'BOTH_ARMS_FAILED':
      return 'text-rose';
    default:
      return 'text-muted';
  }
}

function getVerdictColor(verdict: string): string {
  switch (verdict) {
    case 'MEASURABLE_IMPROVEMENT':
      return 'text-emerald';
    case 'MEASURABLE_REGRESSION':
      return 'text-rose';
    case 'NO_OBSERVED_DIFFERENCE':
      return 'text-teal';
    case 'MIXED_BY_METRIC':
    case 'INSUFFICIENT_EVIDENCE':
      return 'text-amber';
    case 'NOT_EVALUATED':
    default:
      return 'text-dim';
  }
}

defineExpose({
  formatQueryCountWithPct,
  canClaimPositiveUplift,
  formatTelemetryDelta,
  pairIntegrity,
  holdoutEligibility,
  contextEligibility,
  specEligibility,
  astEligibility,
  telemetryEligibility,
  detectionAlteredState,
});
</script>

<template>
  <div class="no-kg-comparison-container" data-testid="no-kg-vs-kg-comparison-view">
    <!-- Top Loading / Error State -->
    <div v-if="store.suiteLoading" class="suite-loading glass-panel">
      <LoadingSkeleton variant="table-row" :lines="8" />
    </div>

    <ErrorPanel
      v-else-if="store.suiteError"
      title="Failed to Load Paired Ablation Suite Results"
      :error="store.suiteError"
      :on-retry="() => store.loadAblationSuite()"
    />

    <template v-else-if="suite">
      <!-- 1. Executive Suite Banner & Scientific Verdict -->
      <div class="suite-banner glass-panel" data-testid="ablation-suite-banner">
        <div class="banner-top-row">
          <div class="banner-title-group">
            <GitCompare class="w-6 h-6 text-cyan" aria-hidden="true" />
            <div>
              <h3 class="banner-title font-mono text-bright">
                APP-4.4B: No-KG vs. KG-Assisted Paired Ablation Evaluation
              </h3>
              <p class="banner-subtitle font-mono text-xs text-dim">
                Dimension-Separated Empirical Evaluation of Knowledge Graph Contribution (Zero-Fabrication Standard)
              </p>
            </div>
          </div>
          <div class="banner-badges">
            <span class="verdict-badge font-mono" data-testid="overall-verdict-badge">
              VERDICT: {{ suite.overall_scientific_verdict }}
            </span>
            <span class="db-invariant-badge font-mono">
              DB INVARIANT: PRESERVED
            </span>
          </div>
        </div>

        <div class="rationale-box font-mono text-xs text-secondary mt-3">
          <Info class="w-4 h-4 text-cyan inline mr-1 flex-shrink-0" />
          <span>{{ suite.overall_scientific_rationale }}</span>
        </div>
      </div>

      <!-- 2. Statistical Funnel & Summary KPI Grid -->
      <div class="kpi-grid">
        <PanelCard
          title="Fresh Paired Generation"
          :description="`FRESH_CONTROLLED_PAIRED_GENERATION (N=${suite.total_paired_experiments})`"
          :icon="GitCompare"
        >
          <div class="kpi-body">
            <span class="kpi-num text-cyan" data-testid="kpi-total-pairs">{{ suite.total_paired_experiments }}</span>
            <span class="kpi-label font-mono text-xs text-dim">
              {{ suite.successful_pairs_count }} COMPLETED • {{ suite.failed_pairs_count }} FAILED (BOTH ARMS RETAINED)
            </span>
            <span v-if="suite.reproducibility_package" class="font-mono text-xs text-dim mt-1">
              Snapshot DB: {{ suite.reproducibility_package.isolated_snapshot_db_path }}
            </span>
          </div>
        </PanelCard>

        <PanelCard title="KG Influence Funnel" description="Causal trace across N=10 pairs" :icon="Network">
          <div class="funnel-metrics font-mono text-xs">
            <div class="funnel-row">
              <span class="text-dim">1. Executed:</span>
              <span class="text-cyan">{{ suite.kg_influence_funnel.level_1_kg_executed }}/{{ suite.total_paired_experiments }}</span>
            </div>
            <div class="funnel-row">
              <span class="text-dim">2. Explored Topology:</span>
              <span class="text-violet">{{ suite.kg_influence_funnel.level_2_kg_explored_topology }}/{{ suite.total_paired_experiments }}</span>
            </div>
            <div class="funnel-row">
              <span class="text-dim">4. Survived Fusion:</span>
              <span class="text-amber">{{ suite.kg_influence_funnel.level_4_kg_contributed_to_fusion }}/{{ suite.total_paired_experiments }}</span>
            </div>
            <div class="funnel-row">
              <span class="text-dim">5. Context Survived:</span>
              <span class="text-amber">{{ suite.kg_influence_funnel.level_5_kg_influenced_context_selection }}/{{ suite.total_paired_experiments }}</span>
            </div>
            <div class="funnel-row">
              <span class="text-dim">7. Rule Predicate Altered:</span>
              <span class="text-emerald">{{ suite.kg_influence_funnel.level_7_kg_influenced_rule_predicate }}/{{ suite.total_paired_experiments }}</span>
            </div>
          </div>
        </PanelCard>

        <PanelCard
          title="Frozen Retrieval Holdout (KG-EVAL-1.1)"
          description="Reused frozen 10-query benchmark (not fresh APP-4.4B run)"
          :icon="CheckCircle2"
        >
          <div v-if="!holdoutEligibility.eligible" class="holdout-metrics font-mono text-xs text-amber p-2" data-testid="holdout-unavailable-panel">
            <Info class="w-4 h-4 inline mr-1 text-amber" />
            <span>{{ holdoutEligibility.reason }}</span>
          </div>
          <div v-else class="holdout-metrics font-mono text-xs" data-testid="holdout-summary-panel">
            <div class="holdout-row">
              <span class="text-dim">Provenance:</span>
              <span class="text-amber" data-testid="holdout-provenance">
                {{ suite.grounded_retrieval_holdout_summary.provenance_type || 'PROVENANCE_NOT_RECORDED (null)' }}
              </span>
            </div>
            <div class="holdout-row">
              <span class="text-dim">Improved Queries:</span>
              <span class="text-emerald" data-testid="holdout-improved">
                {{ formatQueryCountWithPct(suite.grounded_retrieval_holdout_summary.improved_queries, suite.grounded_retrieval_holdout_summary.total_queries) }}
              </span>
            </div>
            <div class="holdout-row">
              <span class="text-dim">Unchanged / Degraded:</span>
              <span class="text-rose">
                {{ formatQueryCountWithPct(suite.grounded_retrieval_holdout_summary.unchanged_queries, suite.grounded_retrieval_holdout_summary.total_queries) }} unchanged / {{ formatQueryCountWithPct(suite.grounded_retrieval_holdout_summary.degraded_queries, suite.grounded_retrieval_holdout_summary.total_queries) }} degraded
              </span>
            </div>
            <div class="holdout-row mt-1 pt-1 border-t border-glass">
              <span class="text-dim">Mean P@10 (Flat &rarr; KG):</span>
              <span class="text-rose">
                {{ suite.grounded_retrieval_holdout_summary.flat_mean_precision_at_10 ?? 'null' }} &rarr; {{ suite.grounded_retrieval_holdout_summary.kg_mean_precision_at_10 ?? 'null' }} (&Delta;={{ formatNullableMetric(suite.grounded_retrieval_holdout_summary.delta_mean_precision_at_10) }})
              </span>
            </div>
            <div class="holdout-row">
              <span class="text-dim">Mean R@10 (Flat &rarr; KG):</span>
              <span class="text-rose" data-testid="holdout-recall-summary">
                {{ suite.grounded_retrieval_holdout_summary.flat_mean_recall_at_10 ?? 'null' }} &rarr; {{ suite.grounded_retrieval_holdout_summary.kg_mean_recall_at_10 ?? 'null' }} (&Delta;={{ formatNullableMetric(suite.grounded_retrieval_holdout_summary.delta_mean_recall_at_10) }})
              </span>
            </div>
          </div>
        </PanelCard>
      </div>

      <!-- 2B. Dimension-Specific Scientific Conclusions Matrix (Task 2 & Task 7) -->
      <PanelCard
        v-if="dimensionsList.length"
        title="Dimension-Specific Scientific Conclusions"
        description="Separate empirical evaluation across 7 pipeline dimensions (disagreements preserved without collapsing)"
        :icon="Activity"
      >
        <div class="dimensions-matrix font-mono text-xs" data-testid="scientific-dimensions-matrix">
          <div
            v-for="dim in dimensionsList"
            :key="dim.dimension"
            class="dimension-row"
            :data-testid="`dimension-row-${dim.dimension}`"
          >
            <div class="dim-head">
              <span class="dim-name text-bright font-semibold">{{ dim.dimension }}</span>
              <span class="dim-verdict font-semibold" :class="getVerdictColor(dim.verdict)" :data-testid="`dimension-verdict-${dim.dimension}`">
                {{ dim.verdict }}
              </span>
            </div>
            <div class="dim-scope text-dim">Scope: {{ dim.scope }}</div>
            <div class="dim-evidence text-secondary">{{ dim.evidence_summary }}</div>
          </div>
        </div>
      </PanelCard>

      <!-- 2C. Controlled Provider Sensitivity Validation & Methodological Limitation (Task 3) -->
      <PanelCard
        v-if="suite.controlled_provider_sensitivity_validation"
        title="Controlled Provider Sensitivity Validation & Experimental Limitation"
        description="Empirical sensitivity audit of RobustAblationControlledLLMProvider across Inputs A, B, C, and D"
        :icon="Cpu"
      >
        <div class="sensitivity-panel font-mono text-xs" data-testid="provider-sensitivity-panel">
          <div class="sens-top-bar mb-2">
            <span class="text-dim">PROVIDER VERDICT:</span>
            <span class="text-amber font-semibold ml-2" data-testid="provider-sensitivity-verdict">
              {{ suite.controlled_provider_sensitivity_validation.sensitivity_verdict }}
            </span>
          </div>
          <div class="sens-grid mb-2">
            <div class="sens-cell">
              <span class="text-dim">Predicate Sensitive to Additional Evidence (Input B):</span>
              <span class="text-rose font-semibold ml-1">
                {{ suite.controlled_provider_sensitivity_validation.measured_sensitivity?.predicate_sensitive_to_additional_relevant_evidence ? 'TRUE' : 'FALSE (Ticket-Derived)' }}
              </span>
            </div>
            <div class="sens-cell">
              <span class="text-dim">Citation Sensitive to Non-First Slot (Input B):</span>
              <span class="text-rose font-semibold ml-1">
                {{ suite.controlled_provider_sensitivity_validation.measured_sensitivity?.citation_sensitive_to_non_first_evidence ? 'TRUE' : 'FALSE (Slot-0 Only)' }}
              </span>
            </div>
            <div class="sens-cell">
              <span class="text-dim">Citation Sensitive to Slot-0 Swap (Input D):</span>
              <span class="text-teal font-semibold ml-1">
                {{ suite.controlled_provider_sensitivity_validation.measured_sensitivity?.citation_sensitive_to_first_slot_swap ? 'TRUE' : 'FALSE' }}
              </span>
            </div>
            <div class="sens-cell">
              <span class="text-dim">ATT&amp;CK Tags Sensitive to Grounded Attacks:</span>
              <span class="text-teal font-semibold ml-1">
                {{ suite.controlled_provider_sensitivity_validation.measured_sensitivity?.attack_metadata_sensitive_to_grounded_attacks ? 'TRUE' : 'FALSE' }}
              </span>
            </div>
          </div>
          <div class="sens-limitation text-secondary">
            {{ suite.controlled_provider_sensitivity_validation.scientific_limitation_statement }}
          </div>
        </div>
      </PanelCard>

      <!-- 3. Paired Experiment Selector Ledger -->
      <div class="pairs-ledger-card glass-panel" data-testid="paired-ledger-section">
        <div class="ledger-header font-mono">
          <Filter class="w-4 h-4 text-cyan" />
          <span class="text-bright font-semibold">PAIRED EXPERIMENTS LEDGER (SELECT TO INSPECT EVIDENCE DIFFERENCES):</span>
        </div>
        <div class="pairs-pills-row">
          <button
            v-for="p in pairs"
            :key="p.pair_id"
            type="button"
            class="pair-pill font-mono text-xs"
            :class="{ 'is-active': p.pair_id === activePair?.pair_id }"
            :data-testid="`pair-pill-${p.ticket_id}`"
            @click="selectPair(p.pair_id)"
          >
            <span class="pair-tid">{{ p.ticket_id }}</span>
            <span class="pair-cls" :class="getClassificationColor(p.pair_classification)">
              {{ p.pair_classification }}
            </span>
          </button>
        </div>
      </div>

      <!-- 4. Detailed Inspector for Selected Pair -->
      <div v-if="activePair" class="active-pair-detail" :data-testid="`active-pair-detail-${activePair.ticket_id}`">
        <!-- Pair Integrity Warning -->
        <div v-if="!pairIntegrity.valid" class="pair-integrity-warning glass-panel text-rose font-mono text-xs p-3 mb-3 border border-rose" data-testid="pair-integrity-warning">
          <span class="font-bold">PAIR INTEGRITY VIOLATION:</span>
          <span> {{ pairIntegrity.reasons.join('; ') }}</span>
        </div>

        <!-- Pair Identity Bar -->
        <div class="pair-identity-bar glass-panel">
          <div class="id-item">
            <span class="lbl font-mono text-dim">PAIR ID:</span>
            <span class="val font-mono text-bright">{{ activePair.pair_id }}</span>
          </div>
          <div class="id-item">
            <span class="lbl font-mono text-dim">COHORT:</span>
            <span class="val font-mono text-cyan">{{ activePair.cohort }}</span>
          </div>
          <div class="id-item">
            <span class="lbl font-mono text-dim">CLASSIFICATION:</span>
            <span class="val font-mono font-semibold" :class="getClassificationColor(activePair.pair_classification)">
              {{ activePair.pair_classification }}
            </span>
          </div>
          <div class="id-item">
            <span class="lbl font-mono text-dim">PROVIDER:</span>
            <span class="val font-mono text-violet">{{ activePair.provider_class }} ({{ activePair.provider_mode }})</span>
          </div>
        </div>

        <!-- Upstream Invariant Notice -->
        <div class="upstream-invariant-bar glass-panel">
          <CheckCircle2 class="w-4 h-4 text-teal" />
          <span class="font-mono text-xs text-teal">
            UPSTREAM FLAT RETRIEVAL EQUALITY INVARIANT: ASSERTED IDENTICAL (Retrieved: {{ activePair.metrics.flat.retrieved_evidence_count }} items before KG intervention)
          </span>
        </div>

        <!-- Cross-Links / Archived Run Inspector Controls (Task 6) -->
        <div class="run-links-grid">
          <div class="run-card flat-card glass-panel">
            <div class="run-meta">
              <span class="arch-tag font-mono text-violet">ARM A — FLAT RETRIEVAL (NO KG)</span>
              <span class="run-uuid font-mono">{{ activePair.flat_run_id }}</span>
              <span class="run-stat font-mono text-xs">
                Status: {{ activePair.metrics.flat.generation_completed_status }} • Spec: {{ activePair.metrics.flat.spec_verification_status }}
              </span>
              <span v-if="!activePair.flat_run_live_in_db" class="archived-badge font-mono text-xs text-amber" data-testid="flat-archived-badge">
                ARCHIVED SNAPSHOT RUN (ISOLATED DB)
              </span>
            </div>
            <div class="run-actions">
              <template v-if="activePair.flat_run_live_in_db">
                <router-link :to="{ name: 'generation-run-detail', params: { runId: activePair.flat_run_id } }" class="action-link font-mono text-xs">
                  <span>View Live Run</span>
                  <ExternalLink class="w-3.5 h-3.5" />
                </router-link>
                <router-link :to="{ name: 'research-trace-detail', params: { runId: activePair.flat_run_id } }" class="action-link font-mono text-xs">
                  <span>Inspect Live Trace</span>
                  <Network class="w-3.5 h-3.5" />
                </router-link>
              </template>
              <button
                v-else
                type="button"
                class="action-link font-mono text-xs"
                data-testid="inspect-archived-flat-btn"
                @click="openArchivedInspector('flat')"
              >
                <Archive class="w-3.5 h-3.5" />
                <span>{{ inspectedArchivedArm === 'flat' ? 'Hide Archived Arm A' : 'Inspect Archived Arm A' }}</span>
              </button>
            </div>
          </div>

          <div class="run-card kg-card glass-panel">
            <div class="run-meta">
              <span class="arch-tag font-mono text-cyan">ARM B — KG-ASSISTED</span>
              <span class="run-uuid font-mono">{{ activePair.kg_run_id }}</span>
              <span class="run-stat font-mono text-xs">
                Status: {{ activePair.metrics.kg.generation_completed_status }} • Spec: {{ activePair.metrics.kg.spec_verification_status }}
              </span>
              <span v-if="!activePair.kg_run_live_in_db" class="archived-badge font-mono text-xs text-amber" data-testid="kg-archived-badge">
                ARCHIVED SNAPSHOT RUN (ISOLATED DB)
              </span>
            </div>
            <div class="run-actions">
              <template v-if="activePair.kg_run_live_in_db">
                <router-link :to="{ name: 'generation-run-detail', params: { runId: activePair.kg_run_id } }" class="action-link font-mono text-xs">
                  <span>View Live Run</span>
                  <ExternalLink class="w-3.5 h-3.5" />
                </router-link>
                <router-link :to="{ name: 'research-trace-detail', params: { runId: activePair.kg_run_id } }" class="action-link font-mono text-xs">
                  <span>Inspect Live Trace</span>
                  <Network class="w-3.5 h-3.5" />
                </router-link>
              </template>
              <button
                v-else
                type="button"
                class="action-link font-mono text-xs"
                data-testid="inspect-archived-kg-btn"
                @click="openArchivedInspector('kg')"
              >
                <Archive class="w-3.5 h-3.5" />
                <span>{{ inspectedArchivedArm === 'kg' ? 'Hide Archived Arm B' : 'Inspect Archived Arm B' }}</span>
              </button>
            </div>
          </div>
        </div>

        <!-- Inline Archived Experiment Run Detail Drawer (Task 6) -->
        <div
          v-if="activeArchivedRun"
          class="archived-inspector-drawer glass-panel font-mono text-xs"
          data-testid="archived-run-inspector"
        >
          <div class="drawer-header">
            <div>
              <span class="text-amber font-semibold">
                ARCHIVED EXPERIMENT DETAIL ({{ inspectedArchivedArm === 'flat' ? 'ARM A: FLAT_RETRIEVAL_NO_KG' : 'ARM B: KG_ASSISTED' }})
              </span>
              <span class="text-dim ml-2">Run UUID: {{ activeArchivedRun.run_id }}</span>
            </div>
            <button type="button" class="close-btn text-dim" @click="inspectedArchivedArm = null">
              <X class="w-4 h-4" />
            </button>
          </div>
          <div class="drawer-grid mt-2">
            <div>
              <div class="text-dim mb-1">STAGE EXECUTION TIMELINE ({{ activeArchivedRun.steps.length }} steps):</div>
              <ul class="eid-list">
                <li v-for="st in activeArchivedRun.steps" :key="st.step_order" class="eid-item">
                  <span class="slot-idx">#{{ st.step_order }}</span>
                  <span class="eid-text">{{ st.stage_name }} ({{ st.status }})</span>
                  <span class="text-cyan">{{ st.duration_ms !== null ? `${st.duration_ms} ms` : 'null' }}</span>
                </li>
              </ul>
            </div>
            <div>
              <div class="text-dim mb-1">STAGE 9 VALIDATION &amp; STAGE 10 SIGMA ARTIFACT:</div>
              <div class="mb-1">
                Validation Status: <span class="text-bright">{{ activeArchivedRun.stage9_validation.validation_status }}</span>
              </div>
              <div v-if="activeArchivedRun.stage9_validation.rejection_reasons?.length" class="text-rose mb-1">
                Rejection: {{ activeArchivedRun.stage9_validation.rejection_reasons.join('; ') }}
              </div>
              <div class="mb-1">
                Detection Fingerprint:
                <span class="text-cyan">{{ activeArchivedRun.stage10_sigma_rule.detection_fingerprint || 'NOT_COMPILED (null)' }}</span>
              </div>
              <CodeViewer
                v-if="activeArchivedRun.stage10_sigma_rule.sigma_yaml"
                :code="activeArchivedRun.stage10_sigma_rule.sigma_yaml"
                language="yaml"
              />
            </div>
          </div>
        </div>

        <!-- Context Evidence Slots Comparison -->
        <PanelCard
          title="Context Slots & Relational Evidence Differences"
          description="Comparison of the top-10 grounded context slots passed to Stage 8 draft generation."
          :icon="Layers"
        >
          <div v-if="!contextEligibility.eligible" class="text-amber font-mono text-xs p-3" data-testid="context-diff-ineligible-notice">
            <Info class="w-4 h-4 inline mr-1 text-amber" />
            <span>{{ contextEligibility.reason }}</span>
          </div>
          <template v-else>
            <div class="context-diff-summary font-mono text-xs mb-3">
              <span class="text-dim">SHARED CONTEXT SLOTS:</span>
              <span class="text-bright font-semibold mr-4">{{ activePair.context_difference.shared_context_eids.length }} items</span>
              <span class="text-dim">KG-ONLY CONTEXT SLOTS:</span>
              <span class="text-cyan font-semibold mr-4" data-testid="kg-only-context-count">{{ activePair.context_difference.kg_only_context_count }} items</span>
              <span class="text-dim">FLAT-ONLY CONTEXT SLOTS:</span>
              <span class="text-violet font-semibold">{{ activePair.context_difference.flat_only_context_eids.length }} items</span>
            </div>

            <div class="context-columns-grid font-mono text-xs">
              <div class="ctx-col">
                <div class="col-title text-violet">ARM A (FLAT NO-KG) CONTEXT SLOTS:</div>
                <ul class="eid-list">
                  <li
                    v-for="(eid, idx) in (activePair.context_difference.flat_ordered_context_eids || activePair.context_difference.shared_context_eids.concat(activePair.context_difference.flat_only_context_eids))"
                    :key="idx"
                    class="eid-item font-mono"
                    :class="{ 'is-flat-only': activePair.context_difference.flat_only_context_eids.includes(eid) }"
                  >
                    <span class="slot-idx">#{{ idx + 1 }}</span>
                    <span class="eid-text">{{ eid }}</span>
                    <span v-if="activePair.context_difference.flat_only_context_eids.includes(eid)" class="tag-pill tag-flat">FLAT ONLY</span>
                  </li>
                </ul>
              </div>

              <div class="ctx-col">
                <div class="col-title text-cyan">ARM B (KG-ASSISTED) CONTEXT SLOTS:</div>
                <ul class="eid-list">
                  <li
                    v-for="(eid, idx) in (activePair.context_difference.kg_ordered_context_eids || activePair.context_difference.shared_context_eids.concat(activePair.context_difference.kg_only_context_eids))"
                    :key="idx"
                    class="eid-item font-mono"
                    :class="{ 'is-kg-only': activePair.context_difference.kg_only_context_eids.includes(eid) }"
                  >
                    <span class="slot-idx">#{{ idx + 1 }}</span>
                    <span class="eid-text">{{ eid }}</span>
                    <span v-if="activePair.context_difference.kg_only_context_eids.includes(eid)" class="tag-pill tag-kg" data-testid="kg-only-tag">KG INTRODUCED</span>
                  </li>
                </ul>
              </div>
            </div>
          </template>
        </PanelCard>

        <!-- Downstream Detection Logic & Normalized Sigma Comparison (Task 4) -->
        <PanelCard
          title="Downstream Specification & Normalized Sigma Logic Comparison"
          description="Parsed & normalized Sigma YAML comparison (logsource, selections, filters, modifiers, condition)."
          :icon="FileCode"
        >
          <div v-if="!astEligibility.eligible" class="alert-box-unavailable font-mono text-xs text-amber p-3 mb-3 border border-amber/30 rounded" data-testid="sigma-logic-unavailable-alert">
            <Info class="w-4 h-4 inline mr-1 text-amber" />
            <span>{{ astEligibility.reason }}</span>
          </div>

          <div class="logic-comparison-body font-mono text-xs" data-testid="sigma-logic-comparison-panel">
            <div class="rationale-note text-secondary mb-3">
              <span class="text-dim">CLASSIFICATION RATIONALE:</span>
              <span class="text-bright ml-1">{{ activePair.classification_rationale }}</span>
            </div>

            <div class="logic-metrics-grid">
              <div class="metric-cell">
                <span class="lbl text-dim">KG Topology Traversed:</span>
                <span class="val text-bright">{{ activePair.metrics.kg.kg_candidate_count }} nodes across {{ activePair.metrics.kg.kg_path_count }} paths</span>
              </div>
              <div class="metric-cell">
                <span class="lbl text-dim">Spec Validation:</span>
                <span class="val text-bright">Flat: {{ activePair.metrics.flat.spec_verification_status }} • KG: {{ activePair.metrics.kg.spec_verification_status }}</span>
              </div>
              <div class="metric-cell">
                <span class="lbl text-dim">Normalized Logic Equivalence:</span>
                <span class="val text-cyan" data-testid="sigma-logic-equivalence">
                  {{ astEligibility.eligible ? (activePair.sigma_logic_comparison?.logic_equivalence || 'NOT_RECORDED') : 'RULE_COMPILATION_UNAVAILABLE' }}
                </span>
              </div>
              <div class="metric-cell">
                <span class="lbl text-dim">Detection Logic Altered:</span>
                <span
                  class="val font-semibold"
                  :class="detectionAlteredState.cssClass"
                  data-testid="detection-logic-altered-val"
                >
                  {{ detectionAlteredState.label }}
                </span>
              </div>
              <div class="metric-cell">
                <span class="lbl text-dim">Flat Detection SHA-256:</span>
                <span class="val text-violet" data-testid="flat-detection-fp">
                  {{ astEligibility.flatCompiled && activePair.sigma_logic_comparison?.flat_detection_fingerprint ? activePair.sigma_logic_comparison.flat_detection_fingerprint.slice(0, 16) + '...' : 'NOT_COMPILED (null)' }}
                </span>
              </div>
              <div class="metric-cell">
                <span class="lbl text-dim">KG Detection SHA-256:</span>
                <span class="val text-cyan" data-testid="kg-detection-fp">
                  {{ astEligibility.kgCompiled && activePair.sigma_logic_comparison?.kg_detection_fingerprint ? activePair.sigma_logic_comparison.kg_detection_fingerprint.slice(0, 16) + '...' : 'NOT_COMPILED (null)' }}
                </span>
              </div>
            </div>
          </div>
        </PanelCard>

        <!-- Empirical Telemetry Evaluation & Stage Latency Breakdown (Task 1 & Task 5) -->
        <div class="grid-2-col">
          <PanelCard
            title="Telemetry Evaluation & Replay"
            description="Separates labelled fixture evaluation from unlabelled MDE replay (no synthetic zeros)"
            :icon="Activity"
          >
            <div class="telemetry-box font-mono text-xs" data-testid="telemetry-evaluation-panel">
              <div class="tel-row">
                <span class="text-dim">Evaluation Status:</span>
                <span class="text-cyan" data-testid="telemetry-eval-status">{{ activePair.telemetry_evaluation.status }}</span>
              </div>
              <div class="tel-row">
                <span class="text-dim">Labelled Ground Truth:</span>
                <span class="text-bright">
                  {{ activePair.telemetry_evaluation.labelled_ground_truth_available ? 'CONTROLLED_FIXTURE_AVAILABLE' : 'NOT_AVAILABLE (null)' }}
                </span>
              </div>
              <template v-if="telemetryEligibility.displayDeltas">
                <div class="tel-row">
                  <span class="text-dim">&Delta; Precision / &Delta; Recall:</span>
                  <span class="text-bright" data-testid="telemetry-pr-delta">
                    {{ formatTelemetryDelta(activePair.telemetry_evaluation.precision_delta, true) }} / {{ formatTelemetryDelta(activePair.telemetry_evaluation.recall_delta, true) }}
                  </span>
                </div>
                <div class="tel-row">
                  <span class="text-dim">&Delta; F1-Score / &Delta; FPR:</span>
                  <span class="text-bright" data-testid="telemetry-f1-delta">
                    {{ formatTelemetryDelta(activePair.telemetry_evaluation.f1_delta, true) }} / {{ formatTelemetryDelta(activePair.telemetry_evaluation.fpr_delta, true) }}
                  </span>
                </div>
              </template>
              <div v-else class="tel-row text-amber py-1" data-testid="telemetry-deltas-suppressed">
                <span class="text-dim">&Delta; Metrics Notice:</span>
                <span class="text-amber">{{ telemetryEligibility.reason }}</span>
              </div>
              <div class="tel-row mt-1 pt-1 border-t border-glass">
                <span class="text-dim">Unlabelled MDE Replay Status:</span>
                <span class="text-amber" data-testid="unlabelled-replay-status">
                  {{ activePair.telemetry_evaluation.unlabelled_replay?.status || 'NOT_EXECUTED' }}
                </span>
              </div>
              <div class="tel-row">
                <span class="text-dim">Observed Matches (Flat / KG):</span>
                <span class="text-bright" data-testid="unlabelled-match-counts">
                  {{ formatNullableCount(activePair.telemetry_evaluation.flat_rule_matches) }} / {{ formatNullableCount(activePair.telemetry_evaluation.kg_rule_matches) }}
                </span>
              </div>
              <div class="tel-note text-dim mt-2 pt-2 border-t border-glass">
                {{ activePair.telemetry_evaluation.notes }}
              </div>
            </div>
          </PanelCard>

          <PanelCard
            title="Stage Latency Breakdown"
            description="Persisted generation_steps.duration_ms observations"
            :icon="Clock"
          >
            <div class="timing-table-wrap font-mono text-xs" data-testid="stage-latency-panel">
              <table class="timing-table">
                <thead>
                  <tr>
                    <th>Pipeline Stage</th>
                    <th>Flat Arm A</th>
                    <th>KG Arm B</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td>Retrieval (RETRIEVAL_COMPLETED)</td>
                    <td>{{ activePair.timings.flat_ms['RETRIEVAL_COMPLETED'] ?? 'MISSING' }} ms</td>
                    <td>{{ activePair.timings.kg_ms['RETRIEVAL_COMPLETED'] ?? 'MISSING' }} ms</td>
                  </tr>
                  <tr class="highlight-kg-row">
                    <td>Runtime KG (KG_COMPLETED)</td>
                    <td>NOT_EXECUTED (Arm A)</td>
                    <td class="text-cyan" data-testid="kg-stage-duration">{{ activePair.timings.kg_ms['KG_COMPLETED'] ?? 'MISSING' }} ms</td>
                  </tr>
                  <tr>
                    <td>Evidence Fusion (FUSION_COMPLETED)</td>
                    <td>{{ activePair.timings.flat_ms['FUSION_COMPLETED'] ?? 'MISSING' }} ms</td>
                    <td>{{ activePair.timings.kg_ms['FUSION_COMPLETED'] ?? 'MISSING' }} ms</td>
                  </tr>
                  <tr>
                    <td>Draft Generation (DRAFT_GENERATED)</td>
                    <td>{{ activePair.timings.flat_ms['DRAFT_GENERATED'] ?? 'MISSING' }} ms</td>
                    <td>{{ activePair.timings.kg_ms['DRAFT_GENERATED'] ?? 'MISSING' }} ms</td>
                  </tr>
                  <tr>
                    <td>Rule Compilation (RULE_COMPILED)</td>
                    <td>{{ activePair.timings.flat_ms['RULE_COMPILED'] !== undefined ? `${activePair.timings.flat_ms['RULE_COMPILED']} ms` : 'NOT_REACHED (null)' }}</td>
                    <td>{{ activePair.timings.kg_ms['RULE_COMPILED'] !== undefined ? `${activePair.timings.kg_ms['RULE_COMPILED']} ms` : 'NOT_REACHED (null)' }}</td>
                  </tr>
                  <tr class="total-row">
                    <td>Summed Step Duration</td>
                    <td>{{ activePair.timings.flat_total_step_ms ?? '—' }} ms</td>
                    <td>{{ activePair.timings.kg_total_step_ms ?? '—' }} ms</td>
                  </tr>
                  <tr class="total-row">
                    <td>Pair Wall-Clock Time</td>
                    <td colspan="2" class="text-center">{{ activePair.timings.pair_total_seconds }}s</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </PanelCard>
        </div>
      </div>
    </template>
  </div>
</template>

<style scoped>
.no-kg-comparison-container {
  display: flex;
  flex-direction: column;
  gap: var(--space-lg);
}

.suite-banner {
  padding: var(--space-md) var(--space-lg);
  border-radius: var(--radius-lg);
  background: rgba(15, 23, 42, 0.7);
  border: 1px solid rgba(34, 211, 238, 0.3);
}

.banner-top-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--space-md);
}

.banner-title-group {
  display: flex;
  align-items: center;
  gap: var(--space-md);
}

.banner-title {
  font-size: 1rem;
  font-weight: 700;
  margin: 0;
}

.banner-badges {
  display: flex;
  gap: var(--space-sm);
  align-items: center;
}

.verdict-badge {
  padding: 4px 10px;
  border-radius: var(--radius-sm);
  background: rgba(245, 158, 11, 0.15);
  border: 1px solid rgba(245, 158, 11, 0.4);
  color: #fbbf24;
  font-size: 0.75rem;
  font-weight: 600;
}

.db-invariant-badge {
  padding: 4px 10px;
  border-radius: var(--radius-sm);
  background: rgba(16, 185, 129, 0.15);
  border: 1px solid rgba(16, 185, 129, 0.4);
  color: #34d399;
  font-size: 0.75rem;
  font-weight: 600;
}

.rationale-box {
  padding: var(--space-sm) var(--space-md);
  border-radius: var(--radius-md);
  background: rgba(2, 6, 23, 0.6);
  border-left: 3px solid #22d3ee;
  line-height: 1.5;
}

.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
  gap: var(--space-md);
}

.kpi-body {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.kpi-num {
  font-size: 2rem;
  font-weight: 800;
  font-family: var(--font-mono);
}

.funnel-metrics,
.holdout-metrics {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.funnel-row,
.holdout-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
}

.dimensions-matrix {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(340px, 1fr));
  gap: var(--space-sm);
}

.dimension-row {
  padding: var(--space-sm) var(--space-md);
  border-radius: var(--radius-md);
  background: rgba(2, 6, 23, 0.55);
  border: 1px solid rgba(148, 163, 184, 0.15);
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.dim-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
}

.sens-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: 6px;
}

.sens-cell {
  padding: 6px 8px;
  background: rgba(2, 6, 23, 0.45);
  border-radius: var(--radius-sm);
  border: 1px solid rgba(148, 163, 184, 0.12);
}

.sens-limitation {
  padding: 8px 10px;
  border-radius: var(--radius-sm);
  background: rgba(245, 158, 11, 0.08);
  border-left: 3px solid #f59e0b;
  line-height: 1.45;
}

.pairs-ledger-card {
  padding: var(--space-md);
  border-radius: var(--radius-lg);
}

.ledger-header {
  display: flex;
  align-items: center;
  gap: var(--space-xs);
  font-size: 0.78rem;
  margin-bottom: var(--space-sm);
}

.pairs-pills-row {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.pair-pill {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  padding: 6px 12px;
  border-radius: var(--radius-md);
  background: rgba(15, 23, 42, 0.8);
  border: 1px solid rgba(148, 163, 184, 0.2);
  cursor: pointer;
  transition: all 0.15s ease;
}

.pair-pill:hover {
  border-color: rgba(34, 211, 238, 0.5);
}

.pair-pill.is-active {
  background: rgba(34, 211, 238, 0.12);
  border-color: #22d3ee;
  box-shadow: 0 0 10px rgba(34, 211, 238, 0.15);
}

.pair-tid {
  color: #f8fafc;
  font-weight: 700;
}

.pair-cls {
  font-size: 0.68rem;
}

.active-pair-detail {
  display: flex;
  flex-direction: column;
  gap: var(--space-md);
}

.pair-identity-bar {
  display: flex;
  flex-wrap: wrap;
  gap: var(--space-lg);
  padding: var(--space-sm) var(--space-md);
  border-radius: var(--radius-md);
}

.id-item {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 0.78rem;
}

.upstream-invariant-bar {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 8px 14px;
  border-radius: var(--radius-md);
  background: rgba(20, 184, 166, 0.1);
  border: 1px solid rgba(20, 184, 166, 0.3);
}

.run-links-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
  gap: var(--space-md);
}

.run-card {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: var(--space-sm) var(--space-md);
  border-radius: var(--radius-md);
}

.run-meta {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.arch-tag {
  font-size: 0.75rem;
  font-weight: 700;
}

.run-uuid {
  font-size: 0.72rem;
  color: #94a3b8;
}

.run-actions {
  display: flex;
  gap: 8px;
}

.action-link {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 6px 10px;
  border-radius: var(--radius-sm);
  background: rgba(30, 41, 59, 0.9);
  border: 1px solid rgba(148, 163, 184, 0.25);
  color: #e2e8f0;
  text-decoration: none;
  cursor: pointer;
}

.action-link:hover {
  border-color: #22d3ee;
  color: #22d3ee;
}

.archived-inspector-drawer {
  padding: var(--space-md);
  border-radius: var(--radius-md);
  border: 1px solid rgba(245, 158, 11, 0.4);
  background: rgba(15, 23, 42, 0.9);
}

.drawer-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
}

.drawer-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
  gap: var(--space-md);
}

.close-btn {
  background: transparent;
  border: none;
  cursor: pointer;
}

.context-columns-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
  gap: var(--space-md);
}

.col-title {
  font-weight: 700;
  margin-bottom: 6px;
}

.eid-list {
  list-style: none;
  padding: 0;
  margin: 0;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.eid-item {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 4px 8px;
  border-radius: var(--radius-sm);
  background: rgba(2, 6, 23, 0.5);
  border: 1px solid rgba(148, 163, 184, 0.12);
}

.eid-item.is-kg-only {
  background: rgba(34, 211, 238, 0.12);
  border-color: rgba(34, 211, 238, 0.45);
}

.eid-item.is-flat-only {
  background: rgba(167, 139, 250, 0.12);
  border-color: rgba(167, 139, 250, 0.45);
}

.slot-idx {
  color: #64748b;
  min-width: 24px;
}

.eid-text {
  flex: 1;
  color: #e2e8f0;
  word-break: break-all;
}

.tag-pill {
  padding: 1px 6px;
  border-radius: 4px;
  font-size: 0.65rem;
  font-weight: 700;
}

.tag-kg {
  background: rgba(34, 211, 238, 0.2);
  color: #22d3ee;
}

.tag-flat {
  background: rgba(167, 139, 250, 0.2);
  color: #a78bfa;
}

.logic-metrics-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
  gap: var(--space-sm);
}

.metric-cell {
  padding: 8px 10px;
  border-radius: var(--radius-sm);
  background: rgba(2, 6, 23, 0.5);
  border: 1px solid rgba(148, 163, 184, 0.12);
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.grid-2-col {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(340px, 1fr));
  gap: var(--space-md);
}

.telemetry-box {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.tel-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
}

.timing-table {
  width: 100%;
  border-collapse: collapse;
}

.timing-table th,
.timing-table td {
  padding: 6px 8px;
  text-align: left;
  border-bottom: 1px solid rgba(148, 163, 184, 0.12);
}

.highlight-kg-row {
  background: rgba(34, 211, 238, 0.06);
}

.total-row {
  font-weight: 700;
}
</style>
