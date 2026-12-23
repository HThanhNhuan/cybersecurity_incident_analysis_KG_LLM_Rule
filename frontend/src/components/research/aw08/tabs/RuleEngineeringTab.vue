<script setup lang="ts">
import { computed } from 'vue';
import ResearchMetricCard from '@/components/research/aw08/ResearchMetricCard.vue';
import ResearchChartPanel from '@/components/research/aw08/ResearchChartPanel.vue';
import ResearchDetailSection from '@/components/research/aw08/ResearchDetailSection.vue';
import ScientificBoundary from '@/components/research/aw08/ScientificBoundary.vue';
import { evaluateGroundTruthGate } from '@/utils/evaluationGate';
import {
  badgeClass,
  fmtInt,
  fmtNum,
  fmtPct,
} from '@/utils/aw08Formatting';
import type { Aw08TabUiState } from '@/composables/useAw08Research';
import type {
  Aw08ChartBarItem,
  Aw08GroupedBarGroup,
  Aw08ResearchBundle,
  InspectorTarget,
} from '@/types/aw08Research';

const props = defineProps<{
  bundle: Aw08ResearchBundle;
  uiState: Aw08TabUiState;
}>();

const emit = defineEmits<{
  (e: 'inspect', target: InspectorTarget, triggerEl?: HTMLElement | null): void;
}>();

const re = computed(() => props.bundle.rule_engineering_detail);
const r5 = computed(() => re.value.rule5);
const rob = computed(() => re.value.robustness);
const base = computed(() => rob.value.baseline_comparison);
const sp = computed(() => re.value.splunk_parity);
const cov = computed(() => re.value.aw06_wp3_coverage);
const app44d = computed(() => re.value.app44d_suite);
const owners = computed(() => re.value.canonical_case_ownership);

// Reuse canonical AW-07 evaluationGate contract directly (never invent competing gate!)
const canonicalGate = computed(() => evaluateGroundTruthGate(r5.value.canonical_gate_input));

const gateAllowed = computed(() => canonicalGate.value.isEligible && r5.value.official_gate_eligible);

const tradeOffGroups = computed<Aw08GroupedBarGroup[]>(() => [
  {
    label: 'Positive Variant Recall',
    subLabel: '16 Malicious Variants',
    bars: [
      { name: 'SigmaGen (Image + -enc)', value: rob.value.variant_recall, color: '#6366f1', target: { kind: 'observation', id: 'ROB-VARIANT-RECALL' } },
      { name: 'Minimal Literal (-enc only)', value: base.value?.recall ?? null, color: '#f59e0b', target: { kind: 'detail', id: 'DETAIL-ROB-BASELINE' } },
    ],
  },
  {
    label: 'Hard-Negative FPR',
    subLabel: '10 Benign Hard Negatives',
    bars: [
      { name: 'SigmaGen (0/10 FP)', value: rob.value.hard_negative_fpr, color: '#10b981', target: { kind: 'observation', id: 'ROB-HARD-NEGATIVE-FPR' } },
      { name: 'Minimal Literal (1/10 FP)', value: base.value?.hard_negative_fpr ?? null, color: '#f43f5e', target: { kind: 'detail', id: 'DETAIL-ROB-BASELINE' } },
    ],
  },
]);

const categoryBars = computed<Aw08ChartBarItem[]>(() => [
  { id: 'c-fmt', label: 'Formatting Variants', value: rob.value.category_recalls.formatting, displayValue: fmtPct(rob.value.category_recalls.formatting, 1), color: '#10b981', maxAllowed: 1, target: { kind: 'detail', id: 'DETAIL-ROB-CATEGORIES' } },
  { id: 'c-ioc', label: 'IOC / Payload Variants', value: rob.value.category_recalls.ioc_payload, displayValue: fmtPct(rob.value.category_recalls.ioc_payload, 1), color: '#10b981', maxAllowed: 1, target: { kind: 'detail', id: 'DETAIL-ROB-CATEGORIES' } },
  { id: 'c-path', label: 'Path Variants', value: rob.value.category_recalls.path, displayValue: fmtPct(rob.value.category_recalls.path, 1), color: '#38bdf8', maxAllowed: 1, target: { kind: 'detail', id: 'DETAIL-ROB-CATEGORIES' } },
  { id: 'c-all', label: 'Overall Positive Recall (12/16)', value: rob.value.variant_recall, displayValue: fmtPct(rob.value.variant_recall, 1), color: '#6366f1', maxAllowed: 1, target: { kind: 'observation', id: 'ROB-VARIANT-RECALL' } },
  { id: 'c-hyp', label: 'Hyphen Syntax Subset', value: rob.value.hyphen_syntax_subset.variant_recall, displayValue: fmtPct(rob.value.hyphen_syntax_subset.variant_recall, 1), color: '#8b5cf6', maxAllowed: 1, target: { kind: 'detail', id: 'DETAIL-ROB-CATEGORIES' } },
  { id: 'c-syn', label: 'Syntax Variants (1/4)', value: rob.value.category_recalls.syntax, displayValue: fmtPct(rob.value.category_recalls.syntax, 1), color: '#f43f5e', maxAllowed: 1, target: { kind: 'detail', id: 'DETAIL-ROB-CATEGORIES' } },
]);

const variantGroups = computed(() => [
  'ALL',
  ...Array.from(new Set(rob.value.variants.map((v) => v.variant_group))),
]);

const outcomeCounts = computed(() => ({
  ALL: rob.value.variants.length,
  TRUE_POSITIVE: rob.value.variants.filter((v) => v.outcome_kind === 'TRUE_POSITIVE').length,
  TRUE_NEGATIVE: rob.value.variants.filter((v) => v.outcome_kind === 'TRUE_NEGATIVE').length,
  MISSED_POSITIVE: rob.value.variants.filter((v) => v.outcome_kind === 'MISSED_POSITIVE').length,
  FALSE_POSITIVE: rob.value.variants.filter((v) => v.outcome_kind === 'FALSE_POSITIVE').length,
}));

const filteredVariants = computed(() =>
  rob.value.variants.filter((v) => {
    if (props.uiState.robGroupFilter !== 'ALL' && v.variant_group !== props.uiState.robGroupFilter) return false;
    if (props.uiState.robOutcomeFilter !== 'ALL' && v.outcome_kind !== props.uiState.robOutcomeFilter) return false;
    return true;
  }),
);

const matchedHashes = computed(() => owners.value.filter((c) => c.hash_verification_state === 'MATCH').length);
</script>

<template>
  <section
    id="aw08-panel-tab05"
    role="tabpanel"
    aria-labelledby="aw08-nav-btn-tab05"
    class="aw08-tab-panel"
  >
    <div class="aw08-level-header">
      <div>
        <div class="aw08-level-kicker">Level 1 · Rule Engineering, Gate &amp; Parity</div>
        <h2 class="aw08-level-title">Rule Engineering, AW-07 Gate &amp; Parity</h2>
        <p class="aw08-level-summary">
          Withholds official RULE-5 metrics per canonical AW-07 gating, demonstrates SigmaGen's 0/10 false-positive specificity vs. literal baseline, and scopes Splunk execution parity cleanly.
        </p>
      </div>
      <span class="aw08-pill" :class="gateAllowed ? 'ok' : 'danger'">
        {{ gateAllowed ? 'ELIGIBLE' : 'WITHHELD' }}
      </span>
    </div>

    <div class="aw08-kpi-grid">
      <ResearchMetricCard
        label="Official RULE-5 Metrics (AW-07 Gate)"
        :value="gateAllowed ? fmtPct(canonicalGate.precision.value, 1) : 'NOT_ELIGIBLE'"
        :subtext="canonicalGate.ineligibilityReason || 'Withheld: PARTIALLY_EVALUATED (15 events) + UNRESOLVED leakage · diagnostic values in L2'"
        tone="danger"
        @inspect="(el) => emit('inspect', { kind: 'observation', id: 'R5-MICRO-PRECISION' }, el)"
      />
      <ResearchMetricCard
        label="SigmaGen Hard-Negative FPR"
        :value="`${fmtInt(rob.matched_negative_variants)} / ${fmtInt(rob.hard_negatives_count)} (${fmtPct(rob.hard_negative_fpr, 1)})`"
        :subtext="`Zero false alerts · Positive recall ${fmtInt(rob.matched_positive_variants)}/${fmtInt(rob.positive_variants_count)} (${fmtPct(rob.variant_recall, 1)})`"
        tone="success"
        @inspect="(el) => emit('inspect', { kind: 'observation', id: 'ROB-HARD-NEGATIVE-FPR' }, el)"
      />
      <ResearchMetricCard
        label="Minimal Literal Baseline Trade-Off"
        :value="`${fmtPct(base?.recall, 2)} R · ${fmtPct(base?.hard_negative_fpr, 1)} FPR`"
        :subtext="`${fmtInt(base?.tp)}/16 recall, ${fmtInt(base?.fp)}/10 FP (certutil.exe -encode collision)`"
        @inspect="(el) => emit('inspect', { kind: 'detail', id: 'DETAIL-ROB-BASELINE' }, el)"
      />
      <ResearchMetricCard
        label="Splunk Parity (D2.12 · 45 Synthetic)"
        :value="`${fmtInt(sp.parity_matches)}/${fmtInt(sp.comparable_events)} (${sp.observed_parity_pct.toFixed(2)}%)`"
        :subtext="`EventID-constrained: 29/29 (100.00%) · ${fmtInt(sp.indeterminate_events)} INDETERMINATE`"
        @inspect="(el) => emit('inspect', { kind: 'detail', id: 'DETAIL-SPLUNK-PARITY' }, el)"
      />
    </div>

    <!-- EXP-ROB-01 -->
    <div class="aw08-card">
      <div class="aw08-card-header">
        <div>
          <h3 class="aw08-card-title">EXP-ROB-01 · Specificity vs. Robustness Comparison ({{ rob.total_variants }} Case-01 Variants)</h3>
          <p class="aw08-card-subtitle">Same-cohort comparison: SigmaGen (12/16 recall, 0/10 FP) vs. Minimal Literal Baseline (13/16 recall, 1/10 FP)</p>
        </div>
        <button
          type="button"
          class="aw08-btn aw08-btn-sm"
          @click="(ev) => emit('inspect', { kind: 'experiment', id: 'EXP-ROB-01' }, ev.currentTarget as HTMLElement)"
        >
          Inspect EXP-ROB-01
        </button>
      </div>

      <div class="aw08-grid-2">
        <div class="aw08-subcard">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
            <strong>SigmaGen vs. Minimal Literal Baseline (0% FPR Drawn at Exact 0px)</strong>
            <div class="aw08-graph-legend" style="margin:0;" aria-label="SigmaGen vs Minimal Literal chart legend">
              <span class="aw08-legend-item"><span class="aw08-legend-dot" style="background:#6366f1;" />SigmaGen Recall (Image + -enc)</span>
              <span class="aw08-legend-item"><span class="aw08-legend-dot" style="background:#10b981;" />SigmaGen FPR (0/10)</span>
              <span class="aw08-legend-item"><span class="aw08-legend-dot" style="background:#f59e0b;" />Minimal Literal Recall (-enc)</span>
              <span class="aw08-legend-item"><span class="aw08-legend-dot" style="background:#f43f5e;" />Minimal Literal FPR (1/10)</span>
            </div>
          </div>
          <ResearchChartPanel
            mode="vertical"
            :groups="tradeOffGroups"
            :width="480"
            :height="210"
            :max-val="1.0"
            :is-pct="true"
            aria-label="SigmaGen vs Minimal Literal Baseline recall and FPR"
            @inspect="(t, el) => emit('inspect', t, el)"
          />
        </div>

        <div class="aw08-subcard">
          <strong>Recall by Perturbation Category (3 Option Overfit · 1 Path Overfit)</strong>
          <ResearchChartPanel
            mode="horizontal"
            :bars="categoryBars"
            :width="520"
            :max-val="1.0"
            :max-allowed="1.0"
            :row-h="28"
            :label-w="205"
            :val-w="72"
            aria-label="Robustness recall by category"
            @inspect="(t, el) => emit('inspect', t, el)"
          />
        </div>
      </div>

      <ResearchDetailSection
        :title="`Level 2 Details: 26-Variant Case Explorer (${filteredVariants.length} shown · Distinguishes Missed Positives vs False Positives)`"
      >
        <div class="aw08-toolbar" style="margin-bottom:10px;">
          <select v-model="uiState.robGroupFilter" class="aw08-select" aria-label="Filter variants by group">
            <option v-for="g in variantGroups" :key="g" :value="g">
              {{ g === 'ALL' ? 'All Variant Groups (26)' : g }}
            </option>
          </select>
          <div class="aw08-seg-group" role="group" aria-label="Filter variants by classification outcome">
            <button type="button" class="aw08-seg-btn" :class="{ 'is-active': uiState.robOutcomeFilter === 'ALL' }" @click="uiState.robOutcomeFilter = 'ALL'">
              All ({{ outcomeCounts.ALL }})
            </button>
            <button type="button" class="aw08-seg-btn" :class="{ 'is-active': uiState.robOutcomeFilter === 'TRUE_POSITIVE' }" @click="uiState.robOutcomeFilter = 'TRUE_POSITIVE'">
              TP ({{ outcomeCounts.TRUE_POSITIVE }})
            </button>
            <button type="button" class="aw08-seg-btn" :class="{ 'is-active': uiState.robOutcomeFilter === 'TRUE_NEGATIVE' }" @click="uiState.robOutcomeFilter = 'TRUE_NEGATIVE'">
              TN ({{ outcomeCounts.TRUE_NEGATIVE }})
            </button>
            <button type="button" class="aw08-seg-btn" :class="{ 'is-active': uiState.robOutcomeFilter === 'MISSED_POSITIVE' }" @click="uiState.robOutcomeFilter = 'MISSED_POSITIVE'">
              Missed Positive ({{ outcomeCounts.MISSED_POSITIVE }})
            </button>
            <button type="button" class="aw08-seg-btn" :class="{ 'is-active': uiState.robOutcomeFilter === 'FALSE_POSITIVE' }" @click="uiState.robOutcomeFilter = 'FALSE_POSITIVE'">
              False Positive ({{ outcomeCounts.FALSE_POSITIVE }})
            </button>
          </div>
        </div>

        <div class="aw08-table-scroll" style="max-height:290px;">
          <table class="aw08-data-table">
            <thead><tr><th>Variant ID</th><th>Group</th><th>Expected</th><th>Predicted</th><th>Outcome Kind</th><th>Failure / Description</th></tr></thead>
            <tbody>
              <tr
                v-for="v in filteredVariants"
                :key="v.variant_id"
                tabindex="0"
                @click="(ev) => emit('inspect', { kind: 'observation', id: v.outcome_kind === 'MISSED_POSITIVE' ? 'ROB-MISSED-VARIANT-DESCRIPTIONS' : 'ROB-HARD-NEGATIVE-FPR' }, ev.currentTarget as HTMLElement)"
              >
                <td class="mono"><strong>{{ v.variant_id }}</strong></td>
                <td class="mono">{{ v.variant_group }}</td>
                <td><span class="aw08-pill muted">{{ v.expected_label }}</span></td>
                <td class="mono">{{ v.predicted_match ? 'TRUE' : 'FALSE' }}</td>
                <td><span class="aw08-pill" :class="badgeClass(v.outcome_kind)">{{ v.outcome_kind }}</span></td>
                <td style="font-size:11.5px;">
                  <template v-if="v.failure_category !== 'NONE'"><strong>{{ v.failure_category }}</strong> · </template>{{ v.description }}
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </ResearchDetailSection>
    </div>

    <!-- Verification Coverage Summary (Six Dimensions Matching Six Rows) -->
    <div class="aw08-card">
      <div class="aw08-card-header">
        <div>
          <h3 class="aw08-card-title">Verification Coverage Summary (Compilation, Controls, Replay &amp; Parity)</h3>
          <p class="aw08-card-subtitle">
            Traces all six engineering verification dimensions across AW06-WP3, APP-4.4C/D, and D2.12 without inflating unlabeled replay hits (Canonical Case Ownership &amp; RULE-5 below)
          </p>
        </div>
        <button
          type="button"
          class="aw08-btn aw08-btn-sm"
          @click="(ev) => emit('inspect', { kind: 'experiment', id: 'EXP-AW06-WP3' }, ev.currentTarget as HTMLElement)"
        >
          Inspect AW06-WP3
        </button>
      </div>

      <div class="aw08-table-scroll">
        <table class="aw08-data-table">
          <thead><tr><th>Verification Dimension</th><th>Verified Scope &amp; Outcome</th><th>Boundary / Source</th></tr></thead>
          <tbody>
            <tr tabindex="0" @click="(ev) => emit('inspect', { kind: 'observation', id: 'AW06-EXP02-REPETITIONS' }, ev.currentTarget as HTMLElement)">
              <td><strong>Deterministic Compilation Repeatability</strong></td>
              <td>{{ fmtInt(cov.compilation_repetitions) }} reps -> {{ fmtInt(cov.distinct_yaml_hashes) }} YAML hash · {{ fmtInt(cov.pysigma_ast_passed) }}/{{ fmtInt(cov.pysigma_ast_attempted) }} pySigma AST</td>
              <td>pySigma {{ cov.pysigma_version }} (EXP-AW06-WP3)</td>
            </tr>
            <tr tabindex="0" @click="(ev) => emit('inspect', { kind: 'observation', id: 'AW06-EXP01-NEG-CONTROLS' }, ev.currentTarget as HTMLElement)">
              <td><strong>Adversarial Negative Controls</strong></td>
              <td>
                {{ fmtInt(cov.negative_controls_blocked) }}/{{ fmtInt(cov.negative_controls_count) }} blocked · Positive control:
                <span class="aw08-pill" :class="badgeClass(cov.positive_control_decision)">{{ cov.positive_control_decision }}</span>
              </td>
              <td>C1–C10 grounding suite</td>
            </tr>
            <tr tabindex="0" @click="(ev) => emit('inspect', { kind: 'experiment', id: 'EXP-APP44C-SUP' }, ev.currentTarget as HTMLElement)">
              <td><strong>Structural, Semantic &amp; Grounding Verification</strong></td>
              <td>Controlled grounding 26/28 + bounded revision recovery V1–V3</td>
              <td>See T03 for controlled/pilot separation</td>
            </tr>
            <tr tabindex="0" @click="(ev) => emit('inspect', { kind: 'observation', id: 'APP44D-BOOLEAN-NOT-XFAIL-REASON' }, ev.currentTarget as HTMLElement)">
              <td><strong>Automated Suite &amp; Boolean NOT Limitation</strong></td>
              <td>{{ fmtInt(app44d.regression_passed) }} passed, {{ fmtInt(app44d.regression_xfail) }} xfail ({{ app44d.xfail_note }})</td>
              <td>EXP-APP44D ({{ fmtInt(app44d.frozen_files) }} frozen files)</td>
            </tr>
            <tr tabindex="0" @click="(ev) => emit('inspect', { kind: 'experiment', id: 'EXP-APP44D' }, ev.currentTarget as HTMLElement)">
              <td><strong>Controlled Replay vs. Unlabeled MDE Hits</strong></td>
              <td>Controlled 15 fixtures (F1=93.33% DIAGNOSTIC_ONLY) · MDE 5,000 events (PS=0, SchTask=17, GT=UNAVAILABLE)</td>
              <td>Unlabeled hits ≠ TP/FP</td>
            </tr>
            <tr tabindex="0" @click="(ev) => emit('inspect', { kind: 'detail', id: 'DETAIL-SPLUNK-PARITY' }, ev.currentTarget as HTMLElement)">
              <td><strong>Splunk SPL Execution Parity (D2.12)</strong></td>
              <td>Observed {{ fmtInt(sp.parity_matches) }}/{{ fmtInt(sp.comparable_events) }} (96.67%) · EventID-constrained 29/29 · {{ fmtInt(sp.indeterminate_events) }} INDETERMINATE</td>
              <td>Counterexample {{ sp.counterexample_id }} (not universal equivalence)</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- Level 2 Diagnostic RULE-5 Replay -->
    <ResearchDetailSection
      title="Level 2 Diagnostic-Only: Historical EXP-RULE-5 Replay Calculations (Official Metrics Withheld — 15 Events)"
    >
      <ScientificBoundary kind="danger" title="Official Metrics Withheld (AW-07 Gate)">
        Cases 01–03 remain <code>PARTIALLY_EVALUATED</code> with <code>UNRESOLVED</code> leakage (<code>{{ r5.excluded_case.case_id }}</code>: {{ r5.excluded_case.reason }}).
        Historical diagnostic numbers only: Micro P={{ fmtNum(r5.micro.precision) }}, R={{ fmtNum(r5.micro.recall) }}, FPR={{ fmtNum(r5.micro.fpr) }};
        Macro P={{ fmtNum(r5.macro.precision) }}, FPR={{ fmtNum(r5.macro.fpr) }}.
      </ScientificBoundary>
      <div class="aw08-table-scroll">
        <table class="aw08-data-table">
          <thead><tr><th>Case</th><th>Events (TP/FP/TN/FN)</th><th>Diag Precision</th><th>Diag Recall</th><th>Diag FPR</th><th>Status &amp; Leakage</th></tr></thead>
          <tbody>
            <tr
              v-for="c in r5.cases"
              :key="c.case_id"
              tabindex="0"
              @click="(ev) => emit('inspect', { kind: 'observation', id: `R5-${c.case_id}-PRECISION` }, ev.currentTarget as HTMLElement)"
            >
              <td><strong>{{ c.label }}</strong></td>
              <td class="mono">{{ fmtInt(c.events) }} ({{ fmtInt(c.tp) }}/{{ fmtInt(c.fp) }}/{{ fmtInt(c.tn) }}/{{ fmtInt(c.fn) }})</td>
              <td>{{ fmtNum(c.precision) }}</td>
              <td>{{ fmtNum(c.recall) }}</td>
              <td>{{ fmtNum(c.fpr) }}</td>
              <td>
                <span class="aw08-pill" :class="badgeClass(c.evaluation_status)">{{ c.evaluation_status }}</span>
                <span class="aw08-pill" :class="badgeClass(c.leakage_status)">{{ c.leakage_status }}</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </ResearchDetailSection>

    <!-- Level 2 Canonical Case Ownership -->
    <ResearchDetailSection
      :title="`Level 2 Details: Canonical Benchmark Case Ownership & Lineage (${fmtInt(matchedHashes)}/${fmtInt(owners.length)} Hash Verified)`"
    >
      <div class="aw08-table-scroll">
        <table class="aw08-data-table">
          <thead><tr><th>Case ID</th><th>Relational vs Manifest Ticket</th><th>DB / YAML / Run UUIDs</th><th>SHA-256 Status</th><th>Eval / Replay</th></tr></thead>
          <tbody>
            <tr
              v-for="c in owners"
              :key="c.authoritative_case_id"
              tabindex="0"
              @click="(ev) => emit('inspect', { kind: 'experiment', id: 'EXP-RULE-5' }, ev.currentTarget as HTMLElement)"
            >
              <td class="mono">
                <strong>{{ c.authoritative_case_id }}</strong>
                <div style="font-size:11px;color:var(--aw08-text-muted);">v{{ fmtInt(c.rule_version) }} · {{ c.logical_rule_id }}</div>
              </td>
              <td class="mono">
                Rel: {{ c.ticket_id }}<br />
                Man: {{ c.manifest_ticket_id }}
                <span v-if="c.manifest_ticket_discrepancy_preserved" class="aw08-pill warn">DISCREPANCY_PRESERVED</span>
              </td>
              <td class="mono" style="font-size:10.5px;">
                DB: {{ c.db_rule_id }}<br />YAML: {{ c.sigma_yaml_uuid }}<br />Run: {{ c.generation_run_id }}
              </td>
              <td class="mono" style="font-size:11px;">
                <span class="aw08-pill" :class="badgeClass(c.hash_verification_state)">{{ c.hash_verification_state }}</span>
              </td>
              <td class="mono">{{ fmtInt(c.evaluation_runs_count) }} eval / {{ fmtInt(c.replay_runs_count) }} replay</td>
            </tr>
          </tbody>
        </table>
      </div>
    </ResearchDetailSection>
  </section>
</template>
