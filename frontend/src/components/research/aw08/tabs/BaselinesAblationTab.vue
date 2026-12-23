<script setup lang="ts">
import { computed, ref } from 'vue';
import { useRouter } from 'vue-router';
import ResearchMetricCard from '@/components/research/aw08/ResearchMetricCard.vue';
import ResearchChartPanel from '@/components/research/aw08/ResearchChartPanel.vue';
import ResearchDetailSection from '@/components/research/aw08/ResearchDetailSection.vue';
import ScientificBoundary from '@/components/research/aw08/ScientificBoundary.vue';
import {
  badgeClass,
  fmtInt,
  fmtNum,
  fmtPct,
} from '@/utils/aw08Formatting';
import type { Aw08TabUiState } from '@/composables/useAw08Research';
import type {
  Aw08ChartBarItem,
  Aw08ResearchBundle,
  Aw08RetAblationRow,
  InspectorTarget,
} from '@/types/aw08Research';

const props = defineProps<{
  bundle: Aw08ResearchBundle;
  uiState: Aw08TabUiState;
}>();

const emit = defineEmits<{
  (e: 'inspect', target: InspectorTarget, triggerEl?: HTMLElement | null): void;
}>();

const router = useRouter();
const quickTraceRunId = ref('');

const ret = computed(() => props.bundle.ret_ablation_detail);
const app44b = computed(() => ret.value.app44b_reconciliation);
const pm = computed(() => ret.value.app44b_pair_metrics);
const ce = computed(() => ret.value.causal_exposure_chain);
const methodD = computed(() => ret.value.kg4a_methods.find((m) => m.key === 'method_d'));

const METRIC_LABELS: Readonly<Record<Aw08TabUiState['retMetric'], string>> = {
  mean_mrr: 'Mean Reciprocal Rank (MRR — Macro)',
  mean_ndcg_at_10: 'nDCG@10 (Macro)',
  mean_r_at_10: 'Macro Recall@10 (Micro shown separately below)',
  mean_p_at_5: 'Precision@5 (Macro)',
};

const METRIC_SHORT: Readonly<Record<Aw08TabUiState['retMetric'], string>> = {
  mean_mrr: 'MRR',
  mean_ndcg_at_10: 'nDCG@10',
  mean_r_at_10: 'Recall@10',
  mean_p_at_5: 'P@5',
};

const RET_OBS_BY_KEY: Readonly<Record<string, Record<Aw08TabUiState['retMetric'], string>>> = {
  Ablation_A_BM25: { mean_mrr: 'RET-A-MRR', mean_ndcg_at_10: 'RET-A-NDCG_AT_10', mean_r_at_10: 'RET-A-R_AT_10', mean_p_at_5: 'RET-A-P_AT_5' },
  Ablation_B_Dense: { mean_mrr: 'RET-B-MRR', mean_ndcg_at_10: 'RET-B-NDCG_AT_10', mean_r_at_10: 'RET-B-R_AT_10', mean_p_at_5: 'RET-B-P_AT_5' },
  Ablation_C_Exact_BM25: { mean_mrr: 'RET-C-MRR', mean_ndcg_at_10: 'RET-C-NDCG_AT_10', mean_r_at_10: 'RET-C-R_AT_10', mean_p_at_5: 'RET-C-P_AT_5' },
  Ablation_D_Exact_Dense: { mean_mrr: 'RET-D-MRR', mean_ndcg_at_10: 'RET-D-NDCG_AT_10', mean_r_at_10: 'RET-D-R_AT_10', mean_p_at_5: 'RET-D-P_AT_5' },
  Ablation_E_Hybrid_RRF: { mean_mrr: 'RET-E-MRR', mean_ndcg_at_10: 'RET-E-NDCG_AT_10', mean_r_at_10: 'RET-E-R_AT_10', mean_p_at_5: 'RET-E-P_AT_5' },
  Ablation_F_Query_Aware_Weighted: { mean_mrr: 'RET-F-MRR', mean_ndcg_at_10: 'RET-F-NDCG_AT_10', mean_r_at_10: 'RET-F-R_AT_10', mean_p_at_5: 'RET-F-P_AT_5' },
};

const app44bBars = computed<Aw08ChartBarItem[]>(() => {
  const pairs = app44b.value.pair_records;
  const sameCtx = pairs.filter((p) => p.pair_classification === 'SAME_CONTEXT_SAME_RULE').length;
  const diffCtx = pairs.filter((p) => p.pair_classification === 'DIFFERENT_CONTEXT_SAME_RULE').length;
  const failedPairs = pairs.filter((p) => p.pair_classification === 'BOTH_ARMS_FAILED').length;
  return [
    { id: 'p-same', label: 'Same Context -> Identical Rule', value: sameCtx, displayValue: `${fmtInt(sameCtx)} / 10 pairs`, color: '#10b981', maxAllowed: 10, target: { kind: 'observation', id: 'APP44B-CLAIMED-COMPLETED-PAIRS' } },
    { id: 'p-diff', label: 'Diff Context -> Identical Rule', value: diffCtx, displayValue: `${fmtInt(diffCtx)} / 10 (E2E-002)`, color: '#06b6d4', maxAllowed: 10, target: { kind: 'observation', id: 'APP44B-PROVIDER-STATEMENT' } },
    { id: 'p-fail', label: 'Both Arms Failed (Excluded)', value: failedPairs, displayValue: `${fmtInt(failedPairs)} / 10 (6 failed runs)`, color: '#f43f5e', maxAllowed: 10, target: { kind: 'observation', id: 'APP44B-JSON-FAILED-PAIRS' } },
    { id: 'p-div', label: 'Divergent Completed Rules', value: pm.value.divergent_normalized_rules, displayValue: `${fmtInt(pm.value.divergent_normalized_rules)} / 7 completed`, color: '#64748b', maxAllowed: 10, target: { kind: 'observation', id: 'APP44B-PROVIDER-STATEMENT' } },
  ];
});

const filteredPairs = computed(() =>
  app44b.value.pair_records.filter((p) =>
    props.uiState.pairCohortFilter === 'ALL' ? true : p.cohort === props.uiState.pairCohortFilter,
  ),
);

const retBars = computed<Aw08ChartBarItem[]>(() =>
  ret.value.ret_ablations.map((a) => ({
    id: a.key,
    label: a.label,
    value: a[props.uiState.retMetric],
    displayValue: fmtNum(a[props.uiState.retMetric]),
    color: a.key === 'Ablation_E_Hybrid_RRF' ? '#10b981' : a.key === 'Ablation_B_Dense' ? '#f59e0b' : '#6366f1',
    maxAllowed: 1,
    target: { kind: 'observation', id: RET_OBS_BY_KEY[a.key]?.[props.uiState.retMetric] ?? 'RET-E-MRR' },
  })),
);

const bm25Row = computed<Aw08RetAblationRow | undefined>(() =>
  ret.value.ret_ablations.find((r) => r.key === 'Ablation_A_BM25'),
);
const denseRow = computed<Aw08RetAblationRow | undefined>(() =>
  ret.value.ret_ablations.find((r) => r.key === 'Ablation_B_Dense'),
);
const hybridRow = computed<Aw08RetAblationRow | undefined>(() =>
  ret.value.ret_ablations.find((r) => r.key === 'Ablation_E_Hybrid_RRF'),
);

const kg4aBars = computed<Aw08ChartBarItem[]>(() =>
  ret.value.kg4a_methods.map((m) => ({
    id: `kg4a-${m.key}`,
    label: m.label,
    value: m.mean_recall_at_10,
    displayValue: `${fmtNum(m.mean_recall_at_10)} (${m.degraded > 0 ? `${m.degraded} deg` : '0 deg'})`,
    color: m.degraded > 0 ? '#f59e0b' : '#10b981',
    maxAllowed: 1,
    target: { kind: 'observation', id: `KG4A-${m.key.toUpperCase()}-RECALL_AT_10` },
  })),
);

const flatR10 = computed(() =>
  ret.value.kg4a_methods.find((x) => x.key === 'method_a')?.mean_recall_at_10 ?? 0.8,
);

const filteredKg4aQueries = computed(() =>
  ret.value.kg4a_per_query.filter((q) =>
    props.uiState.kg4aFilter === 'ALL' ? true : q.adaptive_triggered,
  ),
);

function inspectTraceRoute() {
  const id = quickTraceRunId.value.trim();
  if (!id) return;
  void router.push({ name: 'research-trace-detail', params: { runId: id } });
}
</script>

<template>
  <section
    id="aw08-panel-tab04"
    role="tabpanel"
    aria-labelledby="aw08-nav-btn-tab04"
    class="aw08-tab-panel"
  >
    <div class="aw08-level-header">
      <div>
        <div class="aw08-level-kicker">Level 1 · Baselines, Retrieval &amp; KG Paired Ablations</div>
        <h2 class="aw08-level-title">Baselines &amp; Ablation Evaluation</h2>
        <p class="aw08-level-summary">
          Keeps EXP-RET-01 and KG-4A as separate retrieval cohorts, shows zero net R@10 change in Method D (recovering Q05), contrasts conceptual vs. executed architectures, and reconciles APP-4.4B paired consistency (7/7 identical) with zero prompt exposure.
        </p>
      </div>
      <span class="aw08-pill" :class="badgeClass('THESIS_ERRATA_STAGED')">THESIS_ERRATA_STAGED</span>
    </div>

    <div class="aw08-kpi-grid">
      <ResearchMetricCard
        label="Highest Holdout Rank (EXP-RET-01)"
        :value="`Hybrid RRF · ${fmtNum(hybridRow?.mean_mrr)} MRR`"
        :subtext="`nDCG@10 ${fmtNum(hybridRow?.mean_ndcg_at_10)} · Macro R@10 ${fmtNum(hybridRow?.mean_r_at_10)} (10 queries / 35 targets)`"
        @inspect="(el) => emit('inspect', { kind: 'observation', id: 'RET-E-MRR' }, el)"
      />
      <ResearchMetricCard
        label="KG-4A Adaptive Rerank vs Flat RRF"
        :value="`${fmtNum(0.0)} Net Delta`"
        :subtext="`Q05 restored (2/12→4/12) · 0 improved, 10 unchanged, Deg=${fmtInt(methodD?.degraded)}`"
        @inspect="(el) => emit('inspect', { kind: 'observation', id: 'KG4A-DELTA-RECALL-D-VS-FLAT' }, el)"
      />
      <ResearchMetricCard
        label="APP-4.4B Controlled Paired Rules"
        :value="`${fmtInt(pm.identical_normalized_rules)} / ${fmtInt(pm.completed_pairs)} identical`"
        :subtext="`${fmtInt(pm.divergent_normalized_rules)} divergent · ${fmtInt(pm.completed_pairs)}/${fmtInt(pm.attempted_pairs)} pairs (${fmtInt(app44b.completed_pair_runs_in_snapshot)}/${fmtInt(app44b.paired_runs_reported)} runs OK)`"
        tone="success"
        @inspect="(el) => emit('inspect', { kind: 'observation', id: 'APP44B-PROVIDER-STATEMENT' }, el)"
      />
      <ResearchMetricCard
        label="Snapshot Cohort Reconciliation"
        :value="`${fmtInt(app44b.paired_runs_reported)} paired / ${fmtInt(app44b.total_snapshot_runs)} total`"
        :subtext="`${fmtInt(app44b.preexisting_baseline_runs_in_snapshot)} pre-existing DB runs + 20 paired (${fmtInt(app44b.architecture_filtered_snapshot_runs)} KG-Flat)`"
        @inspect="(el) => emit('inspect', { kind: 'observation', id: 'APP44B-CLAIMED-RUNS' }, el)"
      />
    </div>

    <!-- Architectures -->
    <div class="aw08-card">
      <div class="aw08-card-header">
        <div>
          <h3 class="aw08-card-title">Conceptual vs. Executed Architecture Comparison (ARCH-01 – ARCH-03)</h3>
          <p class="aw08-card-subtitle">Distinguishes unexecuted conceptual baseline (ARCH-01) from implemented ablation arms (ARCH-02 &amp; ARCH-03)</p>
        </div>
        <span class="aw08-pill info">CONTROLLED_ABLATION_ONLY</span>
      </div>
      <div class="aw08-grid-3">
        <div v-for="a in ret.architectures" :key="a.arch_id" class="aw08-subcard">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap;">
            <strong class="mono" style="font-size:13px;color:var(--aw08-text-primary);white-space:nowrap;">{{ a.arch_id }}</strong>
            <span class="aw08-pill" :class="badgeClass(a.status)">{{ a.status }}</span>
          </div>
          <strong style="font-size:12.5px;">{{ a.name }}</strong>
          <div class="mono" style="font-size:11px;color:var(--aw08-accent-sky);">{{ a.pipeline_flow }}</div>
          <div style="font-size:11.5px;color:var(--aw08-text-muted);">{{ a.evidence_scope }}</div>
        </div>
      </div>
    </div>

    <!-- EXP-APP44B & Smoke Prompt Exposure -->
    <div class="aw08-card">
      <div class="aw08-card-header">
        <div>
          <h3 class="aw08-card-title">EXP-APP44B &amp; EXP-ABL-SMOKE · Paired Outcomes &amp; Prompt Exposure Chain</h3>
          <p class="aw08-card-subtitle">10 attempted pairs (20 runs: 14 COMPLETED, 6 FAILED) · Zero KG triples serialized to prompt in SMOKE-A0</p>
        </div>
        <button
          type="button"
          class="aw08-btn aw08-btn-sm"
          @click="(ev) => emit('inspect', { kind: 'observation', id: 'APP44B-CLAIMED-RUNS' }, ev.currentTarget as HTMLElement)"
        >
          Inspect Cohort Discrepancy
        </button>
      </div>

      <div class="aw08-grid-2">
        <div class="aw08-subcard">
          <strong>APP-4.4B Paired Generation Outcomes (10 Attempted Pairs)</strong>
          <ResearchChartPanel
            mode="horizontal"
            :bars="app44bBars"
            :width="500"
            :max-val="10"
            :max-allowed="10"
            :row-h="30"
            :label-w="205"
            :val-w="115"
            aria-label="APP-4.4B paired outcomes"
            @inspect="(t, el) => emit('inspect', t, el)"
          />
        </div>

        <div class="aw08-subcard">
          <strong>Separate Cohort Observations: Prompt Exposure (SMOKE-A0) &amp; Rule Influence (APP-4.4B)</strong>
          <div class="aw08-kpi-grid-2">
            <ResearchMetricCard
              label="KG Edges Traversed (SMOKE-A0)"
              :value="fmtInt(ce.traversed_edges_smoke_a0)"
              subtext="Graph traversal occurred"
              @inspect="(el) => emit('inspect', { kind: 'observation', id: 'SMOKE-A0-TRAVERSED-EDGES' }, el)"
            />
            <ResearchMetricCard
              label="Prompt Exposed Triples"
              :value="fmtInt(ce.prompt_triples_smoke_a0)"
              subtext="A0 & A1 serialized = 0"
              @inspect="(el) => emit('inspect', { kind: 'observation', id: 'SMOKE-A0-PROMPT-TRIPLES' }, el)"
            />
            <ResearchMetricCard
              label="Level-7 Rule Influence (APP-4.4B)"
              :value="fmtInt(ce.level7_rule_influence_app44b)"
              subtext="0 divergent rules in 7/7 pairs"
              @inspect="(el) => emit('inspect', { kind: 'observation', id: 'APP44B-LEVEL7-RULE-INFLUENCE' }, el)"
            />
            <ResearchMetricCard
              label="Causal Boundary"
              value="CONTROLLED ONLY"
              subtext="Does not prove live-LLM invariance"
              tone="warning"
              @inspect="(el) => emit('inspect', { kind: 'observation', id: 'APP44B-PROVIDER-STATEMENT' }, el)"
            />
          </div>
        </div>
      </div>

      <ScientificBoundary kind="warn" title="Causal & Cohort Boundary">
        Normalized-rule consistency (7/7 completed pairs under deterministic <code>controlled-ablation-v1</code>) does <strong>not</strong> establish causal KG invariance for external live LLMs. Snapshot DB mixes 20 paired runs (14 completed, 6 failed) with 54 pre-existing baseline runs (71 KG-or-Flat rows, 74 total); exact membership of pre-existing baseline rows remains preserved without fabrication.
      </ScientificBoundary>

      <ResearchDetailSection :title="`Level 2 Details: Paired-Run Explorer (${filteredPairs.length} Attempted Pairs)`">
        <div class="aw08-toolbar" style="margin-bottom:10px;justify-content:space-between;">
          <select v-model="uiState.pairCohortFilter" class="aw08-select" aria-label="Filter APP-4.4B pairs">
            <option value="ALL">All Attempted Pairs ({{ fmtInt(pm.attempted_pairs) }})</option>
            <option value="DIAGNOSTIC_REPLICATION">Diagnostic Replication (3)</option>
            <option value="OPERATIONAL_EVALUATION">Operational Evaluation (7)</option>
          </select>

          <form class="aw08-toolbar" @submit.prevent="inspectTraceRoute">
            <input
              v-model="quickTraceRunId"
              type="text"
              class="aw08-input"
              placeholder="Jump to /research/trace/:runId"
              aria-label="Inspect persisted 12-stage run trace by ID"
            />
            <button type="submit" class="aw08-btn aw08-btn-sm" :disabled="!quickTraceRunId.trim()">
              Open 12-Stage Trace →
            </button>
          </form>
        </div>

        <div class="aw08-table-scroll">
          <table class="aw08-data-table">
            <thead><tr><th>Pair / Ticket ID</th><th>Cohort</th><th>Outcome Classification</th><th>Flat Arm Status</th><th>KG Arm Status</th></tr></thead>
            <tbody>
              <tr
                v-for="p in filteredPairs"
                :key="p.pair_id"
                tabindex="0"
                :class="{ 'is-highlighted': p.pair_classification === 'DIFFERENT_CONTEXT_SAME_RULE' }"
                @click="(ev) => emit('inspect', { kind: 'experiment', id: 'EXP-APP44B' }, ev.currentTarget as HTMLElement)"
              >
                <td class="mono">
                  <strong>{{ p.ticket_id }}</strong>
                  <div style="font-size:11px;color:var(--aw08-text-muted);">{{ p.pair_id }}</div>
                </td>
                <td><span class="aw08-pill info">{{ p.cohort }}</span></td>
                <td><span class="aw08-pill" :class="badgeClass(p.pair_classification)">{{ p.pair_classification }}</span></td>
                <td><span class="aw08-pill" :class="badgeClass(p.flat_status_in_snapshot)">{{ p.flat_status_in_snapshot }}</span></td>
                <td><span class="aw08-pill" :class="badgeClass(p.kg_status_in_snapshot)">{{ p.kg_status_in_snapshot }}</span></td>
              </tr>
            </tbody>
          </table>
        </div>
      </ResearchDetailSection>
    </div>

    <!-- Separate Holdout Retrieval Cohort (EXP-RET-01) -->
    <div class="aw08-card">
      <div class="aw08-card-header">
        <div>
          <h3 class="aw08-card-title">EXP-RET-01 · Separate Holdout Retrieval Ablation (10 Queries · 35 Targets)</h3>
          <p class="aw08-card-subtitle">
            {{ ret.thesis_reconciliation_status }} · SHA-256: <span class="mono">{{ ret.holdout_source_sha256.slice(0, 12) }}…</span>
          </p>
        </div>
        <div class="aw08-toolbar">
          <div class="aw08-seg-group" role="group" aria-label="Select retrieval metric">
            <button
              v-for="(lbl, key) in METRIC_SHORT"
              :key="key"
              type="button"
              class="aw08-seg-btn"
              :class="{ 'is-active': uiState.retMetric === key }"
              @click="uiState.retMetric = key"
            >
              {{ lbl }}
            </button>
          </div>
          <button
            type="button"
            class="aw08-btn aw08-btn-sm"
            @click="(ev) => emit('inspect', { kind: 'experiment', id: 'EXP-RET-01' }, ev.currentTarget as HTMLElement)"
          >
            Inspect EXP-RET-01
          </button>
        </div>
      </div>

      <div class="aw08-grid-2">
        <div class="aw08-subcard">
          <strong>{{ METRIC_LABELS[uiState.retMetric] }} (Scale: 0.00–1.00)</strong>
          <ResearchChartPanel
            mode="horizontal"
            :bars="retBars"
            :width="520"
            :max-val="1.0"
            :max-allowed="1.0"
            :row-h="29"
            :label-w="195"
            :val-w="72"
            aria-label="EXP-RET-01 retrieval ablation comparison"
            @inspect="(t, el) => emit('inspect', t, el)"
          />
          <div class="aw08-notice info" style="font-size:11.5px;">
            <strong>Macro vs. Micro Recall@10 (Separated):</strong>
            BM25 Macro = <code>{{ fmtNum(bm25Row?.mean_r_at_10) }}</code> vs Micro =
            <code>{{ bm25Row?.micro_hits_top_10 }}/{{ bm25Row?.micro_ground_truth_total }} = {{ fmtNum(bm25Row?.micro_r_at_10) }}</code> ·
            Dense Macro = <code>{{ fmtNum(denseRow?.mean_r_at_10) }}</code> vs Micro =
            <code>{{ denseRow?.micro_hits_top_10 }}/{{ denseRow?.micro_ground_truth_total }} = {{ fmtNum(denseRow?.micro_r_at_10) }}</code>.
          </div>
        </div>

        <div class="aw08-table-scroll">
          <table class="aw08-data-table">
            <thead><tr><th>Strategy</th><th>P@5</th><th>R@5</th><th>Macro R@10</th><th>Micro R@10</th><th>MRR</th><th>nDCG@10</th></tr></thead>
            <tbody>
              <tr
                v-for="a in ret.ret_ablations"
                :key="a.key"
                tabindex="0"
                :class="{ 'is-highlighted': a.key === 'Ablation_E_Hybrid_RRF' }"
                @click="(ev) => emit('inspect', { kind: 'observation', id: RET_OBS_BY_KEY[a.key]?.mean_mrr ?? 'RET-E-MRR' }, ev.currentTarget as HTMLElement)"
              >
                <td><strong>{{ a.label }}</strong></td>
                <td>{{ fmtNum(a.mean_p_at_5) }}</td>
                <td>{{ fmtNum(a.mean_r_at_5) }}</td>
                <td>{{ fmtNum(a.mean_r_at_10) }}</td>
                <td class="mono">{{ fmtNum(a.micro_r_at_10) }} ({{ a.micro_hits_top_10 }}/35)</td>
                <td><strong>{{ fmtNum(a.mean_mrr) }}</strong></td>
                <td>{{ fmtNum(a.mean_ndcg_at_10) }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <ResearchDetailSection title="Level 2 Reconciliation: Repo Source JSON vs. Previously Reviewed AW-08 Draft Values (A2)">
        <ScientificBoundary kind="info" title="Manuscript Errata Staged (DISC-01) — Source JSON Authoritative">
          Authoritative manuscript <code>ThesisTemplate (2).docx</code> (Rev 292) still contains legacy draft retrieval figures (<code>DISC-01</code>, staged in TR-03A errata manifest). SHA-256 verified holdout JSON values remain authoritative here while historical draft values are preserved below for audit traceability.
        </ScientificBoundary>
        <div class="aw08-table-scroll">
          <table class="aw08-data-table">
            <thead><tr><th>Metric</th><th>Reviewed Draft Value</th><th>Repo JSON Macro Value</th><th>Repo Micro R@10</th><th>Status</th></tr></thead>
            <tbody>
              <tr v-for="d in ret.previously_reviewed_discrepancies" :key="d.metric">
                <td><strong>{{ d.metric }}</strong></td>
                <td class="mono">{{ fmtNum(d.reviewed_value) }}</td>
                <td class="mono"><strong>{{ fmtNum(d.repo_macro_value) }}</strong></td>
                <td class="mono">{{ d.repo_micro_value !== null ? fmtNum(d.repo_micro_value) : '—' }}</td>
                <td><span class="aw08-pill" :class="badgeClass(d.status)">{{ d.status }}</span></td>
              </tr>
            </tbody>
          </table>
        </div>
      </ResearchDetailSection>
    </div>

    <!-- Separate KG-4A Cohort -->
    <div class="aw08-card">
      <div class="aw08-card-header">
        <div>
          <h3 class="aw08-card-title">EXP-KG-4A · Adaptive KG Retrieval vs. Flat RRF (Separate 10-Query Cohort)</h3>
          <p class="aw08-card-subtitle">
            Trigger Rate: {{ fmtPct(ret.kg4a_diagnostics.adaptive_trigger_rate, 0) }} (3/10) · Fixed KG degraded Q05; Adaptive Rerank (Method D) restored 0.0000 net delta
          </p>
        </div>
        <div class="aw08-toolbar">
          <div class="aw08-seg-group" role="group" aria-label="KG-4A query filter">
            <button
              type="button"
              class="aw08-seg-btn"
              :class="{ 'is-active': uiState.kg4aFilter === 'ALL' }"
              @click="uiState.kg4aFilter = 'ALL'"
            >
              All Queries (10)
            </button>
            <button
              type="button"
              class="aw08-seg-btn"
              :class="{ 'is-active': uiState.kg4aFilter === 'TRIGGERED' }"
              @click="uiState.kg4aFilter = 'TRIGGERED'"
            >
              Triggered (3)
            </button>
          </div>
          <button
            type="button"
            class="aw08-btn aw08-btn-sm"
            @click="(ev) => emit('inspect', { kind: 'experiment', id: 'EXP-KG-4A' }, ev.currentTarget as HTMLElement)"
          >
            Inspect KG-4A
          </button>
        </div>
      </div>

      <div class="aw08-grid-2" style="margin-bottom:12px;">
        <div class="aw08-subcard">
          <strong>Level 1 · KG-4A Methods A–D Recall@10 (Separate Cohort from EXP-RET-01)</strong>
          <ResearchChartPanel
            mode="horizontal"
            :bars="kg4aBars"
            :width="520"
            :max-val="1.0"
            :max-allowed="1.0"
            :row-h="29"
            :label-w="195"
            :val-w="120"
            aria-label="KG-4A Methods A to D Recall at 10"
            @inspect="(t, el) => emit('inspect', t, el)"
          />
        </div>
        <div class="aw08-table-scroll">
          <table class="aw08-data-table">
            <thead><tr><th>KG-4A Method</th><th>Recall@10</th><th>Net Δ vs Flat</th><th>Improved / Degraded / Unchanged</th></tr></thead>
            <tbody>
              <tr
                v-for="m in ret.kg4a_methods"
                :key="m.key"
                tabindex="0"
                :class="{ 'is-highlighted': m.key === 'method_d' }"
                @click="(ev) => emit('inspect', { kind: 'observation', id: `KG4A-${m.key.toUpperCase()}-RECALL_AT_10` }, ev.currentTarget as HTMLElement)"
              >
                <td><strong>{{ m.label }}</strong></td>
                <td><strong>{{ fmtNum(m.mean_recall_at_10) }}</strong></td>
                <td class="mono">{{ m.mean_recall_at_10 - flatR10 === 0 ? '+0.0000' : (m.mean_recall_at_10 - flatR10).toFixed(4) }}</td>
                <td class="mono">
                  {{ fmtInt(m.improved) }} /
                  <span v-if="m.degraded > 0" class="aw08-pill warn">{{ fmtInt(m.degraded) }} (Q05)</span>
                  <template v-else>{{ fmtInt(m.degraded) }}</template>
                  / {{ fmtInt(m.unchanged) }}
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <ResearchDetailSection :title="`Level 2 Details: Per-Query HOLDOUT-Q01..Q10 (${filteredKg4aQueries.length} shown)`">
        <div class="aw08-table-scroll">
          <table class="aw08-data-table">
            <thead><tr><th>Query / Ticket</th><th>Query Type</th><th>Adaptive</th><th>Flat A (R@10)</th><th>KG B/C (R@10)</th><th>Rerank D (R@10)</th><th>B vs A Delta</th></tr></thead>
            <tbody>
              <tr
                v-for="q in filteredKg4aQueries"
                :key="q.query_id"
                tabindex="0"
                :class="{ 'is-highlighted': q.query_id === 'HOLDOUT-Q05' }"
                @click="(ev) => emit('inspect', { kind: 'observation', id: q.query_id === 'HOLDOUT-Q05' ? 'KG4A-Q05-METHOD_B-RECALL' : 'KG4A-METHOD_D-RECALL_AT_10' }, ev.currentTarget as HTMLElement)"
              >
                <td class="mono">
                  <strong>{{ q.query_id }}</strong>
                  <div style="font-size:11px;color:var(--aw08-text-muted);">{{ q.ticket_id }} (tgt={{ fmtInt(q.target_count) }})</div>
                </td>
                <td class="mono">{{ q.query_type }}</td>
                <td><span class="aw08-pill" :class="q.adaptive_triggered ? 'info' : 'muted'">{{ q.adaptive_triggered ? 'TRIGGERED' : 'SKIPPED' }}</span></td>
                <td>{{ fmtNum(q.a_r10) }}</td>
                <td>{{ fmtNum(q.b_r10) }}</td>
                <td><strong>{{ fmtNum(q.d_r10) }}</strong></td>
                <td>
                  <span v-if="q.delta_b_vs_a_r10 < 0" class="aw08-pill warn">{{ q.delta_b_vs_a_r10 }} (restored in D)</span>
                  <template v-else>{{ fmtNum(0) }}</template>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </ResearchDetailSection>
    </div>
  </section>
</template>
