<script setup lang="ts">
import { computed } from 'vue';
import ResearchMetricCard from '@/components/research/aw08/ResearchMetricCard.vue';
import ResearchChartPanel from '@/components/research/aw08/ResearchChartPanel.vue';
import ResearchDetailSection from '@/components/research/aw08/ResearchDetailSection.vue';
import ScientificBoundary from '@/components/research/aw08/ScientificBoundary.vue';
import {
  badgeClass,
  fmtInt,
  fmtNum,
} from '@/utils/aw08Formatting';
import type { Aw08TabUiState } from '@/composables/useAw08Research';
import type {
  Aw08ChartBarItem,
  Aw08GroupedBarGroup,
  Aw08ResearchBundle,
  Aw08ResearchQuestion,
  Aw08TabId,
  InspectorTarget,
} from '@/types/aw08Research';

const props = defineProps<{
  bundle: Aw08ResearchBundle;
  uiState: Aw08TabUiState;
}>();

const emit = defineEmits<{
  (e: 'inspect', target: InspectorTarget, triggerEl?: HTMLElement | null): void;
  (e: 'cross-tab', tabId: Aw08TabId, target: InspectorTarget, triggerEl?: HTMLElement | null): void;
}>();

const ov = computed(() => props.bundle.overview_reconciliation);
const rqs = computed(() => props.bundle.research_question_namespaces);
const cti = computed(() => props.bundle.cti_detail);
const isOcc = computed(() => props.uiState.ctiMode === 'occurrence');

const ctiMicro = computed(() => (isOcc.value ? cti.value.occurrence_micro : cti.value.unique_micro));
const ctiTp = computed(() =>
  isOcc.value ? cti.value.occurrence_micro.tp : cti.value.unique_micro.tp_unique,
);
const ctiFp = computed(() =>
  isOcc.value ? cti.value.occurrence_micro.fp : cti.value.unique_micro.fp_unique,
);
const ctiFn = computed(() =>
  isOcc.value ? cti.value.occurrence_micro.fn : cti.value.unique_micro.fn_unique,
);

const familyGroups = computed<Aw08GroupedBarGroup[]>(() => {
  const fam = cti.value.by_high_level_group_occurrence;
  return [
    {
      label: 'MITRE ATT&CK',
      subLabel: 'Tactic & Technique',
      bars: [
        { name: 'Precision', value: fam.mitre_attack_types.precision, color: '#06b6d4', target: { kind: 'observation', id: 'CTI-OCC-PRECISION' } },
        { name: 'Recall', value: fam.mitre_attack_types.recall, color: '#6366f1', target: { kind: 'observation', id: 'CTI-OCC-RECALL' } },
        { name: 'F1', value: fam.mitre_attack_types.f1, color: '#10b981', target: { kind: 'observation', id: 'CTI-OCC-F1' } },
      ],
    },
    {
      label: 'Threat Entities',
      subLabel: 'Actor / Malware / Tool',
      bars: [
        { name: 'Precision', value: fam.threat_entity_types.precision, color: '#06b6d4', target: { kind: 'observation', id: 'CTI-OCC-PRECISION' } },
        { name: 'Recall', value: fam.threat_entity_types.recall, color: '#6366f1', target: { kind: 'observation', id: 'CTI-OCC-RECALL' } },
        { name: 'F1', value: fam.threat_entity_types.f1, color: '#10b981', target: { kind: 'observation', id: 'CTI-OCC-F1' } },
      ],
    },
    {
      label: 'IoC Types',
      subLabel: 'IP / Domain / Hash / CVE',
      bars: [
        { name: 'Precision', value: fam.ioc_types.precision, color: '#06b6d4', target: { kind: 'observation', id: 'CTI-OCC-PRECISION' } },
        { name: 'Recall', value: fam.ioc_types.recall, color: '#6366f1', target: { kind: 'observation', id: 'CTI-OCC-RECALL' } },
        { name: 'F1', value: fam.ioc_types.f1, color: '#10b981', target: { kind: 'observation', id: 'CTI-OCC-F1' } },
      ],
    },
  ];
});

const taxonomyBars = computed<Aw08ChartBarItem[]>(() => {
  const fpItems: Aw08ChartBarItem[] = Object.entries(cti.value.fp_category_totals)
    .sort((a, b) => b[1] - a[1])
    .map(([k, v]) => ({
      id: `fp-${k}`,
      label: k.replace(/_/g, ' '),
      value: v,
      displayValue: `${v} FP`,
      color: '#f59e0b',
      target: { kind: 'detail', id: 'DETAIL-CTI-FP-TAXONOMY' },
    }));
  const fnItems: Aw08ChartBarItem[] = Object.entries(cti.value.fn_category_totals)
    .sort((a, b) => b[1] - a[1])
    .map(([k, v]) => ({
      id: `fn-${k}`,
      label: k.replace(/_/g, ' '),
      value: v,
      displayValue: `${v} FN`,
      color: '#f43f5e',
      target: { kind: 'detail', id: 'DETAIL-CTI-FN-TAXONOMY' },
    }));
  return [...fpItems, ...fnItems];
});

const lifecycles = computed(() => [
  'ALL',
  ...Array.from(new Set(props.bundle.experiments.map((e) => e.execution_lifecycle))),
]);
const groups = computed(() => [
  'ALL',
  ...Array.from(new Set(props.bundle.experiments.map((e) => e.group))),
]);

const filteredExperiments = computed(() =>
  props.bundle.experiments.filter((e) => {
    if (props.uiState.lifecycleFilter !== 'ALL' && e.execution_lifecycle !== props.uiState.lifecycleFilter) {
      return false;
    }
    if (props.uiState.groupFilter !== 'ALL' && e.group !== props.uiState.groupFilter) {
      return false;
    }
    if (props.uiState.searchQuery.trim()) {
      const q = props.uiState.searchQuery.trim().toLowerCase();
      const hay = `${e.qualified_id} ${e.historical_id} ${e.title} ${e.experiment_type}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  }),
);

const totalPages = computed(() =>
  Math.max(1, Math.ceil(filteredExperiments.value.length / props.uiState.pageSize)),
);

const safePage = computed(() => Math.min(props.uiState.catalogPage, totalPages.value));

const pagedExperiments = computed(() => {
  const start = (safePage.value - 1) * props.uiState.pageSize;
  return filteredExperiments.value.slice(start, start + props.uiState.pageSize);
});

function resolveHomeTab(eid: string, fallback: Aw08TabId): Aw08TabId {
  return props.bundle.experiments.find((x) => x.qualified_id === eid)?.home_tab ?? fallback;
}

function rqRoleGroups(rq: Aw08ResearchQuestion): { label: string; role: string; ids: string[] }[] {
  const roles = rq.evidence_roles;
  if (!roles) return [{ label: 'Mapped', role: 'PRIMARY_EVIDENCE', ids: rq.experiment_ids }];
  return [
    { label: 'Primary', role: 'PRIMARY_EVIDENCE', ids: roles.primary_experiment_ids },
    { label: 'Supporting', role: 'SUPPORTING_EVIDENCE', ids: roles.supporting_experiment_ids },
    { label: 'Deferred', role: 'DEFERRED_EXPERIMENT', ids: roles.deferred_experiment_ids },
  ].filter((g) => g.ids.length > 0);
}
</script>

<template>
  <section
    id="aw08-panel-tab01"
    role="tabpanel"
    aria-labelledby="aw08-nav-btn-tab01"
    class="aw08-tab-panel"
  >
    <div class="aw08-level-header">
      <div>
        <div class="aw08-level-kicker">Level 1 · Research Overview</div>
        <h2 class="aw08-level-title">Experiment Registry &amp; CTI Grounding</h2>
        <p class="aw08-level-summary">
          Reconciles <strong>{{ fmtInt(ov.total_registry_entries) }}</strong> C01 entries across six thesis thrusts, separating complete historical benchmarks from incomplete pilots and deferred prospective protocols.
        </p>
      </div>
      <span class="aw08-pill" :class="badgeClass('VERIFIED_AGAINST_MANUSCRIPT')">VERIFIED_AGAINST_MANUSCRIPT</span>
    </div>

    <div class="aw08-kpi-grid">
      <ResearchMetricCard
        label="Complete Historical Entries"
        :value="`${fmtInt(ov.historical_complete)} / ${fmtInt(ov.total_registry_entries)}`"
        :subtext="`${fmtInt(ov.experiment_type_counts.AUTOMATED_REGRESSION_SUITE)} regression suites · ${fmtInt(ov.experiment_type_counts.IMPLEMENTATION_CAPABILITY)} engineering controls`"
        @inspect="(el) => emit('inspect', { kind: 'experiment', id: 'EXP-CTI-01' }, el)"
      />
      <ResearchMetricCard
        label="Partially Evaluated Study"
        :value="fmtInt(ov.partially_evaluated)"
        subtext="EXP-RULE-5 (diagnostic replay only; leakage unresolved)"
        tone="warning"
        @inspect="(el) => emit('cross-tab', 'tab05', { kind: 'experiment', id: 'EXP-RULE-5' }, el)"
      />
      <ResearchMetricCard
        label="Incomplete Live Pilots"
        :value="fmtInt(ov.incomplete_pilots)"
        subtext="EXP-STAB-01 & EXP-LLM-12A (provider errors/incomplete)"
        tone="warning"
        @inspect="(el) => emit('cross-tab', 'tab03', { kind: 'experiment', id: 'EXP-STAB-01' }, el)"
      />
      <ResearchMetricCard
        label="Deferred Protocol"
        :value="fmtInt(ov.deferred_protocols)"
        subtext="EXP-PROSP-PREFLIGHT preserved, awaiting live execution"
        @inspect="(el) => emit('cross-tab', 'tab03', { kind: 'experiment', id: 'EXP-PROSP-PREFLIGHT' }, el)"
      />
    </div>

    <!-- Primary Thesis RQ Alignment -->
    <div class="aw08-card">
      <div class="aw08-card-header">
        <div>
          <h3 class="aw08-card-title">Primary Thesis Research Questions (CRQ &amp; THESIS-RQ1 – THESIS-RQ6)</h3>
          <p class="aw08-card-subtitle">
            Status: <code>VERIFIED_AGAINST_MANUSCRIPT</code> · <code>ThesisTemplate (2).docx</code> (Rev 292, Table 1.2 &amp; Sections 5.2–5.11)
          </p>
        </div>
        <span class="aw08-pill ok">VERIFIED_AGAINST_MANUSCRIPT</span>
      </div>

      <ScientificBoundary
        v-if="rqs.central_research_question"
        kind="info"
        :title="`Central Research Question (${rqs.central_research_question.crq_id} · ${rqs.central_research_question.sections || 'Section 1.4'})`"
      >
        “{{ rqs.central_research_question.statement }}”
        <div style="font-size:11.5px;color:var(--aw08-text-secondary);margin-top:4px;">
          Source: <code>{{ rqs.central_research_question.source_doc }}</code> · Manuscript errata (<code>DISC-01</code>–<code>DISC-16</code>) remain staged separately for DOCX correction; open A1/A2/A4 conditions close only after manuscript update.
        </div>
      </ScientificBoundary>

      <div class="aw08-table-scroll">
        <table class="aw08-data-table">
          <thead>
            <tr>
              <th style="width:140px;">Thesis RQ</th>
              <th>Verbatim Question &amp; Evidence Scope</th>
              <th style="width:130px;">Sections</th>
              <th style="width:285px;">Mapped Experiments by Role (Cross-Tab)</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="rq in rqs.thesis_candidate_rqs"
              :key="rq.rq_id"
              tabindex="0"
              @click="(ev) => emit('inspect', { kind: 'rq', id: rq.rq_id }, ev.currentTarget as HTMLElement)"
              @keydown.enter.prevent="(ev) => emit('inspect', { kind: 'rq', id: rq.rq_id }, ev.currentTarget as HTMLElement)"
            >
              <td>
                <div class="mono"><strong>{{ rq.rq_id }}</strong></div>
                <div v-if="rq.sections" style="font-size:11px;color:var(--aw08-accent-sky);">{{ rq.sections }}</div>
              </td>
              <td>
                <strong>{{ rq.title }}</strong>
                <div style="font-size:12px;color:var(--aw08-text-primary);margin-top:3px;">“{{ rq.statement }}”</div>
                <div style="font-size:11.5px;color:var(--aw08-text-secondary);margin-top:3px;">{{ rq.notes }}</div>
              </td>
              <td class="mono" style="font-size:11px;">{{ rq.sections || 'Manuscript' }}</td>
              <td>
                <div style="display:flex;flex-direction:column;gap:4px;">
                  <div v-for="grp in rqRoleGroups(rq)" :key="grp.label" class="aw08-chip-list" style="align-items:center;">
                    <span class="aw08-pill" :class="badgeClass(grp.role)" style="font-size:10px;padding:1px 6px;">{{ grp.label }}</span>
                    <button
                      v-for="eid in grp.ids"
                      :key="eid"
                      type="button"
                      class="aw08-chip-btn"
                      @click.stop="(ev) => emit('cross-tab', resolveHomeTab(eid, rq.home_tab), { kind: 'experiment', id: eid }, ev.currentTarget as HTMLElement)"
                    >
                      {{ eid }} ({{ resolveHomeTab(eid, rq.home_tab).toUpperCase() }})
                    </button>
                  </div>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <ResearchDetailSection
        :title="`Level 2 Details: Historical Repository Audit RQ1–RQ4 (${rqs.historical_repo_rqs.length}) & Historical RULE-5 RQ (${rqs.historical_rule5.length})`"
      >
        <div class="aw08-table-scroll">
          <table class="aw08-data-table">
            <thead>
              <tr>
                <th style="width:165px;">Historical RQ &amp; Status</th>
                <th>Question Statement</th>
                <th style="width:240px;">Authoritative Repository Source</th>
                <th style="width:240px;">Mapped Experiments</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="rq in [...rqs.historical_rule5, ...rqs.historical_repo_rqs]"
                :key="rq.rq_id"
                tabindex="0"
                @click="(ev) => emit('inspect', { kind: 'rq', id: rq.rq_id }, ev.currentTarget as HTMLElement)"
              >
                <td>
                  <div class="mono"><strong>{{ rq.rq_id }}</strong></div>
                  <div style="margin-top:4px;">
                    <span class="aw08-pill" :class="badgeClass(rq.status)">{{ rq.status }}</span>
                  </div>
                </td>
                <td>
                  <strong>{{ rq.title }}</strong>
                  <div style="font-size:12px;color:var(--aw08-text-secondary);margin-top:2px;">{{ rq.statement }}</div>
                </td>
                <td class="mono" style="font-size:11px;">{{ rq.source_doc }}</td>
                <td>
                  <div class="aw08-chip-list">
                    <button
                      v-for="eid in rq.experiment_ids"
                      :key="eid"
                      type="button"
                      class="aw08-chip-btn"
                      @click.stop="(ev) => emit('cross-tab', resolveHomeTab(eid, rq.home_tab), { kind: 'experiment', id: eid }, ev.currentTarget as HTMLElement)"
                    >
                      {{ eid }} ({{ resolveHomeTab(eid, rq.home_tab).toUpperCase() }})
                    </button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </ResearchDetailSection>
    </div>

    <!-- EXP-CTI-01 Section -->
    <div class="aw08-card">
      <div class="aw08-card-header">
        <div>
          <h3 class="aw08-card-title">EXP-CTI-01 · CTI Entity Extraction Benchmark ({{ cti.report_count }} Annotated Reports)</h3>
          <p class="aw08-card-subtitle">
            Active Scope: <strong>{{ isOcc ? 'Occurrence-Level Micro' : 'Unique-Entity Corpus Micro' }}</strong> ·
            Source: <span class="mono">{{ cti.source_path }}</span>
          </p>
        </div>
        <div class="aw08-toolbar">
          <div class="aw08-seg-group" role="group" aria-label="CTI metric aggregation mode">
            <button
              type="button"
              class="aw08-seg-btn"
              :class="{ 'is-active': isOcc }"
              @click="uiState.ctiMode = 'occurrence'"
            >
              Occurrence-Level
            </button>
            <button
              type="button"
              class="aw08-seg-btn"
              :class="{ 'is-active': !isOcc }"
              @click="uiState.ctiMode = 'unique'"
            >
              Unique-Entity Corpus
            </button>
          </div>
          <button
            type="button"
            class="aw08-btn aw08-btn-sm"
            @click="(ev) => emit('inspect', { kind: 'experiment', id: 'EXP-CTI-01' }, ev.currentTarget as HTMLElement)"
          >
            Inspect EXP-CTI-01
          </button>
        </div>
      </div>

      <div class="aw08-kpi-grid">
        <ResearchMetricCard
          :label="`${isOcc ? 'Occurrence-Level Micro' : 'Unique-Entity Corpus Micro'} Precision`"
          :value="fmtNum(ctiMicro.precision)"
          :subtext="`Obs: ${isOcc ? 'CTI-OCC-PRECISION' : 'CTI-UNQ-PRECISION'} · TP=${fmtInt(ctiTp)} / (${fmtInt(ctiTp)}+${fmtInt(ctiFp)})`"
          @inspect="(el) => emit('inspect', { kind: 'observation', id: isOcc ? 'CTI-OCC-PRECISION' : 'CTI-UNQ-PRECISION' }, el)"
        />
        <ResearchMetricCard
          :label="`${isOcc ? 'Occurrence-Level Micro' : 'Unique-Entity Corpus Micro'} Recall`"
          :value="fmtNum(ctiMicro.recall)"
          :subtext="`Obs: ${isOcc ? 'CTI-OCC-RECALL' : 'CTI-UNQ-RECALL'} · FN=${fmtInt(ctiFn)}`"
          @inspect="(el) => emit('inspect', { kind: 'observation', id: isOcc ? 'CTI-OCC-RECALL' : 'CTI-UNQ-RECALL' }, el)"
        />
        <ResearchMetricCard
          :label="`${isOcc ? 'Occurrence-Level Micro' : 'Unique-Entity Corpus Micro'} F1 Score`"
          :value="fmtNum(ctiMicro.f1)"
          :subtext="isOcc ? 'Obs: CTI-OCC-F1' : 'Source Detail: DETAIL-CTI-UNQ-F1 (corpus-deduplicated)'"
          @inspect="(el) => emit('inspect', isOcc ? { kind: 'observation', id: 'CTI-OCC-F1' } : { kind: 'detail', id: 'DETAIL-CTI-UNQ-F1' }, el)"
        />
        <ResearchMetricCard
          label="Annotator Metadata"
          value="NOT_RECORDED"
          pill-text="NOT_RECORDED"
          pill-status="NOT_RECORDED"
          subtext="Annotator count & IAA not recorded in C01 artifact"
          @inspect="(el) => emit('inspect', { kind: 'observation', id: 'CTI-ANNOTATOR-COUNT' }, el)"
        />
      </div>

      <div class="aw08-grid-2">
        <div class="aw08-subcard">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap;">
            <strong>Entity-Family Precision / Recall / F1 (Fixed Occurrence-Level Scope)</strong>
            <span style="font-size:11px;color:var(--aw08-text-muted);">Cyan: P · Indigo: R · Green: F1</span>
          </div>
          <ResearchChartPanel
            mode="vertical"
            :groups="familyGroups"
            :width="520"
            :height="215"
            :max-val="1.0"
            :is-pct="true"
            aria-label="Occurrence-level CTI performance by entity family"
            @inspect="(t, el) => emit('inspect', t, el)"
          />
          <div class="aw08-notice warn" style="font-size:11.5px;">
            Always reflects fixed occurrence-level family aggregates (unique-entity family aggregates are not computed independently in source JSON).
          </div>
        </div>

        <div class="aw08-subcard">
          <strong>Complete Occurrence Error Taxonomy (All 8 FP = 142, All 3 FN = 34)</strong>
          <ResearchChartPanel
            mode="horizontal"
            :bars="taxonomyBars"
            :width="540"
            :row-h="23"
            :label-w="215"
            :val-w="68"
            aria-label="Complete CTI false positive and false negative categories"
            @inspect="(t, el) => emit('inspect', t, el)"
          />
        </div>
      </div>

      <ResearchDetailSection
        :title="`Level 2 Details: Per-Report Extraction Breakdown (${cti.report_count} Documents — ${isOcc ? 'Occurrence' : 'Per-Report Unique; do not sum to corpus unique'})`"
      >
        <div class="aw08-table-scroll">
          <table class="aw08-data-table">
            <thead>
              <tr>
                <th>Report</th>
                <th>Document Title &amp; Stratum</th>
                <th>TP / FP / FN</th>
                <th>Precision</th>
                <th>Recall</th>
                <th>F1</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="r in cti.reports"
                :key="r.report_id"
                tabindex="0"
                @click="(ev) => emit('inspect', { kind: 'observation', id: 'CTI-REPORT-IDENTITIES' }, ev.currentTarget as HTMLElement)"
              >
                <td class="mono">#{{ r.report_id }}</td>
                <td>
                  <strong>{{ r.title }}</strong>
                  <div style="font-size:11px;color:var(--aw08-text-muted);">{{ r.stratum }}</div>
                </td>
                <td class="mono">
                  {{ fmtInt(isOcc ? r.tp : r.tp_unique) }} / {{ fmtInt(isOcc ? r.fp : r.fp_unique) }} / {{ fmtInt(isOcc ? r.fn : r.fn_unique) }}
                </td>
                <td>{{ fmtNum(isOcc ? r.precision : r.precision_unique) }}</td>
                <td>{{ fmtNum(isOcc ? r.recall : r.recall_unique) }}</td>
                <td><strong>{{ fmtNum(isOcc ? r.f1 : r.f1_unique) }}</strong></td>
              </tr>
            </tbody>
          </table>
        </div>
      </ResearchDetailSection>
    </div>

    <!-- Searchable 22-Experiment Registry -->
    <div class="aw08-card">
      <div class="aw08-card-header">
        <div>
          <h3 class="aw08-card-title">Complete C01 Scientific Experiment Catalog ({{ bundle.experiments.length }} Entries)</h3>
          <p class="aw08-card-subtitle">Each row preserves explicit lifecycle, ground truth, and metric eligibility separately</p>
        </div>
        <div class="aw08-toolbar">
          <input
            v-model="uiState.searchQuery"
            type="search"
            class="aw08-input"
            placeholder="Search ID / title..."
            aria-label="Search C01 experiments"
            @input="uiState.catalogPage = 1"
          />
          <select
            v-model="uiState.lifecycleFilter"
            class="aw08-select"
            aria-label="Filter by lifecycle"
            @change="uiState.catalogPage = 1"
          >
            <option v-for="l in lifecycles" :key="l" :value="l">
              {{ l === 'ALL' ? 'Lifecycle: All' : l }}
            </option>
          </select>
          <select
            v-model="uiState.groupFilter"
            class="aw08-select"
            aria-label="Filter by research group"
            @change="uiState.catalogPage = 1"
          >
            <option v-for="g in groups" :key="g" :value="g">
              {{ g === 'ALL' ? 'Group: All' : g }}
            </option>
          </select>
        </div>
      </div>

      <div class="aw08-table-scroll">
        <table class="aw08-data-table">
          <thead>
            <tr>
              <th>Qualified ID</th>
              <th>Experiment Title</th>
              <th>Lifecycle</th>
              <th>GT · Eligibility</th>
              <th>Obs</th>
              <th>Workspace</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="e in pagedExperiments"
              :key="e.qualified_id"
              tabindex="0"
              @click="(ev) => emit('inspect', { kind: 'experiment', id: e.qualified_id }, ev.currentTarget as HTMLElement)"
              @keydown.enter.prevent="(ev) => emit('inspect', { kind: 'experiment', id: e.qualified_id }, ev.currentTarget as HTMLElement)"
            >
              <td class="mono">
                <strong>{{ e.qualified_id }}</strong>
                <div style="font-size:11px;color:var(--aw08-text-muted);">{{ e.historical_id }}</div>
              </td>
              <td>
                <strong>{{ e.title }}</strong>
                <div style="font-size:11px;color:var(--aw08-text-muted);">{{ e.group }}</div>
              </td>
              <td><span class="aw08-pill" :class="badgeClass(e.execution_lifecycle)">{{ e.execution_lifecycle }}</span></td>
              <td>
                <span class="aw08-pill" :class="badgeClass(e.ground_truth_availability)">{{ e.ground_truth_availability }}</span>
                <span class="aw08-pill" :class="badgeClass(e.metric_eligibility)">{{ e.metric_eligibility }}</span>
              </td>
              <td class="mono">{{ fmtInt(e.observation_count) }}</td>
              <td>
                <button
                  type="button"
                  class="aw08-btn aw08-btn-sm"
                  @click.stop="(ev) => emit('cross-tab', e.home_tab, { kind: 'experiment', id: e.qualified_id }, ev.currentTarget as HTMLElement)"
                >
                  Open {{ e.home_tab.toUpperCase() }} →
                </button>
              </td>
            </tr>
            <tr v-if="!pagedExperiments.length">
              <td colspan="6" style="text-align:center;color:var(--aw08-text-muted);">
                No experiments match current search/filter criteria.
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div class="aw08-pagination-bar">
        <span>Showing {{ pagedExperiments.length }} of {{ filteredExperiments.length }} matching entries (Page {{ safePage }}/{{ totalPages }})</span>
        <div class="aw08-toolbar">
          <button
            type="button"
            class="aw08-btn aw08-btn-sm"
            :disabled="safePage <= 1"
            @click="uiState.catalogPage = Math.max(1, safePage - 1)"
          >
            Prev
          </button>
          <button
            type="button"
            class="aw08-btn aw08-btn-sm"
            :disabled="safePage >= totalPages"
            @click="uiState.catalogPage = Math.min(totalPages, safePage + 1)"
          >
            Next
          </button>
        </div>
      </div>
    </div>
  </section>
</template>
