<script setup lang="ts">
import { computed } from 'vue';
import type { E2ResearchSummaryResponse } from '@/types/cases';
import type { Aw08ResearchBundle, Aw08TabId, InspectorTarget } from '@/types/aw08Research';
import type { Aw08TabUiState } from '@/composables/useAw08Research';
import ExperimentRegistryTab from '@/components/research/aw08/tabs/ExperimentRegistryTab.vue';

const props = defineProps<{
  e2Summary: E2ResearchSummaryResponse;
  bundle: Aw08ResearchBundle;
  uiState: Aw08TabUiState;
}>();

const emit = defineEmits<{
  (e: 'inspect', target: InspectorTarget): void;
  (e: 'cross-tab', tab: Aw08TabId, target?: InspectorTarget): void;
}>();

const proposedObjectives = [
  {
    id: 'OBJ-1',
    title: 'Grounded Detection Specification & Compilation',
    summary: 'Measure positive-case compilation across deterministic (D-A, D-G) and LLM-assisted (M2_A, M2_B, M3) pipelines without fabricated fields.',
    evidence: `${props.e2Summary.m3_highlights.compiled_positive}/${props.e2Summary.m3_highlights.total_positive} M3 compiled positive cases vs 12/15 deterministic baselines`,
    targetTab: 'tab04' as const,
  },
  {
    id: 'OBJ-2',
    title: 'Knowledge Graph Provenance & Contribution',
    summary: 'Distinguish corroborating BOTH provenance from exclusive GRAPH_ONLY gains across paired deterministic and LLM configurations.',
    evidence: `${props.e2Summary.m3_highlights.kg_compiled_provenance.flat_only} FLAT_ONLY, ${props.e2Summary.m3_highlights.kg_compiled_provenance.both} BOTH, ${props.e2Summary.m3_highlights.kg_compiled_provenance.graph_only} GRAPH_ONLY in M3`,
    targetTab: 'tab02' as const,
  },
  {
    id: 'OBJ-3',
    title: 'Behavioral Completeness vs Conditional Detection',
    summary: 'Separate structural compilation from provisional semantic alignment, SIED determinate F1, end-to-end attack recall, and benign robustness.',
    evidence: `M3 Cond. F1 ${props.e2Summary.comparative_configs.find((c) => c.config === 'M3')?.conditional_f1_pct ?? 'N/A'}% · E2E ${props.e2Summary.m3_highlights.cohort_e2e_attack_recall}`,
    targetTab: 'tab05' as const,
  },
];

const maxPositive = computed(() => props.e2Summary.cohort_summary.positive_cases || 15);
</script>

<template>
  <section id="aw08-panel-tab01" class="e2-tab-section" aria-label="T01 Research Overview & Experimental Design">
    <!-- 1. Research Identity -->
    <div class="e2-card">
      <div class="e2-card-head">
        <div>
          <span class="e2-eyebrow">T01 · Research Overview &amp; Experimental Design</span>
          <h2 class="e2-h2">Primary E2 Methodology: {{ e2Summary.methodology_version }}</h2>
        </div>
        <div class="e2-chip-row">
          <span class="e2-chip e2-chip-primary">{{ e2Summary.research_decision }}</span>
          <span class="e2-chip e2-chip-amber">Manuscript: {{ e2Summary.research_identity?.manuscript_reconciliation_status ?? 'PENDING_UPDATED_MANUSCRIPT' }}</span>
        </div>
      </div>
      <p class="e2-lead">
        This study evaluates grounded Sigma rule generation across a 16-case security-ticket cohort (15 positive attack cases and 1 negative control)
        spanning five configurations (<code>D-A</code>, <code>D-G</code>, <code>M2_A</code>, <code>M2_B</code>, <code>M3</code>).
        The 16-case cohort was exposed during methodology development and is <strong>not</strong> an independent held-out test set.
      </p>
      <div class="e2-note-banner">
        <strong>Historical Scope Note:</strong> {{ e2Summary.research_identity?.historical_manuscript_scope ?? 'ThesisTemplate (2).docx (Rev 292) covers historical C01/AW-08 experiments only' }}.
        E2 semantic assessments remain <code>{{ e2Summary.m3_highlights.provisional_status }}</code>.
      </div>
    </div>

    <!-- 2. Experimental Design Diagram -->
    <div class="e2-card">
      <h3 class="e2-h3">Experimental Design &amp; Counting Units</h3>
      <div class="e2-design-flow">
        <div class="e2-design-node">
          <div class="e2-node-val">{{ e2Summary.cohort_summary.total_cases }} Cases</div>
          <div class="e2-node-sub">{{ e2Summary.cohort_summary.positive_cases }} Positive + {{ e2Summary.cohort_summary.control_cases }} Control</div>
        </div>
        <div class="e2-design-arrow" aria-hidden="true">→</div>
        <div class="e2-design-branches">
          <div class="e2-design-branch">
            <strong>2 Deterministic Configs (D-A, D-G)</strong>
            <span>{{ e2Summary.cohort_summary.deterministic_cells }} experimental cells</span>
          </div>
          <div class="e2-design-branch">
            <strong>3 LLM Configs (M2_A, M2_B, M3)</strong>
            <span>{{ e2Summary.cohort_summary.llm_cells }} experimental cells (39 response-backed, 9 abstained)</span>
          </div>
        </div>
        <div class="e2-design-arrow" aria-hidden="true">→</div>
        <div class="e2-design-node e2-design-total">
          <div class="e2-node-val">{{ e2Summary.cohort_summary.total_cells }} Total Cells</div>
          <div class="e2-node-sub">
            Separate units: {{ e2Summary.cohort_summary.compiled_rule_instances_total }} compiled rules ·
            {{ e2Summary.cohort_summary.total_evaluation_ledger_rows }} SIED rows
          </div>
        </div>
      </div>
    </div>

    <!-- 3. Compilation & M3 Summary Grid -->
    <div class="e2-two-col">
      <div class="e2-card">
        <h3 class="e2-h3">Positive-Case Compilation Across 5 Configurations</h3>
        <div class="e2-bar-list">
          <div v-for="cfg in e2Summary.comparative_configs" :key="cfg.config" class="e2-bar-row">
            <div class="e2-bar-label">
              <strong>{{ cfg.config }}</strong>
              <span>{{ cfg.compiled_positive }}/{{ cfg.total_positive }} ({{ cfg.compilation_rate_pct !== null ? cfg.compilation_rate_pct + '%' : 'N/A' }})</span>
            </div>
            <div class="e2-bar-track">
              <div
                class="e2-bar-fill"
                :class="{ 'e2-bar-fill-primary': cfg.config === 'M3' }"
                :style="{ width: `${Math.round((cfg.compiled_positive / maxPositive) * 100)}%` }"
              />
            </div>
          </div>
        </div>
      </div>

      <div class="e2-card">
        <h3 class="e2-h3">M3 Principal Findings &amp; Explicit Limits</h3>
        <div class="e2-kv-grid">
          <div class="e2-kv-item">
            <span class="e2-kv-label">Compiled Positive</span>
            <strong class="e2-kv-val">{{ e2Summary.m3_highlights.compiled_positive }}/{{ e2Summary.m3_highlights.total_positive }}</strong>
          </div>
          <div class="e2-kv-item">
            <span class="e2-kv-label">Structural Coverage</span>
            <strong class="e2-kv-val">{{ e2Summary.m3_highlights.structural_coverage ?? 'N/A' }}</strong>
          </div>
          <div class="e2-kv-item">
            <span class="e2-kv-label">Provisional Core / Full</span>
            <strong class="e2-kv-val">{{ e2Summary.m3_highlights.provisional_core_alignment }} · {{ e2Summary.m3_highlights.provisional_full_completeness }}</strong>
          </div>
          <div class="e2-kv-item">
            <span class="e2-kv-label">Cohort E2E Attack Recall</span>
            <strong class="e2-kv-val">{{ e2Summary.m3_highlights.cohort_e2e_attack_recall }}</strong>
          </div>
        </div>
        <ul class="e2-limit-list">
          <li v-for="(lim, idx) in e2Summary.limitations" :key="idx">{{ lim }}</li>
        </ul>
      </div>
    </div>

    <!-- 4. Proposed Research Objectives -->
    <div class="e2-card">
      <h3 class="e2-h3">Proposed Research Objectives &amp; Evidence Mapping</h3>
      <div class="e2-three-col">
        <div v-for="obj in proposedObjectives" :key="obj.id" class="e2-subcard">
          <span class="e2-eyebrow">{{ obj.id }}</span>
          <h4 class="e2-h4">{{ obj.title }}</h4>
          <p class="e2-body-sm">{{ obj.summary }}</p>
          <div class="e2-evidence-line">{{ obj.evidence }}</div>
          <button type="button" class="e2-link-btn" @click="emit('cross-tab', obj.targetTab)">
            Inspect Evidence →
          </button>
        </div>
      </div>
    </div>

    <!-- 5. Expandable Historical C01/AW-08 Supporting Archive -->
    <details class="e2-historical-archive">
      <summary>
        <span>Historical Supporting Evidence: C01 / AW-08 Experiment Registry &amp; Rev 292 Research Questions (22 Experiments)</span>
        <span class="e2-chip">Supporting Archive</span>
      </summary>
      <div class="e2-historical-body">
        <ExperimentRegistryTab
          :bundle="bundle"
          :ui-state="uiState"
          @inspect="(target) => emit('inspect', target)"
          @cross-tab="(tab, target) => emit('cross-tab', tab, target)"
        />
      </div>
    </details>
  </section>
</template>

<style scoped>
.e2-tab-section { display: flex; flex-direction: column; gap: 20px; }
.e2-card { background: #FFFFFF; border: 1px solid #DCE3F5; border-radius: 12px; padding: 20px; }
.e2-card-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; flex-wrap: wrap; margin-bottom: 12px; }
.e2-eyebrow { display: block; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: #4F67D8; margin-bottom: 4px; }
.e2-h2 { margin: 0; font-size: 18px; font-weight: 700; color: #303F69; }
.e2-h3 { margin: 0 0 12px 0; font-size: 15px; font-weight: 700; color: #303F69; }
.e2-h4 { margin: 0 0 6px 0; font-size: 14px; font-weight: 700; color: #303F69; }
.e2-lead { margin: 0 0 12px 0; font-size: 14px; line-height: 1.55; color: #475569; }
.e2-body-sm { margin: 0 0 8px 0; font-size: 13px; line-height: 1.5; color: #475569; }
.e2-chip-row { display: flex; gap: 8px; flex-wrap: wrap; }
.e2-chip { font-size: 12px; font-weight: 600; padding: 4px 10px; border-radius: 999px; background: #F5F7FD; color: #475569; border: 1px solid #DCE3F5; }
.e2-chip-primary { background: #E3E9FF; color: #303F69; border-color: #B4C4F0; }
.e2-chip-amber { background: #FEF3C7; color: #92400E; border-color: #FDE68A; }
.e2-note-banner { background: #F5F7FD; border: 1px solid #DCE3F5; border-radius: 8px; padding: 10px 14px; font-size: 13px; color: #475569; }
.e2-design-flow { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
.e2-design-node { background: #F5F7FD; border: 1px solid #B4C4F0; border-radius: 10px; padding: 12px 16px; min-width: 170px; }
.e2-design-total { background: #E3E9FF; }
.e2-node-val { font-size: 16px; font-weight: 700; color: #303F69; }
.e2-node-sub { font-size: 12px; color: #475569; margin-top: 2px; }
.e2-design-arrow { font-size: 18px; font-weight: 700; color: #4F67D8; }
.e2-design-branches { display: flex; flex-direction: column; gap: 8px; flex: 1; min-width: 240px; }
.e2-design-branch { display: flex; flex-direction: column; background: #FFFFFF; border: 1px solid #DCE3F5; border-radius: 8px; padding: 8px 12px; font-size: 13px; color: #303F69; }
.e2-design-branch span { font-size: 12px; color: #64748B; }
.e2-two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 16px; }
.e2-three-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 16px; }
.e2-subcard { background: #F5F7FD; border: 1px solid #DCE3F5; border-radius: 10px; padding: 14px; display: flex; flex-direction: column; }
.e2-bar-list { display: flex; flex-direction: column; gap: 10px; }
.e2-bar-label { display: flex; justify-content: space-between; font-size: 13px; color: #303F69; margin-bottom: 4px; }
.e2-bar-track { height: 10px; background: #F0F3FC; border-radius: 999px; overflow: hidden; border: 1px solid #DCE3F5; }
.e2-bar-fill { height: 100%; background: #8B7DD8; border-radius: 999px; }
.e2-bar-fill-primary { background: #4F67D8; }
.e2-kv-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; margin-bottom: 12px; }
.e2-kv-item { background: #F5F7FD; border: 1px solid #DCE3F5; border-radius: 8px; padding: 10px; }
.e2-kv-label { display: block; font-size: 11px; color: #64748B; }
.e2-kv-val { font-size: 14px; color: #303F69; }
.e2-limit-list { margin: 0; padding-left: 18px; font-size: 12px; color: #475569; display: flex; flex-direction: column; gap: 4px; }
.e2-evidence-line { font-size: 12px; font-weight: 600; color: #303F69; background: #FFFFFF; border: 1px solid #DCE3F5; border-radius: 6px; padding: 6px 8px; margin-top: auto; margin-bottom: 8px; }
.e2-link-btn { align-self: flex-start; background: none; border: none; color: #4F67D8; font-weight: 600; font-size: 13px; cursor: pointer; padding: 0; }
.e2-historical-archive { background: #F8F9FF; border: 1px solid #DCE3F5; border-radius: 12px; padding: 14px 18px; }
.e2-historical-archive summary { display: flex; justify-content: space-between; align-items: center; cursor: pointer; font-weight: 600; font-size: 14px; color: #303F69; gap: 12px; }
.e2-historical-body { margin-top: 16px; }
</style>
