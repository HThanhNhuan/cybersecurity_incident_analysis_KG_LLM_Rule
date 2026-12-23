<script setup lang="ts">
import { computed, ref } from 'vue';
import type { E2CaseConfigCell, E2ConfigComparativeRow, E2ResearchSummaryResponse } from '@/types/cases';
import type { Aw08ResearchBundle, InspectorTarget } from '@/types/aw08Research';
import type { Aw08TabUiState } from '@/composables/useAw08Research';
import BaselinesAblationTab from '@/components/research/aw08/tabs/BaselinesAblationTab.vue';

const props = defineProps<{
  e2Summary: E2ResearchSummaryResponse;
  bundle: Aw08ResearchBundle;
  uiState: Aw08TabUiState;
}>();

const emit = defineEmits<{
  (e: 'inspect', target: InspectorTarget): void;
}>();

type ChartMetricKey =
  | 'compilation_rate_pct'
  | 'structural_coverage_count'
  | 'conditional_precision_pct'
  | 'conditional_recall_pct'
  | 'conditional_f1_pct'
  | 'conditional_fpr_pct'
  | 'determinate_events'
  | 'e2e_attack_recall_pct';

type MatrixMode = 'outcome' | 'structural' | 'alignment' | 'scope' | 'sied';

const selectedMetric = ref<ChartMetricKey>('conditional_f1_pct');
const matrixMode = ref<MatrixMode>('outcome');
const selectedCell = ref<E2CaseConfigCell | null>(null);

const metricMeta: Record<ChartMetricKey, { label: string; denominator: string; population: string; max: number; unit: string }> = {
  compilation_rate_pct: { label: 'Positive-Case Compilation Rate', denominator: '15 positive cases', population: 'Positive Cohort', max: 100, unit: '%' },
  structural_coverage_count: { label: 'Structural Coverage Count', denominator: '15 positive cases', population: 'Positive Cohort', max: 15, unit: '/15' },
  conditional_precision_pct: { label: 'Conditional Precision', denominator: 'TP + FP (compiled determinate)', population: 'SIED Determinate Events', max: 100, unit: '%' },
  conditional_recall_pct: { label: 'Conditional Recall', denominator: 'TP + FN (compiled determinate)', population: 'SIED Determinate Events', max: 100, unit: '%' },
  conditional_f1_pct: { label: 'Conditional F1', denominator: 'Determinate SIED events', population: 'SIED Determinate Events', max: 100, unit: '%' },
  conditional_fpr_pct: { label: 'Conditional FPR', denominator: 'FP + TN (compiled determinate)', population: 'SIED Determinate Events', max: 100, unit: '%' },
  determinate_events: { label: 'Determinate Evaluation Coverage', denominator: '57 SIED events', population: 'SIED 57-Event Fixture', max: 57, unit: '/57' },
  e2e_attack_recall_pct: { label: 'End-to-End Attack Recall', denominator: '17 ATTACK events', population: 'All 15 Positive Tickets', max: 100, unit: '%' },
};

const configDescriptions = [
  { config: 'D-A', desc: 'Deterministic baseline using flat retrieval only (no KG expansion).' },
  { config: 'D-G', desc: 'Deterministic baseline with Knowledge Graph reference expansion.' },
  { config: 'M2_A', desc: 'Constrained LLM selection (gpt-oss:20b) with flat retrieval only.' },
  { config: 'M2_B', desc: 'Constrained LLM selection (gpt-oss:20b) matched-input ablation baseline.' },
  { config: 'M3', desc: 'Retained E2 configuration combining constrained LLM selection (gpt-oss:20b) and KG expansion.' },
];

function metricDisplay(row: E2ConfigComparativeRow, key: ChartMetricKey): string {
  const val = row[key];
  if (val === null || val === undefined) return 'N/A';
  return `${val}${metricMeta[key].unit}`;
}

function metricWidth(row: E2ConfigComparativeRow, key: ChartMetricKey): number {
  const val = row[key];
  if (val === null || val === undefined) return 0;
  return Math.min(100, Math.round((Number(val) / metricMeta[key].max) * 100));
}

const configColors: Record<string, string> = {
  'D-A': '#64748B',
  'D-G': '#8B7DD8',
  M2_A: '#0EA5E9',
  M2_B: '#F59E0B',
  M3: '#4F67D8',
};

const matrixCases = computed(() => {
  const seen = new Map<string, { case_id: string; ticket_title: string; case_role: string }>();
  for (const c of props.e2Summary.case_config_matrix ?? []) {
    if (!seen.has(c.case_id)) {
      seen.set(c.case_id, { case_id: c.case_id, ticket_title: c.ticket_title, case_role: c.case_role });
    }
  }
  return Array.from(seen.values());
});

const matrixConfigs = ['D-A', 'D-G', 'M2_A', 'M2_B', 'M3'];
const cellLookup = computed(() => {
  const m = new Map<string, E2CaseConfigCell>();
  for (const c of props.e2Summary.case_config_matrix ?? []) {
    m.set(`${c.case_id}__${c.config}`, c);
  }
  return m;
});

function cellLabel(cell: E2CaseConfigCell | undefined): string {
  if (!cell) return 'N/A';
  if (matrixMode.value === 'outcome') {
    if (cell.compiled_sigma) return 'COMPILED';
    if (cell.overall_status.includes('ABSTENTION')) return 'ABSTAINED';
    return 'REJECTED';
  }
  if (matrixMode.value === 'structural') {
    if (!cell.compiled_sigma) return 'N/A';
    return cell.structural_coverage ? 'COVERED' : 'PARTIAL';
  }
  if (matrixMode.value === 'alignment') {
    return cell.behavioral_alignment_provisional ?? 'N/A';
  }
  if (matrixMode.value === 'scope') {
    return cell.detection_scope_provisional ?? 'N/A';
  }
  return `${cell.sied_determinate_events}/${cell.sied_total_events}`;
}

function cellTone(cell: E2CaseConfigCell | undefined): string {
  if (!cell) return 'neutral';
  if (matrixMode.value === 'outcome') {
    if (cell.compiled_sigma) return 'green';
    if (cell.overall_status.includes('ABSTENTION')) return 'amber';
    return 'red';
  }
  if (matrixMode.value === 'structural') {
    if (!cell.compiled_sigma) return 'neutral';
    return cell.structural_coverage ? 'green' : 'amber';
  }
  if (matrixMode.value === 'alignment') {
    if (cell.behavioral_alignment_provisional === 'FULL') return 'green';
    if (cell.behavioral_alignment_provisional === 'PARTIAL') return 'amber';
    return 'neutral';
  }
  if (matrixMode.value === 'scope') {
    if (cell.detection_scope_provisional === 'APPROPRIATE') return 'green';
    if (cell.detection_scope_provisional) return 'amber';
    return 'neutral';
  }
  return cell.sied_determinate_events > 0 ? 'blue' : 'neutral';
}
</script>

<template>
  <section id="aw08-panel-tab04" class="e2-tab-section" aria-label="T04 Baselines & Ablation">
    <!-- 1. Config Definitions & Interactive Comparative Chart -->
    <div class="e2-card">
      <div class="e2-card-head">
        <div>
          <span class="e2-eyebrow">T04 · Baselines &amp; Ablation</span>
          <h2 class="e2-h2">Five Primary E2 Configurations</h2>
        </div>
        <label class="e2-select-wrap">
          <span>Metric:</span>
          <select v-model="selectedMetric" aria-label="Select comparative chart metric">
            <option v-for="(meta, key) in metricMeta" :key="key" :value="key">{{ meta.label }}</option>
          </select>
        </label>
      </div>

      <div class="e2-def-grid">
        <div v-for="item in configDescriptions" :key="item.config" class="e2-def-item">
          <span class="e2-dot" :style="{ background: configColors[item.config] }" />
          <div>
            <strong>{{ item.config }}</strong>
            <p>{{ item.desc }}</p>
          </div>
        </div>
      </div>

      <div class="e2-note-banner" style="margin: 12px 0;">
        <strong>{{ metricMeta[selectedMetric].label }}</strong> · Population: {{ metricMeta[selectedMetric].population }} · Denominator: {{ metricMeta[selectedMetric].denominator }}.
        Conditional F1 and End-to-End Attack Recall measure distinct populations and must not be conflated.
      </div>

      <div class="e2-bar-list">
        <div v-for="row in e2Summary.comparative_configs" :key="row.config" class="e2-bar-row">
          <div class="e2-bar-label">
            <strong>{{ row.config }}</strong>
            <span>{{ metricDisplay(row, selectedMetric) }}</span>
          </div>
          <div class="e2-bar-track">
            <div
              class="e2-bar-fill"
              :style="{ width: `${metricWidth(row, selectedMetric)}%`, background: configColors[row.config] || '#4F67D8' }"
            />
          </div>
        </div>
      </div>
    </div>

    <!-- 2. Complete 5-Config Comparison Table -->
    <div class="e2-card">
      <h3 class="e2-h3">Primary E2 Comparative Table</h3>
      <div class="e2-table-scroll">
        <table class="e2-table">
          <thead>
            <tr>
              <th>Config</th>
              <th>Compiled</th>
              <th>Abstained</th>
              <th>Determinate</th>
              <th>TP / FP / TN / FN</th>
              <th>Cond. Prec</th>
              <th>Cond. Rec</th>
              <th>Cond. F1</th>
              <th>Cond. FPR</th>
              <th>E2E Attack Recall</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in e2Summary.comparative_configs" :key="row.config">
              <td><strong>{{ row.config }}</strong></td>
              <td>{{ row.compiled_positive }}/{{ row.total_positive }}</td>
              <td>{{ row.abstained_cells }}</td>
              <td>{{ row.determinate_events }}/{{ row.total_events }}</td>
              <td>{{ row.tp }} / {{ row.fp }} / {{ row.tn }} / {{ row.fn }}</td>
              <td>{{ row.conditional_precision_pct !== null ? row.conditional_precision_pct + '%' : 'N/A' }}</td>
              <td>{{ row.conditional_recall_pct !== null ? row.conditional_recall_pct + '%' : 'N/A' }}</td>
              <td>{{ row.conditional_f1_pct !== null ? row.conditional_f1_pct + '%' : 'N/A' }}</td>
              <td>{{ row.conditional_fpr_pct !== null ? row.conditional_fpr_pct + '%' : 'N/A' }}</td>
              <td>{{ row.e2e_attack_recall_fraction ?? 'N/A' }} ({{ row.e2e_attack_recall_pct !== null ? row.e2e_attack_recall_pct + '%' : 'N/A' }})</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- 3. Interactive 16 x 5 Case x Configuration Matrix -->
    <div class="e2-card">
      <div class="e2-card-head">
        <div>
          <h3 class="e2-h3" style="margin-bottom:4px;">Case × Configuration Matrix (16 × 5 = 80 Cells)</h3>
          <p class="e2-caption">Click any cell to inspect its recorded outcome without projecting or mutating records.</p>
        </div>
        <label class="e2-select-wrap">
          <span>Display Mode:</span>
          <select v-model="matrixMode" aria-label="Select matrix display mode">
            <option value="outcome">Generation outcome</option>
            <option value="structural">Structural coverage</option>
            <option value="alignment">Provisional semantic alignment</option>
            <option value="scope">Detection scope</option>
            <option value="sied">SIED evaluation coverage</option>
          </select>
        </label>
      </div>

      <div class="e2-table-scroll">
        <table class="e2-table e2-matrix-table">
          <thead>
            <tr>
              <th>Case ID</th>
              <th v-for="cfg in matrixConfigs" :key="cfg">{{ cfg }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="c in matrixCases" :key="c.case_id">
              <td>
                <strong>{{ c.case_id }}</strong>
                <div class="e2-sub-role">{{ c.case_role }}</div>
              </td>
              <td v-for="cfg in matrixConfigs" :key="cfg">
                <button
                  type="button"
                  class="e2-cell-btn"
                  :class="`tone-${cellTone(cellLookup.get(`${c.case_id}__${cfg}`))}`"
                  @click="selectedCell = cellLookup.get(`${c.case_id}__${cfg}`) ?? null"
                >
                  {{ cellLabel(cellLookup.get(`${c.case_id}__${cfg}`)) }}
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div v-if="selectedCell" class="e2-cell-inspector">
        <div class="e2-card-head" style="margin-bottom:8px;">
          <strong>Cell Inspector: {{ selectedCell.case_id }} · {{ selectedCell.config }}</strong>
          <button type="button" class="e2-link-btn" @click="selectedCell = null">Close</button>
        </div>
        <div class="e2-kv-row">
          <span>Status: <strong>{{ selectedCell.overall_status }}</strong></span>
          <span>Terminal: <strong>{{ selectedCell.terminal_outcome }}</strong></span>
          <span>Alignment: <strong>{{ selectedCell.behavioral_alignment_provisional ?? 'N/A' }}</strong></span>
          <span>Scope: <strong>{{ selectedCell.detection_scope_provisional ?? 'N/A' }}</strong></span>
          <span>SIED: <strong>{{ selectedCell.sied_determinate_events }}/{{ selectedCell.sied_total_events }}</strong> (TP {{ selectedCell.sied_tp }} / FP {{ selectedCell.sied_fp }} / TN {{ selectedCell.sied_tn }} / FN {{ selectedCell.sied_fn }})</span>
        </div>
      </div>
    </div>

    <!-- 4. Supplementary BP-EGDG v1.2 (Isolated) -->
    <div class="e2-card e2-supp-card">
      <div class="e2-card-head">
        <div>
          <span class="e2-eyebrow">Supplementary Experiment (Not a 6th Primary E2 Config)</span>
          <h3 class="e2-h3" style="margin-bottom:0;">{{ e2Summary.supplementary_bp_egdg.experiment }} · {{ e2Summary.supplementary_bp_egdg.decision }}</h3>
        </div>
      </div>
      <div class="e2-stats-grid">
        <div class="e2-stat-box"><span>Compiled Positive</span><strong>{{ e2Summary.supplementary_bp_egdg.compiled_positive }}</strong></div>
        <div class="e2-stat-box"><span>Rejections</span><strong>{{ e2Summary.supplementary_bp_egdg.c0_v41_rejected_count ?? 'N/A' }} C0_V41 + {{ e2Summary.supplementary_bp_egdg.behavioral_verification_rejected_count ?? 'N/A' }} Behavioral</strong></div>
        <div class="e2-stat-box"><span>Conditional F1 / FPR</span><strong>{{ e2Summary.supplementary_bp_egdg.conditional_f1_pct ?? 'N/A' }}% / {{ e2Summary.supplementary_bp_egdg.conditional_fpr_pct ?? 'N/A' }}% ({{ e2Summary.supplementary_bp_egdg.fp ?? 'N/A' }}/{{ (e2Summary.supplementary_bp_egdg.fp ?? 0) + (e2Summary.supplementary_bp_egdg.tn ?? 0) }})</strong></div>
        <div class="e2-stat-box"><span>E2E Attack Recall</span><strong>{{ e2Summary.supplementary_bp_egdg.cohort_e2e_attack_recall }}</strong></div>
      </div>
      <p class="e2-caption">
        BP-EGDG v1.2 achieves higher conditional precision/F1 among its 8 compiled rules (TP={{ e2Summary.supplementary_bp_egdg.tp ?? 'N/A' }}, FP={{ e2Summary.supplementary_bp_egdg.fp ?? 'N/A' }}, TN={{ e2Summary.supplementary_bp_egdg.tn ?? 'N/A' }}, FN={{ e2Summary.supplementary_bp_egdg.fn ?? 'N/A' }})
        at the cost of 7 rejections and lower end-to-end attack recall (9/17 vs M3's 11/17).
      </p>
    </div>

    <!-- 5. Expandable Historical Supporting Evidence -->
    <details class="e2-historical-archive">
      <summary>
        <span>Historical Supporting Evidence: EXP-RET-01, KG-4A, APP-4.4B &amp; ARCH-01..03</span>
        <span class="e2-chip">Supporting Archive</span>
      </summary>
      <div class="e2-historical-body">
        <BaselinesAblationTab
          :bundle="bundle"
          :ui-state="uiState"
          @inspect="(target) => emit('inspect', target)"
        />
      </div>
    </details>
  </section>
</template>

<style scoped>
.e2-tab-section { display: flex; flex-direction: column; gap: 20px; }
.e2-card { background: #FFFFFF; border: 1px solid #DCE3F5; border-radius: 12px; padding: 20px; }
.e2-supp-card { border-left: 4px solid #8B7DD8; background: #F8F9FF; }
.e2-card-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; flex-wrap: wrap; margin-bottom: 12px; }
.e2-eyebrow { display: block; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: #4F67D8; margin-bottom: 4px; }
.e2-h2 { margin: 0; font-size: 18px; font-weight: 700; color: #303F69; }
.e2-h3 { margin: 0 0 12px 0; font-size: 15px; font-weight: 700; color: #303F69; }
.e2-select-wrap { display: inline-flex; align-items: center; gap: 8px; font-size: 13px; font-weight: 600; color: #303F69; }
.e2-select-wrap select { border: 1px solid #B4C4F0; border-radius: 8px; padding: 6px 10px; background: #FFFFFF; color: #303F69; }
.e2-def-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px; }
.e2-def-item { display: flex; gap: 8px; align-items: flex-start; background: #F5F7FD; border: 1px solid #DCE3F5; border-radius: 8px; padding: 8px 10px; font-size: 12px; color: #475569; }
.e2-def-item strong { color: #303F69; }
.e2-def-item p { margin: 2px 0 0 0; }
.e2-dot { width: 10px; height: 10px; border-radius: 999px; margin-top: 4px; flex-shrink: 0; }
.e2-note-banner { background: #F5F7FD; border: 1px solid #DCE3F5; border-radius: 8px; padding: 10px 14px; font-size: 13px; color: #475569; }
.e2-bar-list { display: flex; flex-direction: column; gap: 10px; }
.e2-bar-label { display: flex; justify-content: space-between; font-size: 13px; color: #303F69; margin-bottom: 4px; }
.e2-bar-track { height: 10px; background: #F0F3FC; border-radius: 999px; overflow: hidden; border: 1px solid #DCE3F5; }
.e2-bar-fill { height: 100%; border-radius: 999px; }
.e2-table-scroll { overflow-x: auto; }
.e2-table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
.e2-table th, .e2-table td { padding: 8px 10px; border-bottom: 1px solid #DCE3F5; text-align: left; color: #303F69; white-space: nowrap; }
.e2-table th { font-size: 11px; text-transform: uppercase; color: #64748B; background: #F5F7FD; }
.e2-sub-role { font-size: 10.5px; color: #64748B; }
.e2-cell-btn { width: 100%; border: 1px solid #DCE3F5; border-radius: 6px; padding: 4px 8px; font-size: 11px; font-weight: 600; cursor: pointer; background: #F8FAFC; color: #303F69; }
.tone-green { background: #DCFCE7; border-color: #86EFAC; color: #166534; }
.tone-amber { background: #FEF3C7; border-color: #FDE68A; color: #92400E; }
.tone-red { background: #FEE2E2; border-color: #FCA5A5; color: #991B1B; }
.tone-blue { background: #E3E9FF; border-color: #B4C4F0; color: #303F69; }
.e2-cell-inspector { margin-top: 12px; background: #F5F7FD; border: 1px solid #B4C4F0; border-radius: 10px; padding: 12px 14px; font-size: 13px; color: #303F69; }
.e2-kv-row { display: flex; flex-wrap: wrap; gap: 16px; }
.e2-stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 10px; }
.e2-stat-box { background: #FFFFFF; border: 1px solid #DCE3F5; border-radius: 8px; padding: 10px 12px; }
.e2-stat-box span { display: block; font-size: 11px; color: #64748B; }
.e2-stat-box strong { font-size: 15px; color: #303F69; }
.e2-caption { margin: 0; font-size: 13px; color: #475569; }
.e2-link-btn { background: none; border: none; color: #4F67D8; font-weight: 600; font-size: 13px; cursor: pointer; padding: 0; }
.e2-historical-archive { background: #F8F9FF; border: 1px solid #DCE3F5; border-radius: 12px; padding: 14px 18px; }
.e2-historical-archive summary { display: flex; justify-content: space-between; align-items: center; cursor: pointer; font-weight: 600; font-size: 14px; color: #303F69; gap: 12px; }
.e2-chip { font-size: 12px; font-weight: 600; padding: 4px 10px; border-radius: 999px; background: #F5F7FD; color: #475569; border: 1px solid #DCE3F5; }
.e2-historical-body { margin-top: 16px; }
</style>
