<script setup lang="ts">
import { computed, ref } from 'vue';
import type { E2ResearchSummaryResponse } from '@/types/cases';
import type { Aw08ResearchBundle, InspectorTarget } from '@/types/aw08Research';
import type { Aw08TabUiState } from '@/composables/useAw08Research';
import RuleEngineeringTab from '@/components/research/aw08/tabs/RuleEngineeringTab.vue';

const props = defineProps<{
  e2Summary: E2ResearchSummaryResponse;
  bundle: Aw08ResearchBundle;
  uiState: Aw08TabUiState;
}>();

const emit = defineEmits<{
  (e: 'inspect', target: InspectorTarget): void;
}>();

const selectedConfig = ref('M3');

const activeConfigRow = computed(
  () => props.e2Summary.comparative_configs.find((c) => c.config === selectedConfig.value) ?? props.e2Summary.comparative_configs[0] ?? null,
);

const m3CompiledCount = computed(() => props.e2Summary.m3_highlights.compiled_positive);
const m3SemanticReview = computed(() => {
  const m3Sem = props.e2Summary.semantic_assessment?.by_config.find((c) => c.config === 'M3');
  const compiled = m3Sem?.compiled_rules ?? m3CompiledCount.value;
  if (m3Sem) {
    return {
      full: `${m3Sem.provisional_full}/${compiled}`,
      partial: `${m3Sem.provisional_partial}/${compiled}`,
      appropriate: `${m3Sem.scope_appropriate}/${compiled}`,
      overlyBroad: `${m3Sem.scope_overly_broad}/${compiled}`,
      overlyNarrow: `${m3Sem.scope_overly_narrow}/${compiled}`,
    };
  }
  const numOnly = (s: string | undefined) => (s ? s.split('/')[0] : 'N/A');
  const sb = props.e2Summary.m3_highlights.provisional_scope_breakdown;
  return {
    full: `${numOnly(props.e2Summary.m3_highlights.provisional_full_completeness)}/${compiled}`,
    partial: `${numOnly(props.e2Summary.m3_highlights.provisional_partial_completeness)}/${compiled}`,
    appropriate: sb ? `${sb.appropriate}/${compiled}` : 'N/A',
    overlyBroad: sb ? `${sb.overly_broad}/${compiled}` : 'N/A',
    overlyNarrow: sb ? `${sb.overly_narrow}/${compiled}` : 'N/A',
  };
});

const m3Dimensions = computed(() => {
  const m3 = props.e2Summary.comparative_configs.find((c) => c.config === 'M3');
  const totalPos = m3?.total_positive ?? 15;
  const parseNum = (s: string | undefined) => {
    if (!s) return 0;
    const n = Number(s.split('/')[0]);
    return Number.isFinite(n) ? n : 0;
  };
  return [
    { label: 'Valid Compilation', num: m3?.compiled_positive ?? 0, den: totalPos },
    { label: 'Structural Coverage', num: m3?.structural_coverage_count ?? 0, den: totalPos },
    { label: 'Provisional Core Alignment', num: parseNum(props.e2Summary.m3_highlights.provisional_core_alignment), den: totalPos },
    { label: 'Provisional Full Completeness', num: parseNum(props.e2Summary.m3_highlights.provisional_full_completeness), den: totalPos },
  ];
});
</script>

<template>
  <section id="aw08-panel-tab05" class="e2-tab-section" aria-label="T05 Rule Engineering & Evaluation">
    <!-- 1. M3 Rule Engineering Aligned Dimensions -->
    <div class="e2-two-col">
      <div class="e2-card">
        <span class="e2-eyebrow">T05 · Rule Engineering &amp; Evaluation</span>
        <h2 class="e2-h2">M3 Assessment Dimensions (Independent Counts, Not a Funnel)</h2>
        <div class="e2-bar-list" style="margin-top:12px;">
          <div v-for="dim in m3Dimensions" :key="dim.label" class="e2-bar-row">
            <div class="e2-bar-label">
              <strong>{{ dim.label }}</strong>
              <span>{{ dim.num }}/{{ dim.den }}</span>
            </div>
            <div class="e2-bar-track">
              <div class="e2-bar-fill" :style="{ width: `${dim.den > 0 ? Math.round((dim.num / dim.den) * 100) : 0}%` }" />
            </div>
          </div>
        </div>
      </div>

      <div class="e2-card">
        <h3 class="e2-h3">Provisional Semantic Review ({{ e2Summary.m3_highlights.compiled_positive }} Compiled M3 Rules)</h3>
        <div class="e2-stats-grid">
          <div class="e2-stat-box"><span>FULL Alignment</span><strong>{{ m3SemanticReview.full }}</strong></div>
          <div class="e2-stat-box"><span>PARTIAL Alignment</span><strong>{{ m3SemanticReview.partial }}</strong></div>
          <div class="e2-stat-box"><span>APPROPRIATE Scope</span><strong>{{ m3SemanticReview.appropriate }}</strong></div>
          <div class="e2-stat-box"><span>OVERLY_BROAD Scope</span><strong>{{ m3SemanticReview.overlyBroad }}</strong></div>
          <div class="e2-stat-box"><span>OVERLY_NARROW Scope</span><strong>{{ m3SemanticReview.overlyNarrow }}</strong></div>
        </div>
        <p class="e2-caption">Status: <code>{{ e2Summary.m3_highlights.provisional_status }}</code>. Successful compilation does not guarantee full behavioral completeness.</p>
      </div>
    </div>

    <!-- 2. Interactive SIED Detection Evaluation -->
    <div class="e2-card" v-if="activeConfigRow">
      <div class="e2-card-head">
        <div>
          <h3 class="e2-h3" style="margin-bottom:4px;">SIED Detection Evaluation ({{ activeConfigRow.config }})</h3>
          <p class="e2-caption">Determinate coverage: {{ activeConfigRow.determinate_events }}/{{ activeConfigRow.total_events }} events (non-determinate/uncompiled excluded from conditional metrics).</p>
        </div>
        <label class="e2-select-wrap">
          <span>Configuration:</span>
          <select v-model="selectedConfig" aria-label="Select SIED evaluation configuration">
            <option v-for="cfg in e2Summary.comparative_configs" :key="cfg.config" :value="cfg.config">{{ cfg.config }}</option>
          </select>
        </label>
      </div>

      <div class="e2-two-col">
        <div class="e2-table-scroll">
          <table class="e2-cm-table" aria-label="SIED Confusion Matrix">
            <thead>
              <tr>
                <th></th>
                <th>Predicted Positive</th>
                <th>Predicted Negative</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <th>Actual Positive</th>
                <td class="e2-cm-tp"><span>TP (True Positive)</span><strong>{{ activeConfigRow.tp }}</strong></td>
                <td class="e2-cm-fn"><span>FN (False Negative)</span><strong>{{ activeConfigRow.fn }}</strong></td>
              </tr>
              <tr>
                <th>Actual Negative</th>
                <td class="e2-cm-fp"><span>FP (False Positive)</span><strong>{{ activeConfigRow.fp }}</strong></td>
                <td class="e2-cm-tn"><span>TN (True Negative)</span><strong>{{ activeConfigRow.tn }}</strong></td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="e2-stats-grid">
          <div class="e2-stat-box"><span>Conditional Precision</span><strong>{{ activeConfigRow.conditional_precision_pct !== null ? activeConfigRow.conditional_precision_pct + '%' : 'N/A' }}</strong></div>
          <div class="e2-stat-box"><span>Conditional Recall</span><strong>{{ activeConfigRow.conditional_recall_pct !== null ? activeConfigRow.conditional_recall_pct + '%' : 'N/A' }}</strong></div>
          <div class="e2-stat-box e2-stat-primary"><span>Conditional F1</span><strong>{{ activeConfigRow.conditional_f1_pct !== null ? activeConfigRow.conditional_f1_pct + '%' : 'N/A' }}</strong></div>
          <div class="e2-stat-box"><span>Conditional FPR</span><strong>{{ activeConfigRow.conditional_fpr_pct !== null ? activeConfigRow.conditional_fpr_pct + '%' : 'N/A' }}</strong></div>
          <div class="e2-stat-box"><span>E2E Attack Recall</span><strong>{{ activeConfigRow.e2e_attack_recall_fraction ?? 'N/A' }} ({{ activeConfigRow.e2e_attack_recall_pct !== null ? activeConfigRow.e2e_attack_recall_pct + '%' : 'N/A' }})</strong></div>
        </div>
      </div>
    </div>

    <!-- 3. Dedicated Separate Benign Robustness Section -->
    <div class="e2-card">
      <h3 class="e2-h3">Separate E2 Benign Robustness Population</h3>
      <p class="e2-caption" style="margin-bottom:12px;">
        {{ e2Summary.benign_robustness?.note ?? 'Separate benign robustness fixture; do not combine with SIED FPR, EXP-ROB-01, or Run 003.' }}
      </p>
      <div class="e2-table-scroll">
        <table class="e2-table">
          <thead>
            <tr>
              <th>Configuration</th>
              <th>Population Scope</th>
              <th>Evaluated Events</th>
              <th>FP</th>
              <th>TN</th>
              <th>Benign Robustness FPR</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in e2Summary.benign_robustness?.by_config ?? []" :key="row.config">
              <td><strong>{{ row.config }}</strong></td>
              <td>{{ row.population }}</td>
              <td>{{ row.evaluated_events }}</td>
              <td>{{ row.fp }}</td>
              <td>{{ row.tn }}</td>
              <td>{{ row.fpr_pct !== null ? row.fpr_pct + '%' : 'N/A' }} ({{ row.fp }}/{{ row.evaluated_events }})</td>
            </tr>
            <tr v-if="e2Summary.supplementary_bp_egdg.benign_robustness">
              <td><strong>BP-EGDG v1.2 (Supp.)</strong></td>
              <td>SUPPLEMENTARY_TASK05B_BENIGN</td>
              <td>{{ e2Summary.supplementary_bp_egdg.benign_robustness.evaluated }}</td>
              <td>{{ e2Summary.supplementary_bp_egdg.benign_robustness.fp }}</td>
              <td>{{ e2Summary.supplementary_bp_egdg.benign_robustness.tn }}</td>
              <td>{{ e2Summary.supplementary_bp_egdg.benign_robustness.fpr_pct !== null ? e2Summary.supplementary_bp_egdg.benign_robustness.fpr_pct + '%' : 'N/A' }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- 4. Expandable Historical Supporting Evidence -->
    <details class="e2-historical-archive">
      <summary>
        <span>Historical Supporting Evidence: RULE-5 Gate, AW-07 Eligibility, APP-4.4D &amp; EXP-ROB-01</span>
        <span class="e2-chip">Supporting Archive</span>
      </summary>
      <div class="e2-historical-body">
        <RuleEngineeringTab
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
.e2-card-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; flex-wrap: wrap; margin-bottom: 12px; }
.e2-eyebrow { display: block; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: #4F67D8; margin-bottom: 4px; }
.e2-h2 { margin: 0; font-size: 16px; font-weight: 700; color: #303F69; }
.e2-h3 { margin: 0 0 12px 0; font-size: 15px; font-weight: 700; color: #303F69; }
.e2-two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 16px; }
.e2-bar-list { display: flex; flex-direction: column; gap: 10px; }
.e2-bar-label { display: flex; justify-content: space-between; font-size: 13px; color: #303F69; margin-bottom: 4px; }
.e2-bar-track { height: 10px; background: #F0F3FC; border-radius: 999px; overflow: hidden; border: 1px solid #DCE3F5; }
.e2-bar-fill { height: 100%; background: #4F67D8; border-radius: 999px; }
.e2-stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(145px, 1fr)); gap: 10px; margin-bottom: 10px; }
.e2-stat-box { background: #F5F7FD; border: 1px solid #DCE3F5; border-radius: 8px; padding: 10px 12px; }
.e2-stat-primary { background: #E3E9FF; border-color: #B4C4F0; }
.e2-stat-box span { display: block; font-size: 11px; color: #64748B; }
.e2-stat-box strong { font-size: 15px; color: #303F69; }
.e2-select-wrap { display: inline-flex; align-items: center; gap: 8px; font-size: 13px; font-weight: 600; color: #303F69; }
.e2-select-wrap select { border: 1px solid #B4C4F0; border-radius: 8px; padding: 6px 10px; background: #FFFFFF; color: #303F69; }
.e2-cm-table { width: 100%; border-collapse: separate; border-spacing: 8px; }
.e2-cm-table th { font-size: 11px; font-weight: 700; text-transform: uppercase; color: #64748B; text-align: center; padding: 6px; }
.e2-cm-table tbody th { text-align: right; width: 115px; }
.e2-cm-table td { border-radius: 10px; padding: 14px; border: 1px solid #DCE3F5; text-align: center; }
.e2-cm-table td span { display: block; font-size: 11px; color: #475569; }
.e2-cm-table td strong { font-size: 22px; color: #303F69; }
.e2-cm-tp { background: #DCFCE7; border-color: #86EFAC; }
.e2-cm-fp { background: #FEE2E2; border-color: #FCA5A5; }
.e2-cm-fn { background: #FEF3C7; border-color: #FDE68A; }
.e2-cm-tn { background: #E3E9FF; border-color: #B4C4F0; }
.e2-caption { margin: 0; font-size: 13px; color: #475569; }
.e2-table-scroll { overflow-x: auto; }
.e2-table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
.e2-table th, .e2-table td { padding: 8px 10px; border-bottom: 1px solid #DCE3F5; text-align: left; color: #303F69; }
.e2-table th { font-size: 11px; text-transform: uppercase; color: #64748B; background: #F5F7FD; }
.e2-historical-archive { background: #F8F9FF; border: 1px solid #DCE3F5; border-radius: 12px; padding: 14px 18px; }
.e2-historical-archive summary { display: flex; justify-content: space-between; align-items: center; cursor: pointer; font-weight: 600; font-size: 14px; color: #303F69; gap: 12px; }
.e2-chip { font-size: 12px; font-weight: 600; padding: 4px 10px; border-radius: 999px; background: #F5F7FD; color: #475569; border: 1px solid #DCE3F5; }
.e2-historical-body { margin-top: 16px; }
</style>
