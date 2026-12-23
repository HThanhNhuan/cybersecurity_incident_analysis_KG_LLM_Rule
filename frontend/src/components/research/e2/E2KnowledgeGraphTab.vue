<script setup lang="ts">
import { computed, ref } from 'vue';
import type { E2ResearchSummaryResponse } from '@/types/cases';
import type { Aw08ResearchBundle, InspectorTarget } from '@/types/aw08Research';
import type { Aw08TabUiState } from '@/composables/useAw08Research';
import KnowledgeGraphTab from '@/components/research/aw08/tabs/KnowledgeGraphTab.vue';

const props = defineProps<{
  e2Summary: E2ResearchSummaryResponse;
  bundle: Aw08ResearchBundle;
  uiState: Aw08TabUiState;
}>();

const emit = defineEmits<{
  (e: 'inspect', target: InspectorTarget): void;
}>();

const selectedProvenanceConfig = ref('M3');

const provenanceRows = computed(() => props.e2Summary.kg_contribution?.provenance_by_config ?? []);
const activeProvenance = computed(
  () => provenanceRows.value.find((r) => r.config === selectedProvenanceConfig.value) ?? provenanceRows.value[0] ?? null,
);

const totalCompiledPredicates = computed(() => {
  if (!activeProvenance.value) return 0;
  return activeProvenance.value.comp_flat_only + activeProvenance.value.comp_both + activeProvenance.value.comp_graph_only;
});
</script>

<template>
  <section id="aw08-panel-tab02" class="e2-tab-section" aria-label="T02 CTI & Knowledge Graph Contribution">
    <div class="e2-card">
      <div class="e2-card-head">
        <div>
          <span class="e2-eyebrow">T02 · CTI &amp; Knowledge Graph Contribution</span>
          <h2 class="e2-h2">Compiled Predicate Provenance &amp; Paired KG Ablations</h2>
        </div>
        <label class="e2-select-wrap">
          <span>Config:</span>
          <select v-model="selectedProvenanceConfig" aria-label="Select provenance configuration">
            <option v-for="row in provenanceRows" :key="row.config" :value="row.config">{{ row.config }}</option>
          </select>
        </label>
      </div>

      <div v-if="activeProvenance" class="e2-prov-summary">
        <div class="e2-prov-stats">
          <div class="e2-stat-box">
            <span>FLAT_ONLY</span>
            <strong>{{ activeProvenance.comp_flat_only }}</strong>
          </div>
          <div class="e2-stat-box e2-stat-both">
            <span>BOTH (Flat + Graph)</span>
            <strong>{{ activeProvenance.comp_both }}</strong>
          </div>
          <div class="e2-stat-box">
            <span>GRAPH_ONLY</span>
            <strong>{{ activeProvenance.comp_graph_only }}</strong>
          </div>
          <div class="e2-stat-box">
            <span>Compiled Occurrences</span>
            <strong>{{ totalCompiledPredicates }}</strong>
          </div>
        </div>
        <div class="e2-stacked-bar" role="img" :aria-label="`${activeProvenance.config} provenance stacked bar`">
          <div
            v-if="totalCompiledPredicates > 0"
            class="e2-seg-flat"
            :style="{ width: `${(activeProvenance.comp_flat_only / totalCompiledPredicates) * 100}%` }"
            :title="`FLAT_ONLY: ${activeProvenance.comp_flat_only}`"
          />
          <div
            v-if="totalCompiledPredicates > 0"
            class="e2-seg-both"
            :style="{ width: `${(activeProvenance.comp_both / totalCompiledPredicates) * 100}%` }"
            :title="`BOTH: ${activeProvenance.comp_both}`"
          />
          <div
            v-if="activeProvenance.comp_graph_only > 0 && totalCompiledPredicates > 0"
            class="e2-seg-graph"
            :style="{ width: `${(activeProvenance.comp_graph_only / totalCompiledPredicates) * 100}%` }"
            :title="`GRAPH_ONLY: ${activeProvenance.comp_graph_only}`"
          />
        </div>
        <div class="e2-legend-row" aria-label="Provenance legend">
          <span class="e2-legend-item"><i class="e2-swatch e2-seg-flat" /> FLAT_ONLY</span>
          <span class="e2-legend-item"><i class="e2-swatch e2-seg-both" /> BOTH (Flat + Graph)</span>
          <span class="e2-legend-item"><i class="e2-swatch e2-seg-graph" /> GRAPH_ONLY</span>
        </div>
        <p class="e2-caption">
          Corroborating <code>BOTH</code> provenance indicates predicates supported by both flat retrieval and graph expansion.
          Zero exclusive <code>GRAPH_ONLY</code> compiled predicates were observed in any configuration.
        </p>
      </div>
    </div>

    <!-- Paired Comparison Tables -->
    <div class="e2-two-col">
      <div class="e2-card">
        <h3 class="e2-h3">Paired KG Ablation Comparisons</h3>
        <p class="e2-caption" style="margin-bottom:8px;">
          <code>Identical DNF</code> is measured over common both-succeeded cases; <code>TP/FP Diff (A − B)</code> reflects whole-cohort totals across all 16 cases and does not imply causal KG-only gains.
        </p>
        <div class="e2-table-scroll">
          <table class="e2-table">
            <thead>
              <tr>
                <th>Comparison (A vs B)</th>
                <th>Both Succeeded</th>
                <th>Identical DNF (Common)</th>
                <th>TP Diff (A − B, Cohort)</th>
                <th>FP Diff (A − B, Cohort)</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="p in e2Summary.kg_contribution?.paired_kg_comparisons ?? []" :key="p.pair">
                <td><strong>{{ p.pair }}</strong></td>
                <td>{{ p.both_succeeded }}/{{ p.cases_compared }}</td>
                <td>{{ p.identical_normalized_dnf }}/{{ p.both_succeeded }}</td>
                <td>{{ p.tp_diff_sum ?? 'N/A' }}</td>
                <td>{{ p.fp_diff_sum ?? 'N/A' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div class="e2-card">
        <h3 class="e2-h3">Paired LLM vs Deterministic Comparisons</h3>
        <p class="e2-caption" style="margin-bottom:8px;">
          <code>Identical Logic</code> is measured over common both-succeeded cases; <code>TP/FP Diff (LLM − Det)</code> reflects whole-cohort totals.
        </p>
        <div class="e2-table-scroll">
          <table class="e2-table">
            <thead>
              <tr>
                <th>Comparison (Det vs LLM)</th>
                <th>Both Succeeded</th>
                <th>Identical Logic (Common)</th>
                <th>TP Diff (LLM − Det)</th>
                <th>FP Diff (LLM − Det)</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="p in e2Summary.kg_contribution?.paired_llm_comparisons ?? []" :key="p.pair">
                <td><strong>{{ p.pair }}</strong></td>
                <td>{{ p.both_succeeded }}/{{ p.cases_compared }}</td>
                <td>{{ p.identical_normalized_dnf }}/{{ p.both_succeeded }}</td>
                <td>{{ p.tp_diff_llm_minus_det ?? 'N/A' }}</td>
                <td>{{ p.fp_diff_llm_minus_det ?? 'N/A' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <!-- Interactive Runtime KG Explorer (Preserved) -->
    <div class="e2-card">
      <div class="e2-note-banner" style="margin-bottom: 14px;">
        <strong>Runtime KG Explorer &amp; Historical KG Archive:</strong> The interactive graph slice below reflects the runtime ATT&amp;CK knowledge graph and historical C01/AW-08 retrieval benchmarks, distinct from case-specific E2 frozen graph evidence.
      </div>
      <KnowledgeGraphTab
        :bundle="bundle"
        :ui-state="uiState"
        @inspect="(target) => emit('inspect', target)"
      />
    </div>
  </section>
</template>

<style scoped>
.e2-tab-section { display: flex; flex-direction: column; gap: 20px; }
.e2-card { background: #FFFFFF; border: 1px solid #DCE3F5; border-radius: 12px; padding: 20px; }
.e2-card-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; flex-wrap: wrap; margin-bottom: 12px; }
.e2-eyebrow { display: block; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: #4F67D8; margin-bottom: 4px; }
.e2-h2 { margin: 0; font-size: 18px; font-weight: 700; color: #303F69; }
.e2-h3 { margin: 0 0 12px 0; font-size: 15px; font-weight: 700; color: #303F69; }
.e2-select-wrap { display: inline-flex; align-items: center; gap: 8px; font-size: 13px; font-weight: 600; color: #303F69; }
.e2-select-wrap select { border: 1px solid #B4C4F0; border-radius: 8px; padding: 6px 10px; background: #FFFFFF; color: #303F69; }
.e2-prov-stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; margin-bottom: 12px; }
.e2-stat-box { background: #F5F7FD; border: 1px solid #DCE3F5; border-radius: 8px; padding: 10px 12px; }
.e2-stat-both { background: #E3E9FF; border-color: #B4C4F0; }
.e2-stat-box span { display: block; font-size: 11px; color: #64748B; }
.e2-stat-box strong { font-size: 18px; color: #303F69; }
.e2-stacked-bar { display: flex; height: 16px; border-radius: 999px; overflow: hidden; background: #F0F3FC; border: 1px solid #DCE3F5; margin-bottom: 8px; }
.e2-seg-flat { background: #8B7DD8; }
.e2-seg-both { background: #4F67D8; }
.e2-seg-graph { background: #16A34A; }
.e2-legend-row { display: flex; gap: 14px; flex-wrap: wrap; margin-bottom: 8px; font-size: 12px; color: #303F69; }
.e2-legend-item { display: inline-flex; align-items: center; gap: 6px; font-weight: 600; }
.e2-swatch { display: inline-block; width: 10px; height: 10px; border-radius: 2px; }
.e2-caption { margin: 0; font-size: 13px; color: #475569; }
.e2-two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 16px; }
.e2-table-scroll { overflow-x: auto; }
.e2-table { width: 100%; border-collapse: collapse; font-size: 13px; }
.e2-table th, .e2-table td { padding: 8px 10px; border-bottom: 1px solid #DCE3F5; text-align: left; color: #303F69; }
.e2-table th { font-size: 11px; text-transform: uppercase; color: #64748B; background: #F5F7FD; }
.e2-note-banner { background: #F5F7FD; border: 1px solid #DCE3F5; border-radius: 8px; padding: 10px 14px; font-size: 13px; color: #475569; }
</style>
