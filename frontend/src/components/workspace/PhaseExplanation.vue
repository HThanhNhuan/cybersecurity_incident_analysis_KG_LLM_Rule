<script setup lang="ts">
/**
 * Standardized Phase Explanation Card for the 5-Phase Analysis Workspace.
 * Explains:
 * 1. Input
 * 2. Processing method
 * 3. Actual output
 * 4. Evidence / Provenance
 * 5. Scientific limitations
 * 6. Next step
 */
import { ref } from 'vue';

defineProps<{
  phaseNumber: number;
  phaseTitle: string;
  stageMapping: string;
  input: string;
  method: string;
  output: string;
  evidence: string;
  limitations: string;
  nextStep: string;
}>();

const detailsExpanded = ref(false);
</script>

<template>
  <div class="sf-card phase-explanation-card" data-testid="phase-explanation">
    <div class="phase-expl-header">
      <div class="phase-title-group">
        <span class="sf-meta phase-num-pill font-mono">PHASE 0{{ phaseNumber }}</span>
        <h3 class="phase-h3">{{ phaseTitle }}</h3>
        <span class="sf-chip sf-meta phase-stage-chip font-mono">{{ stageMapping }}</span>
      </div>
      <button
        type="button"
        class="sf-btn-secondary expl-toggle-btn"
        :aria-expanded="detailsExpanded ? 'true' : 'false'"
        @click="detailsExpanded = !detailsExpanded"
      >
        <span>{{ detailsExpanded ? 'Hide Methodology' : 'Methodology & Scientific Boundary' }}</span>
        <span class="expl-chevron" aria-hidden="true">{{ detailsExpanded ? '▲' : '▼' }}</span>
      </button>
    </div>

    <!-- Always visible 4-cell executive strip -->
    <div class="phase-summary-grid">
      <div class="summary-cell">
        <span class="cell-label text-cyan">What Happened</span>
        <span class="cell-val">{{ method }}</span>
      </div>
      <div class="summary-cell">
        <span class="cell-label">Evidence Ingested</span>
        <span class="cell-val">{{ input }}</span>
      </div>
      <div class="summary-cell">
        <span class="cell-label text-violet">Produced Output</span>
        <span class="cell-val">{{ output }}</span>
      </div>
      <div class="summary-cell next-action-cell">
        <span class="cell-label text-emerald">Next Action</span>
        <span class="cell-val text-emerald-soft">{{ nextStep }}</span>
      </div>
    </div>

    <!-- Collapsible deep dive -->
    <div v-show="detailsExpanded" class="phase-deep-dive" role="region" aria-label="Phase Methodology Details">
      <dl class="phase-deep-grid">
        <div class="deep-item">
          <dt class="sf-meta text-cyan">Evidence &amp; Provenance Detail</dt>
          <dd class="deep-desc font-mono">{{ evidence }}</dd>
        </div>
        <div class="deep-item limitation-item">
          <dt class="sf-meta text-amber">Scientific Limitation &amp; Research Boundary</dt>
          <dd class="deep-desc text-amber-soft">{{ limitations }}</dd>
        </div>
      </dl>
    </div>
  </div>
</template>

<style scoped>
.phase-explanation-card {
  margin-bottom: var(--space-md, 16px);
  border: 1px solid var(--border-subtle, #E2E8F0);
  background-color: #FFFFFF;
  background-image: none !important;
  border-radius: var(--radius-md, 8px);
  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
}

.phase-expl-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px;
  padding-bottom: 12px;
  border-bottom: 1px solid var(--border-subtle, #E2E8F0);
}

.phase-title-group {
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
  font-size: 17px;
  font-weight: 700;
  color: var(--text-primary, #0F172A);
  margin: 0;
  line-height: 1.3;
}

.phase-stage-chip {
  background: rgba(148, 163, 184, 0.1);
  color: #94A3B8;
  font-size: 11px;
}

.expl-toggle-btn {
  font-size: 12px;
  padding: 5px 10px;
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.expl-chevron {
  font-size: 10px;
  color: #94A3B8;
}

.phase-summary-grid {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 12px;
  margin-top: 12px;
}

.summary-cell {
  background-color: #F8FAFC;
  background-image: none;
  border: 1px solid var(--border-subtle, #E2E8F0);
  border-radius: 6px;
  padding: 10px 12px;
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}

.cell-label {
  font-size: 10px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--text-secondary, #64748B);
}

.cell-val {
  font-size: 13px;
  color: var(--text-primary, #0F172A);
  line-height: 1.4;
  overflow-wrap: anywhere;
}

.text-cyan {
  color: #0284c7;
}

.text-emerald {
  color: #059669;
}

.text-emerald-soft {
  color: #047857;
}

.text-amber {
  color: #d97706;
}

.text-amber-soft {
  color: #b45309;
}

.text-violet {
  color: #7c3aed;
}

.text-violet-soft {
  color: #6d28d9;
}

.next-action-cell {
  border-left: 2px solid #10b981;
  background: rgba(16, 185, 129, 0.06);
}

.limitation-item {
  border-left: 3px solid #f59e0b;
  background: rgba(245, 158, 11, 0.06);
  padding: 10px 12px;
  border-radius: 4px;
}

.phase-deep-dive {
  margin-top: 14px;
  padding-top: 14px;
  border-top: 1px dashed var(--border-subtle, #E2E8F0);
}

.phase-deep-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: 12px;
  margin: 0;
}

.deep-item dt {
  font-size: 10.5px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-secondary, #64748B);
  margin-bottom: 4px;
}

.deep-desc {
  margin: 0;
  font-size: 12.5px;
  color: var(--text-primary, #0F172A);
  line-height: 1.45;
  overflow-wrap: anywhere;
}

@media (max-width: 1024px) {
  .phase-summary-grid {
    grid-template-columns: repeat(2, 1fr);
  }
}

@media (max-width: 640px) {
  .phase-summary-grid {
    grid-template-columns: 1fr;
  }
}
</style>

