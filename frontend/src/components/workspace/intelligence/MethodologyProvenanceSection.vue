<script setup lang="ts">
/**
 * MethodologyProvenanceSection.vue
 * Collapsible Scientific Methodology, Provenance & Evaluation Guardrails.
 * Explains foundational detection engineering principles and failure diagnostics.
 */
import { ref, computed } from 'vue';
import type { ResearchIntegrationTrace, FailureTrace } from '@/types/research';
import { BookOpen, ShieldAlert, FileText, Code2, AlertTriangle, ChevronDown } from 'lucide-vue-next';

const props = defineProps<{
  trace: ResearchIntegrationTrace | null;
  snapshots?: any[];
  failure?: FailureTrace | null;
}>();

const emit = defineEmits<{
  (e: 'inspect-raw-trace'): void;
  (e: 'inspect-snapshots'): void;
}>();

const effectiveFailure = computed<FailureTrace | null>(() => {
  return props.failure || props.trace?.failure || null;
});

const hasFailure = computed<boolean>(() => {
  return Boolean(effectiveFailure.value && effectiveFailure.value.failed_stage);
});
</script>

<template>
  <details class="methodology-card sf-card" :open="hasFailure" data-testid="methodology-provenance-section">
    <summary class="section-summary">
      <div class="summary-left">
        <BookOpen :size="16" class="text-violet" />
        <h4 class="section-title">Scientific Methodology, Provenance &amp; Evaluation Guardrails</h4>
      </div>
      <div class="summary-right">
        <button
          type="button"
          class="btn-raw-trace font-mono"
          @click.stop="emit('inspect-raw-trace')"
          data-testid="btn-inspect-full-json"
        >
          <Code2 :size="13" />
          <span>Inspect Complete Research Trace JSON</span>
        </button>
        <ChevronDown :size="16" class="chevron-icon text-muted" />
      </div>
    </summary>

    <div class="details-body">
      <!-- Failure Alert Banner if run failed -->
      <div v-if="effectiveFailure && effectiveFailure.failed_stage" class="failure-alert-box font-mono" data-testid="methodology-failure-box">
        <div class="alert-top">
          <AlertTriangle :size="16" class="text-rose" />
          <span class="alert-title font-bold">Execution Halted at Stage: {{ effectiveFailure.failed_stage }}</span>
        </div>
        <p class="alert-msg">{{ effectiveFailure.public_reason || 'Pipeline halted due to application integration blocker.' }}</p>
        <div class="alert-meta">
          <span class="k">Error Code:</span>
          <span class="v">{{ effectiveFailure.public_error_code || 'APPLICATION_INTEGRATION_BLOCKER' }}</span>
          <span class="sep">·</span>
          <span class="k">Last Completed:</span>
          <span class="v">{{ effectiveFailure.last_completed_stage || 'NONE' }}</span>
        </div>
      </div>

      <!-- Guardrail Callouts Grid -->
      <div class="guardrails-grid">
        <div class="guardrail-item">
          <strong class="g-title font-mono">1. Ranking vs. Detection Accuracy:</strong>
          <p class="g-desc">
            Hybrid retrieval BM25 lexical keyword matching and dense vector embeddings produce relative mathematical ranking scores under RRF fusion. They are optimized for candidate recall and do <strong>not</strong> represent empirical detection accuracy, True Positive rates, or Precision/Recall.
          </p>
        </div>

        <div class="guardrail-item">
          <strong class="g-title font-mono">2. Relational Breadth vs. Malicious Attribution:</strong>
          <p class="g-desc">
            Knowledge Graph traversal tracks ontological connectivity between observed indicators and ATT&amp;CK tactics across a bounded hop depth (typically 2). Traversed paths demonstrate structural relevance in threat intelligence, <strong>not proof of host compromise</strong>.
          </p>
        </div>

        <div class="guardrail-item">
          <strong class="g-title font-mono">3. Context Budgeting vs. Prompt Ingestion:</strong>
          <p class="g-desc">
            Stage 7 selects top-k context slots (typically 10) by rank. Inclusion in context <strong>does not establish</strong> that the downstream LLM received or attended to specific items without loss. Prompt injection of Knowledge Graph reasoning paths was <strong>NOT_RECORDED</strong> in this pipeline architecture.
          </p>
        </div>

        <div class="guardrail-item">
          <strong class="g-title font-mono">4. Benchmark Projection vs. Live Execution:</strong>
          <p class="g-desc">
            Frozen demo benchmark cases project verified Sigma rules directly from research checkpoint <code>f38dd00</code>. Upstream Phase 2 artifacts are preserved as <code>NOT_AVAILABLE</code> without synthetic reconstruction.
          </p>
        </div>
      </div>
    </div>
  </details>
</template>

<style scoped>
.methodology-card {
  padding: 16px 20px;
  border-radius: 12px;
  background: var(--bg-surface, rgba(255, 255, 255, 0.75));
  border: 1px solid rgba(255, 255, 255, 0.85);
  display: flex;
  flex-direction: column;
}

.section-summary {
  display: flex;
  justify-content: space-between;
  align-items: center;
  cursor: pointer;
  list-style: none;
  user-select: none;
}

.section-summary::-webkit-details-marker {
  display: none;
}

.summary-left {
  display: flex;
  align-items: center;
  gap: 8px;
}

.section-title {
  font-size: 15px;
  font-weight: 700;
  color: var(--text-primary, #0B1D43);
  margin: 0;
}

.summary-right {
  display: flex;
  align-items: center;
  gap: 12px;
}

.chevron-icon {
  transition: transform 0.2s ease;
}

details[open] .chevron-icon {
  transform: rotate(180deg);
}

.btn-raw-trace {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 11px;
  font-weight: 600;
  padding: 6px 12px;
  border-radius: 7px;
  border: 1px solid rgba(37, 99, 235, 0.25);
  background: rgba(37, 99, 235, 0.06);
  color: var(--accent-primary, #2563EB);
  cursor: pointer;
  transition: all 0.15s ease;
}

.btn-raw-trace:hover {
  background: rgba(37, 99, 235, 0.12);
  border-color: #2563EB;
}

.details-body {
  margin-top: 16px;
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.failure-alert-box {
  padding: 12px 14px;
  background: #FFF1F2;
  border: 1px solid #FECDD3;
  border-radius: 8px;
  display: flex;
  flex-direction: column;
  gap: 6px;
  font-size: 12px;
}

.alert-top {
  display: flex;
  align-items: center;
  gap: 8px;
}

.alert-title {
  color: #9F1239;
}

.alert-msg {
  color: #BE123C;
  margin: 0;
}

.alert-meta {
  font-size: 11px;
  color: #881337;
  display: flex;
  gap: 6px;
}

.guardrails-grid {
  display: grid;
  grid-template-columns: repeat(2, 1fr);
  gap: 14px;
}

@media (max-width: 900px) {
  .guardrails-grid {
    grid-template-columns: 1fr;
  }
}

.guardrail-item {
  background: rgba(248, 250, 252, 0.85);
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  padding: 12px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.g-title {
  font-size: 12px;
  color: #1e293b;
}

.g-desc {
  font-size: 12px;
  line-height: 1.5;
  color: #475569;
  margin: 0;
}
</style>
