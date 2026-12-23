<script setup lang="ts">
/**
 * ContextConstructionCard.vue
 * Context construction & grounding card for Stage 7: CONTEXT_BUILT.
 * Strictly respects prompt injection distinction & bounded_token_estimate = 'NOT_AVAILABLE'.
 * Surfaces actual required field names, log source types, and stored SHA-256 telemetry payloads.
 */
import { ref, computed } from 'vue';
import type { ContextTrace, GroundingTrace, RetrievalEvidenceItemTrace } from '@/types/research';
import { resolveKgPromptInjectionExplanation } from '@/utils/scientificSemantics';
import { Cpu, Info, ShieldCheck, ChevronDown, ChevronUp, Copy, Check, Eye } from 'lucide-vue-next';

const props = withDefaults(
  defineProps<{
    contextTrace: ContextTrace | null;
    groundingTrace: GroundingTrace | null;
    retrievalItems?: RetrievalEvidenceItemTrace[];
  }>(),
  {
    contextTrace: null,
    groundingTrace: null,
    retrievalItems: () => [],
  }
);

const emit = defineEmits<{
  (e: 'inspect-item', item: any): void;
}>();

const showAllSlots = ref(false);
const copiedSha = ref(false);

const includedIds = computed<string[]>(() => {
  return props.contextTrace?.included_evidence_ids || [];
});

const visibleSlots = computed(() => {
  if (showAllSlots.value) return includedIds.value;
  return includedIds.value.slice(0, 5);
});

// Map evidence ID to retrieval item
const retrievalItemMap = computed(() => {
  const map = new Map<string, RetrievalEvidenceItemTrace>();
  for (const it of props.retrievalItems || []) {
    if (it.evidence_id) {
      map.set(it.evidence_id, it);
    }
  }
  return map;
});

function getMatchedItem(eid: string): RetrievalEvidenceItemTrace | undefined {
  return retrievalItemMap.value.get(eid);
}

const statusDisplay = computed<{ text: string; badgeClass: string }>(() => {
  if (!props.contextTrace) {
    return { text: 'NOT_RECORDED', badgeClass: 'badge-neutral' };
  }
  const rawStatus = props.contextTrace.context_status;
  if (rawStatus === 'NOT_AVAILABLE') {
    return { text: 'NOT_AVAILABLE', badgeClass: 'badge-neutral' };
  }
  if (rawStatus === 'SKIPPED') {
    return { text: 'SKIPPED', badgeClass: 'badge-skipped' };
  }
  if (rawStatus === 'FAILED' || rawStatus === 'CONTEXT_BUILD_FAILED') {
    return { text: 'CONTEXT_CONSTRUCTION_FAILED', badgeClass: 'badge-failed' };
  }
  if (rawStatus === 'SUCCESS' || rawStatus === 'COMPLETED' || rawStatus === 'EXECUTED') {
    return {
      text: `CONTEXT_CONSTRUCTION_SUCCESS (${includedIds.value.length} SLOTS)`,
      badgeClass: 'badge-success',
    };
  }
  return { text: String(rawStatus), badgeClass: 'badge-neutral' };
});

const kgPromptStatus = computed<string>(() => {
  return props.contextTrace?.kg_prompt_injection_status || 'KG_PROMPT_INJECTION_NOT_RECORDED';
});

const tokenEstimate = computed<string>(() => {
  const est = props.contextTrace?.bounded_token_estimate;
  if (typeof est === 'number') {
    return `${est} tokens`;
  }
  if (est && typeof est === 'string' && est !== 'NOT_AVAILABLE' && est !== 'TELEMETRY_NOT_RECORDED') {
    return est;
  }
  return 'NOT_AVAILABLE';
});

// Configured context capacity from applicable backend contract (e.g. contextTrace.top_k or grounding constraints)
const contextCapacity = computed<number | null>(() => {
  const topK = (props.contextTrace as any)?.top_k ?? (props.contextTrace as any)?.slot_capacity;
  if (typeof topK === 'number' && Number.isFinite(topK) && topK > 0) {
    return topK;
  }
  return null;
});

const slotCountDisplay = computed<string>(() => {
  const status = props.contextTrace?.context_status;
  if (status !== 'SUCCESS' && status !== 'COMPLETED' && status !== 'EXECUTED') {
    return 'N/A';
  }
  const count = includedIds.value.length;
  if (contextCapacity.value !== null) {
    return `${count}/${contextCapacity.value} Slots`;
  }
  return `${count} Slots`;
});
const requiredFieldsList = computed<string[]>(() => {
  const f = props.groundingTrace?.required_fields || props.contextTrace?.required_fields;
  if (Array.isArray(f)) return f;
  return [];
});

const requiredLogSourcesList = computed<string[]>(() => {
  const ls = props.groundingTrace?.required_log_sources || props.contextTrace?.required_log_sources;
  if (Array.isArray(ls)) return ls;
  return [];
});

const includedTechniquesList = computed<string[]>(() => {
  const t = (props.groundingTrace as any)?.included_techniques || (props.contextTrace as any)?.included_techniques;
  if (Array.isArray(t)) return t;
  return [];
});

function copySha(txt: string) {
  navigator.clipboard.writeText(txt).then(() => {
    copiedSha.value = true;
    setTimeout(() => { copiedSha.value = false; }, 1800);
  });
}
</script>

<template>
  <div class="context-card sf-card" data-testid="context-construction-card">
    <div class="card-header">
      <div class="header-title-wrap">
        <span class="sf-eyebrow font-mono">STAGE 7 · CONTEXT CONSTRUCTION</span>
        <h4 class="card-title">Evidence Context Construction &amp; Grounding</h4>
      </div>
      <span
        class="status-pill font-mono"
        :class="statusDisplay.badgeClass"
        data-testid="context-status-badge"
      >
        {{ statusDisplay.text }}
      </span>
    </div>

    <!-- 2-Metric Tile -->
    <div class="metric-tiles-grid">
      <div class="tile-box">
        <span class="tile-lbl font-mono">Constructed Context Slots:</span>
        <strong class="tile-val font-mono text-emerald" data-testid="context-slot-count">
          {{ slotCountDisplay }}
        </strong>
      </div>
      <div class="tile-box">
        <span class="tile-lbl font-mono">Token Budget Telemetry:</span>
        <strong class="tile-val font-mono text-dim" data-testid="context-token-estimate">
          {{ tokenEstimate }}
        </strong>
      </div>
    </div>

    <!-- Prompt Injection Status Banner -->
    <div class="prompt-status-strip font-mono" data-testid="prompt-injection-status-strip">
      <div class="strip-label-row">
        <span class="p-lbl">Prompt Ingestion Provenance:</span>
        <span class="p-val font-bold text-violet" data-testid="context-kg-prompt-status">{{ kgPromptStatus }}</span>
      </div>
      <p class="strip-expl" data-testid="context-prompt-injection-explanation">
        {{ resolveKgPromptInjectionExplanation(kgPromptStatus) }}
      </p>
    </div>

    <!-- Context Selected Evidence Slots -->
    <div class="evidence-list-section">
      <div class="section-title-line">
        <span class="section-heading font-mono">Constructed Evidence Slots ({{ includedIds.length }}):</span>
        <button
          v-if="includedIds.length > 5"
          type="button"
          class="btn-expand-list font-mono"
          @click="showAllSlots = !showAllSlots"
        >
          <span>{{ showAllSlots ? 'Show Less' : `+${includedIds.length - 5} More` }}</span>
        </button>
      </div>

      <div v-if="includedIds.length > 0" class="id-chips-container font-mono">
        <div
          v-for="(eid, idx) in visibleSlots"
          :key="eid"
          class="slot-card"
          :title="eid"
        >
          <span class="slot-idx text-emerald">[{{ idx + 1 }}]</span>
          <span class="slot-eid">{{ eid }}</span>
          <span
            v-if="getMatchedItem(eid)?.source_dataset"
            class="dataset-tag"
          >
            {{ getMatchedItem(eid)?.source_dataset }}
          </span>
          <button
            v-if="getMatchedItem(eid)"
            type="button"
            class="btn-inspect-mini"
            title="Inspect evidence details"
            @click="emit('inspect-item', getMatchedItem(eid))"
          >
            <Eye :size="11" />
          </button>
        </div>
      </div>
      <p v-else class="empty-note font-mono">No context evidence slots constructed.</p>
    </div>

    <!-- Grounding Requirements -->
    <div class="grounding-section font-mono">
      <span class="section-heading">Grounding Requirements:</span>
      <div class="grounding-grid">
        <div class="req-item">
          <span class="k">Required Fields:</span>
          <div v-if="requiredFieldsList.length > 0" class="pill-list">
            <span v-for="f in requiredFieldsList" :key="f" class="field-pill">{{ f }}</span>
          </div>
          <span v-else class="v-empty">None Recorded</span>
        </div>
        <div class="req-item">
          <span class="k">Required Log Sources:</span>
          <div v-if="requiredLogSourcesList.length > 0" class="pill-list">
            <span v-for="ls in requiredLogSourcesList" :key="ls" class="field-pill logsource-pill">{{ ls }}</span>
          </div>
          <span v-else class="v-empty">None Recorded</span>
        </div>
        <div v-if="includedTechniquesList.length > 0" class="req-item">
          <span class="k">ATT&amp;CK Techniques:</span>
          <div class="pill-list">
            <span v-for="t in includedTechniquesList" :key="t" class="field-pill tech-pill">{{ t }}</span>
          </div>
        </div>
      </div>
    </div>

    <!-- Context Integrity Fingerprints -->
    <div class="metadata-drawer font-mono">
      <div class="meta-row">
        <span class="k">Context Fingerprint:</span>
        <span class="v">{{ contextTrace?.context_fingerprint || 'NOT_RECORDED' }}</span>
      </div>
      <div class="meta-row">
        <span class="k">Stored SHA-256 (Telemetry Payload):</span>
        <div class="sha-val-wrap">
          <span class="v" :title="contextTrace?.prompt_serialized_sha256 || 'NOT_RECORDED'">
            {{ contextTrace?.prompt_serialized_sha256 || 'NOT_RECORDED' }}
          </span>
          <button
            v-if="contextTrace?.prompt_serialized_sha256"
            type="button"
            class="btn-copy-mini"
            title="Copy stored SHA-256"
            @click="copySha(contextTrace.prompt_serialized_sha256)"
          >
            <component :is="copiedSha ? Check : Copy" :size="10" />
          </button>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.context-card {
  padding: 18px;
  border-radius: 12px;
  background: var(--bg-surface, rgba(255, 255, 255, 0.75));
  border: 1px solid rgba(255, 255, 255, 0.85);
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.card-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 8px;
}

.card-title {
  font-size: 15px;
  font-weight: 700;
  color: var(--text-primary, #0B1D43);
  margin: 2px 0 0;
}

.status-pill {
  font-size: 10px;
  font-weight: 700;
  padding: 3px 8px;
  border-radius: 5px;
  letter-spacing: 0.05em;
}

.badge-success {
  background: rgba(16, 185, 129, 0.12);
  color: #059669;
  border: 1px solid rgba(16, 185, 129, 0.3);
}

.badge-failed {
  background: #fee2e2;
  color: #b91c1c;
  border: 1px solid #fca5a5;
}

.badge-skipped {
  background: #fef3c7;
  color: #b45309;
  border: 1px solid #fde68a;
}

.badge-neutral {
  background: rgba(100, 116, 139, 0.1);
  color: #64748b;
  border: 1px solid rgba(100, 116, 139, 0.2);
}

.metric-tiles-grid {
  display: grid;
  grid-template-columns: repeat(2, 1fr);
  gap: 10px;
}

.tile-box {
  background: rgba(248, 250, 252, 0.85);
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  padding: 8px 12px;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.tile-lbl {
  font-size: 10px;
  color: #64748b;
  text-transform: uppercase;
  letter-spacing: 0.04em;
}

.tile-val {
  font-size: 16px;
  font-weight: 700;
}

.text-emerald { color: #059669; }
.text-dim { color: #64748b; }
.text-violet { color: #7c3aed; }

.prompt-status-strip {
  background: #fdf4ff;
  border: 1px solid #f0abfc;
  border-radius: 6px;
  padding: 8px 10px;
  display: flex;
  flex-direction: column;
  gap: 4px;
  font-size: 11px;
}

.strip-label-row {
  display: flex;
  align-items: center;
  gap: 6px;
}

.p-lbl {
  color: #701a75;
  font-weight: 600;
}

.p-val {
  color: #86198f;
}

.strip-expl {
  font-size: 10px;
  color: #a21caf;
  margin: 0;
  font-family: var(--font-sans, system-ui, sans-serif);
}

.evidence-list-section {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.section-title-line {
  display: flex;
  justify-content: space-between;
  align-items: center;
}

.section-heading {
  font-size: 11px;
  font-weight: 600;
  color: #475569;
}

.btn-expand-list {
  background: transparent;
  border: none;
  font-size: 10px;
  color: #2563eb;
  cursor: pointer;
  padding: 2px 4px;
}

.btn-expand-list:hover {
  text-decoration: underline;
}

.id-chips-container {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.slot-card {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  background: #f8fafc;
  border: 1px solid #cbd5e1;
  border-radius: 5px;
  padding: 2px 6px;
  font-size: 11px;
}

.slot-idx {
  font-weight: 700;
}

.slot-eid {
  color: #1e293b;
}

.dataset-tag {
  font-size: 9px;
  background: rgba(37, 99, 235, 0.1);
  color: #2563eb;
  padding: 1px 4px;
  border-radius: 3px;
}

.btn-inspect-mini {
  background: transparent;
  border: none;
  color: #64748b;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  padding: 1px;
}

.btn-inspect-mini:hover {
  color: #2563eb;
}

.empty-note {
  font-size: 11px;
  color: #94a3b8;
  margin: 2px 0;
}

.grounding-section {
  background: #f8fafc;
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  padding: 10px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.grounding-grid {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.req-item {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 11px;
}

.req-item .k {
  color: #64748b;
  min-width: 140px;
}

.pill-list {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}

.field-pill {
  font-size: 10px;
  background: #e2e8f0;
  color: #334155;
  padding: 1px 6px;
  border-radius: 4px;
}

.logsource-pill {
  background: #e0e7ff;
  color: #3730a3;
}

.tech-pill {
  background: #fae8ff;
  color: #86198f;
}

.v-empty {
  color: #94a3b8;
  font-size: 10px;
}

.metadata-drawer {
  border-top: 1px solid #f1f5f9;
  padding-top: 8px;
  display: flex;
  flex-direction: column;
  gap: 4px;
  font-size: 10px;
}

.meta-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
}

.meta-row .k {
  color: #64748b;
}

.sha-val-wrap {
  display: flex;
  align-items: center;
  gap: 6px;
}

.meta-row .v {
  color: #0f172a;
  font-weight: 500;
  max-width: 220px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.btn-copy-mini {
  background: transparent;
  border: 1px solid #cbd5e1;
  border-radius: 4px;
  padding: 1px 4px;
  color: #64748b;
  cursor: pointer;
}

.btn-copy-mini:hover {
  background: #e2e8f0;
  color: #0f172a;
}
</style>
