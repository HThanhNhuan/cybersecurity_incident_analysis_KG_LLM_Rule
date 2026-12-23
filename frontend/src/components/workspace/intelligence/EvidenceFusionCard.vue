<script setup lang="ts">
/**
 * EvidenceFusionCard.vue
 * Evidence fusion & prioritization card for Stage 6: FUSION_COMPLETED.
 * Distinguishes candidate counts, resolves supporting items to source datasets,
 * and maintains strict conflict provenance semantics.
 */
import { ref, computed } from 'vue';
import type { FusionTrace, RetrievalEvidenceItemTrace } from '@/types/research';
import { Layers, Copy, Check, ChevronDown, ChevronUp, AlertCircle, Eye } from 'lucide-vue-next';

const props = withDefaults(
  defineProps<{
    fusionTrace: FusionTrace | null;
    retrievalItems?: RetrievalEvidenceItemTrace[];
  }>(),
  {
    fusionTrace: null,
    retrievalItems: () => [],
  }
);

const emit = defineEmits<{
  (e: 'inspect-item', item: any): void;
}>();

const copied = ref(false);
const showAllSupporting = ref(false);

const supportingIds = computed<string[]>(() => {
  return props.fusionTrace?.supporting_evidence_ids || [];
});

const secondaryIds = computed<string[]>(() => {
  return props.fusionTrace?.secondary_evidence_ids || [];
});

const visibleSupporting = computed(() => {
  if (showAllSupporting.value) return supportingIds.value;
  return supportingIds.value.slice(0, 5);
});

// Map evidence ID to retrieval trace item if available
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

const candidateCountDisplay = computed<string>(() => {
  if (!props.fusionTrace) return 'NOT_RECORDED';
  if (props.fusionTrace.fusion_status === 'NOT_AVAILABLE') return 'N/A';
  if (props.fusionTrace.candidate_count !== undefined && props.fusionTrace.candidate_count !== null) {
    return String(props.fusionTrace.candidate_count);
  }
  return 'NOT_RECORDED';
});

const selectedCountDisplay = computed<string>(() => {
  if (!props.fusionTrace) return 'NOT_RECORDED';
  if (props.fusionTrace.fusion_status === 'NOT_AVAILABLE') return 'N/A';
  if (props.fusionTrace.selected_evidence_count !== undefined && props.fusionTrace.selected_evidence_count !== null && Number.isFinite(props.fusionTrace.selected_evidence_count)) {
    return String(props.fusionTrace.selected_evidence_count);
  }
  if (Array.isArray(props.fusionTrace.supporting_evidence_ids)) {
    return String(props.fusionTrace.supporting_evidence_ids.length);
  }
  return 'NOT_RECORDED';
});

const conflictDisplay = computed<string>(() => {
  if (!props.fusionTrace) return 'CONFLICT_INFORMATION_NOT_RECORDED';
  const conf = props.fusionTrace.conflict_information;
  if (conf === undefined || conf === null) {
    return 'CONFLICT_INFORMATION_NOT_RECORDED';
  }
  if (Array.isArray(conf)) {
    return conf.length > 0 ? `${conf.length} CONFLICTS_RESOLVED` : 'None Recorded';
  }
  if (typeof conf === 'object') {
    return Object.keys(conf).length > 0 ? 'CONFLICTS_RESOLVED' : 'None Recorded';
  }
  return String(conf);
});

function copyText(txt: string) {
  navigator.clipboard.writeText(txt).then(() => {
    copied.value = true;
    setTimeout(() => { copied.value = false; }, 1800);
  });
}
</script>

<template>
  <div class="fusion-card sf-card" data-testid="evidence-fusion-card">
    <div class="card-header">
      <div class="header-title-wrap">
        <span class="sf-eyebrow font-mono">STAGE 6 · EVIDENCE FUSION</span>
        <h4 class="card-title">Evidence Prioritization &amp; Bundling</h4>
      </div>
      <span
        class="status-pill font-mono"
        :class="fusionTrace?.fusion_status === 'SUCCESS' ? 'badge-success' : 'badge-neutral'"
        data-testid="fusion-status-badge"
      >
        {{ fusionTrace?.fusion_status || 'NOT_AVAILABLE' }}
      </span>
    </div>

    <!-- 2-Metric Tile -->
    <div class="metric-tiles-grid">
      <div class="tile-box">
        <span class="tile-lbl font-mono">Candidate Pool:</span>
        <strong class="tile-val font-mono text-cyan" data-testid="fusion-candidate-count">
          {{ candidateCountDisplay }}
        </strong>
      </div>
      <div class="tile-box">
        <span class="tile-lbl font-mono">Selected Evidence:</span>
        <strong class="tile-val font-mono text-emerald" data-testid="fusion-selected-count">
          {{ selectedCountDisplay }}
        </strong>
      </div>
    </div>

    <!-- Bundle ID Line -->
    <div class="bundle-id-line font-mono">
      <span class="lbl">Bundle ID:</span>
      <span class="val" :title="fusionTrace?.bundle_id || 'BUNDLE_ID_NOT_RECORDED'">
        {{ fusionTrace?.bundle_id || 'BUNDLE_ID_NOT_RECORDED' }}
      </span>
      <button
        v-if="fusionTrace?.bundle_id"
        type="button"
        class="btn-copy-mini"
        @click="copyText(fusionTrace.bundle_id)"
      >
        <component :is="copied ? Check : Copy" :size="11" />
      </button>
    </div>

    <!-- Supporting Evidence IDs List -->
    <div class="evidence-list-section">
      <div class="section-title-line">
        <span class="section-heading font-mono">Supporting Evidence IDs ({{ supportingIds.length }}):</span>
        <button
          v-if="supportingIds.length > 5"
          type="button"
          class="btn-expand-list font-mono"
          @click="showAllSupporting = !showAllSupporting"
        >
          <span>{{ showAllSupporting ? 'Show Less' : `+${supportingIds.length - 5} More` }}</span>
        </button>
      </div>

      <div v-if="supportingIds.length > 0" class="id-chips-container font-mono">
        <div
          v-for="eid in visibleSupporting"
          :key="eid"
          class="eid-card"
          :title="eid"
        >
          <div class="eid-meta">
            <span class="eid-chip font-bold">{{ eid }}</span>
            <span
              v-if="getMatchedItem(eid)?.source_dataset"
              class="dataset-tag"
            >
              {{ getMatchedItem(eid)?.source_dataset }}
            </span>
          </div>
          <button
            v-if="getMatchedItem(eid)"
            type="button"
            class="btn-inspect-mini"
            title="Inspect full evidence details"
            @click="emit('inspect-item', getMatchedItem(eid))"
          >
            <Eye :size="11" />
          </button>
        </div>
      </div>
      <p v-else class="empty-note font-mono">No supporting evidence recorded.</p>
    </div>

    <!-- Secondary Evidence IDs -->
    <div class="evidence-list-section">
      <span class="section-heading font-mono">Secondary Evidence IDs ({{ secondaryIds.length }}):</span>
      <div v-if="secondaryIds.length > 0" class="id-chips-container font-mono">
        <span v-for="eid in secondaryIds" :key="eid" class="eid-chip chip-secondary" :title="eid">
          {{ eid }}
        </span>
      </div>
      <p v-else class="empty-note font-mono">None Recorded</p>
    </div>

    <!-- Conflict & Provenance Section -->
    <div class="metadata-drawer font-mono">
      <div class="meta-row">
        <span class="k">Bundle Hash:</span>
        <span class="v">{{ fusionTrace?.bundle_hash || 'NOT_RECORDED' }}</span>
      </div>
      <div class="meta-row">
        <span class="k">Conflict Records:</span>
        <span class="v" data-testid="fusion-conflict-display">
          {{ conflictDisplay }}
        </span>
      </div>
    </div>
  </div>
</template>

<style scoped>
.fusion-card {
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

.text-cyan { color: #0284c7; }
.text-emerald { color: #059669; }

.bundle-id-line {
  display: flex;
  align-items: center;
  gap: 8px;
  background: #f8fafc;
  border: 1px solid #e2e8f0;
  border-radius: 6px;
  padding: 6px 10px;
  font-size: 11px;
}

.bundle-id-line .lbl {
  color: #64748b;
  font-weight: 600;
}

.bundle-id-line .val {
  color: #0f172a;
  flex: 1;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.btn-copy-mini {
  background: transparent;
  border: 1px solid #cbd5e1;
  border-radius: 4px;
  padding: 2px 4px;
  color: #64748b;
  cursor: pointer;
  display: flex;
  align-items: center;
}

.btn-copy-mini:hover {
  background: #e2e8f0;
  color: #0f172a;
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

.eid-card {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  background: #f1f5f9;
  border: 1px solid #cbd5e1;
  border-radius: 5px;
  padding: 2px 6px;
}

.eid-meta {
  display: flex;
  align-items: center;
  gap: 4px;
}

.eid-chip {
  font-size: 11px;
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

.chip-secondary {
  background: #f8fafc;
  border: 1px dashed #cbd5e1;
  color: #64748b;
  padding: 2px 6px;
  border-radius: 4px;
}

.empty-note {
  font-size: 11px;
  color: #94a3b8;
  margin: 2px 0;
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
  gap: 8px;
}

.meta-row .k {
  color: #64748b;
}

.meta-row .v {
  color: #0f172a;
  font-weight: 500;
  max-width: 240px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
