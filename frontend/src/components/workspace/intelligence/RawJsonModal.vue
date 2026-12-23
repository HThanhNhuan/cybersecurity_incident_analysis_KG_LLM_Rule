<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted, watch } from 'vue';

const props = defineProps<{
  show: boolean;
  title: string;
  subtitle?: string;
  data: any;
}>();

const isEvidenceItem = computed(() => {
  const d = props.data;
  return Boolean(d && typeof d === 'object' && !Array.isArray(d) && (d.evidence_id || d.source_dataset || d.retrieval_score !== undefined));
});

const evidenceText = computed<string | null>(() => {
  const d = props.data;
  if (!d || typeof d !== 'object') return null;
  const txt = d.canonical_text || d.summary || d.excerpt || d.content || d.description;
  return typeof txt === 'string' && txt.trim().length > 0 ? txt : null;
});

const emit = defineEmits<{
  (e: 'close'): void;
}>();

const copied = ref(false);
const wordWrap = ref(false);
let previouslyFocusedElement: HTMLElement | null = null;

function copyData() {
  const json = JSON.stringify(props.data, null, 2);
  navigator.clipboard.writeText(json).then(() => {
    copied.value = true;
    setTimeout(() => {
      copied.value = false;
    }, 2000);
  });
}

function handleKeydown(e: KeyboardEvent) {
  if (e.key === 'Escape' && props.show) {
    emit('close');
  }
}

watch(
  () => props.show,
  (newVal) => {
    if (newVal) {
      previouslyFocusedElement = document.activeElement as HTMLElement | null;
    } else {
      if (previouslyFocusedElement && typeof previouslyFocusedElement.focus === 'function') {
        previouslyFocusedElement.focus();
      }
    }
  }
);

onMounted(() => {
  window.addEventListener('keydown', handleKeydown);
});

onUnmounted(() => {
  window.removeEventListener('keydown', handleKeydown);
});
</script>

<template>
  <div v-if="show" class="modal-backdrop" data-testid="raw-json-modal" @click.self="emit('close')">
    <div class="modal-card">
      <div class="modal-header">
        <div>
          <h3 class="modal-title">{{ title }}</h3>
          <p v-if="subtitle" class="modal-subtitle">{{ subtitle }}</p>
        </div>
        <div class="header-actions">
          <button
            type="button"
            class="btn btn-sm btn-outline font-mono"
            :class="{ 'btn-wrap-active': wordWrap }"
            data-testid="btn-modal-word-wrap"
            @click="wordWrap = !wordWrap"
          >
            {{ wordWrap ? 'Wrap: ON' : 'Wrap: OFF' }}
          </button>
          <button type="button" class="btn btn-sm btn-outline font-mono" data-testid="btn-modal-copy" @click="copyData">
            {{ copied ? 'Copied!' : 'Copy JSON' }}
          </button>
          <button type="button" class="btn btn-sm btn-icon" data-testid="btn-modal-close" @click="emit('close')" aria-label="Close modal">
            ✕
          </button>
        </div>
      </div>
      <div class="modal-body">
        <div
          v-if="isEvidenceItem"
          data-testid="evidence-detail-summary"
          style="margin-bottom: 14px; padding: 12px 14px; background: #f8f7ff; border: 1px solid #ddd6fe; border-radius: 10px; font-size: 12px; color: #1e1b4b; display: grid; gap: 8px;"
        >
          <div style="display: flex; flex-wrap: wrap; gap: 12px;">
            <span><strong>Evidence ID:</strong> <code>{{ data.evidence_id || data.id || 'NOT_RECORDED' }}</code></span>
            <span><strong>Source Dataset:</strong> <code>{{ data.source_dataset || data.record_kind || 'NOT_RECORDED' }}</code></span>
            <span><strong>Origin:</strong> <code>{{ data.retrieval_origin || data.origin || 'NOT_RECORDED' }}</code></span>
            <span><strong>Rank:</strong> <code>#{{ data.rank ?? 'NOT_RECORDED' }}</code></span>
          </div>
          <div style="display: flex; flex-wrap: wrap; gap: 12px; font-size: 11px; color: #475569;">
            <span><strong>BM25:</strong> {{ data.bm25_score ?? 'N/A' }}</span>
            <span><strong>Dense:</strong> {{ data.dense_score ?? 'N/A' }}</span>
            <span><strong>RRF:</strong> {{ data.rrf_score ?? data.retrieval_score ?? 'N/A' }}</span>
            <span v-if="data.canonical_entity_id"><strong>Entity:</strong> {{ data.canonical_entity_id }}</span>
          </div>
          <div>
            <div style="font-weight: 600; margin-bottom: 4px;">Available Evidence Content</div>
            <div style="padding: 8px 10px; background: #fff; border: 1px solid #e2e8f0; border-radius: 6px; white-space: pre-wrap;">
              {{ evidenceText || 'Source text not persisted in this retrieval ledger snapshot.' }}
            </div>
          </div>
          <div v-if="data.source_uri" style="font-size: 11px; color: #475569;">
            <strong>Source URI:</strong> <code>{{ data.source_uri }}</code>
          </div>
        </div>
        <pre class="json-content" :class="{ 'wrap-active': wordWrap }"><code>{{ JSON.stringify(data, null, 2) }}</code></pre>
      </div>
    </div>
  </div>
</template>

<style scoped>
.modal-backdrop {
  position: fixed;
  inset: 0;
  background: rgba(15, 23, 42, 0.65);
  backdrop-filter: blur(4px);
  display: flex;
  align-items: center;
  justify-content: center;
  z-index: 1000;
  padding: 1.5rem;
}

.modal-card {
  background: #ffffff;
  border: 1px solid #e2e8f0;
  border-radius: 12px;
  width: 100%;
  max-width: 800px;
  max-height: 85vh;
  display: flex;
  flex-direction: column;
  box-shadow: 0 20px 25px -5px rgba(0, 0, 0, 0.1), 0 10px 10px -5px rgba(0, 0, 0, 0.04);
}

.modal-header {
  padding: 1rem 1.25rem;
  border-bottom: 1px solid #e2e8f0;
  display: flex;
  justify-content: space-between;
  align-items: center;
  background: #f8fafc;
  border-top-left-radius: 12px;
  border-top-right-radius: 12px;
}

.modal-title {
  margin: 0;
  font-size: 1rem;
  font-weight: 700;
  color: #0f172a;
}

.modal-subtitle {
  margin: 0.2rem 0 0 0;
  font-size: 0.75rem;
  color: #64748b;
  font-family: monospace;
}

.header-actions {
  display: flex;
  align-items: center;
  gap: 0.5rem;
}

.modal-body {
  padding: 1rem;
  overflow-y: auto;
  flex: 1;
}

.json-content {
  margin: 0;
  padding: 1rem;
  background: #0f172a;
  color: #38bdf8;
  border-radius: 8px;
  font-size: 0.8rem;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace;
  overflow-x: auto;
  line-height: 1.5;
  white-space: pre;
}

.json-content.wrap-active {
  white-space: pre-wrap;
  word-break: break-all;
}

.btn {
  padding: 0.4rem 0.8rem;
  border-radius: 6px;
  font-size: 0.8rem;
  font-weight: 500;
  cursor: pointer;
  border: 1px solid transparent;
  transition: all 0.15s ease;
}

.btn-outline {
  background: #ffffff;
  border-color: #cbd5e1;
  color: #334155;
}

.btn-outline:hover {
  background: #f1f5f9;
  border-color: #94a3b8;
}

.btn-wrap-active {
  background: #eff6ff;
  border-color: #3b82f6;
  color: #1d4ed8;
}

.btn-icon {
  background: transparent;
  color: #64748b;
  font-size: 1rem;
  line-height: 1;
  padding: 0.4rem 0.6rem;
}

.btn-icon:hover {
  background: #e2e8f0;
  color: #0f172a;
}
</style>
