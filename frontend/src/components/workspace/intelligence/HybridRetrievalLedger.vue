<script setup lang="ts">
/**
 * HybridRetrievalLedger.vue
 * Evidence ledger for Stage 4: RETRIEVAL_COMPLETED.
 * Distinguishes total retrieved pool from truncated detailed persisted items.
 */
import { ref, computed } from 'vue';
import type { RetrievalTrace, RetrievalEvidenceItemTrace } from '@/types/research';
import { Search, Filter, ArrowUpDown, Eye, Info, Database } from 'lucide-vue-next';

const props = defineProps<{
  retrievalTrace: RetrievalTrace | null;
}>();

const emit = defineEmits<{
  (e: 'inspect-item', item: RetrievalEvidenceItemTrace): void;
}>();

const searchQuery = ref('');
const sortBy = ref<'rank' | 'retrieval_score' | 'rrf_score' | 'bm25_score' | 'dense_score'>('rank');
const sortAsc = ref(true);

const evidenceItems = computed<RetrievalEvidenceItemTrace[]>(() => {
  return props.retrievalTrace?.evidence_items || [];
});

const topEvidenceIds = computed<string[]>(() => {
  return props.retrievalTrace?.top_evidence_ids || [];
});

const retrievedPoolCount = computed<number | string>(() => {
  if (props.retrievalTrace?.retrieval_status === 'NOT_AVAILABLE') return 'N/A';
  if (props.retrievalTrace?.retrieved_count !== undefined && props.retrievalTrace?.retrieved_count !== null) {
    return props.retrievalTrace.retrieved_count;
  }
  return 'NOT_RECORDED';
});

const detailedRowsCount = computed<number | string>(() => {
  if (props.retrievalTrace?.retrieval_status === 'NOT_AVAILABLE') return 'N/A';
  if (Array.isArray(props.retrievalTrace?.evidence_items)) {
    return props.retrievalTrace.evidence_items.length;
  }
  return 'NOT_RECORDED';
});

const topEvidenceIdsCount = computed<number | string>(() => {
  if (props.retrievalTrace?.retrieval_status === 'NOT_AVAILABLE') return 'N/A';
  if (Array.isArray(props.retrievalTrace?.top_evidence_ids)) {
    return props.retrievalTrace.top_evidence_ids.length;
  }
  return 'NOT_RECORDED';
});

const filteredItems = computed<RetrievalEvidenceItemTrace[]>(() => {
  let items = [...evidenceItems.value];

  // Search filter
  const q = searchQuery.value.trim().toLowerCase();
  if (q) {
    items = items.filter((it) => {
      const matchId = it.evidence_id?.toLowerCase().includes(q);
      const matchSrc = it.source_dataset?.toLowerCase().includes(q);
      const matchEntity = it.canonical_entity_id?.toLowerCase().includes(q);
      return matchId || matchSrc || matchEntity;
    });
  }

  // Sorting
  items.sort((a, b) => {
    let valA = a[sortBy.value];
    let valB = b[sortBy.value];

    // Handle nulls
    if (valA === null || valA === undefined) return 1;
    if (valB === null || valB === undefined) return -1;

    if (valA < valB) return sortAsc.value ? -1 : 1;
    if (valA > valB) return sortAsc.value ? 1 : -1;
    return 0;
  });

  return items;
});

function toggleSort(field: 'rank' | 'retrieval_score' | 'rrf_score' | 'bm25_score' | 'dense_score') {
  if (sortBy.value === field) {
    sortAsc.value = !sortAsc.value;
  } else {
    sortBy.value = field;
    sortAsc.value = field === 'rank'; // Ascending for rank, descending for scores
  }
}

function formatScore(val: number | null | undefined): string {
  if (val === null || val === undefined) return '—';
  return typeof val === 'number' ? val.toFixed(4) : String(val);
}
</script>

<template>
  <div class="retrieval-ledger-card sf-card" data-testid="hybrid-retrieval-ledger">
    <!-- Header -->
    <div class="ledger-header">
      <div class="title-group">
        <span class="sf-eyebrow font-mono">STAGE 4 · HYBRID RETRIEVAL LEDGER</span>
        <h3 class="ledger-title">Multi-Source Hybrid Candidate Retrieval</h3>
        <p class="ledger-subtitle">
          Fused BM25 lexical keyword matching and dense vector embeddings ranked via Reciprocal Rank Fusion (RRF).
        </p>
      </div>

      <div class="header-status-badge">
        <span
          class="status-chip font-mono"
          :class="retrievalTrace?.retrieval_status === 'SUCCESS' ? 'badge-success' : 'badge-neutral'"
          data-testid="retrieval-status-badge"
        >
          {{ retrievalTrace?.retrieval_status || 'NOT_AVAILABLE' }}
        </span>
      </div>
    </div>

    <!-- 3-Metric strip separating retrieved_count, items.length, and top_evidence_ids.length -->
    <div class="retrieval-metrics-strip" data-testid="retrieval-counts-strip">
      <div class="metric-box">
        <span class="m-label font-mono">Total Retrieved Pool:</span>
        <span class="m-value font-mono text-cyan" data-testid="metric-retrieved-pool">
          {{ retrievedPoolCount }}
        </span>
        <span class="m-sub font-mono">Hybrid retrieval candidate pool</span>
      </div>

      <div class="metric-box">
        <span class="m-label font-mono">Detailed Rows Persisted:</span>
        <span class="m-value font-mono text-violet" data-testid="metric-detailed-rows">
          {{ detailedRowsCount }}
        </span>
        <span class="m-sub font-mono">Recorded in SQLite</span>
      </div>

      <div class="metric-box">
        <span class="m-label font-mono">Top Retrieval Evidence IDs:</span>
        <span class="m-value font-mono text-emerald" data-testid="metric-top-selected">
          {{ topEvidenceIdsCount }}
        </span>
        <span class="m-sub font-mono">Candidate subset forwarded to Stage 6</span>
      </div>
    </div>

    <!-- Methodology & Guardrail Banner -->
    <div class="methodology-note-banner">
      <Info :size="15" class="banner-icon text-cyan" />
      <div class="banner-content">
        <strong class="text-primary font-mono">Retrieval Score Invariant:</strong>
        <span>
          BM25, Dense similarity, and fused RRF scores indicate candidate relevance ranking within the benchmark index. Fused scores are <strong>relative mathematical ranking signals</strong>, not attack certainty, detection probabilities, or empirical accuracy.
        </span>
      </div>
    </div>

    <!-- Filter & Sort Toolbar -->
    <div v-if="evidenceItems.length > 0" class="ledger-toolbar">
      <div class="search-wrap">
        <Search :size="14" class="search-icon" />
        <input
          v-model="searchQuery"
          type="text"
          placeholder="Filter evidence ID, source dataset, or canonical entity…"
          class="ledger-search-input font-mono"
          data-testid="input-retrieval-search"
        />
      </div>

      <div class="sort-selector-wrap font-mono">
        <span class="sort-label">Sort:</span>
        <select v-model="sortBy" class="sort-select">
          <option value="rank">Rank</option>
          <option value="retrieval_score">Retrieval Score</option>
          <option value="rrf_score">RRF Score</option>
          <option value="bm25_score">BM25 Score</option>
          <option value="dense_score">Dense Score</option>
        </select>
        <button
          type="button"
          class="btn-sort-dir"
          :title="sortAsc ? 'Ascending' : 'Descending'"
          @click="sortAsc = !sortAsc"
        >
          <ArrowUpDown :size="13" />
        </button>
      </div>
    </div>

    <!-- Empty State -->
    <div v-if="evidenceItems.length === 0" class="ledger-empty-state" data-testid="retrieval-empty-state">
      <Database :size="36" class="text-muted" />
      <p class="empty-title">
        {{ retrievalTrace?.retrieval_status === 'FAILED' ? 'Stage 4 Retrieval Encountered a Blocker' : 'No Detailed Retrieval Records Available' }}
      </p>
      <p class="empty-desc">
        {{ retrievalTrace?.retrieval_status === 'FAILED' ? 'Runtime retrieval pipeline halted. Upstream ticket observables could not be matched against offline research indices.' : 'Detailed candidate rows are not recorded for this historical run in SQLite.' }}
      </p>
    </div>

    <!-- Evidence Table -->
    <div v-else class="table-scroll-container" data-testid="retrieval-table-container">
      <table class="ledger-table font-mono" data-testid="retrieval-evidence-table">
        <thead>
          <tr>
            <th class="col-rank" @click="toggleSort('rank')">
              Rank <ArrowUpDown v-if="sortBy === 'rank'" :size="10" />
            </th>
            <th class="col-eid">Evidence ID</th>
            <th class="col-src">Source Dataset</th>
            <th class="col-score" @click="toggleSort('bm25_score')">
              BM25 <ArrowUpDown v-if="sortBy === 'bm25_score'" :size="10" />
            </th>
            <th class="col-score" @click="toggleSort('dense_score')">
              Dense <ArrowUpDown v-if="sortBy === 'dense_score'" :size="10" />
            </th>
            <th class="col-score" @click="toggleSort('rrf_score')">
              RRF <ArrowUpDown v-if="sortBy === 'rrf_score'" :size="10" />
            </th>
            <th class="col-entity">Canonical Entity ID</th>
            <th class="col-act">Details</th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="(item, idx) in filteredItems"
            :key="item.evidence_id || `ret-${idx}`"
            :data-testid="'retrieval-row-' + idx"
          >
            <td class="col-rank font-bold text-violet">#{{ item.rank ?? (idx + 1) }}</td>
            <td class="col-eid" :title="item.evidence_id">
              <span class="eid-badge">{{ item.evidence_id }}</span>
            </td>
            <td class="col-src">
              <span class="src-chip">{{ item.source_dataset || 'NOT_RECORDED' }}</span>
            </td>
            <td class="col-score text-dim">{{ formatScore(item.bm25_score) }}</td>
            <td class="col-score text-dim">{{ formatScore(item.dense_score) }}</td>
            <td class="col-score font-bold text-cyan">{{ formatScore(item.rrf_score) }}</td>
            <td class="col-entity text-muted">
              {{ item.canonical_entity_id || '—' }}
            </td>
            <td class="col-act">
              <button
                type="button"
                class="btn-inspect-evidence"
                title="Inspect evidence JSON"
                @click="emit('inspect-item', item)"
                :data-testid="'btn-view-evidence-' + idx"
              >
                <Eye :size="12" />
                <span>View</span>
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>

<style scoped>
.retrieval-ledger-card {
  padding: 20px;
  border-radius: 14px;
  background: var(--bg-surface, rgba(255, 255, 255, 0.75));
  border: 1px solid rgba(255, 255, 255, 0.85);
  box-shadow: 0 4px 18px rgba(11, 29, 67, 0.05);
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.ledger-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
}

.ledger-title {
  font-size: 18px;
  font-weight: 700;
  color: var(--text-primary, #0B1D43);
  margin: 2px 0 4px;
}

.ledger-subtitle {
  font-size: 13px;
  color: var(--text-muted, #64748B);
  margin: 0;
  max-width: 80ch;
}

.status-chip {
  font-size: 11px;
  font-weight: 700;
  padding: 4px 10px;
  border-radius: 6px;
  letter-spacing: 0.04em;
}

.badge-success {
  background: #E1F5ED;
  color: #14765C;
  border: 1px solid rgba(20, 118, 92, 0.2);
}

.badge-neutral {
  background: #EDE8FC;
  color: #6451A8;
  border: 1px solid rgba(100, 81, 168, 0.2);
}

.retrieval-metrics-strip {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
}

.metric-box {
  background: rgba(255, 255, 255, 0.6);
  border: 1px solid rgba(226, 232, 240, 0.8);
  border-radius: 8px;
  padding: 10px 14px;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.m-label {
  font-size: 11px;
  color: var(--text-muted, #64748B);
}

.m-value {
  font-size: 20px;
  font-weight: 700;
  color: var(--text-primary, #0B1D43);
}

.m-sub {
  font-size: 10px;
  color: var(--text-muted, #94A3B8);
}

.text-cyan { color: #0284C7; }
.text-violet { color: #7C3AED; }
.text-emerald { color: #059669; }
.text-dim { color: #475569; }

.methodology-note-banner {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 10px 14px;
  background: rgba(240, 249, 255, 0.7);
  border: 1px solid #BAE6FD;
  border-radius: 8px;
  font-size: 12px;
  line-height: 1.45;
  color: #0369A1;
}

.banner-icon {
  flex-shrink: 0;
  margin-top: 2px;
}

.ledger-toolbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}

.search-wrap {
  position: relative;
  display: flex;
  align-items: center;
  flex: 1;
  max-width: 480px;
}

.search-icon {
  position: absolute;
  left: 10px;
  color: var(--text-muted, #64748B);
  pointer-events: none;
}

.ledger-search-input {
  width: 100%;
  font-size: 12px;
  padding: 6px 10px 6px 30px;
  border-radius: 7px;
  border: 1px solid #D8E0ED;
  background: #FFFFFF;
  color: var(--text-primary, #0B1D43);
  outline: none;
}

.sort-selector-wrap {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
}

.sort-label {
  color: var(--text-muted, #64748B);
}

.sort-select {
  font-size: 12px;
  padding: 5px 8px;
  border-radius: 6px;
  border: 1px solid #D8E0ED;
  background: #FFFFFF;
}

.btn-sort-dir {
  padding: 5px 8px;
  border-radius: 6px;
  border: 1px solid #D8E0ED;
  background: #FFFFFF;
  cursor: pointer;
}

.table-scroll-container {
  max-height: 440px;
  overflow-y: auto;
  border: 1px solid #E2E8F0;
  border-radius: 8px;
  background: #FFFFFF;
}

.ledger-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
}

.ledger-table th {
  position: sticky;
  top: 0;
  background: #F1F5F9;
  color: var(--text-secondary, #475569);
  padding: 8px 12px;
  text-align: left;
  border-bottom: 1px solid #CBD5E1;
  font-size: 11px;
  cursor: pointer;
}

.ledger-table td {
  padding: 8px 12px;
  border-bottom: 1px solid #F1F5F9;
  vertical-align: middle;
}

.ledger-table tr:hover {
  background: #F8FAFC;
}

.col-rank { width: 60px; }
.col-eid { width: 220px; }
.col-src { width: 140px; }
.col-score { width: 90px; }
.col-entity { width: 180px; }
.col-act { width: 80px; text-align: center; }

.eid-badge {
  font-size: 11px;
  color: #1E293B;
  display: inline-block;
  max-width: 200px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.src-chip {
  font-size: 10px;
  background: #EDE8FC;
  color: #6451A8;
  padding: 2px 6px;
  border-radius: 4px;
}

.btn-inspect-evidence {
  font-size: 11px;
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 3px 8px;
  border-radius: 5px;
  border: 1px solid #D8E0ED;
  background: #FFFFFF;
  color: var(--accent-primary, #2563EB);
  cursor: pointer;
}

.btn-inspect-evidence:hover {
  background: rgba(37, 99, 235, 0.08);
  border-color: #2563EB;
}

.ledger-empty-state {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  padding: 36px 16px;
  text-align: center;
  background: #F8FAFC;
  border: 1px dashed #CBD5E1;
  border-radius: 8px;
}

.empty-title {
  font-size: 14px;
  font-weight: 700;
  color: var(--text-primary, #0B1D43);
  margin: 8px 0 4px;
}

.empty-desc {
  font-size: 12px;
  color: var(--text-muted, #64748B);
  max-width: 50ch;
  line-height: 1.4;
  margin: 0;
}

@media (max-width: 900px) {
  .retrieval-metrics-strip {
    grid-template-columns: 1fr;
  }
}
</style>
