<script setup lang="ts">
/**
 * InvestigationRunRegistry.vue
 * Investigation Run Registry table with client-side filtering & pagination for AW-01.
 * Preserves all strict test selectors and action emitters.
 */
import { ref, computed } from 'vue';
import { Search, RotateCw, ArrowRight, ExternalLink } from 'lucide-vue-next';
import type { GenerationRunResponse } from '@/types/generation';

const props = withDefaults(
  defineProps<{
    runs: GenerationRunResponse[];
    runsLoading: boolean;
    runsError: string | null;
    runsTotal?: number;
    activeTicketFilter?: string | null;
    selectedRunId?: string | null;
  }>(),
  {
    runsTotal: 0,
    activeTicketFilter: null,
    selectedRunId: null,
  }
);

const emit = defineEmits<{
  (e: 'select-run', run: GenerationRunResponse): void;
  (e: 'open-run', run: GenerationRunResponse): void;
  (e: 'refresh'): void;
}>();

// Filter states
const searchQuery = ref<string>('');
const selectedMode = ref<string>('');
const selectedStatus = ref<string>('');
const selectedStage = ref<string>('');

// Pagination
const pageSize = 6;
const currentPage = ref<number>(0);

// Unique stage options collected from runs
const stageOptions = computed(() => {
  const stages = new Set<string>();
  props.runs.forEach((r) => {
    if (r.current_stage) stages.add(r.current_stage);
  });
  return Array.from(stages).sort();
});

// Filtered runs
const filteredRuns = computed(() => {
  let list = props.runs;

  // Search filter (ticket ID, run ID, title)
  if (searchQuery.value.trim()) {
    const q = searchQuery.value.trim().toLowerCase();
    list = list.filter((r) => {
      const tid = (r.ticket_business_id || r.ticket_id || '').toLowerCase();
      const rid = (r.id || '').toLowerCase();
      const title = (r.ticket_title || '').toLowerCase();
      const caseId = (r.authoritative_case_id || '').toLowerCase();
      return tid.includes(q) || rid.includes(q) || title.includes(q) || caseId.includes(q);
    });
  }

  // Mode filter
  if (selectedMode.value) {
    list = list.filter((r) => (r.mode || '').toUpperCase() === selectedMode.value);
  }

  // Status filter
  if (selectedStatus.value) {
    list = list.filter((r) => (r.status || '').toUpperCase() === selectedStatus.value);
  }

  // Stage filter
  if (selectedStage.value) {
    list = list.filter((r) => (r.current_stage || '') === selectedStage.value);
  }

  return list;
});

const totalPages = computed(() => {
  return Math.max(1, Math.ceil(filteredRuns.value.length / pageSize));
});

const paginatedRuns = computed(() => {
  const start = currentPage.value * pageSize;
  return filteredRuns.value.slice(start, start + pageSize);
});

function handleSearchChange(): void {
  currentPage.value = 0;
}

function prevPage(): void {
  if (currentPage.value > 0) currentPage.value--;
}

function nextPage(): void {
  if (currentPage.value < totalPages.value - 1) currentPage.value++;
}

function resetFilters(): void {
  searchQuery.value = '';
  selectedMode.value = '';
  selectedStatus.value = '';
  selectedStage.value = '';
  currentPage.value = 0;
}

function statusBadgeClass(status?: string | null): string {
  if (status === 'COMPLETED') return 'status-completed';
  if (status === 'FAILED') return 'status-failed';
  if (status === 'RUNNING') return 'status-running';
  return 'status-default';
}

function runModeDisplay(mode?: string | null): string {
  if (!mode || mode.trim() === '') return 'UNKNOWN / NOT_RECORDED';
  const m = mode.trim().toUpperCase();
  if (m === 'FROZEN_DEMO') return 'FROZEN_DEMO';
  if (m === 'LIVE_GENERATION') return 'LIVE_GENERATION';
  return mode;
}

function archDisplay(arch?: string | null): string {
  if (!arch || arch.trim() === '') return 'NOT VERIFIED';
  const a = arch.trim().toUpperCase();
  if (a.includes('A0') || a.includes('BASELINE')) return 'A0 · Baseline';
  if (a.includes('A1') || a.includes('KG')) return 'A1 · Knowledge Graph';
  if (a.includes('A2') || a.includes('FEEDS')) return 'A2 · DigitalSide Feed';
  return arch;
}

function selectRun(run: GenerationRunResponse): void {
  emit('select-run', run);
}

function openRun(run: GenerationRunResponse): void {
  emit('open-run', run);
}
</script>

<template>
  <section id="registry" class="registry-section" aria-labelledby="ws-registry-h">
    <div class="registry-header">
      <div>
        <h2 id="ws-registry-h" class="registry-title">Investigation Run Registry</h2>
        <p class="registry-subtitle">Inspect persisted execution records</p>
      </div>
      <button
        type="button"
        class="refresh-btn"
        title="Refresh runs"
        aria-label="Refresh runs"
        @click="emit('refresh')"
      >
        <RotateCw class="w-4 h-4 text-blue-600" />
      </button>
    </div>

    <!-- Search Input -->
    <div class="search-bar-wrap">
      <Search class="search-icon text-slate-400" />
      <input
        v-model="searchQuery"
        type="text"
        class="registry-search-input"
        placeholder="Search ticket or run ID..."
        aria-label="Search ticket or run ID"
        @input="handleSearchChange"
      />
    </div>

    <!-- Filter Dropdowns Row -->
    <div class="filters-row">
      <select
        v-model="selectedMode"
        class="filter-select"
        aria-label="Filter by mode"
        @change="handleSearchChange"
      >
        <option value="">All modes</option>
        <option value="LIVE_GENERATION">LIVE_GENERATION</option>
        <option value="FROZEN_DEMO">FROZEN_DEMO</option>
      </select>

      <select
        v-model="selectedStatus"
        class="filter-select"
        aria-label="Filter by status"
        @change="handleSearchChange"
      >
        <option value="">All statuses</option>
        <option value="COMPLETED">COMPLETED</option>
        <option value="FAILED">FAILED</option>
        <option value="RUNNING">RUNNING</option>
      </select>

      <select
        v-model="selectedStage"
        class="filter-select"
        aria-label="Filter by stage"
        @change="handleSearchChange"
      >
        <option value="">All stages</option>
        <option v-for="stg in stageOptions" :key="stg" :value="stg">
          {{ stg }}
        </option>
      </select>

      <button
        v-if="searchQuery || selectedMode || selectedStatus || selectedStage"
        type="button"
        class="reset-filters-btn"
        @click="resetFilters"
      >
        Clear filters
      </button>

      <!-- Truncation notice preservation for test suites -->
      <span
        v-if="runsTotal && runsTotal > runs.length"
        class="sf-chip warn font-mono text-xs ml-auto"
        data-testid="runs-truncation-notice"
      >
        Showing {{ runs.length }} of {{ runsTotal }} recorded runs
      </span>
    </div>

    <!-- Loading / Error states -->
    <div v-if="runsLoading" class="registry-loading">
      <span>Loading persisted runs…</span>
    </div>
    <div v-else-if="runsError" class="registry-error" role="alert">
      <span>Could not load generation runs: {{ runsError }}</span>
      <button type="button" class="retry-btn" @click="emit('refresh')">Retry</button>
    </div>
    <div v-else-if="filteredRuns.length === 0" class="registry-empty" data-testid="ws-no-runs">
      <span>No matching generation runs found.</span>
    </div>

    <!-- Registry Table -->
    <div v-else class="table-container">
      <table class="registry-table" aria-label="Investigation Run Registry">
        <thead>
          <tr>
            <th scope="col" class="th-incident">Incident / Run</th>
            <th scope="col" class="th-arch">Architecture</th>
            <th scope="col" class="th-mode">Mode</th>
            <th scope="col" class="th-status">Status / Stage</th>
            <th scope="col" class="th-action">Action</th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="run in paginatedRuns"
            :key="run.id"
            :class="{ 'row-selected': selectedRunId === run.id }"
            :data-testid="'run-row-' + run.id"
          >
            <!-- Column 1: Incident / Run -->
            <td class="td-incident">
              <div class="incident-cell">
                <span class="incident-id font-mono">
                  {{ run.ticket_business_id || run.authoritative_case_id || 'RUN' }}
                </span>
                <span class="run-sub font-mono" :data-testid="'run-id-' + run.id">
                  <span class="id-val">{{ run.id.slice(0, 8) }}…</span>
                </span>
              </div>
            </td>

            <!-- Column 2: Architecture -->
            <td class="td-arch">
              <span class="arch-badge font-mono text-xs" :data-testid="'run-arch-' + run.id">
                {{ archDisplay(run.generation_architecture) }}
              </span>
            </td>

            <!-- Column 3: Mode -->
            <td class="td-mode">
              <span class="mode-text font-mono text-xs" :data-testid="'run-mode-' + run.id">
                {{ runModeDisplay(run.mode) }}
              </span>
            </td>

            <!-- Column 4: Status / Stage -->
            <td class="td-status">
              <div class="status-cell">
                <span
                  class="status-badge font-mono"
                  :class="statusBadgeClass(run.status)"
                  :data-testid="'run-status-' + run.id"
                >
                  {{ run.status || 'UNKNOWN' }}
                </span>
                <span class="stage-text font-mono" :data-testid="'run-stage-' + run.id">
                  {{ run.current_stage || 'NOT_RECORDED' }}
                </span>
              </div>
            </td>

            <!-- Column 5: Action -->
            <td class="td-action">
              <div class="actions-cell">
                <button
                  type="button"
                  class="open-action-btn"
                  title="Open run inspector"
                  aria-label="Open run"
                  :data-testid="'open-run-' + run.id"
                  @click="openRun(run)"
                >
                  <ExternalLink class="w-3.5 h-3.5 text-slate-500" />
                </button>
                <button
                  type="button"
                  class="select-action-btn"
                  title="Investigate this run"
                  aria-label="Investigate run"
                  :data-testid="'select-run-' + run.id"
                  @click="selectRun(run)"
                >
                  <ArrowRight class="w-4 h-4 text-blue-600" />
                </button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <!-- Pagination Footer -->
    <div class="pagination-footer">
      <span class="pagination-count">
        Paginated recorded runs · Showing {{ filteredRuns.length ? currentPage * pageSize + 1 : 0 }}–{{ Math.min((currentPage + 1) * pageSize, filteredRuns.length) }} of {{ filteredRuns.length }}
      </span>

      <div class="pagination-buttons">
        <button
          type="button"
          class="page-nav-btn"
          :disabled="currentPage === 0"
          aria-label="Previous page"
          @click="prevPage"
        >
          &lt;
        </button>
        <button
          type="button"
          class="page-nav-btn"
          :disabled="currentPage >= totalPages - 1"
          aria-label="Next page"
          @click="nextPage"
        >
          &gt;
        </button>
      </div>
    </div>
  </section>
</template>

<style scoped>
.registry-section {
  background: rgba(246, 248, 255, 0.88);
  backdrop-filter: blur(12px);
  border: 1px solid rgba(255, 255, 255, 0.95);
  border-radius: 20px;
  padding: 24px 28px;
  box-shadow: 0 8px 24px rgba(52, 77, 133, 0.08);
}

.registry-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 18px;
}

.registry-title {
  margin: 0 0 2px 0;
  font-size: 20px;
  font-weight: 700;
  color: #17284b;
  letter-spacing: -0.3px;
}

.registry-subtitle {
  margin: 0;
  font-size: 13px;
  color: #5b6c87;
}

.refresh-btn {
  width: 36px;
  height: 36px;
  border-radius: 10px;
  background: white;
  border: 1px solid #d4ddef;
  display: grid;
  place-items: center;
  cursor: pointer;
  transition: all 0.15s ease;
}

.refresh-btn:hover {
  background: #f1f5fc;
  border-color: #245ce8;
}

.search-bar-wrap {
  position: relative;
  margin-bottom: 14px;
}

.search-icon {
  position: absolute;
  left: 14px;
  top: 50%;
  transform: translateY(-50%);
  width: 16px;
  height: 16px;
  pointer-events: none;
}

.registry-search-input {
  width: 100%;
  box-sizing: border-box;
  background: white;
  border: 1px solid #d4ddef;
  border-radius: 10px;
  padding: 10px 14px 10px 38px;
  font-size: 14px;
  color: #17284b;
  outline: none;
  transition: border-color 0.15s ease;
}

.registry-search-input:focus {
  border-color: #245ce8;
  box-shadow: 0 0 0 3px rgba(36, 92, 232, 0.12);
}

.filters-row {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  margin-bottom: 18px;
}

.filter-select {
  background: white;
  border: 1px solid #d4ddef;
  border-radius: 9px;
  padding: 8px 12px;
  font-size: 13px;
  color: #263c61;
  cursor: pointer;
  outline: none;
}

.filter-select:focus {
  border-color: #245ce8;
}

.reset-filters-btn {
  background: none;
  border: 0;
  font-size: 12px;
  font-weight: 600;
  color: #245ce8;
  cursor: pointer;
  padding: 6px 10px;
}

.reset-filters-btn:hover {
  text-decoration: underline;
}

.registry-loading, .registry-empty {
  padding: 32px;
  text-align: center;
  color: #5b6c87;
  font-size: 14px;
}

.registry-error {
  padding: 16px 20px;
  background: #fff0f3;
  border: 1px solid #fecdd3;
  border-radius: 10px;
  color: #b91c1c;
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.retry-btn {
  background: white;
  border: 1px solid #f87171;
  color: #b91c1c;
  border-radius: 6px;
  padding: 4px 12px;
  font-size: 12px;
  cursor: pointer;
}

.table-container {
  overflow-x: auto;
  border-radius: 12px;
  border: 1px solid rgba(226, 232, 240, 0.9);
  background: white;
}

.registry-table {
  width: 100%;
  border-collapse: collapse;
  text-align: left;
}

.registry-table th {
  background: #f1f5fc;
  padding: 12px 16px;
  font-size: 12px;
  font-weight: 700;
  color: #536b9b;
  border-bottom: 1px solid #e0e6f2;
}

.th-action {
  text-align: right;
  width: 100px;
}

.registry-table td {
  padding: 14px 16px;
  border-bottom: 1px solid #f0f4f9;
  vertical-align: middle;
}

.registry-table tr:last-child td {
  border-bottom: 0;
}

.registry-table tr:hover td {
  background: #f8faff;
}

.row-selected td {
  background: #f0f5ff;
}

.incident-cell {
  display: flex;
  flex-direction: column;
}

.incident-id {
  font-size: 14px;
  font-weight: 700;
  color: #245ce8;
}

.run-sub {
  font-size: 11px;
  color: #64748b;
  margin-top: 2px;
}

.id-sep {
  margin: 0 4px;
  color: #cbd5e1;
}

.status-cell {
  display: flex;
  flex-direction: column;
}

.status-badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 20px;
  font-size: 11px;
  font-weight: 700;
  width: fit-content;
}

.status-completed {
  background: #d8f5ec;
  color: #087b66;
}

.status-failed {
  background: #ffe1e4;
  color: #b9364d;
}

.status-running {
  background: #fef3c7;
  color: #b45309;
}

.status-default {
  background: #f1f5f9;
  color: #475569;
}

.stage-text {
  font-size: 11px;
  color: #475569;
  margin-top: 3px;
}

.actions-cell {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
}

.select-action-btn {
  width: 32px;
  height: 32px;
  border-radius: 8px;
  background: #edf3ff;
  border: 1px solid #c9d8ff;
  display: grid;
  place-items: center;
  cursor: pointer;
  transition: all 0.15s ease;
}

.select-action-btn:hover {
  background: #245ce8;
  border-color: #245ce8;
}

.select-action-btn:hover :deep(svg) {
  color: white !important;
}

.open-action-btn {
  width: 32px;
  height: 32px;
  border-radius: 8px;
  background: #f8fafc;
  border: 1px solid #e2e8f0;
  display: grid;
  place-items: center;
  cursor: pointer;
  transition: all 0.15s ease;
}

.open-action-btn:hover {
  background: #f1f5f9;
  border-color: #cbd5e1;
}

.pagination-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-top: 16px;
  padding: 4px 4px 0 4px;
}

.pagination-count {
  font-size: 13px;
  color: #5b6c87;
}

.pagination-buttons {
  display: flex;
  align-items: center;
  gap: 8px;
}

.page-nav-btn {
  width: 32px;
  height: 32px;
  border-radius: 8px;
  background: white;
  border: 1px solid #cbd8f0;
  color: #234a9c;
  font-size: 14px;
  font-weight: 700;
  display: grid;
  place-items: center;
  cursor: pointer;
  transition: all 0.15s ease;
}

.page-nav-btn:hover:not(:disabled) {
  background: #f1f5fc;
  border-color: #245ce8;
}

.page-nav-btn:disabled {
  opacity: 0.4;
  cursor: not-allowed;
}
</style>
