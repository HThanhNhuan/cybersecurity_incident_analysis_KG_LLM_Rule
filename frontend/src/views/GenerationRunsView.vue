<script setup lang="ts">
import { ref, computed, onMounted } from 'vue';
import { useRouter } from 'vue-router';
import {
  Cpu,
  Search,
  Clock,
  Trash2,
  ExternalLink,
  Inbox,
  ArrowRight,
  Workflow,
  CheckCircle2,
  AlertOctagon,
  AlertTriangle,
  Activity,
  RotateCw,
  Copy,
  Check,
  ChevronDown,
} from 'lucide-vue-next';

import { useGenerationRunsStore } from '@/stores/generationRuns';
import { useSystemStore } from '@/stores/system';
import { useDashboardStore } from '@/stores/dashboard';
import { CANONICAL_STAGES } from '@/utils/canonicalStages';
import { formatTimestamp, formatDuration } from '@/utils/formatters';
import { getExecutionOriginPresentation, getRunStatusPresentation } from '@/utils/executionPresentation';
import type { GenerationRunResponse } from '@/types/generation';

import CompactModuleHeader from '@/components/common/CompactModuleHeader.vue';
import CenteredDetailModal from '@/components/common/CenteredDetailModal.vue';
import RunDetailTabsPanel from '@/components/generation/RunDetailTabsPanel.vue';
import PanelCard from '@/components/common/PanelCard.vue';
import MetricCard from '@/components/common/MetricCard.vue';
import StatusBadge from '@/components/common/StatusBadge.vue';
import DataTable, { type TableColumn } from '@/components/common/DataTable.vue';
import PrimaryButton from '@/components/common/PrimaryButton.vue';
import SecondaryButton from '@/components/common/SecondaryButton.vue';
import LoadingSkeleton from '@/components/common/LoadingSkeleton.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import ErrorPanel from '@/components/common/ErrorPanel.vue';

const router = useRouter();
const generationRunsStore = useGenerationRunsStore();
const systemStore = useSystemStore();
const dashboardStore = useDashboardStore();

// Lookup input state (preserved for tests)
const runIdInput = ref('');
const inputError = ref('');
const copiedRunId = ref<string | null>(null);

// Toolbar filtering and local search
const localSearch = ref('');
const statusFilter = ref<'ALL' | 'COMPLETED' | 'FAILED' | 'ABSTAINED' | 'RUNNING'>('ALL');
const originFilter = ref<'ALL' | 'LIVE_GENERATION' | 'FROZEN_DEMO' | 'FROZEN_E2_RESEARCH_REPLAY' | 'TASK03J_E2'>('ALL');
const pageSize = ref(10);
const currentPage = ref(1);

const PIPELINE_CANONICAL_STAGES = CANONICAL_STAGES.map((s) => ({
  step: String(s.order).padStart(2, '0'),
  name: s.name,
  label: s.label,
}));

const TABLE_COLUMNS: TableColumn[] = [
  { key: 'ticket', label: 'Ticket / Incident', width: '210px' },
  { key: 'id', label: 'Run ID', width: '165px' },
  { key: 'origin', label: 'Origin', width: '130px' },
  { key: 'methodology', label: 'Methodology', width: '165px' },
  { key: 'status', label: 'Status', width: '120px' },
  { key: 'progression', label: 'Stage Progression', width: '150px' },
  { key: 'duration', label: 'Duration', width: '95px' },
  { key: 'created_at', label: 'Recorded', width: '150px' },
  { key: 'actions', label: 'Inspect', width: '100px', align: 'right' },
];

// Authoritative Backend Aggregate Counts (fallback to loaded list only if summary unavailable)
const appSummary = computed(() => dashboardStore.summary?.application ?? null);

const totalRunsCount = computed(() => {
  if (appSummary.value && typeof appSummary.value.generation_run_count === 'number') {
    return appSummary.value.generation_run_count;
  }
  return generationRunsStore.totalRuns || generationRunsStore.runsList.length || 0;
});

const completedRunsCount = computed(() => {
  if (appSummary.value && typeof appSummary.value.completed_generation_count === 'number') {
    return appSummary.value.completed_generation_count;
  }
  return generationRunsStore.runsList.filter((r) => r.status === 'COMPLETED').length;
});

const succeededRunsCount = computed(() => {
  if (appSummary.value && typeof appSummary.value.succeeded_generation_count === 'number') {
    return appSummary.value.succeeded_generation_count;
  }
  return generationRunsStore.runsList.filter((r) => r.status === 'SUCCEEDED').length;
});

const successfulRunsCount = computed(() => completedRunsCount.value + succeededRunsCount.value);

const failedRunsCount = computed(() => {
  if (appSummary.value && typeof appSummary.value.failed_generation_count === 'number') {
    return appSummary.value.failed_generation_count;
  }
  return generationRunsStore.runsList.filter((r) => r.status === 'FAILED').length;
});

const abstainedRunsCount = computed(() => {
  if (appSummary.value && typeof appSummary.value.abstained_generation_count === 'number') {
    return appSummary.value.abstained_generation_count;
  }
  return generationRunsStore.runsList.filter((r) => r.status === 'ABSTAINED').length;
});

const runningRunsCount = computed(() => {
  if (appSummary.value && typeof appSummary.value.running_generation_count === 'number') {
    return appSummary.value.running_generation_count;
  }
  return generationRunsStore.runsList.filter((r) => r.status === 'RUNNING').length;
});

const otherRunsCount = computed(() =>
  Math.max(0, totalRunsCount.value - successfulRunsCount.value - failedRunsCount.value - abstainedRunsCount.value - runningRunsCount.value),
);

const runCompletionRate = computed(() => {
  const denom = totalRunsCount.value;
  if (!denom) return 'N/A';
  return `${((successfulRunsCount.value / denom) * 100).toFixed(1)}%`;
});

// Origin & Duration Analytics over loaded runs
const liveOriginCount = computed(
  () => generationRunsStore.runsList.filter((r) => (r.mode || '').toUpperCase() === 'LIVE_GENERATION').length,
);
const frozenOriginCount = computed(
  () => generationRunsStore.runsList.filter((r) => (r.mode || '').toUpperCase() === 'FROZEN_DEMO').length,
);
const frozenE2OriginCount = computed(
  () => generationRunsStore.runsList.filter((r) => (r.mode || '').toUpperCase() === 'FROZEN_E2_RESEARCH_REPLAY').length,
);
const otherOriginCount = computed(() =>
  Math.max(0, generationRunsStore.runsList.length - liveOriginCount.value - frozenOriginCount.value - frozenE2OriginCount.value),
);

// Centered Run Detail Modal state
const detailModalRun = ref<GenerationRunResponse | null>(null);
const detailModalTab = ref<'overview' | 'stages' | 'artifacts' | 'diagnostics'>('overview');
const detailModalTabs = [
  { id: 'overview', label: 'Overview' },
  { id: 'stages', label: 'Stage Trace' },
  { id: 'artifacts', label: 'Rule & Artifacts' },
  { id: 'diagnostics', label: 'Diagnostics' },
];

function openRunDetailModal(run: GenerationRunResponse): void {
  generationRunsStore.addRecentId(run.id);
  detailModalRun.value = run;
  detailModalTab.value = 'overview';
}

const recordedDurationStats = computed(() => {
  const durations: number[] = [];
  for (const r of generationRunsStore.runsList) {
    const ms = getRunDurationMs(r);
    if (ms !== null && ms > 0) durations.push(ms);
  }
  if (!durations.length) {
    return { count: 0, avgFormatted: 'N/A', maxFormatted: 'N/A' };
  }
  const sum = durations.reduce((a, b) => a + b, 0);
  const max = Math.max(...durations);
  return {
    count: durations.length,
    avgFormatted: formatDuration(Math.round(sum / durations.length)),
    maxFormatted: formatDuration(max),
  };
});

// Filtering
const filteredRuns = computed<GenerationRunResponse[]>(() => {
  let list = generationRunsStore.runsList;

  if (statusFilter.value !== 'ALL') {
    list = list.filter((r) => r.status.toUpperCase() === statusFilter.value);
  }

  if (originFilter.value === 'LIVE_GENERATION') {
    list = list.filter((r) => (r.mode || '').toUpperCase() === 'LIVE_GENERATION');
  } else if (originFilter.value === 'FROZEN_DEMO') {
    list = list.filter((r) => (r.mode || '').toUpperCase() === 'FROZEN_DEMO');
  } else if (originFilter.value === 'FROZEN_E2_RESEARCH_REPLAY') {
    list = list.filter((r) => (r.mode || '').toUpperCase() === 'FROZEN_E2_RESEARCH_REPLAY');
  } else if (originFilter.value === 'TASK03J_E2') {
    list = list.filter((r) => (r.generation_architecture || '').toLowerCase().includes('task03j_e2'));
  }

  const q = localSearch.value.trim().toLowerCase();
  if (q) {
    list = list.filter((r) => {
      const matchId = r.id.toLowerCase().includes(q);
      const matchTicket = (r.ticket_business_id || r.ticket_id || '').toLowerCase().includes(q);
      const matchTitle = (r.ticket_title || '').toLowerCase().includes(q);
      const matchRule = (r.logical_rule_id || r.rule_id || '').toLowerCase().includes(q);
      const matchArch = (r.generation_architecture || '').toLowerCase().includes(q);
      return matchId || matchTicket || matchTitle || matchRule || matchArch;
    });
  }

  return list;
});

const paginatedRuns = computed<GenerationRunResponse[]>(() => {
  const start = (currentPage.value - 1) * pageSize.value;
  return filteredRuns.value.slice(start, start + pageSize.value);
});

const totalPages = computed(() => {
  const total = filteredRuns.value.length;
  return total === 0 ? 1 : Math.ceil(total / pageSize.value);
});

const startRecord = computed(() => (filteredRuns.value.length === 0 ? 0 : (currentPage.value - 1) * pageSize.value + 1));
const endRecord = computed(() => Math.min(currentPage.value * pageSize.value, filteredRuns.value.length));

function getRunDurationMs(run: GenerationRunResponse): number | null {
  if (run.steps && run.steps.length > 0) {
    const valid = run.steps.filter((s) => typeof s.duration_ms === 'number' && s.duration_ms > 0);
    if (valid.length > 0) {
      return valid.reduce((acc, s) => acc + (s.duration_ms || 0), 0);
    }
  }
  if (run.started_at && run.completed_at) {
    const diff = new Date(run.completed_at).getTime() - new Date(run.started_at).getTime();
    if (diff > 0) return diff;
  }
  return null;
}

function computeRunDuration(run: GenerationRunResponse): string {
  const ms = getRunDurationMs(run);
  return ms !== null ? formatDuration(ms) : '—';
}

function computeRunProgression(run: GenerationRunResponse): string {
  if (run.status === 'COMPLETED') return '12/12 Stages';
  if (run.status === 'ABSTAINED') {
    const executed = (run.steps || []).filter((s) => s.status !== 'SKIPPED' && s.status !== 'NOT_EXECUTED');
    const lastExec = executed[executed.length - 1];
    return lastExec ? `Stg ${String(lastExec.step_order).padStart(2, '0')} ABSTAINED` : 'ABSTAINED';
  }
  const failedStep = run.steps?.find((s) => s.status === 'FAILED');
  if (failedStep) {
    return `Stg ${String(failedStep.step_order).padStart(2, '0')} FAIL`;
  }
  const executed = (run.steps || []).filter((s) => s.status !== 'SKIPPED' && s.status !== 'NOT_EXECUTED');
  const lastStep = executed[executed.length - 1];
  if (lastStep) {
    return `Stg ${String(lastStep.step_order).padStart(2, '0')}`;
  }
  return run.current_stage || '—';
}

function handleLookupSubmit(): void {
  const trimmed = runIdInput.value.trim();
  if (!trimmed) {
    inputError.value = 'Please enter a valid generation run identifier.';
    return;
  }
  inputError.value = '';
  router.push(`/generation-runs/${encodeURIComponent(trimmed)}`);
}

function handleSelectRun(id: string): void {
  if (!id) return;
  generationRunsStore.addRecentId(id);
  router.push(`/generation-runs/${encodeURIComponent(id)}`);
}

function handleSelectRecent(id: string): void {
  if (!id) return;
  router.push(`/generation-runs/${encodeURIComponent(id)}`);
}

function handleRemoveRecent(id: string, e: Event): void {
  e.stopPropagation();
  generationRunsStore.removeRecentId(id);
}

function handleClearAllRecent(): void {
  generationRunsStore.clearRecentIds();
}

async function copyRunId(id: string, e: Event): Promise<void> {
  e.stopPropagation();
  try {
    await navigator.clipboard.writeText(id);
    copiedRunId.value = id;
    setTimeout(() => {
      if (copiedRunId.value === id) copiedRunId.value = null;
    }, 1500);
  } catch {
    // ignore
  }
}

async function handleRefresh(): Promise<void> {
  await Promise.allSettled([
    generationRunsStore.loadRunsList({ limit: 100 }),
    dashboardStore.loadSummary(),
  ]);
}

onMounted(() => {
  generationRunsStore.loadRecentIds();
  if (import.meta.env.MODE !== 'test') {
    void Promise.allSettled([
      generationRunsStore.loadRunsList({ limit: 100 }),
      dashboardStore.loadSummary(),
    ]);
  }
});
</script>

<template>
  <div class="view-container generation-runs-catalog-view">
    <!-- 1. Compact Header -->
    <CompactModuleHeader
      eyebrow="DETERMINISTIC SIGMA GENERATION · RUN INSPECTOR"
      title="Generation Runs"
      description="Monitor and inspect detection rule generation executions across live and frozen origins."
      :icon="Workflow"
    >
      <template #badges>
        <span class="origin-pill neutral font-mono">CHECKPOINT: {{ systemStore.health?.research_checkpoint ?? '—' }}</span>
        <span class="origin-pill neutral font-mono">12 CANONICAL STAGES</span>
      </template>
      <template #actions>
        <div class="flex items-center gap-2">
          <SecondaryButton size="sm" :icon="Inbox" @click="router.push('/tickets')">
            Security Tickets
          </SecondaryButton>
          <SecondaryButton
            size="sm"
            :icon="RotateCw"
            :disabled="generationRunsStore.listLoading"
            aria-label="Refresh Generation Runs"
            @click="handleRefresh"
          >
            Refresh
          </SecondaryButton>
        </div>
      </template>
    </CompactModuleHeader>

    <!-- 2. Five Authoritative Operational KPI Cards -->
    <section class="summary-metrics-bar" aria-label="Run Inventory Overview">
      <MetricCard
        label="Total Runs"
        :value="totalRunsCount"
        :icon="Cpu"
        highlight="indigo"
        :help-text="`Successful rate: ${runCompletionRate} (${successfulRunsCount}/${totalRunsCount})`"
      />
      <MetricCard
        label="Successful Runs"
        :value="successfulRunsCount"
        :icon="CheckCircle2"
        highlight="emerald"
        :help-text="`${completedRunsCount} COMPLETED · ${succeededRunsCount} SUCCEEDED`"
      />
      <MetricCard
        label="Failed"
        :value="failedRunsCount"
        :icon="AlertOctagon"
        highlight="rose"
        help-text="Stage or verification rejection"
      />
      <MetricCard
        label="Abstained"
        :value="abstainedRunsCount"
        :icon="AlertTriangle"
        highlight="amber"
        help-text="Deterministic preflight or model abstention"
      />
      <MetricCard
        label="Running"
        :value="runningRunsCount"
        :icon="Activity"
        highlight="cyan"
        help-text="Currently executing in background"
      />
    </section>

    <!-- 3. Compact Execution Analytics -->
    <section class="analytics-strip" aria-label="Execution Analytics">
      <div class="analytics-card">
        <div class="analytics-title">Execution Outcome Distribution ({{ totalRunsCount }} Total)</div>
        <div class="outcome-bar-track" role="img" aria-label="Execution outcome breakdown">
          <div
            v-if="successfulRunsCount > 0"
            class="outcome-seg seg-completed"
            :style="{ width: `${(successfulRunsCount / Math.max(totalRunsCount, 1)) * 100}%` }"
            :title="`Successful (${completedRunsCount} COMPLETED + ${succeededRunsCount} SUCCEEDED): ${successfulRunsCount}`"
          />
          <div
            v-if="abstainedRunsCount > 0"
            class="outcome-seg seg-abstained"
            :style="{ width: `${(abstainedRunsCount / Math.max(totalRunsCount, 1)) * 100}%` }"
            :title="`Abstained: ${abstainedRunsCount}`"
          />
          <div
            v-if="failedRunsCount > 0"
            class="outcome-seg seg-failed"
            :style="{ width: `${(failedRunsCount / Math.max(totalRunsCount, 1)) * 100}%` }"
            :title="`Failed: ${failedRunsCount}`"
          />
          <div
            v-if="runningRunsCount > 0"
            class="outcome-seg seg-running"
            :style="{ width: `${(runningRunsCount / Math.max(totalRunsCount, 1)) * 100}%` }"
            :title="`Running: ${runningRunsCount}`"
          />
        </div>
        <div class="analytics-legend">
          <span><i class="dot dot-green" />Successful: {{ successfulRunsCount }} ({{ completedRunsCount }} comp + {{ succeededRunsCount }} succ)</span>
          <span><i class="dot dot-amber" />Abstained: {{ abstainedRunsCount }}</span>
          <span><i class="dot dot-red" />Failed: {{ failedRunsCount }}</span>
          <span><i class="dot dot-blue" />Running: {{ runningRunsCount }}</span>
          <span v-if="otherRunsCount > 0">Other: {{ otherRunsCount }}</span>
        </div>
      </div>

      <div class="analytics-card">
        <div class="analytics-title">Execution Origin Split ({{ generationRunsStore.runsList.length }} Listed)</div>
        <div class="origin-pills">
          <span class="origin-pill live">LIVE_GENERATION: <strong>{{ liveOriginCount }}</strong></span>
          <span class="origin-pill frozen">FROZEN_DEMO: <strong>{{ frozenOriginCount }}</strong></span>
          <span class="origin-pill neutral">FROZEN_E2_RESEARCH_REPLAY: <strong>{{ frozenE2OriginCount }}</strong></span>
          <span v-if="otherOriginCount > 0" class="origin-pill neutral">UNKNOWN: <strong>{{ otherOriginCount }}</strong></span>
        </div>
        <p class="analytics-note">
          Operational execution origin distribution only; frozen E2 projections are not new live LLM runs.
        </p>
      </div>

      <div class="analytics-card">
        <div class="analytics-title">Recorded Execution Duration</div>
        <div class="origin-pills">
          <span class="origin-pill neutral">Timed runs: <strong>{{ recordedDurationStats.count }}</strong></span>
          <span class="origin-pill neutral">Avg: <strong>{{ recordedDurationStats.avgFormatted }}</strong></span>
          <span class="origin-pill neutral">Max: <strong>{{ recordedDurationStats.maxFormatted }}</strong></span>
        </div>
        <p class="analytics-note">
          Computed solely from runs with persisted timing; unrecorded durations remain omitted (—).
        </p>
      </div>
    </section>

    <!-- 4. Full-Width Execution Registry -->
    <main class="runs-table-column">
      <PanelCard
        title="Execution Registry"
        subtitle="Full-width ledger of live generation and frozen demonstration runs"
        :icon="Cpu"
      >
        <div class="table-toolbar">
          <div class="search-input-wrap">
            <Search class="search-icon w-4 h-4" aria-hidden="true" />
            <input
              v-model="localSearch"
              type="text"
              placeholder="Search by Ticket, Run ID, Rule ID, or Methodology…"
              class="search-input"
              aria-label="Search generation runs"
              @input="currentPage = 1"
            />
          </div>

          <div class="filter-group">
            <div class="filter-item">
              <label for="status-filter-select" class="filter-label">Status:</label>
              <select
                id="status-filter-select"
                v-model="statusFilter"
                class="filter-select"
                aria-label="Filter by Status"
                @change="currentPage = 1"
              >
                <option value="ALL">Filter: Any Status</option>
                <option value="COMPLETED">Completed</option>
                <option value="SUCCEEDED">Succeeded</option>
                <option value="ABSTAINED">Abstained</option>
                <option value="FAILED">Failed</option>
                <option value="RUNNING">Running</option>
              </select>
            </div>

            <div class="filter-item">
              <label for="origin-filter-select" class="filter-label">Origin / Arch:</label>
              <select
                id="origin-filter-select"
                v-model="originFilter"
                class="filter-select"
                aria-label="Filter by Origin or Architecture"
                @change="currentPage = 1"
              >
                <option value="ALL">All Origins</option>
                <option value="LIVE_GENERATION">LIVE_GENERATION</option>
                <option value="FROZEN_DEMO">FROZEN_DEMO</option>
                <option value="FROZEN_E2_RESEARCH_REPLAY">FROZEN_E2_RESEARCH_REPLAY</option>
                <option value="TASK03J_E2">task03j_e2_brgdg_v1</option>
              </select>
            </div>
          </div>
        </div>

        <div v-if="generationRunsStore.listLoading" class="py-4">
          <LoadingSkeleton :rows="6" />
        </div>

        <div v-else-if="generationRunsStore.listError" class="py-4">
          <ErrorPanel
            title="Failed to Load Generation Runs"
            :error="generationRunsStore.listError"
            retryable
            @retry="handleRefresh"
          />
        </div>

        <div v-else-if="filteredRuns.length === 0" class="py-4">
          <EmptyState
            title="No Matching Generation Runs"
            description="No generation runs match the active search or filter criteria."
            :icon="Cpu"
          />
        </div>

        <div v-else class="runs-table-wrapper">
          <DataTable
            :columns="TABLE_COLUMNS"
            :rows="paginatedRuns"
            row-key="id"
            class="runs-data-table"
            @row-click="(row) => handleSelectRun(row.id)"
          >
            <template #cell-ticket="{ row }">
              <div class="ticket-cell">
                <span class="ticket-title-main" :title="row.ticket_title || row.ticket_business_id || row.ticket_id">
                  {{ row.ticket_title || row.ticket_business_id || row.ticket_id }}
                </span>
                <span class="ticket-biz-sub font-mono">
                  {{ row.ticket_business_id || row.ticket_id }}
                </span>
              </div>
            </template>

            <template #cell-id="{ row }">
              <div class="run-id-cell">
                <RouterLink
                  :to="`/generation-runs/${encodeURIComponent(row.id)}`"
                  class="run-id-link font-mono"
                  :title="row.id"
                  @click.stop="generationRunsStore.addRecentId(row.id)"
                >
                  {{ row.id.slice(0, 12) }}…
                </RouterLink>
                <button
                  type="button"
                  class="copy-id-btn"
                  :title="`Copy full Run ID: ${row.id}`"
                  :aria-label="`Copy Run ID ${row.id}`"
                  @click="copyRunId(row.id, $event)"
                >
                  <Check v-if="copiedRunId === row.id" class="w-3.5 h-3.5 text-emerald-600" />
                  <Copy v-else class="w-3.5 h-3.5" />
                </button>
              </div>
            </template>

            <template #cell-origin="{ row }">
              <span
                class="origin-badge font-mono"
                :class="getExecutionOriginPresentation(row.mode).isOperationalLive ? 'is-live' : 'is-frozen'"
              >
                {{ getExecutionOriginPresentation(row.mode).label }}
              </span>
            </template>

            <template #cell-methodology="{ row }">
              <span class="arch-chip font-mono">{{ row.generation_architecture || '—' }}</span>
            </template>

            <template #cell-status="{ row }">
              <StatusBadge
                :status="getRunStatusPresentation(row.status).isSuccess ? 'pass' : getRunStatusPresentation(row.status).isFailed ? 'fail' : getRunStatusPresentation(row.status).isAbstained ? 'warn' : 'active'"
                :label="row.status"
                size="sm"
              />
            </template>

            <template #cell-progression="{ row }">
              <span class="progression-text font-mono">{{ computeRunProgression(row as GenerationRunResponse) }}</span>
            </template>

            <template #cell-duration="{ row }">
              <span class="duration-text font-mono">{{ computeRunDuration(row as GenerationRunResponse) }}</span>
            </template>

            <template #cell-created_at="{ row }">
              <span class="time-text">{{ formatTimestamp(row.started_at) }}</span>
            </template>

            <template #cell-actions="{ row }">
              <div class="actions-cell">
                <button
                  type="button"
                  class="inspect-action-btn"
                  @click.stop="openRunDetailModal(row as GenerationRunResponse)"
                >
                  <span>View Details</span>
                  <ArrowRight class="w-3.5 h-3.5" />
                </button>
              </div>
            </template>
          </DataTable>

          <div class="pagination-bar">
            <span class="pagination-info">
              Showing <b>{{ startRecord }}–{{ endRecord }}</b> of <b>{{ filteredRuns.length }}</b> runs
            </span>
            <div class="pagination-controls">
              <SecondaryButton size="sm" :disabled="currentPage <= 1" @click="currentPage--">
                Previous
              </SecondaryButton>
              <span class="page-indicator font-mono">{{ currentPage }} / {{ totalPages }}</span>
              <SecondaryButton size="sm" :disabled="currentPage >= totalPages" @click="currentPage++">
                Next
              </SecondaryButton>
            </div>
          </div>
        </div>
      </PanelCard>
    </main>

    <!-- 5. Collapsible Auxiliary Tools (Direct Lookup, Recent IDs, 12-Stage Reference) -->
    <details class="aux-tools-details">
      <summary class="aux-tools-summary">
        <span class="font-semibold">Auxiliary Tools: Direct Run Lookup, Recent Local IDs &amp; 12-Stage Reference</span>
        <ChevronDown class="w-4 h-4" />
      </summary>
      <div class="aux-tools-grid">
        <PanelCard title="Inspect by Run ID" subtitle="Navigate to a specific run UUID" :icon="Search">
          <form class="lookup-form" @submit.prevent="handleLookupSubmit">
            <div class="input-group">
              <label for="run-id-input" class="input-label">Generation Run UUID</label>
              <div class="input-wrapper">
                <Search class="search-icon" aria-hidden="true" />
                <input
                  id="run-id-input"
                  v-model="runIdInput"
                  type="text"
                  placeholder="Enter generation run UUID…"
                  class="lookup-input font-mono"
                  aria-label="Generation run ID"
                  autocomplete="off"
                  @input="inputError = ''"
                />
              </div>
              <p v-if="inputError" class="input-error-msg">{{ inputError }}</p>
            </div>
            <div class="form-actions">
              <PrimaryButton type="submit" :icon="Cpu" :disabled="!runIdInput.trim()" aria-label="Inspect Run">
                Inspect Run
              </PrimaryButton>
            </div>
          </form>
        </PanelCard>

        <PanelCard title="Recent Local Run IDs" subtitle="Locally tracked in browser session" :icon="Clock">
          <template #actions>
            <button
              v-if="generationRunsStore.hasRecentRuns"
              class="clear-all-btn"
              aria-label="Clear all recent run IDs"
              @click="handleClearAllRecent"
            >
              Clear
            </button>
          </template>
          <div v-if="!generationRunsStore.hasRecentRuns" class="py-2">
            <EmptyState
              title="No Recently Inspected Runs"
              description="Run identifiers inspected in this browser session appear here."
              :icon="Clock"
            />
          </div>
          <div v-else class="recent-list" role="list">
            <div
              v-for="id in generationRunsStore.recentRunIds"
              :key="id"
              class="recent-item"
              role="listitem"
              tabindex="0"
              @click="handleSelectRecent(id)"
              @keydown.enter="handleSelectRecent(id)"
            >
              <span class="recent-id font-mono" :title="id">{{ id }}</span>
              <button
                class="remove-recent-btn"
                :aria-label="`Remove run ID ${id} from recent list`"
                @click="handleRemoveRecent(id, $event)"
              >
                <Trash2 class="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </PanelCard>

        <PanelCard title="12-Stage Deterministic Pipeline" subtitle="Canonical progression stages" :icon="Workflow">
          <div class="canonical-stages-list stages-matrix">
            <div v-for="stage in PIPELINE_CANONICAL_STAGES" :key="stage.step" class="canonical-stage-item">
              <span class="stage-step-num font-mono">{{ stage.step }}</span>
              <span class="stage-step-label">{{ stage.label }}</span>
              <span class="stage-step-name font-mono">{{ stage.name }}</span>
            </div>
          </div>
        </PanelCard>
      </div>
    </details>

    <!-- Centered Run Detail Modal -->
    <CenteredDetailModal
      :open="Boolean(detailModalRun)"
      eyebrow="GENERATION RUN INSPECTOR"
      :title="detailModalRun ? `Run ${detailModalRun.id.slice(0, 12)}… · ${detailModalRun.ticket_title || detailModalRun.ticket_id}` : 'Run Detail'"
      :subtitle="detailModalRun ? `Full UUID: ${detailModalRun.id} · Architecture: ${detailModalRun.generation_architecture || 'N/A'}` : ''"
      :tabs="detailModalTabs"
      :active-tab="detailModalTab"
      @update:active-tab="(id) => (detailModalTab = id as any)"
      @close="detailModalRun = null"
    >
      <template v-if="detailModalRun" #badges>
        <StatusBadge :status="getExecutionOriginPresentation(detailModalRun.mode).label" variant="pill" size="sm" />
        <StatusBadge :status="getRunStatusPresentation(detailModalRun.status).normalized" variant="pill" size="sm" />
      </template>

      <RunDetailTabsPanel
        v-if="detailModalRun"
        :run="detailModalRun"
        :active-tab="detailModalTab"
      />

      <template v-if="detailModalRun" #footer>
        <div class="flex items-center justify-end gap-2 w-full">
          <SecondaryButton size="sm" @click="router.push({ path: '/workspace', query: { runId: detailModalRun.id } })">
            Open Analysis Workspace
          </SecondaryButton>
          <PrimaryButton size="sm" @click="handleSelectRun(detailModalRun.id)">
            Open Full Run Page
          </PrimaryButton>
        </div>
      </template>
    </CenteredDetailModal>
  </div>
</template>

<style scoped>
.generation-runs-catalog-view {
  padding: 24px;
  display: flex;
  flex-direction: column;
  gap: 24px;
  background: #f0f3fc;
  min-height: 100%;
  color: #475569;
}

.hero-icon-pill {
  width: 40px;
  height: 40px;
  border-radius: 10px;
  background: #eef2ff;
  border: 1px solid #dce3f5;
  display: flex;
  align-items: center;
  justify-content: center;
}

.hero-badge-group {
  display: flex;
  gap: 8px;
  flex-wrap: wrap;
}

.hero-badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 6px 10px;
  border-radius: 8px;
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  font-size: 12px;
}

.badge-label {
  color: #64748b;
  font-weight: 600;
}

.badge-value {
  color: #303f69;
  font-weight: 700;
}

.summary-metrics-bar {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 16px;
}

.analytics-strip {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 16px;
}

.analytics-card {
  background: #ffffff;
  border: 1px solid #dce3f5;
  border-radius: 12px;
  padding: 20px;
  display: flex;
  flex-direction: column;
  gap: 10px;
  box-shadow: 0 2px 8px rgba(48, 63, 105, 0.04);
}

.analytics-title {
  font-size: 13px;
  font-weight: 700;
  color: #303f69;
}

.outcome-bar-track {
  height: 10px;
  width: 100%;
  border-radius: 999px;
  background: #f1f5f9;
  overflow: hidden;
  display: flex;
}

.outcome-seg {
  height: 100%;
}
.seg-completed { background: #059669; }
.seg-abstained { background: #d97706; }
.seg-failed { background: #dc2626; }
.seg-running { background: #4f67d8; }

.analytics-legend {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  font-size: 12px;
  color: #475569;
}

.analytics-legend span {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}

.dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  display: inline-block;
}
.dot-green { background: #059669; }
.dot-amber { background: #d97706; }
.dot-red { background: #dc2626; }
.dot-blue { background: #4f67d8; }

.origin-pills {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.origin-pill {
  padding: 5px 10px;
  border-radius: 8px;
  font-size: 12px;
  border: 1px solid #dce3f5;
  background: #f5f7fd;
  color: #303f69;
}
.origin-pill.live { background: #eef2ff; border-color: #c7d2fe; color: #3730a3; }
.origin-pill.frozen { background: #f8fafc; border-color: #cbd5e1; color: #475569; }

.analytics-note {
  font-size: 11px;
  color: #64748b;
  margin: 0;
  line-height: 1.4;
}

.table-toolbar {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  margin-bottom: 16px;
}

.search-input-wrap {
  position: relative;
  flex: 1 1 280px;
  max-width: 420px;
}

.search-icon {
  position: absolute;
  left: 12px;
  top: 50%;
  transform: translateY(-50%);
  color: #64748b;
  pointer-events: none;
}

.search-input {
  width: 100%;
  padding: 9px 12px 9px 36px;
  border-radius: 8px;
  border: 1px solid #dce3f5;
  background: #ffffff;
  color: #303f69;
  font-size: 13px;
}
.search-input:focus {
  outline: 2px solid #4f67d8;
  outline-offset: 1px;
}

.filter-group {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
}

.filter-item {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}

.filter-label {
  font-size: 12px;
  font-weight: 600;
  color: #64748b;
}

.filter-select {
  padding: 8px 10px;
  border-radius: 8px;
  border: 1px solid #dce3f5;
  background: #ffffff;
  color: #303f69;
  font-size: 12px;
}

.ticket-cell {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.ticket-title-main {
  font-weight: 600;
  color: #303f69;
  font-size: 13px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: 200px;
}

.ticket-biz-sub {
  font-size: 11px;
  color: #64748b;
}

.run-id-cell {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.run-id-link {
  color: #4f67d8;
  font-weight: 600;
  font-size: 12px;
  text-decoration: none;
}
.run-id-link:hover { text-decoration: underline; }

.copy-id-btn {
  padding: 3px;
  border-radius: 6px;
  border: 1px solid transparent;
  background: transparent;
  color: #64748b;
  cursor: pointer;
}
.copy-id-btn:hover {
  background: #f5f7fd;
  border-color: #dce3f5;
  color: #303f69;
}

.origin-badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 6px;
  font-size: 11px;
  font-weight: 600;
}
.origin-badge.is-live { background: #eef2ff; color: #3730a3; border: 1px solid #c7d2fe; }
.origin-badge.is-frozen { background: #f1f5f9; color: #475569; border: 1px solid #cbd5e1; }

.arch-chip {
  font-size: 11px;
  color: #475569;
  background: #f5f7fd;
  padding: 2px 7px;
  border-radius: 6px;
  border: 1px solid #dce3f5;
}

.progression-text, .duration-text {
  font-size: 12px;
  color: #303f69;
}

.time-text {
  font-size: 12px;
  color: #64748b;
}

.inspect-action-btn {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 5px 10px;
  border-radius: 8px;
  border: 1px solid #b4c4f0;
  background: #f5f7fd;
  color: #4f67d8;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
}
.inspect-action-btn:hover {
  background: #4f67d8;
  color: #ffffff;
}

.pagination-bar {
  margin-top: 16px;
  padding-top: 12px;
  border-top: 1px solid #dce3f5;
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 12px;
  font-size: 13px;
}

.pagination-controls {
  display: flex;
  align-items: center;
  gap: 10px;
}

.aux-tools-details {
  background: #ffffff;
  border: 1px solid #dce3f5;
  border-radius: 12px;
  padding: 16px 20px;
}

.aux-tools-summary {
  display: flex;
  justify-content: space-between;
  align-items: center;
  cursor: pointer;
  color: #303f69;
  font-size: 14px;
}

.aux-tools-grid {
  margin-top: 16px;
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 16px;
}

.lookup-form { display: flex; flex-direction: column; gap: 12px; }
.input-label { display: block; font-size: 12px; font-weight: 600; color: #303f69; margin-bottom: 6px; }
.input-wrapper { position: relative; }
.lookup-input {
  width: 100%;
  padding: 8px 12px 8px 34px;
  border-radius: 8px;
  border: 1px solid #dce3f5;
  background: #ffffff;
  color: #303f69;
  font-size: 12px;
}
.input-error-msg { font-size: 12px; color: #dc2626; margin-top: 4px; }

.recent-list { display: flex; flex-direction: column; gap: 6px; }
.recent-item {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 6px 10px;
  border-radius: 8px;
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  cursor: pointer;
}
.recent-id { font-size: 11px; color: #4f67d8; overflow: hidden; text-overflow: ellipsis; }
.remove-recent-btn, .clear-all-btn {
  background: transparent;
  border: none;
  color: #64748b;
  cursor: pointer;
  font-size: 12px;
}

.canonical-stages-list {
  display: flex;
  flex-direction: column;
  gap: 4px;
  max-height: 220px;
  overflow-y: auto;
}
.canonical-stage-item {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 11px;
  padding: 4px 6px;
  border-radius: 6px;
  background: #f5f7fd;
}
.stage-step-num { font-weight: 700; color: #4f67d8; }
.stage-step-label { color: #303f69; font-weight: 600; flex: 1; }
.stage-step-name { color: #64748b; font-size: 10px; }

@media (max-width: 1100px) {
  .summary-metrics-bar { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  .analytics-strip, .aux-tools-grid { grid-template-columns: 1fr; }
}
@media (max-width: 680px) {
  .summary-metrics-bar { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
</style>
