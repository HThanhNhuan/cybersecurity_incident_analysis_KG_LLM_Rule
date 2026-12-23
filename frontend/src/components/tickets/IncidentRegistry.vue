<script setup lang="ts">
import { ref, computed } from 'vue';
import { RotateCw, Search } from 'lucide-vue-next';
import type { TicketResponse, TicketSeverity, TicketStatus } from '@/types/tickets';
import StatusBadge from '@/components/common/StatusBadge.vue';
import LoadingSkeleton from '@/components/common/LoadingSkeleton.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import ErrorPanel from '@/components/common/ErrorPanel.vue';

const props = defineProps<{
  items: TicketResponse[];
  total: number;
  limit: number;
  offset: number;
  loading: boolean;
  error: unknown;
  severityFilter: TicketSeverity | '';
  statusFilter: TicketStatus | '';
  searchQuery: string;
}>();

const emit = defineEmits<{
  (e: 'update:severityFilter', val: TicketSeverity | ''): void;
  (e: 'update:statusFilter', val: TicketStatus | ''): void;
  (e: 'update:searchQuery', val: string): void;
  (e: 'resetFilters'): void;
  (e: 'refresh'): void;
  (e: 'prevPage'): void;
  (e: 'nextPage'): void;
  (e: 'inspect', ticket: TicketResponse): void;
  (e: 'rowClick', ticket: TicketResponse): void;
}>();

const SEVERITY_OPTIONS: { label: string; value: TicketSeverity | '' }[] = [
  { label: 'Severity: All', value: '' },
  { label: 'Critical', value: 'CRITICAL' },
  { label: 'High', value: 'HIGH' },
  { label: 'Medium', value: 'MEDIUM' },
  { label: 'Low', value: 'LOW' },
  { label: 'Info', value: 'INFO' },
];

const STATUS_OPTIONS: { label: string; value: TicketStatus | '' }[] = [
  { label: 'Status: All', value: '' },
  { label: 'Ingested', value: 'INGESTED' },
  { label: 'Enriched', value: 'ENRICHED' },
  { label: 'Queued', value: 'QUEUED' },
  { label: 'Generating', value: 'GENERATING' },
  { label: 'Completed', value: 'COMPLETED' },
];

const currentPage = computed(() => Math.floor(props.offset / props.limit) + 1);
const totalPages = computed(() => (props.total === 0 ? 1 : Math.ceil(props.total / props.limit)));
const hasPreviousPage = computed(() => props.offset > 0);
const hasNextPage = computed(() => props.offset + props.limit < props.total);

function formatDate(isoStr: string): string {
  if (!isoStr) return '—';
  try {
    const d = new Date(isoStr);
    return d.toLocaleDateString('en-US', {
      month: 'short',
      day: 'numeric',
      year: 'numeric',
      timeZone: 'UTC',
    });
  } catch {
    return isoStr;
  }
}

function getSeverityClass(severity?: string): string {
  switch (severity?.toUpperCase()) {
    case 'CRITICAL':
      return 'severity-critical';
    case 'HIGH':
      return 'severity-high';
    case 'MEDIUM':
      return 'severity-medium';
    case 'LOW':
      return 'severity-low';
    case 'INFO':
      return 'severity-info';
    default:
      return 'severity-default';
  }
}
</script>

<template>
  <section class="st-registry-panel glass-panel">
    <div class="registry-header-block">
      <div class="header-left">
        <h2 class="panel-title">Incident Registry</h2>
      </div>
      <div class="header-right font-mono">
        <span class="report-count-badge">{{ total }} reports</span>
      </div>
    </div>

    <!-- Filters Row -->
    <div class="registry-actions">
      <!-- Search Input -->
      <div class="search-input-wrap">
        <Search class="search-icon" aria-hidden="true" />
        <input
          :value="searchQuery"
          type="search"
          class="st-input search-input"
          placeholder="Search reports..."
          title="Searches loaded page tickets"
          @input="emit('update:searchQuery', ($event.target as HTMLInputElement).value)"
        />
      </div>

      <!-- Severity Filter Select -->
      <select
        :value="severityFilter"
        class="st-select"
        @change="emit('update:severityFilter', ($event.target as HTMLSelectElement).value as TicketSeverity | '')"
      >
        <option
          v-for="opt in SEVERITY_OPTIONS"
          :key="opt.value"
          :value="opt.value"
        >
          {{ opt.label }}
        </option>
      </select>

      <!-- Status Filter Select -->
      <select
        :value="statusFilter"
        class="st-select"
        @change="emit('update:statusFilter', ($event.target as HTMLSelectElement).value as TicketStatus | '')"
      >
        <option
          v-for="opt in STATUS_OPTIONS"
          :key="opt.value"
          :value="opt.value"
        >
          {{ opt.label }}
        </option>
      </select>

      <!-- Reset Button -->
      <button
        type="button"
        class="st-btn-secondary"
        @click="emit('resetFilters')"
      >
        Reset
      </button>

      <!-- Refresh Button -->
      <button
        type="button"
        class="st-btn-secondary btn-icon-only"
        title="Refresh ticket registry"
        :disabled="loading"
        @click="emit('refresh')"
      >
        <RotateCw class="icon-refresh" :class="{ 'animate-spin': loading }" aria-hidden="true" />
      </button>
    </div>

    <!-- Error State -->
    <div v-if="error" class="registry-feedback-block">
      <ErrorPanel
        title="Failed to load incident reports"
        :error="error"
        :retryable="true"
        @retry="emit('refresh')"
      />
    </div>

    <!-- Loading Skeleton -->
    <div v-else-if="loading" class="registry-feedback-block">
      <LoadingSkeleton variant="table-row" :rows="5" />
    </div>

    <!-- Empty State -->
    <div v-else-if="items.length === 0" class="registry-feedback-block">
      <EmptyState
        title="No incident reports found"
        description="Try adjusting your filters or search query, or ingest a new incident report."
      />
    </div>

    <!-- Table -->
    <div v-else class="table-scroll-wrap">
      <table class="st-data-table" role="table">
        <thead>
          <tr role="row">
            <th class="th-ticket-id" scope="col">Ticket ID</th>
            <th class="th-title" scope="col">Incident Title</th>
            <th class="th-severity" scope="col">Severity</th>
            <th class="th-status" scope="col">Status</th>
            <th class="th-date" scope="col">Ingested</th>
            <th class="th-action" scope="col">Action</th>
          </tr>
        </thead>
        <tbody class="table-tbody">
          <tr
            v-for="ticket in items"
            :key="ticket.id"
            class="table-row"
            role="row"
            @click="emit('rowClick', ticket)"
          >
            <!-- Ticket ID -->
            <td class="td-ticket-id font-mono">
              <span class="ticket-id-chip">{{ ticket.ticket_id }}</span>
            </td>

            <!-- Title -->
            <td class="td-title">
              <span class="ticket-title-text" :title="ticket.title">{{ ticket.title }}</span>
            </td>

            <!-- Severity Badge -->
            <td class="td-severity">
              <span :class="['severity-badge font-mono', getSeverityClass(ticket.severity)]">
                {{ ticket.severity }}
              </span>
            </td>

            <!-- Lifecycle Status Badge -->
            <td class="td-status">
              <StatusBadge :status="ticket.status" variant="pill" size="sm" />
            </td>

            <!-- Ingested At -->
            <td class="td-date font-mono">
              {{ formatDate(ticket.created_at) }}
            </td>

            <!-- Action -->
            <td class="td-action">
              <button
                type="button"
                class="inspect-btn"
                data-testid="tickets-open-drawer-btn"
                title="Inspect Ticket Details"
                @click.stop="emit('inspect', ticket)"
              >
                Inspect
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <!-- Pagination Footer -->
    <div v-if="items.length > 0 && !loading" class="registry-footer">
      <small class="pagination-info font-mono">
        Showing {{ offset + 1 }}–{{ Math.min(offset + limit, total) }} of {{ total }} reports
      </small>

      <div class="pagination-buttons">
        <button
          type="button"
          class="st-btn-secondary btn-sm"
          :disabled="!hasPreviousPage"
          @click="emit('prevPage')"
        >
          Previous
        </button>
        <span class="page-indicator font-mono">Page {{ currentPage }} / {{ totalPages }}</span>
        <button
          type="button"
          class="st-btn-secondary btn-sm"
          :disabled="!hasNextPage"
          @click="emit('nextPage')"
        >
          Next
        </button>
      </div>
    </div>
  </section>
</template>

<style scoped>
.st-registry-panel {
  padding: 22px;
  border-radius: 20px;
  background: rgba(255, 255, 255, 0.78);
  backdrop-filter: blur(20px);
  -webkit-backdrop-filter: blur(20px);
  border: 1px solid rgba(255, 255, 255, 0.9);
  box-shadow: 0 8px 28px rgba(65, 90, 155, 0.07);
}

.registry-header-block {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 12px;
}

.panel-title {
  font-size: 17px;
  font-weight: 700;
  color: #0B1D43;
  margin: 0;
}

.report-count-badge {
  font-size: 13px;
  color: #64748b;
  font-weight: 500;
}

.registry-actions {
  display: flex;
  gap: 10px;
  flex-wrap: wrap;
  align-items: center;
  margin-bottom: 16px;
}

.search-input-wrap {
  position: relative;
  flex: 1;
  min-width: 200px;
}

.search-icon {
  position: absolute;
  left: 10px;
  top: 50%;
  transform: translateY(-50%);
  width: 15px;
  height: 15px;
  color: #94a3b8;
  pointer-events: none;
}

.search-input {
  width: 100%;
  padding: 8px 12px 8px 32px;
  font-size: 13px;
  border: 1px solid #d4def0;
  border-radius: 10px;
  background: #ffffff;
  color: #0B1D43;
  outline: none;
  transition: border-color 0.2s;
}

.search-input:focus {
  border-color: #2563eb;
  box-shadow: 0 0 0 2px rgba(37, 99, 235, 0.1);
}

.st-select {
  padding: 8px 12px;
  font-size: 13px;
  border: 1px solid #d4def0;
  border-radius: 10px;
  background: #ffffff;
  color: #0B1D43;
  cursor: pointer;
  outline: none;
}

.st-select:focus {
  border-color: #2563eb;
}

.st-btn-secondary {
  padding: 8px 14px;
  font-size: 13px;
  font-weight: 600;
  border: 1px solid #d4def0;
  border-radius: 10px;
  background: #ffffff;
  color: #18365f;
  cursor: pointer;
  transition: all 0.2s;
}

.st-btn-secondary:hover:not(:disabled) {
  background: #f1f5f9;
  border-color: #cbd5e1;
}

.st-btn-secondary:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}

.btn-icon-only {
  padding: 8px;
  display: flex;
  align-items: center;
  justify-content: center;
}

.icon-refresh {
  width: 15px;
  height: 15px;
}

.table-scroll-wrap {
  overflow-x: auto;
  border-radius: 12px;
  background: #ffffff;
  border: 1px solid #e0e7f2;
}

.st-data-table {
  width: 100%;
  border-collapse: collapse;
  text-align: left;
  font-size: 13px;
}

th {
  background: #f8faff;
  color: #64748b;
  font-size: 12px;
  font-weight: 600;
  padding: 12px 14px;
  border-bottom: 1px solid #e0e7f2;
}

td {
  padding: 11px 14px;
  border-bottom: 1px solid #e0e7f2;
  color: #0B1D43;
}

.table-row {
  cursor: pointer;
  transition: background-color 0.15s;
}

.table-row:hover {
  background-color: #f1f6ff;
}

.ticket-id-chip {
  font-weight: 700;
  color: #2563eb;
}

.ticket-title-text {
  display: inline-block;
  max-width: 480px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  vertical-align: middle;
}

.severity-badge {
  font-size: 11px;
  font-weight: 700;
  padding: 3px 8px;
  border-radius: 6px;
  text-transform: uppercase;
}

.severity-critical {
  background: #fee2e2;
  color: #b91c1c;
}

.severity-high {
  background: #fef3c7;
  color: #b45309;
}

.severity-medium {
  background: #f3e8ff;
  color: #7e22ce;
}

.severity-low,
.severity-info,
.severity-default {
  background: #f1f5f9;
  color: #475569;
}

.inspect-btn {
  background: none;
  border: none;
  color: #2563eb;
  font-weight: 600;
  cursor: pointer;
  padding: 4px 8px;
  border-radius: 6px;
  transition: background-color 0.15s;
}

.inspect-btn:hover {
  background: #dbeafe;
}

.registry-footer {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-top: 14px;
  padding-top: 10px;
}

.pagination-info {
  font-size: 12px;
  color: #64748b;
}

.pagination-buttons {
  display: flex;
  align-items: center;
  gap: 10px;
}

.btn-sm {
  padding: 5px 10px;
  font-size: 12px;
}

.page-indicator {
  font-size: 12px;
  color: #64748b;
}
</style>
