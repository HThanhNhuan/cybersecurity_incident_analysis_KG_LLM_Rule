<script setup lang="ts">
import { ref } from 'vue';
import { ArrowUpDown, ArrowUp, ArrowDown } from 'lucide-vue-next';
import LoadingSkeleton from '@/components/common/LoadingSkeleton.vue';
import EmptyState from '@/components/common/EmptyState.vue';

export interface TableColumn<T = any> {
  key: string;
  label: string;
  width?: string;
  align?: 'left' | 'center' | 'right';
  monospace?: boolean;
  sortable?: boolean;
  formatter?: (row: T, value: any) => string;
}

const props = withDefaults(
  defineProps<{
    columns: TableColumn[];
    rows: Record<string, any>[];
    rowKey?: string;
    loading?: boolean;
    emptyTitle?: string;
    emptyDescription?: string;
    selectedRowKey?: string | number | null;
    clickableRows?: boolean;
  }>(),
  {
    rowKey: 'id',
    loading: false,
    emptyTitle: 'No records found',
    emptyDescription: 'No matching records found in this view.',
    selectedRowKey: null,
    clickableRows: false,
  }
);

const emit = defineEmits<{
  (e: 'row-click', row: any): void;
  (e: 'sort', key: string, order: 'asc' | 'desc'): void;
}>();

const sortColumn = ref<string | null>(null);
const sortOrder = ref<'asc' | 'desc'>('asc');

function toggleSort(col: TableColumn) {
  if (!col.sortable) return;
  if (sortColumn.value === col.key) {
    sortOrder.value = sortOrder.value === 'asc' ? 'desc' : 'asc';
  } else {
    sortColumn.value = col.key;
    sortOrder.value = 'asc';
  }
  emit('sort', sortColumn.value, sortOrder.value);
}

function handleRowClick(row: Record<string, any>) {
  if (props.clickableRows) {
    emit('row-click', row);
  }
}

function getCellValue(row: Record<string, any>, col: TableColumn): any {
  const raw = row[col.key];
  if (col.formatter) {
    return col.formatter(row, raw);
  }
  if (raw === null || raw === undefined) return '—';
  return raw;
}
</script>

<template>
  <div class="data-table-container glass-panel">
    <div class="table-scroll-wrap">
      <table class="data-table" role="table">
        <thead>
          <tr role="row">
            <th
              v-for="col in props.columns"
              :key="col.key"
              class="table-th"
              :class="[
                col.align ? `align-${col.align}` : 'align-left',
                { 'is-sortable': col.sortable }
              ]"
              :style="{ width: col.width }"
              :aria-sort="
                sortColumn === col.key
                  ? sortOrder === 'asc'
                    ? 'ascending'
                    : 'descending'
                  : undefined
              "
              scope="col"
            >
              <button
                v-if="col.sortable"
                type="button"
                class="sort-header-btn"
                @click="toggleSort(col)"
              >
                <span>{{ col.label }}</span>
                <ArrowUp v-if="sortColumn === col.key && sortOrder === 'asc'" class="sort-icon active" />
                <ArrowDown v-else-if="sortColumn === col.key && sortOrder === 'desc'" class="sort-icon active" />
                <ArrowUpDown v-else class="sort-icon text-dim" />
              </button>
              <span v-else class="th-label">{{ col.label }}</span>
            </th>
          </tr>
        </thead>

        <!-- Loading State Rows -->
        <tbody v-if="props.loading" class="table-tbody-loading">
          <tr v-for="i in 4" :key="i" class="loading-row">
            <td :colspan="props.columns.length" class="loading-cell">
              <LoadingSkeleton variant="table-row" />
            </td>
          </tr>
        </tbody>

        <!-- Empty State Row -->
        <tbody v-else-if="props.rows.length === 0" class="table-tbody-empty">
          <tr>
            <td :colspan="props.columns.length" class="empty-cell">
              <slot name="empty">
                <EmptyState
                  :title="props.emptyTitle"
                  :description="props.emptyDescription"
                />
              </slot>
            </td>
          </tr>
        </tbody>

        <!-- Populated Data Rows -->
        <tbody v-else class="table-tbody">
          <tr
            v-for="(row, rowIndex) in props.rows"
            :key="String(row[props.rowKey] ?? rowIndex)"
            class="table-row"
            :class="{
              'is-clickable': props.clickableRows,
              'is-selected': props.selectedRowKey !== null && row[props.rowKey] === props.selectedRowKey,
            }"
            :aria-selected="props.selectedRowKey !== null && row[props.rowKey] === props.selectedRowKey ? 'true' : undefined"
            :tabindex="props.clickableRows ? 0 : undefined"
            role="row"
            @click="handleRowClick(row)"
            @keydown.enter="handleRowClick(row)"
            @keydown.space.prevent="handleRowClick(row)"
          >
            <td
              v-for="col in props.columns"
              :key="col.key"
              class="table-td"
              :class="[
                col.align ? `align-${col.align}` : 'align-left',
                { 'font-mono': col.monospace }
              ]"
            >
              <slot
                :name="`cell-${col.key}`"
                :row="row"
                :value="row[col.key]"
                :index="rowIndex"
              >
                {{ getCellValue(row, col) }}
              </slot>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <!-- External Pagination Slot -->
    <div v-if="$slots.pagination" class="table-pagination-bar">
      <slot name="pagination" />
    </div>
  </div>
</template>

<style scoped>
.data-table-container {
  overflow: hidden;
  display: flex;
  flex-direction: column;
  border-radius: var(--radius-lg);
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  box-shadow: 0 1px 3px rgba(15, 23, 42, 0.05);
}

.table-scroll-wrap {
  overflow-x: auto;
  width: 100%;
}

.data-table {
  width: 100%;
  border-collapse: collapse;
  text-align: left;
  font-size: 13px;
}

/* Headers */
.table-th {
  padding: 12px 16px;
  background: var(--bg-secondary);
  border-bottom: 1px solid var(--border-subtle);
  color: var(--text-muted);
  font-weight: 700;
  font-size: 11px;
  letter-spacing: 0.05em;
  text-transform: uppercase;
  white-space: nowrap;
  user-select: none;
}

.sort-header-btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  background: transparent;
  border: none;
  padding: 0;
  color: inherit;
  font: inherit;
  text-transform: inherit;
  letter-spacing: inherit;
  cursor: pointer;
  transition: color var(--transition-fast);
}

.sort-header-btn:hover {
  color: var(--text-primary);
}

.sort-header-btn:focus-visible {
  outline: 2px solid var(--accent-primary);
  outline-offset: 2px;
}

.sort-icon {
  width: 13px;
  height: 13px;
}

.sort-icon.active {
  color: var(--accent-primary);
}

/* Rows & Cells */
.table-row {
  border-bottom: 1px solid var(--border-subtle);
  transition: background var(--transition-fast);
}

.table-row.is-clickable {
  cursor: pointer;
}

.table-row.is-clickable:hover {
  background: var(--bg-secondary);
}

.table-row.is-selected {
  background: var(--accent-subtle);
  border-left: 3px solid var(--accent-primary);
}

.table-td {
  padding: 12px 16px;
  color: var(--text-secondary);
  line-height: 1.4;
  vertical-align: middle;
}

.align-left {
  text-align: left;
}

.align-center {
  text-align: center;
}

.align-right {
  text-align: right;
}

/* Loading & Empty */
.loading-cell {
  padding: 12px 16px;
}

.empty-cell {
  padding: 0;
}

.table-pagination-bar {
  padding: 12px 18px;
  border-top: 1px solid var(--border-subtle);
  background: var(--bg-surface);
}
</style>
