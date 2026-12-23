<script setup lang="ts">
import { computed } from 'vue';
import { Network, ArrowRight } from 'lucide-vue-next';
import EmptyState from '@/components/common/EmptyState.vue';
import LoadingSkeleton from '@/components/common/LoadingSkeleton.vue';
import { formatScientificMetric } from '@/utils/formatters';

export interface KGEdge {
  source_node: string;
  relation: string;
  target_node: string;
  weight?: number | null;
}

const props = withDefaults(
  defineProps<{
    edges?: KGEdge[];
    loading?: boolean;
  }>(),
  {
    edges: () => [],
    loading: false,
  }
);

const hasWeight = computed(() => {
  return props.edges.some((e) => e.weight !== undefined && e.weight !== null);
});
</script>

<template>
  <div class="kg-edge-table-container glass-panel">
    <div class="table-header">
      <div class="header-title-wrap">
        <Network class="header-icon text-cyan" aria-hidden="true" />
        <h4 class="table-title">Traversed Knowledge Graph Edges</h4>
      </div>
      <span class="edge-count font-mono text-dim">
        {{ props.edges.length }} {{ props.edges.length === 1 ? 'edge' : 'edges' }}
      </span>
    </div>

    <!-- Loading State -->
    <div v-if="props.loading" class="table-loading">
      <LoadingSkeleton variant="table-row" :lines="3" />
    </div>

    <!-- Empty State -->
    <div v-else-if="!props.edges || props.edges.length === 0" class="table-empty">
      <EmptyState
        title="No KG edges traversed."
        description="This execution did not traverse any Knowledge Graph relationships."
        :icon="Network"
      />
    </div>

    <!-- Semantic Edge Table -->
    <div v-else class="table-scroll-wrap">
      <table class="edge-table" role="table">
        <thead>
          <tr role="row">
            <th scope="col" class="th-cell font-mono">Source Node</th>
            <th scope="col" class="th-cell font-mono">Relation</th>
            <th scope="col" class="th-cell font-mono">Target Node</th>
            <th v-if="hasWeight" scope="col" class="th-cell font-mono align-right">Weight</th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="(edge, idx) in props.edges"
            :key="`${edge.source_node}-${edge.relation}-${edge.target_node}-${idx}`"
            class="edge-row"
          >
            <td class="td-cell font-mono text-cyan">
              {{ edge.source_node }}
            </td>
            <td class="td-cell relation-cell font-mono">
              <span class="relation-badge">
                {{ edge.relation }}
                <ArrowRight class="relation-arrow text-dim" aria-hidden="true" />
              </span>
            </td>
            <td class="td-cell font-mono text-primary">
              {{ edge.target_node }}
            </td>
            <td v-if="hasWeight" class="td-cell font-mono align-right text-muted">
              {{ formatScientificMetric(edge.weight, 2) }}
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>

<style scoped>
.kg-edge-table-container {
  overflow: hidden;
  border-radius: var(--radius-md);
  display: flex;
  flex-direction: column;
}

.table-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 12px 16px;
  background: rgba(11, 16, 36, 0.85);
  border-bottom: 1px solid var(--border-default);
}

.header-title-wrap {
  display: flex;
  align-items: center;
  gap: 8px;
}

.header-icon {
  width: 16px;
  height: 16px;
}

.table-title {
  font-size: 13px;
  font-weight: 600;
  color: var(--color-text-primary);
  margin: 0;
}

.edge-count {
  font-size: 11px;
}

.table-loading {
  padding: var(--space-md);
}

.table-scroll-wrap {
  overflow-x: auto;
  width: 100%;
}

.edge-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
}

.th-cell {
  padding: 10px 16px;
  background: rgba(15, 23, 42, 0.6);
  border-bottom: 1px solid rgba(148, 163, 184, 0.1);
  color: var(--color-text-muted);
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  text-align: left;
}

.td-cell {
  padding: 10px 16px;
  border-bottom: 1px solid rgba(148, 163, 184, 0.06);
  color: var(--color-text-secondary);
  vertical-align: middle;
}

.relation-badge {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 8px;
  border-radius: var(--radius-sm);
  background: rgba(139, 92, 246, 0.12);
  border: 1px solid rgba(139, 92, 246, 0.25);
  color: #C084FC;
  font-size: 11px;
}

.relation-arrow {
  width: 11px;
  height: 11px;
}

.align-right {
  text-align: right;
}
</style>

