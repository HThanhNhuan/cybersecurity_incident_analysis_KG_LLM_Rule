<script setup lang="ts">
import { computed } from 'vue';
import StatusBadge from '@/components/common/StatusBadge.vue';
import LoadingSkeleton from '@/components/common/LoadingSkeleton.vue';

const props = withDefaults(
  defineProps<{
    label: string;
    value?: number | string | null;
    icon?: any;
    status?: string | null;
    helper?: string;
    loading?: boolean;
    monospace?: boolean;
    emptyText?: string;
    accent?: 'violet' | 'cyan' | 'teal' | 'indigo' | 'amber' | 'default';
    delta?: string;
    deltaSub?: string;
    trendDirection?: 'up' | 'down' | 'neutral';
  }>(),
  {
    value: undefined,
    icon: undefined,
    status: undefined,
    helper: undefined,
    loading: false,
    monospace: true,
    emptyText: '—',
    accent: 'default',
    delta: undefined,
    deltaSub: undefined,
    trendDirection: 'up',
  }
);

// SCIENTIFIC NULL RULE: null !== 0, undefined !== 0.
const displayValue = computed(() => {
  if (props.value === null || props.value === undefined) {
    return props.emptyText;
  }
  return String(props.value);
});

const valueSizeClass = computed(() => {
  const len = displayValue.value.length;
  if (len > 14) return 'size-xs';
  if (len > 10) return 'size-sm';
  if (len > 7) return 'size-md';
  return 'size-lg';
});
</script>

<template>
  <div
    class="metric-card glass-panel"
    :class="[
      `accent-${props.accent}`,
      { 'is-loading': props.loading }
    ]"
  >
    <!-- Top illuminated highlight -->
    <div class="metric-top-line" aria-hidden="true"></div>

    <div v-if="props.loading" class="metric-loading">
      <div class="skeleton-wrapper">
        <LoadingSkeleton variant="metric" />
      </div>
    </div>

    <template v-else>
      <div class="metric-header">
        <span class="metric-label font-mono">{{ props.label }}</span>
        <div v-if="props.icon" class="metric-icon-wrap" aria-hidden="true">
          <component :is="props.icon" class="metric-icon" />
        </div>
      </div>

      <div class="metric-body">
        <div
          class="metric-value font-mono"
          :class="[
            valueSizeClass,
            { 'text-dim is-empty': props.value === null || props.value === undefined }
          ]"
        >
          {{ displayValue }}
        </div>

        <div v-if="props.delta" class="metric-trend-wrap">
          <span
            class="metric-trend-pill font-mono"
            :class="`trend-${props.trendDirection || 'up'}`"
          >
            <span class="trend-arrow">{{ props.trendDirection === 'down' ? '↓' : '↑' }}</span>
            <span>{{ props.delta }}</span>
          </span>
          <span v-if="props.deltaSub" class="metric-trend-sub">{{ props.deltaSub }}</span>
        </div>

        <StatusBadge v-if="props.status" :status="props.status" size="sm" />
      </div>

      <div v-if="props.helper" class="metric-helper font-mono">
        {{ props.helper }}
      </div>
    </template>
  </div>
</template>

<style scoped>
.metric-card {
  padding: var(--space-md) var(--space-lg);
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  min-height: 110px;
  position: relative;
  overflow: hidden;
  border-radius: var(--radius-lg);
  border: 1px solid var(--border-subtle);
  background: var(--bg-surface);
  box-shadow: 0 1px 3px rgba(15, 23, 42, 0.05);
  transition: all var(--transition-fast);
  min-width: 0;
}

.metric-top-line {
  position: absolute;
  top: 0;
  left: 0;
  right: 0;
  height: 2px;
  background: linear-gradient(90deg, transparent 0%, var(--accent-primary) 50%, transparent 100%);
  opacity: 0.8;
}

.metric-card:hover {
  border-color: var(--border-strong);
  box-shadow: 0 4px 12px rgba(15, 23, 42, 0.08);
  transform: translateY(-1px);
}

.metric-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-xs);
  margin-bottom: var(--space-xs);
  min-width: 0;
}

.metric-label {
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.05em;
  text-transform: uppercase;
  color: var(--text-muted);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  min-width: 0;
}

.metric-icon-wrap {
  width: 36px;
  height: 36px;
  border-radius: var(--radius-md);
  background: var(--bg-secondary);
  border: 1px solid var(--border-subtle);
  display: flex;
  align-items: center;
  justify-content: center;
  color: var(--accent-primary);
  flex-shrink: 0;
}

.metric-icon {
  width: 18px;
  height: 18px;
}

/* Accent Variants */
.metric-card.accent-violet .metric-top-line {
  background: linear-gradient(90deg, transparent 0%, #8B5CF6 50%, transparent 100%);
}

.metric-card.accent-violet .metric-icon-wrap {
  background: rgba(139, 92, 246, 0.08);
  border-color: rgba(139, 92, 246, 0.25);
  color: #7C3AED;
}

.metric-card.accent-cyan .metric-top-line {
  background: linear-gradient(90deg, transparent 0%, #0EA5E9 50%, transparent 100%);
}

.metric-card.accent-cyan .metric-icon-wrap {
  background: var(--accent-subtle);
  border-color: rgba(14, 165, 233, 0.25);
  color: var(--accent-primary);
}

.metric-card.accent-teal .metric-top-line {
  background: linear-gradient(90deg, transparent 0%, #10B981 50%, transparent 100%);
}

.metric-card.accent-teal .metric-icon-wrap {
  background: rgba(16, 185, 129, 0.08);
  border-color: rgba(16, 185, 129, 0.25);
  color: #059669;
}

.metric-card.accent-indigo .metric-icon-wrap {
  background: rgba(99, 102, 241, 0.08);
  border-color: rgba(99, 102, 241, 0.25);
  color: #4F46E5;
}

.metric-card.accent-amber,
.metric-card.is-red {
  border-color: rgba(239, 68, 68, 0.35) !important;
}

.metric-card.accent-amber .metric-top-line,
.metric-card.is-red .metric-top-line {
  background: linear-gradient(90deg, transparent 0%, #EF4444 50%, transparent 100%);
}

.metric-card.accent-amber .metric-icon-wrap,
.metric-card.is-red .metric-icon-wrap {
  background: rgba(239, 68, 68, 0.08) !important;
  border-color: rgba(239, 68, 68, 0.25) !important;
  color: #DC2626 !important;
}

.metric-body {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-xs);
  flex-wrap: wrap;
  row-gap: 6px;
  margin-top: 2px;
  min-width: 0;
}

.metric-trend-wrap {
  display: flex;
  align-items: center;
  gap: 5px;
}

.metric-trend-pill {
  display: inline-flex;
  align-items: center;
  gap: 3px;
  padding: 2px 8px;
  border-radius: var(--radius-full);
  font-size: 11px;
  font-weight: 700;
}

.metric-trend-pill.trend-up {
  background: rgba(16, 185, 129, 0.12);
  border: 1px solid rgba(16, 185, 129, 0.35);
  color: #047857;
}

.metric-trend-pill.trend-down {
  background: rgba(239, 68, 68, 0.12);
  border: 1px solid rgba(239, 68, 68, 0.35);
  color: #B91C1C;
}

.metric-trend-pill.trend-neutral {
  background: var(--bg-secondary);
  border: 1px solid var(--border-subtle);
  color: var(--text-muted);
}

.metric-trend-sub {
  font-size: 10px;
  color: var(--text-muted);
}

.metric-value {
  font-weight: 800;
  color: var(--text-primary);
  line-height: 1.15;
  letter-spacing: -0.02em;
  word-break: break-word;
  overflow-wrap: anywhere;
  min-width: 0;
  max-width: 100%;
}

.metric-value.size-lg {
  font-size: 28px;
}

.metric-value.size-md {
  font-size: 19px;
}

.metric-value.size-sm {
  font-size: 16px;
}

.metric-value.size-xs {
  font-size: 13.5px;
  letter-spacing: -0.01em;
}

.metric-value.is-empty {
  color: var(--text-muted);
  font-weight: 500;
}

.metric-helper {
  font-size: 11px;
  margin-top: 8px;
  line-height: 1.4;
  color: var(--text-muted);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.skeleton-wrapper {
  padding: var(--space-sm) 0;
}
</style>
