<script setup lang="ts">
import { computed } from 'vue';
import { resolveStatusMeta } from '@/utils/statusMapping';

const props = withDefaults(
  defineProps<{
    status?: string | null;
    label?: string;
    size?: 'sm' | 'md';
    pulse?: boolean;
  }>(),
  {
    status: undefined,
    label: undefined,
    size: 'md',
    pulse: false,
  }
);

const meta = computed(() => resolveStatusMeta(props.status, props.label));
</script>

<template>
  <span
    class="status-badge"
    :class="[
      `variant-${meta.variant}`,
      `size-${props.size}`,
      { 'has-pulse': props.pulse || meta.spin }
    ]"
    role="status"
    :aria-label="meta.label"
  >
    <component
      :is="meta.icon"
      class="badge-icon"
      :class="{ 'animate-spin': meta.spin }"
      aria-hidden="true"
    />
    <span class="badge-text">{{ meta.label }}</span>
  </span>
</template>

<style scoped>
.status-badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  border-radius: var(--radius-full);
  font-weight: 500;
  white-space: nowrap;
  user-select: none;
  border: 1px solid transparent;
  transition: all var(--transition-fast);
  flex-shrink: 0;
  max-width: 100%;
}

.size-sm {
  padding: 2px 8px;
  font-size: 11px;
  line-height: 16px;
}

.size-sm .badge-icon {
  width: 12px;
  height: 12px;
  flex-shrink: 0;
}

.size-md {
  padding: 3px 10px;
  font-size: 12px;
  line-height: 18px;
}

.size-md .badge-icon {
  width: 14px;
  height: 14px;
  flex-shrink: 0;
}

/* Status Variants - Theme V3-A Light with WCAG AA Contrast */
.variant-success {
  background: rgba(16, 185, 129, 0.12);
  border-color: rgba(16, 185, 129, 0.35);
  color: #047857;
  font-weight: 600;
}

.variant-teal {
  background: rgba(20, 184, 166, 0.12);
  border-color: rgba(20, 184, 166, 0.35);
  color: #0F766E;
  font-weight: 600;
}

.variant-cyan {
  background: rgba(14, 165, 233, 0.12);
  border-color: rgba(14, 165, 233, 0.35);
  color: #0284C7;
  font-weight: 600;
}

.variant-amber {
  background: rgba(245, 158, 11, 0.12);
  border-color: rgba(245, 158, 11, 0.35);
  color: #B45309;
  font-weight: 600;
}

.variant-danger {
  background: rgba(239, 68, 68, 0.12);
  border-color: rgba(239, 68, 68, 0.35);
  color: #B91C1C;
  font-weight: 600;
}

.variant-muted {
  background: rgba(148, 163, 184, 0.12);
  border-color: rgba(148, 163, 184, 0.30);
  color: #475569;
  font-weight: 600;
}

.variant-neutral {
  background: rgba(100, 116, 139, 0.10);
  border-color: rgba(100, 116, 139, 0.25);
  color: #475569;
  font-weight: 600;
}

.variant-deep-blue {
  background: rgba(59, 130, 246, 0.12);
  border-color: rgba(59, 130, 246, 0.35);
  color: #1D4ED8;
  font-weight: 600;
}

.variant-purple {
  background: rgba(168, 85, 247, 0.12);
  border-color: rgba(168, 85, 247, 0.35);
  color: #7E22CE;
  font-weight: 600;
}

.variant-indigo {
  background: rgba(99, 102, 241, 0.12);
  border-color: rgba(99, 102, 241, 0.35);
  color: #4338CA;
  font-weight: 600;
}

/* Animations */
.animate-spin {
  animation: spin 1s linear infinite;
}

@keyframes spin {
  from {
    transform: rotate(0deg);
  }
  to {
    transform: rotate(360deg);
  }
}

.has-pulse:not(.variant-cyan) {
  animation: pulse-glow 2s cubic-bezier(0.4, 0, 0.6, 1) infinite;
}

@keyframes pulse-glow {
  0%, 100% {
    opacity: 1;
  }
  50% {
    opacity: 0.65;
  }
}
</style>

