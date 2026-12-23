<script setup lang="ts">
import { computed } from 'vue';

const props = withDefaults(
  defineProps<{
    variant?: 'text' | 'card' | 'table-row' | 'metric' | 'code' | 'circle';
    width?: string;
    height?: string;
    lines?: number;
  }>(),
  {
    variant: 'text',
    width: undefined,
    height: undefined,
    lines: 1,
  }
);

const customStyle = computed(() => {
  const style: Record<string, string> = {};
  if (props.width) style.width = props.width;
  if (props.height) style.height = props.height;
  return style;
});
</script>

<template>
  <div
    class="skeleton-wrapper"
    :class="`variant-${props.variant}`"
    role="status"
    aria-label="Loading..."
  >
    <div
      v-for="i in props.lines"
      :key="i"
      class="skeleton-shimmer"
      :class="`shape-${props.variant}`"
      :style="customStyle"
    ></div>
  </div>
</template>

<style scoped>
.skeleton-wrapper {
  display: flex;
  flex-direction: column;
  gap: 8px;
  width: 100%;
}

.skeleton-shimmer {
  background: var(--border-subtle);
  background-image: linear-gradient(
    90deg,
    var(--border-subtle) 0%,
    var(--bg-secondary) 50%,
    var(--border-subtle) 100%
  );
  background-size: 200% 100%;
  animation: shimmer 1.5s infinite linear;
  border-radius: var(--radius-sm);
}

@keyframes shimmer {
  0% {
    background-position: 200% 0;
  }
  100% {
    background-position: -200% 0;
  }
}

/* Variant Shapes */
.shape-text {
  height: 14px;
  width: 100%;
  border-radius: var(--radius-sm);
}

.shape-card {
  height: 140px;
  width: 100%;
  border-radius: var(--radius-lg);
}

.shape-metric {
  height: 96px;
  width: 100%;
  border-radius: var(--radius-md);
}

.shape-table-row {
  height: 44px;
  width: 100%;
  border-radius: var(--radius-sm);
}

.shape-code {
  height: 180px;
  width: 100%;
  border-radius: var(--radius-md);
}

.shape-circle {
  width: 36px;
  height: 36px;
  border-radius: var(--radius-full);
}

@media (prefers-reduced-motion: reduce) {
  .skeleton-shimmer {
    animation: none;
    background-image: none;
  }
}
</style>

