<script setup lang="ts">
import { computed } from 'vue';

const props = withDefaults(
  defineProps<{
    ariaLabel?: string;
    'aria-label'?: string;
    icon: any;
    disabled?: boolean;
    size?: 'sm' | 'md';
    tooltip?: string;
    variant?: 'default' | 'ghost' | 'danger';
    type?: 'button' | 'submit';
  }>(),
  {
    ariaLabel: undefined,
    'aria-label': undefined,
    disabled: false,
    size: 'md',
    tooltip: undefined,
    variant: 'default',
    type: 'button',
  }
);

const effectiveAriaLabel = computed(
  () => props.ariaLabel || props['aria-label'] || props.tooltip || 'Action'
);

const emit = defineEmits<{
  (e: 'click', event: MouseEvent): void;
}>();

function handleClick(event: MouseEvent) {
  if (props.disabled) {
    event.preventDefault();
    return;
  }
  emit('click', event);
}
</script>

<template>
  <button
    :type="props.type"
    class="icon-btn"
    :class="[
      `size-${props.size}`,
      `variant-${props.variant}`,
      { 'is-disabled': props.disabled }
    ]"
    :disabled="props.disabled"
    :aria-label="effectiveAriaLabel"
    :title="props.tooltip || effectiveAriaLabel"
    @click="handleClick"
  >
    <component :is="props.icon" class="icon-element" aria-hidden="true" />
  </button>
</template>

<style scoped>
.icon-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--radius-sm);
  cursor: pointer;
  transition: all var(--transition-fast);
  user-select: none;
  border: 1px solid transparent;
  flex-shrink: 0;
}

.size-sm {
  width: 32px;
  height: 32px;
}

.size-sm .icon-element {
  width: 14px;
  height: 14px;
}

.size-md {
  width: 36px;
  height: 36px;
}

.size-md .icon-element {
  width: 16px;
  height: 16px;
}

/* Variants */
.variant-default {
  background: var(--bg-surface);
  border-color: var(--border-subtle);
  color: var(--text-secondary);
}

.variant-default:hover:not(:disabled) {
  background: var(--bg-secondary);
  border-color: var(--border-strong);
  color: var(--text-primary);
}

.variant-ghost {
  background: transparent;
  color: var(--text-muted);
}

.variant-ghost:hover:not(:disabled) {
  background: var(--bg-secondary);
  color: var(--text-primary);
}

.variant-danger {
  background: rgba(239, 68, 68, 0.10);
  border-color: rgba(239, 68, 68, 0.30);
  color: #B91C1C;
}

.variant-danger:hover:not(:disabled) {
  background: rgba(239, 68, 68, 0.20);
  color: #991B1B;
}

.icon-btn:focus-visible {
  outline: 2px solid var(--accent-primary);
  outline-offset: 2px;
}

.icon-btn:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}
</style>
