<script setup lang="ts">
import { computed } from 'vue';
import { Loader2 } from 'lucide-vue-next';

export type ButtonVariant = 'primary' | 'secondary' | 'danger' | 'ghost' | 'outline';
export type ButtonSize = 'sm' | 'md' | 'lg';

const props = withDefaults(
  defineProps<{
    variant?: ButtonVariant;
    size?: ButtonSize;
    loading?: boolean;
    disabled?: boolean;
    loadingText?: string;
    type?: 'button' | 'submit' | 'reset';
    icon?: any;
    iconPosition?: 'left' | 'right';
    ariaLabel?: string;
  }>(),
  {
    variant: 'primary',
    size: 'md',
    loading: false,
    disabled: false,
    loadingText: '',
    type: 'button',
    icon: undefined,
    iconPosition: 'left',
    ariaLabel: undefined,
  }
);

const emit = defineEmits<{
  (e: 'click', event: MouseEvent): void;
}>();

const isDisabled = computed(() => props.disabled || props.loading);

function handleClick(event: MouseEvent) {
  if (isDisabled.value) {
    event.preventDefault();
    event.stopPropagation();
    return;
  }
  emit('click', event);
}
</script>

<template>
  <button
    :type="props.type"
    class="app-btn"
    :class="[
      `variant-${props.variant}`,
      `size-${props.size}`,
      { 'is-loading': props.loading, 'is-disabled': isDisabled }
    ]"
    :disabled="isDisabled"
    :aria-busy="props.loading ? 'true' : undefined"
    :aria-label="props.ariaLabel"
    @click="handleClick"
  >
    <Loader2 v-if="props.loading" class="btn-spinner animate-spin" aria-hidden="true" />
    <component
      :is="props.icon"
      v-else-if="props.icon && props.iconPosition === 'left'"
      class="btn-icon icon-left"
      aria-hidden="true"
    />
    <slot name="icon-left" />

    <span class="btn-text">
      <slot>{{ props.loading && props.loadingText ? props.loadingText : '' }}</slot>
    </span>

    <component
      :is="props.icon"
      v-if="!props.loading && props.icon && props.iconPosition === 'right'"
      class="btn-icon icon-right"
      aria-hidden="true"
    />
    <slot name="icon-right" />
  </button>
</template>

<style scoped>
.app-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: var(--space-xs);
  border-radius: var(--radius-md);
  font-family: var(--font-sans);
  font-weight: 600;
  cursor: pointer;
  transition: all var(--transition-fast);
  user-select: none;
  white-space: nowrap;
  border: 1px solid transparent;
  text-decoration: none;
}

/* Sizes */
.size-sm {
  padding: 4px 10px;
  min-height: 30px;
  font-size: 12px;
}

.size-md {
  padding: 8px 16px;
  min-height: 38px;
  font-size: 13px;
}

.size-lg {
  padding: 10px 22px;
  min-height: 44px;
  font-size: 14px;
}

/* Primary Variant */
.variant-primary {
  background: var(--accent-primary);
  border-color: var(--accent-hover);
  color: #FFFFFF;
  box-shadow: 0 1px 2px rgba(14, 165, 233, 0.25);
}

.variant-primary:hover:not(:disabled) {
  background: var(--accent-hover);
  border-color: var(--accent-hover);
  box-shadow: 0 2px 6px rgba(14, 165, 233, 0.35);
  transform: translateY(-1px);
}

.variant-primary:active:not(:disabled) {
  transform: translateY(1px);
}

/* Secondary Variant */
.variant-secondary {
  background: var(--bg-surface);
  border-color: var(--border-subtle);
  color: var(--text-secondary);
}

.variant-secondary:hover:not(:disabled) {
  background: var(--bg-secondary);
  border-color: var(--border-strong);
  color: var(--text-primary);
  transform: translateY(-1px);
}

.variant-secondary:active:not(:disabled) {
  transform: translateY(1px);
}

/* Outline Variant */
.variant-outline {
  background: transparent;
  border-color: var(--border-strong);
  color: var(--text-secondary);
}

.variant-outline:hover:not(:disabled) {
  background: var(--bg-secondary);
  border-color: var(--accent-primary);
  color: var(--accent-primary);
  transform: translateY(-1px);
}

/* Ghost Variant */
.variant-ghost {
  background: transparent;
  border-color: transparent;
  color: var(--text-secondary);
}

.variant-ghost:hover:not(:disabled) {
  background: var(--bg-secondary);
  color: var(--text-primary);
}

/* Danger Variant */
.variant-danger {
  background: var(--status-danger);
  border-color: #DC2626;
  color: #FFFFFF;
  box-shadow: 0 1px 2px rgba(239, 68, 68, 0.25);
}

.variant-danger:hover:not(:disabled) {
  background: #DC2626;
  box-shadow: 0 2px 6px rgba(239, 68, 68, 0.35);
  transform: translateY(-1px);
}

.variant-danger:active:not(:disabled) {
  transform: translateY(1px);
}

/* Focus and Disabled */
.app-btn:focus-visible {
  outline: 2px solid var(--accent-primary);
  outline-offset: 2px;
}

.app-btn:disabled,
.app-btn.is-disabled {
  opacity: 0.55;
  cursor: not-allowed;
  transform: none;
  box-shadow: none;
}

.btn-icon,
.btn-spinner {
  width: 15px;
  height: 15px;
  flex-shrink: 0;
}

.animate-spin {
  animation: spin 1s linear infinite;
}

@keyframes spin {
  from { transform: rotate(0deg); }
  to { transform: rotate(360deg); }
}

@media (max-width: 640px) {
  .app-btn {
    min-height: 44px;
  }
}
</style>
