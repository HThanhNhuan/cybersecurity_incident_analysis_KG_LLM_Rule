<script setup lang="ts">
import { Loader2 } from 'lucide-vue-next';

const props = withDefaults(
  defineProps<{
    loading?: boolean;
    disabled?: boolean;
    loadingText?: string;
    type?: 'button' | 'submit';
    icon?: any;
    size?: 'sm' | 'md' | 'lg';
  }>(),
  {
    loading: false,
    disabled: false,
    loadingText: 'Processing...',
    type: 'button',
    icon: undefined,
    size: 'md',
  }
);

const emit = defineEmits<{
  (e: 'click', event: MouseEvent): void;
}>();

function handleClick(event: MouseEvent) {
  if (props.loading || props.disabled) {
    event.preventDefault();
    return;
  }
  emit('click', event);
}
</script>

<template>
  <button
    :type="props.type"
    class="primary-btn"
    :class="[
      `size-${props.size}`,
      { 'is-loading': props.loading, 'is-disabled': props.disabled }
    ]"
    :disabled="props.disabled || props.loading"
    :aria-busy="props.loading ? 'true' : undefined"
    @click="handleClick"
  >
    <span class="btn-content">
      <Loader2 v-if="props.loading" class="btn-icon animate-spin" aria-hidden="true" />
      <component :is="props.icon" v-else-if="props.icon" class="btn-icon" aria-hidden="true" />
      <span class="btn-text">
        <slot>{{ props.loading ? props.loadingText : '' }}</slot>
      </span>
    </span>
  </button>
</template>

<style scoped>
.primary-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 8px 18px;
  min-height: 38px;
  border-radius: var(--radius-md);
  background: var(--accent-primary, #2563EB);
  border: 1px solid var(--accent-hover, #1D4ED8);
  color: #FFFFFF;
  font-family: var(--font-sans);
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
  box-shadow: 0 4px 14px rgba(37, 99, 235, 0.25);
  transition: all var(--transition-fast);
  user-select: none;
  white-space: nowrap;
}

.size-sm {
  padding: 5px 12px;
  min-height: 30px;
  font-size: 12px;
}

.size-lg {
  padding: 10px 22px;
  min-height: 44px;
  font-size: 14px;
}

.primary-btn:hover:not(:disabled) {
  background: var(--accent-hover, #1D4ED8);
  border-color: var(--accent-active, #1E40AF);
  box-shadow: 0 6px 18px rgba(37, 99, 235, 0.35);
  transform: translateY(-1px);
}

.primary-btn:active:not(:disabled) {
  transform: translateY(1px);
}

.primary-btn:focus-visible {
  outline: 2px solid var(--accent-primary);
  outline-offset: 2px;
}

.primary-btn:disabled {
  opacity: 0.55;
  cursor: not-allowed;
  box-shadow: none;
  transform: none;
}

.btn-content {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}

.btn-icon {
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
</style>
