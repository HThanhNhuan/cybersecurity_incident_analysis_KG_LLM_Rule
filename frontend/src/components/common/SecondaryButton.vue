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
    loadingText: 'Loading...',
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
    class="secondary-btn"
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
.secondary-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 8px 16px;
  min-height: 38px;
  border-radius: var(--radius-md);
  background: rgba(255, 255, 255, 0.82);
  backdrop-filter: blur(var(--glass-blur, 20px));
  -webkit-backdrop-filter: blur(var(--glass-blur, 20px));
  border: 1px solid rgba(255, 255, 255, 0.90);
  box-shadow: 0 2px 8px rgba(30, 41, 75, 0.05);
  color: var(--text-primary);
  font-family: var(--font-sans);
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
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
  padding: 10px 20px;
  min-height: 44px;
  font-size: 14px;
}

.secondary-btn:hover:not(:disabled) {
  background: rgba(255, 255, 255, 0.95);
  border-color: rgba(37, 99, 235, 0.30);
  color: var(--accent-primary);
  box-shadow: 0 4px 12px rgba(37, 99, 235, 0.12);
  transform: translateY(-1px);
}

.secondary-btn:active:not(:disabled) {
  transform: translateY(1px);
}

.secondary-btn:focus-visible {
  outline: 2px solid var(--accent-primary);
  outline-offset: 2px;
}

.secondary-btn:disabled {
  opacity: 0.50;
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
