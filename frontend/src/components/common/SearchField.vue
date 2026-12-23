<script setup lang="ts">
import { Search, X } from 'lucide-vue-next';

const props = withDefaults(
  defineProps<{
    modelValue: string;
    placeholder?: string;
    disabled?: boolean;
    ariaLabel?: string;
  }>(),
  {
    placeholder: 'Filter records...',
    disabled: false,
    ariaLabel: 'Filter in-page records',
  }
);

const emit = defineEmits<{
  (e: 'update:modelValue', value: string): void;
  (e: 'clear'): void;
}>();

function handleInput(event: Event) {
  const target = event.target as HTMLInputElement;
  emit('update:modelValue', target.value);
}

function handleClear() {
  emit('update:modelValue', '');
  emit('clear');
}
</script>

<template>
  <div class="search-field" :class="{ 'is-disabled': props.disabled }">
    <Search class="search-icon text-muted" aria-hidden="true" />

    <input
      type="text"
      class="search-input"
      :value="props.modelValue"
      :placeholder="props.placeholder"
      :disabled="props.disabled"
      :aria-label="props.ariaLabel"
      @input="handleInput"
    />

    <button
      v-if="props.modelValue && !props.disabled"
      type="button"
      class="clear-btn text-muted"
      aria-label="Clear filter input"
      title="Clear filter"
      @click="handleClear"
    >
      <X class="clear-icon" />
    </button>
  </div>
</template>

<style scoped>
.search-field {
  position: relative;
  display: inline-flex;
  align-items: center;
  width: 100%;
  max-width: 320px;
  height: 38px;
  background: #ffffff;
  border: 1px solid #dce3f5;
  border-radius: 10px;
  padding: 0 12px;
  transition: all 0.15s ease;
}

.search-field:focus-within {
  border-color: #4f67d8;
  background: #ffffff;
  box-shadow: 0 0 0 3px rgba(79, 103, 216, 0.12);
}

.search-icon {
  width: 15px;
  height: 15px;
  flex-shrink: 0;
  margin-right: 8px;
}

.search-input {
  flex: 1;
  background: transparent;
  border: none;
  outline: none;
  color: #303f69;
  font-family: var(--font-sans);
  font-size: 13px;
  min-width: 0;
}

.search-input::placeholder {
  color: #64748b;
}

.clear-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 20px;
  height: 20px;
  border-radius: var(--radius-full);
  background: transparent;
  border: none;
  cursor: pointer;
  padding: 0;
  margin-left: 4px;
  transition: all var(--transition-fast);
}

.clear-btn:hover {
  background: rgba(148, 163, 184, 0.15);
  color: var(--color-text-primary);
}

.clear-icon {
  width: 13px;
  height: 13px;
}

.is-disabled {
  opacity: 0.5;
  cursor: not-allowed;
}
</style>

