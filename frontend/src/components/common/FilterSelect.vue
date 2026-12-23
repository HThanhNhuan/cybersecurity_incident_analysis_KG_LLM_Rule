<script setup lang="ts">
import { ChevronDown } from 'lucide-vue-next';

export interface FilterOption {
  label: string;
  value: string;
}

const props = withDefaults(
  defineProps<{
    modelValue: string;
    options: FilterOption[];
    label?: string;
    placeholder?: string;
    disabled?: boolean;
    id?: string;
  }>(),
  {
    label: undefined,
    placeholder: undefined,
    disabled: false,
    id: undefined,
  }
);

const emit = defineEmits<{
  (e: 'update:modelValue', value: string): void;
}>();

const selectId = props.id || `filter-select-${Math.random().toString(36).substring(2, 9)}`;

function handleChange(event: Event) {
  const target = event.target as HTMLSelectElement;
  emit('update:modelValue', target.value);
}
</script>

<template>
  <div class="filter-select-wrapper" :class="{ 'is-disabled': props.disabled }">
    <label v-if="props.label" :for="selectId" class="filter-label text-muted">
      {{ props.label }}
    </label>

    <div class="select-container">
      <select
        :id="selectId"
        class="custom-select"
        :value="props.modelValue"
        :disabled="props.disabled"
        @change="handleChange"
      >
        <option v-if="props.placeholder" value="" disabled>
          {{ props.placeholder }}
        </option>
        <option
          v-for="opt in props.options"
          :key="opt.value"
          :value="opt.value"
        >
          {{ opt.label }}
        </option>
      </select>

      <ChevronDown class="select-chevron text-muted" aria-hidden="true" />
    </div>
  </div>
</template>

<style scoped>
.filter-select-wrapper {
  display: inline-flex;
  flex-direction: column;
  gap: 4px;
}

.filter-label {
  font-size: 11px;
  font-weight: 500;
  letter-spacing: 0.02em;
}

.select-container {
  position: relative;
  display: inline-flex;
  align-items: center;
  min-width: 160px;
}

.custom-select {
  appearance: none;
  -webkit-appearance: none;
  width: 100%;
  height: 38px;
  background: rgba(15, 23, 42, 0.6);
  border: 1px solid var(--border-default);
  border-radius: var(--radius-md);
  padding: 0 34px 0 12px;
  color: var(--color-text-primary);
  font-family: var(--font-sans);
  font-size: 13px;
  cursor: pointer;
  outline: none;
  transition: all var(--transition-fast);
}

.custom-select:focus {
  border-color: var(--border-highlight);
  background: rgba(15, 23, 42, 0.85);
  box-shadow: 0 0 14px rgba(139, 92, 246, 0.2);
}

.custom-select option {
  background: #0B1024;
  color: var(--color-text-primary);
}

.select-chevron {
  position: absolute;
  right: 10px;
  width: 14px;
  height: 14px;
  pointer-events: none;
}

.is-disabled {
  opacity: 0.5;
  cursor: not-allowed;
}

.is-disabled .custom-select {
  cursor: not-allowed;
}
</style>

