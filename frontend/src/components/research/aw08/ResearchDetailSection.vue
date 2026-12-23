<script setup lang="ts">
import { ref, watch } from 'vue';

const props = withDefaults(
  defineProps<{
    title: string;
    defaultOpen?: boolean;
  }>(),
  {
    defaultOpen: false,
  },
);

const emit = defineEmits<{
  (e: 'toggle', open: boolean): void;
}>();

const isOpen = ref(props.defaultOpen);

watch(
  () => props.defaultOpen,
  (val) => {
    isOpen.value = val;
  },
);

function onToggle(ev: Event) {
  const target = ev.target as HTMLDetailsElement | null;
  if (!target) return;
  isOpen.value = target.open;
  emit('toggle', target.open);
}
</script>

<template>
  <details class="aw08-disclosure" :open="isOpen" @toggle="onToggle">
    <summary>{{ props.title }}</summary>
    <div class="aw08-disclosure-body">
      <slot />
    </div>
  </details>
</template>

<style scoped>
.aw08-disclosure {
  border: 1px solid rgba(203, 213, 225, 0.8);
  border-radius: var(--radius-md, 10px);
  background: var(--bg-surface, rgba(255, 255, 255, 0.78));
  margin-top: 6px;
}

.aw08-disclosure summary {
  cursor: pointer;
  padding: 10px 14px;
  font-weight: 600;
  font-size: 13px;
  color: var(--text-primary, #0b1d43);
  list-style: none;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.aw08-disclosure summary::after {
  content: 'Expand +';
  font-size: 11px;
  color: var(--accent-primary, #2563eb);
  font-weight: 600;
  flex-shrink: 0;
}

.aw08-disclosure[open] summary::after {
  content: 'Collapse −';
}

.aw08-disclosure-body {
  padding: 4px 14px 14px;
}
</style>
