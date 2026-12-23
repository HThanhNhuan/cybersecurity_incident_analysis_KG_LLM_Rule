<script setup lang="ts">
import { badgeClass } from '@/utils/aw08Formatting';

const props = withDefaults(
  defineProps<{
    label: string;
    value: string;
    subtext?: string;
    tone?: 'default' | 'success' | 'warning' | 'danger' | 'info';
    pillText?: string;
    pillStatus?: string;
  }>(),
  {
    subtext: '',
    tone: 'default',
    pillText: '',
    pillStatus: '',
  },
);

const emit = defineEmits<{
  (e: 'inspect', triggerEl: HTMLElement | null): void;
}>();
</script>

<template>
  <button
    type="button"
    class="aw08-kpi-card"
    :class="`tone-${props.tone}`"
    @click="(ev) => emit('inspect', ev.currentTarget as HTMLElement)"
  >
    <span class="aw08-kpi-lbl">{{ props.label }}</span>
    <span class="aw08-kpi-val">
      <slot name="value">
        <span v-if="props.pillText" class="aw08-pill" :class="badgeClass(props.pillStatus || props.pillText)">
          {{ props.pillText }}
        </span>
        <template v-else>{{ props.value }}</template>
      </slot>
    </span>
    <span v-if="props.subtext" class="aw08-kpi-sub">{{ props.subtext }}</span>
  </button>
</template>
