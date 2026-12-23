<script setup lang="ts">
const props = withDefaults(
  defineProps<{
    kind?: 'info' | 'warn' | 'danger';
    title: string;
    message?: string;
  }>(),
  {
    kind: 'info',
    message: '',
  },
);
</script>

<template>
  <div class="aw08-notice" :class="props.kind" role="note">
    <strong>{{ props.title }}:</strong>
    <slot>{{ props.message }}</slot>
  </div>
</template>
