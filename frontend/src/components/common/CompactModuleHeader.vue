<script setup lang="ts">
import type { Component } from 'vue';

defineProps<{
  eyebrow?: string;
  title: string;
  description: string;
  icon?: Component;
}>();
</script>

<template>
  <header class="compact-module-header">
    <div class="compact-header-main">
      <div v-if="eyebrow" class="compact-eyebrow font-mono">{{ eyebrow }}</div>
      <div class="compact-title-row">
        <div v-if="icon" class="compact-icon-pill" aria-hidden="true">
          <component :is="icon" class="compact-icon" />
        </div>
        <h1 class="compact-title">{{ title }}</h1>
      </div>
      <p class="compact-desc">{{ description }}</p>
      <div v-if="$slots.badges" class="compact-badges">
        <slot name="badges" />
      </div>
    </div>
    <div v-if="$slots.actions" class="compact-actions">
      <slot name="actions" />
    </div>
  </header>
</template>

<style scoped>
.compact-module-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 20px;
  flex-wrap: wrap;
  background: #FFFFFF;
  border: 1px solid #DCE3F5;
  border-radius: 12px;
  padding: 20px 24px;
}
.compact-header-main {
  flex: 1 1 420px;
  min-width: 0;
}
.compact-eyebrow {
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: #4F67D8;
  margin-bottom: 6px;
}
.compact-title-row {
  display: flex;
  align-items: center;
  gap: 10px;
  margin-bottom: 6px;
}
.compact-icon-pill {
  width: 34px;
  height: 34px;
  border-radius: 9px;
  background: #E3E9FF;
  color: #4F67D8;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}
.compact-icon {
  width: 18px;
  height: 18px;
}
.compact-title {
  margin: 0;
  font-size: 22px;
  font-weight: 700;
  color: #303F69;
  line-height: 1.25;
}
.compact-desc {
  margin: 0;
  font-size: 13.5px;
  line-height: 1.5;
  color: #475569;
}
.compact-badges {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 12px;
}
.compact-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  align-items: center;
  flex-shrink: 0;
}
</style>
