<script setup lang="ts">
import { AW08_TABS } from '@/utils/aw08Formatting';
import type { Aw08TabId } from '@/types/aw08Research';

const props = defineProps<{
  activeTab: Aw08TabId;
}>();

const emit = defineEmits<{
  (e: 'select-tab', tabId: Aw08TabId): void;
  (e: 'tab-keydown', event: KeyboardEvent, index: number): void;
}>();
</script>

<template>
  <nav
    class="aw08-tabs-nav glass-panel"
    aria-label="Research Experiment Workspaces"
  >
    <div
      class="aw08-tabs-list"
      role="tablist"
      aria-orientation="horizontal"
      aria-label="Research Experiment Tabs"
    >
      <button
        v-for="(tab, idx) in AW08_TABS"
        :id="`aw08-nav-btn-${tab.id}`"
        :key="tab.id"
        type="button"
        role="tab"
        class="aw08-tab-btn"
        :class="{ 'is-active': props.activeTab === tab.id }"
        :aria-selected="props.activeTab === tab.id ? 'true' : 'false'"
        :aria-controls="`aw08-panel-${tab.id}`"
        :tabindex="props.activeTab === tab.id ? 0 : -1"
        :title="`${tab.code} · ${tab.label} (${tab.subtitle})`"
        @click="emit('select-tab', tab.id)"
        @keydown="emit('tab-keydown', $event, idx)"
      >
        <span class="aw08-tab-code mono">{{ tab.code }}</span>
        <span class="aw08-tab-label">{{ tab.label }}</span>
      </button>
    </div>
  </nav>
</template>
