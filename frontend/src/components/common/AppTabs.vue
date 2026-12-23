<script setup lang="ts">
import { ref } from 'vue';

export interface TabItem {
  id: string;
  label: string;
  badge?: string | number;
  disabled?: boolean;
  icon?: any;
}

const props = withDefaults(
  defineProps<{
    modelValue: string;
    tabs: TabItem[];
    ariaLabel?: string;
  }>(),
  {
    ariaLabel: 'Navigation Tabs',
  }
);

const emit = defineEmits<{
  (e: 'update:modelValue', tabId: string): void;
  (e: 'change', tabId: string): void;
}>();

const tabButtonRefs = ref<HTMLElement[]>([]);

function selectTab(tabId: string) {
  const tab = props.tabs.find((t) => t.id === tabId);
  if (!tab || tab.disabled) return;
  emit('update:modelValue', tabId);
  emit('change', tabId);
}

function handleKeyDown(event: KeyboardEvent, currentIndex: number) {
  const enabledTabs = props.tabs.map((t, idx) => ({ ...t, originalIndex: idx })).filter((t) => !t.disabled);
  if (enabledTabs.length === 0) return;

  const currentEnabledIdx = enabledTabs.findIndex((t) => t.id === props.tabs[currentIndex].id);
  let nextTab: typeof enabledTabs[0] | null = null;

  if (event.key === 'ArrowRight') {
    event.preventDefault();
    const nextIdx = (currentEnabledIdx + 1) % enabledTabs.length;
    nextTab = enabledTabs[nextIdx];
  } else if (event.key === 'ArrowLeft') {
    event.preventDefault();
    const prevIdx = (currentEnabledIdx - 1 + enabledTabs.length) % enabledTabs.length;
    nextTab = enabledTabs[prevIdx];
  } else if (event.key === 'Home') {
    event.preventDefault();
    nextTab = enabledTabs[0];
  } else if (event.key === 'End') {
    event.preventDefault();
    nextTab = enabledTabs[enabledTabs.length - 1];
  }

  if (nextTab) {
    selectTab(nextTab.id);
    const targetRef = tabButtonRefs.value[nextTab.originalIndex];
    if (targetRef) {
      targetRef.focus();
    }
  }
}
</script>

<template>
  <div class="app-tabs-container">
    <div
      class="tabs-list"
      role="tablist"
      :aria-label="props.ariaLabel"
    >
      <button
        v-for="(tab, index) in props.tabs"
        :key="tab.id"
        ref="tabButtonRefs"
        type="button"
        role="tab"
        :id="`tab-${tab.id}`"
        :aria-selected="props.modelValue === tab.id"
        :aria-controls="`tabpanel-${tab.id}`"
        :tabindex="props.modelValue === tab.id ? 0 : -1"
        :disabled="tab.disabled"
        class="tab-btn"
        :class="{
          'is-active': props.modelValue === tab.id,
          'is-disabled': tab.disabled,
        }"
        @click="selectTab(tab.id)"
        @keydown="handleKeyDown($event, index)"
      >
        <component :is="tab.icon" v-if="tab.icon" class="tab-icon" aria-hidden="true" />
        <span class="tab-label">{{ tab.label }}</span>
        <span v-if="tab.badge !== undefined" class="tab-badge">{{ tab.badge }}</span>
      </button>
    </div>

    <!-- Tab Panels Slot -->
    <div
      v-for="tab in props.tabs"
      v-show="props.modelValue === tab.id"
      :key="`panel-${tab.id}`"
      :id="`tabpanel-${tab.id}`"
      role="tabpanel"
      :aria-labelledby="`tab-${tab.id}`"
      class="tab-panel"
      tabindex="0"
    >
      <template v-if="props.modelValue === tab.id">
        <slot :name="tab.id" />
        <slot :current-tab="tab.id" />
      </template>
    </div>
  </div>
</template>

<style scoped>
.app-tabs-container {
  display: flex;
  flex-direction: column;
  width: 100%;
}

.tabs-list {
  display: flex;
  align-items: center;
  gap: var(--space-xs);
  border-bottom: 1px solid var(--border-subtle);
  overflow-x: auto;
  overflow-y: hidden;
  padding: 0 var(--space-xs);
  scrollbar-width: thin;
}

.tab-btn {
  display: inline-flex;
  align-items: center;
  gap: var(--space-xs);
  padding: 10px 14px;
  min-height: 40px;
  background: transparent;
  border: none;
  border-bottom: 2px solid transparent;
  color: var(--text-secondary);
  font-family: var(--font-sans);
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
  transition: all var(--transition-fast);
  white-space: nowrap;
  user-select: none;
  margin-bottom: -1px;
}

.tab-btn:hover:not(.is-disabled):not(.is-active) {
  color: var(--text-primary);
  background: var(--bg-secondary);
  border-radius: var(--radius-sm) var(--radius-sm) 0 0;
}

.tab-btn.is-active {
  color: var(--accent-primary);
  border-bottom-color: var(--accent-primary);
  font-weight: 600;
}

.tab-btn:focus-visible {
  outline: 2px solid var(--accent-primary);
  outline-offset: -2px;
  border-radius: var(--radius-sm);
}

.tab-btn.is-disabled {
  opacity: 0.45;
  cursor: not-allowed;
}

.tab-icon {
  width: 15px;
  height: 15px;
  flex-shrink: 0;
}

.tab-badge {
  font-size: 10.5px;
  font-weight: 600;
  padding: 1px 6px;
  border-radius: var(--radius-full);
  background: var(--bg-secondary);
  color: var(--text-muted);
  border: 1px solid var(--border-subtle);
}

.tab-btn.is-active .tab-badge {
  background: var(--accent-subtle);
  color: var(--accent-primary);
  border-color: rgba(14, 165, 233, 0.3);
}

.tab-panel {
  padding-top: var(--space-md);
  outline: none;
}

.tab-panel:focus-visible {
  outline: 2px solid var(--accent-primary);
  outline-offset: 2px;
}

@media (max-width: 640px) {
  .tab-btn {
    min-height: 44px;
    padding: 12px 14px;
  }
}
</style>
