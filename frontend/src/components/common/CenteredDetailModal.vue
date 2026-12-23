<script setup lang="ts">
import { nextTick, onBeforeUnmount, ref, watch } from 'vue';
import { X } from 'lucide-vue-next';

export interface ModalTabItem {
  id: string;
  label: string;
  badge?: string | number | null;
}

const props = withDefaults(
  defineProps<{
    open: boolean;
    title: string;
    subtitle?: string | null;
    eyebrow?: string | null;
    tabs?: ModalTabItem[];
    activeTab?: string;
    maxWidth?: string;
  }>(),
  {
    subtitle: null,
    eyebrow: null,
    tabs: () => [],
    activeTab: '',
    maxWidth: 'min(95vw, 1440px)',
  },
);

const emit = defineEmits<{
  (e: 'close'): void;
  (e: 'update:activeTab', tabId: string): void;
}>();

const modalRef = ref<HTMLElement | null>(null);
const bodyRef = ref<HTMLElement | null>(null);
const closeBtnRef = ref<HTMLButtonElement | null>(null);
let previousFocused: HTMLElement | null = null;

function handleKeydown(e: KeyboardEvent) {
  if (!props.open) return;
  if (e.key === 'Escape') {
    e.preventDefault();
    emit('close');
  } else if (e.key === 'Tab' && modalRef.value) {
    const focusables = modalRef.value.querySelectorAll<HTMLElement>(
      'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
    );
    if (focusables.length === 0) return;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  }
}

watch(
  () => props.open,
  async (isOpen) => {
    if (isOpen) {
      previousFocused = document.activeElement as HTMLElement | null;
      document.body.style.overflow = 'hidden';
      window.addEventListener('keydown', handleKeydown);
      await nextTick();
      closeBtnRef.value?.focus();
    } else {
      document.body.style.overflow = '';
      window.removeEventListener('keydown', handleKeydown);
      previousFocused?.focus?.();
      previousFocused = null;
    }
  },
  { immediate: true },
);

watch(
  () => [props.activeTab, props.title],
  async () => {
    await nextTick();
    if (bodyRef.value) {
      bodyRef.value.scrollTop = 0;
    }
  },
);

onBeforeUnmount(() => {
  document.body.style.overflow = '';
  window.removeEventListener('keydown', handleKeydown);
});
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="cdm-backdrop" @click.self="emit('close')">
      <div
        ref="modalRef"
        class="cdm-dialog"
        role="dialog"
        aria-modal="true"
        :aria-label="title"
        :style="{ maxWidth }"
      >
        <header class="cdm-header">
          <div class="cdm-header-info">
            <div v-if="eyebrow" class="cdm-eyebrow font-mono">{{ eyebrow }}</div>
            <h2 class="cdm-title">{{ title }}</h2>
            <p v-if="subtitle" class="cdm-subtitle">{{ subtitle }}</p>
            <div v-if="$slots.badges" class="cdm-badges">
              <slot name="badges" />
            </div>
          </div>
          <div class="cdm-header-actions">
            <slot name="header-actions" />
            <button
              ref="closeBtnRef"
              type="button"
              class="cdm-close-btn"
              aria-label="Close modal"
              @click="emit('close')"
            >
              <X class="cdm-close-icon" />
            </button>
          </div>
        </header>

        <nav v-if="tabs.length > 0" class="cdm-tabs" role="tablist" aria-label="Modal detail sections">
          <button
            v-for="tab in tabs"
            :key="tab.id"
            type="button"
            role="tab"
            :aria-selected="activeTab === tab.id"
            class="cdm-tab-btn"
            :class="{ active: activeTab === tab.id }"
            @click="emit('update:activeTab', tab.id)"
          >
            <span>{{ tab.label }}</span>
            <span v-if="tab.badge !== undefined && tab.badge !== null" class="cdm-tab-badge">{{ tab.badge }}</span>
          </button>
        </nav>

        <div ref="bodyRef" class="cdm-body">
          <slot />
        </div>

        <footer v-if="$slots.footer" class="cdm-footer">
          <slot name="footer" />
        </footer>
      </div>
    </div>
  </Teleport>
</template>

<style scoped>
.cdm-backdrop {
  position: fixed;
  inset: 0;
  z-index: 1200;
  background: rgba(15, 23, 42, 0.42);
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 16px;
}
.cdm-dialog {
  width: 100%;
  height: min(92dvh, 960px);
  background: #F0F3FC;
  border: 1px solid #B4C4F0;
  border-radius: 14px;
  display: flex;
  flex-direction: column;
  overflow: hidden;
  box-shadow: 0 20px 45px rgba(48, 63, 105, 0.22);
}
.cdm-header {
  background: #FFFFFF;
  border-bottom: 1px solid #DCE3F5;
  padding: 16px 22px;
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 16px;
  flex-shrink: 0;
}
.cdm-header-info {
  min-width: 0;
  flex: 1;
}
.cdm-eyebrow {
  font-size: 11px;
  font-weight: 700;
  color: #4F67D8;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  margin-bottom: 4px;
}
.cdm-title {
  margin: 0;
  font-size: 18px;
  font-weight: 700;
  color: #303F69;
  overflow-wrap: anywhere;
}
.cdm-subtitle {
  margin: 4px 0 0;
  font-size: 13px;
  color: #475569;
  overflow-wrap: anywhere;
}
.cdm-badges {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 8px;
}
.cdm-header-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-shrink: 0;
}
.cdm-close-btn {
  width: 34px;
  height: 34px;
  border-radius: 8px;
  border: 1px solid #DCE3F5;
  background: #F5F7FD;
  color: #303F69;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
}
.cdm-close-btn:hover {
  background: #E3E9FF;
  border-color: #B4C4F0;
}
.cdm-close-icon {
  width: 18px;
  height: 18px;
}
.cdm-tabs {
  background: #FFFFFF;
  border-bottom: 1px solid #DCE3F5;
  padding: 0 22px;
  display: flex;
  gap: 4px;
  overflow-x: auto;
  flex-shrink: 0;
}
.cdm-tab-btn {
  border: none;
  background: transparent;
  padding: 11px 14px;
  font-size: 13px;
  font-weight: 600;
  color: #475569;
  border-bottom: 2px solid transparent;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  white-space: nowrap;
}
.cdm-tab-btn:hover {
  color: #303F69;
}
.cdm-tab-btn.active {
  color: #4F67D8;
  border-bottom-color: #4F67D8;
}
.cdm-tab-badge {
  font-size: 11px;
  padding: 1px 6px;
  border-radius: 999px;
  background: #E3E9FF;
  color: #303F69;
}
.cdm-body {
  flex: 1;
  overflow-y: auto;
  padding: 20px 22px;
}
.cdm-footer {
  background: #FFFFFF;
  border-top: 1px solid #DCE3F5;
  padding: 12px 22px;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
  flex-shrink: 0;
}
</style>
