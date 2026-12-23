<script setup lang="ts">
import { ref, computed, watch, nextTick } from 'vue';
import { useRouter } from 'vue-router';
import {
  LayoutDashboard,
  Activity,
  Inbox,
  ShieldCheck,
  Cpu,
  FileCode,
  CheckCircle2,
  Network,
  Radio,
  Settings,
  Search,
  CornerDownLeft,
} from 'lucide-vue-next';

interface PaletteItem {
  id: string;
  title: string;
  description: string;
  path: string;
  icon: any;
  category: 'Navigation';
}

const props = defineProps<{
  isOpen: boolean;
}>();

const emit = defineEmits<{
  (e: 'close'): void;
}>();

const router = useRouter();
const query = ref('');
const selectedIndex = ref(0);
const inputRef = ref<HTMLInputElement | null>(null);
const listRef = ref<HTMLUListElement | null>(null);
const modalRef = ref<HTMLElement | null>(null);
const previousActiveElement = ref<HTMLElement | null>(null);

const items: PaletteItem[] = [
  {
    id: 'dashboard',
    title: 'Executive Dashboard',
    description: 'KPI summary, throughput indicators, and quick-launch actions',
    path: '/dashboard',
    icon: LayoutDashboard,
    category: 'Navigation',
  },
  {
    id: 'activity',
    title: 'Operational Activity Feed',
    description: 'Lifecycle dispatches and outbound webhook delivery audit trail',
    path: '/activity',
    icon: Activity,
    category: 'Navigation',
  },
  {
    id: 'tickets',
    title: 'Security Tickets',
    description: 'CTI ingestion, ST-1 observables, and extraction quality gates',
    path: '/tickets',
    icon: Inbox,
    category: 'Navigation',
  },
  {
    id: 'cases',
    title: 'Authoritative Cases',
    description: 'Frozen baseline cases (01, 02, 03) from research checkpoint f38dd00',
    path: '/cases',
    icon: ShieldCheck,
    category: 'Navigation',
  },
  {
    id: 'generation-runs',
    title: 'Generation Runs',
    description: '12-stage AI detection engineering pipeline execution inspector',
    path: '/generation-runs',
    icon: Cpu,
    category: 'Navigation',
  },
  {
    id: 'rules',
    title: 'Generated Sigma Rules',
    description: 'Rule catalog, read-only Sigma YAML viewer, and pySigma validation',
    path: '/rules',
    icon: FileCode,
    category: 'Navigation',
  },
  {
    id: 'evaluation',
    title: 'Replay & Evaluation',
    description: 'Dual workbench: telemetry replay execution and confusion matrix',
    path: '/evaluation',
    icon: CheckCircle2,
    category: 'Navigation',
  },
  {
    id: 'research',
    title: 'Research Trace & Controlled Ablation',
    description: '12-stage provenance trace and comparative Flat vs. KG ablation',
    path: '/research',
    icon: Network,
    category: 'Navigation',
  },
  {
    id: 'webhooks',
    title: 'Outbound Webhooks',
    description: 'SIEM integration delivery logs, HMAC-SHA256 signatures, and SSRF policy',
    path: '/webhooks',
    icon: Radio,
    category: 'Navigation',
  },
  {
    id: 'system',
    title: 'System Status & Diagnostics',
    description: 'Read-only health matrix, SQLite reachability, and capability audit',
    path: '/system',
    icon: Settings,
    category: 'Navigation',
  },
];

const filteredItems = computed(() => {
  const q = query.value.trim().toLowerCase();
  if (!q) return items;
  return items.filter(
    (item) =>
      item.title.toLowerCase().includes(q) ||
      item.description.toLowerCase().includes(q) ||
      item.path.toLowerCase().includes(q)
  );
});

watch(
  () => props.isOpen,
  (open) => {
    if (open) {
      previousActiveElement.value = (document.activeElement as HTMLElement) || null;
      query.value = '';
      selectedIndex.value = 0;
      nextTick(() => {
        inputRef.value?.focus();
      });
    } else {
      nextTick(() => {
        if (previousActiveElement.value && typeof previousActiveElement.value.focus === 'function') {
          previousActiveElement.value.focus();
        }
      });
    }
  }
);

watch(filteredItems, () => {
  selectedIndex.value = 0;
});

function selectItem(item: PaletteItem) {
  router.push(item.path);
  emit('close');
}

function trapFocus(event: KeyboardEvent) {
  if (!modalRef.value) return;

  const focusableSelector =
    'input:not([disabled]), button:not([disabled]), [tabindex]:not([tabindex="-1"])';
  const focusableElements = Array.from(
    modalRef.value.querySelectorAll<HTMLElement>(focusableSelector)
  ).filter((el) => el.style.display !== 'none' && !el.hasAttribute('hidden'));

  if (focusableElements.length === 0) {
    event.preventDefault();
    return;
  }

  const firstElement = focusableElements[0];
  const lastElement = focusableElements[focusableElements.length - 1];
  const activeElement = document.activeElement as HTMLElement;

  if (event.shiftKey) {
    if (activeElement === firstElement || !modalRef.value.contains(activeElement)) {
      event.preventDefault();
      lastElement.focus();
    }
  } else {
    if (activeElement === lastElement) {
      event.preventDefault();
      firstElement.focus();
    }
  }
}

function handleKeydown(event: KeyboardEvent) {
  if (!props.isOpen) return;

  if (event.key === 'Escape') {
    event.preventDefault();
    emit('close');
    return;
  }

  if (event.key === 'Tab') {
    trapFocus(event);
    return;
  }

  if (event.key === 'ArrowDown') {
    event.preventDefault();
    if (filteredItems.value.length > 0) {
      selectedIndex.value = (selectedIndex.value + 1) % filteredItems.value.length;
      scrollToSelected();
    }
    return;
  }

  if (event.key === 'ArrowUp') {
    event.preventDefault();
    if (filteredItems.value.length > 0) {
      selectedIndex.value =
        (selectedIndex.value - 1 + filteredItems.value.length) % filteredItems.value.length;
      scrollToSelected();
    }
    return;
  }

  if (event.key === 'Enter') {
    event.preventDefault();
    const current = filteredItems.value[selectedIndex.value];
    if (current) {
      selectItem(current);
    }
    return;
  }
}

function scrollToSelected() {
  nextTick(() => {
    const list = listRef.value;
    if (!list) return;
    const activeEl = list.querySelector('.palette-item.selected') as HTMLElement;
    if (activeEl) {
      activeEl.scrollIntoView({ block: 'nearest' });
    }
  });
}
</script>

<template>
  <Teleport to="body">
    <div
      v-if="props.isOpen"
      class="palette-overlay"
      @click.self="emit('close')"
      @keydown="handleKeydown"
    >
      <div
        ref="modalRef"
        class="palette-modal glass-panel"
        role="dialog"
        aria-modal="true"
        aria-label="Command Palette Quick Navigation"
      >
        <!-- Search Input Bar -->
        <div class="palette-input-bar">
          <Search class="palette-search-icon text-muted" aria-hidden="true" />
          <input
            ref="inputRef"
            v-model="query"
            type="text"
            class="palette-input"
            placeholder="Search routes or commands..."
            aria-label="Command search input"
          />
          <button
            type="button"
            class="esc-badge"
            aria-label="Close command palette"
            title="Press Escape or click to close"
            @click="emit('close')"
          >
            ESC
          </button>
        </div>

        <!-- Filtered Route Items List -->
        <ul ref="listRef" class="palette-list" role="listbox" aria-label="Available routes and actions">
          <li
            v-for="(item, index) in filteredItems"
            :key="item.id"
            role="none"
          >
            <button
              type="button"
              class="palette-item"
              :class="{ selected: index === selectedIndex }"
              role="option"
              :aria-selected="index === selectedIndex"
              @mouseenter="selectedIndex = index"
              @focus="selectedIndex = index"
              @click="selectItem(item)"
            >
              <div class="item-icon-wrapper">
                <component :is="item.icon" class="item-icon" />
              </div>
              <div class="item-info">
                <div class="item-title">{{ item.title }}</div>
                <div class="item-desc text-muted">{{ item.description }}</div>
              </div>
              <div class="item-action">
                <span class="item-path font-mono text-dim">{{ item.path }}</span>
                <CornerDownLeft v-if="index === selectedIndex" class="enter-icon text-cyan" />
              </div>
            </button>
          </li>

          <!-- Empty State -->
          <li v-if="filteredItems.length === 0" class="palette-empty text-muted" role="none">
            No matching screens or commands found for "{{ query }}"
          </li>
        </ul>

        <!-- Footer / Shortcuts Guide -->
        <div class="palette-footer">
          <div class="shortcut-guide">
            <span class="guide-item"><kbd class="mini-kbd">↑</kbd> <kbd class="mini-kbd">↓</kbd> Navigate</span>
            <span class="guide-item"><kbd class="mini-kbd">↵</kbd> Select</span>
            <span class="guide-item"><kbd class="mini-kbd">Tab</kbd> Cycle</span>
            <span class="guide-item"><kbd class="mini-kbd">ESC</kbd> Close</span>
          </div>
          <div class="palette-hint text-dim">
            Client-Side Navigation (APP-4B.1)
          </div>
        </div>
      </div>
    </div>
  </Teleport>
</template>

<style scoped>
.palette-overlay {
  position: fixed;
  inset: 0;
  z-index: var(--z-modal);
  background-color: rgba(3, 7, 18, 0.75);
  backdrop-filter: blur(8px);
  -webkit-backdrop-filter: blur(8px);
  display: flex;
  align-items: flex-start;
  justify-content: center;
  padding-top: 12vh;
}

.palette-modal {
  width: 100%;
  max-width: 620px;
  background: rgba(11, 16, 36, 0.95);
  border: 1px solid var(--border-highlight);
  border-radius: var(--radius-xl);
  box-shadow: 0 25px 60px rgba(0, 0, 0, 0.65), var(--shadow-selected);
  overflow: hidden;
  display: flex;
  flex-direction: column;
}

.palette-input-bar {
  display: flex;
  align-items: center;
  gap: var(--space-md);
  padding: var(--space-md) var(--space-lg);
  border-bottom: 1px solid rgba(148, 163, 184, 0.12);
  background: rgba(7, 11, 26, 0.5);
}

.palette-search-icon {
  width: 18px;
  height: 18px;
  flex-shrink: 0;
}

.palette-input {
  flex: 1;
  font-size: 15px;
  color: var(--color-text-primary);
}

.palette-input::placeholder {
  color: var(--color-text-dim);
}

.esc-badge {
  font-size: 10px;
  padding: 2px 6px;
  border-radius: var(--radius-sm);
  background: rgba(30, 41, 59, 0.7);
  border: 1px solid rgba(148, 163, 184, 0.2);
  color: var(--color-text-muted);
  cursor: pointer;
  font-family: var(--font-mono);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  line-height: inherit;
  transition: all var(--transition-fast);
}

.esc-badge:hover,
.esc-badge:focus-visible {
  border-color: var(--color-accent-cyan);
  color: var(--color-text-primary);
  outline: none;
}

.palette-list {
  max-height: 380px;
  overflow-y: auto;
  padding: var(--space-xs);
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.palette-item {
  width: 100%;
  text-align: left;
  background: transparent;
  color: inherit;
  font: inherit;
  display: flex;
  align-items: center;
  gap: var(--space-md);
  padding: 10px var(--space-md);
  border-radius: var(--radius-md);
  cursor: pointer;
  transition: all var(--transition-fast);
  border: 1px solid transparent;
}

.palette-item:focus-visible {
  outline: none;
  background: rgba(139, 92, 246, 0.15);
  border-color: rgba(139, 92, 246, 0.35);
}

.palette-item.selected {
  background: rgba(139, 92, 246, 0.15);
  border-color: rgba(139, 92, 246, 0.35);
}

.item-icon-wrapper {
  width: 34px;
  height: 34px;
  border-radius: var(--radius-sm);
  background: rgba(15, 23, 42, 0.8);
  border: 1px solid var(--border-default);
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.palette-item.selected .item-icon-wrapper {
  border-color: var(--border-highlight);
  background: rgba(139, 92, 246, 0.25);
}

.item-icon {
  width: 16px;
  height: 16px;
  color: var(--color-text-muted);
}

.palette-item.selected .item-icon {
  color: var(--color-text-primary);
}

.item-info {
  flex: 1;
  min-width: 0;
}

.item-title {
  font-size: 14px;
  font-weight: 500;
  color: var(--color-text-primary);
}

.item-desc {
  font-size: 12px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.item-action {
  display: flex;
  align-items: center;
  gap: var(--space-xs);
  flex-shrink: 0;
}

.item-path {
  font-size: 11px;
}

.enter-icon {
  width: 14px;
  height: 14px;
}

.palette-empty {
  padding: var(--space-xl);
  text-align: center;
  font-size: 13px;
}

.palette-footer {
  padding: var(--space-sm) var(--space-lg);
  border-top: 1px solid rgba(148, 163, 184, 0.1);
  background: rgba(7, 11, 26, 0.6);
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 11px;
}

.shortcut-guide {
  display: flex;
  align-items: center;
  gap: var(--space-md);
  color: var(--color-text-muted);
}

.mini-kbd {
  padding: 1px 4px;
  border-radius: 3px;
  background: rgba(30, 41, 59, 0.8);
  border: 1px solid rgba(148, 163, 184, 0.2);
  font-size: 10px;
  font-family: var(--font-mono);
}

.text-cyan {
  color: var(--color-accent-cyan);
}
</style>

