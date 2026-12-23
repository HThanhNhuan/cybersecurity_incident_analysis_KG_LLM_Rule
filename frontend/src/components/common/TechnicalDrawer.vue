<script setup lang="ts">
import { ref, watch, onMounted, onBeforeUnmount, nextTick } from 'vue';
import { X } from 'lucide-vue-next';

const props = withDefaults(
  defineProps<{
    isOpen: boolean;
    title: string;
    description?: string;
    subtitle?: string;
    width?: number;
    closeOnEscape?: boolean;
    closeOnBackdrop?: boolean;
  }>(),
  {
    description: '',
    subtitle: '',
    width: undefined,
    closeOnEscape: true,
    closeOnBackdrop: true,
  }
);

const emit = defineEmits<{
  (e: 'close'): void;
  (e: 'update:isOpen', value: boolean): void;
}>();

const drawerRef = ref<HTMLElement | null>(null);
const closeButtonRef = ref<HTMLButtonElement | null>(null);
const previouslyFocusedElement = ref<HTMLElement | null>(null);

function handleClose() {
  emit('close');
  emit('update:isOpen', false);
}

function handleBackdropClick() {
  if (props.closeOnBackdrop) {
    handleClose();
  }
}

function handleKeydown(e: KeyboardEvent) {
  if (!props.isOpen) return;

  if (props.closeOnEscape && e.key === 'Escape') {
    e.preventDefault();
    handleClose();
    return;
  }

  // Focus trap inside drawer
  if (e.key === 'Tab' && drawerRef.value) {
    const focusableElements = drawerRef.value.querySelectorAll<HTMLElement>(
      'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
    );
    if (focusableElements.length === 0) return;

    const firstElement = focusableElements[0];
    const lastElement = focusableElements[focusableElements.length - 1];

    if (e.shiftKey && document.activeElement === firstElement) {
      e.preventDefault();
      lastElement.focus();
    } else if (!e.shiftKey && document.activeElement === lastElement) {
      e.preventDefault();
      firstElement.focus();
    }
  }
}

watch(
  () => props.isOpen,
  async (open) => {
    if (typeof document === 'undefined') return;

    if (open) {
      // Store current focus to restore upon dismissal
      previouslyFocusedElement.value = document.activeElement as HTMLElement | null;
      document.body.style.overflow = 'hidden';

      await nextTick();
      // Move focus inside drawer
      if (closeButtonRef.value) {
        closeButtonRef.value.focus();
      } else if (drawerRef.value) {
        drawerRef.value.focus();
      }
    } else {
      document.body.style.overflow = '';
      // Restore focus to triggering control
      if (previouslyFocusedElement.value && typeof previouslyFocusedElement.value.focus === 'function') {
        previouslyFocusedElement.value.focus();
      }
    }
  },
  { immediate: true }
);

onMounted(() => {
  if (typeof window !== 'undefined') {
    window.addEventListener('keydown', handleKeydown);
  }
});

onBeforeUnmount(() => {
  if (typeof window !== 'undefined') {
    window.removeEventListener('keydown', handleKeydown);
  }
  if (typeof document !== 'undefined') {
    document.body.style.overflow = '';
  }
});
</script>

<template>
  <Teleport to="body">
    <div
      v-if="isOpen"
      class="technical-drawer-portal"
      role="none"
    >
      <!-- Backdrop Scrim -->
      <div
        class="drawer-backdrop"
        aria-hidden="true"
        @click="handleBackdropClick"
      ></div>

      <!-- Drawer Panel Container -->
      <aside
        ref="drawerRef"
        class="technical-drawer-panel"
        :style="width ? { '--drawer-custom-width': `${width}px` } : undefined"
        role="dialog"
        aria-modal="true"
        :aria-labelledby="title ? 'technical-drawer-title' : undefined"
        :aria-describedby="(description || subtitle) ? 'technical-drawer-desc' : undefined"
        tabindex="-1"
      >
        <!-- Header Zone -->
        <header class="drawer-header">
          <div class="drawer-title-block">
            <h2 id="technical-drawer-title" class="drawer-title">
              {{ title }}
            </h2>
            <p v-if="description || subtitle" id="technical-drawer-desc" class="drawer-description drawer-subtitle">
              {{ description || subtitle }}
            </p>
          </div>

          <div class="drawer-header-actions">
            <slot name="header-actions"></slot>
            <button
              ref="closeButtonRef"
              type="button"
              class="drawer-close-btn"
              aria-label="Close technical drawer"
              title="Close drawer (Escape)"
              @click="handleClose"
            >
              <X class="close-icon" aria-hidden="true" />
            </button>
          </div>
        </header>

        <!-- Scrollable Body Zone -->
        <div class="drawer-body">
          <slot></slot>
        </div>

        <!-- Optional Footer Zone -->
        <footer v-if="$slots.footer" class="drawer-footer">
          <slot name="footer"></slot>
        </footer>
      </aside>
    </div>
  </Teleport>
</template>

<style scoped>
.technical-drawer-portal {
  position: fixed;
  inset: 0;
  z-index: var(--z-drawer, 100);
  display: flex;
  justify-content: flex-end;
  pointer-events: auto;
}

/* Scrim Backdrop */
.drawer-backdrop {
  position: fixed;
  inset: 0;
  background: var(--scrim-overlay, rgba(15, 23, 42, 0.40));
  backdrop-filter: blur(2px);
  -webkit-backdrop-filter: blur(2px);
  z-index: var(--z-backdrop, 90);
  animation: fadeIn var(--transition-fast, 150ms) ease-out;
}

/* Drawer Surface Container */
.technical-drawer-panel {
  position: relative;
  z-index: var(--z-drawer, 100);
  width: var(--drawer-custom-width, var(--drawer-width-desktop, 560px));
  max-width: 100vw;
  height: 100vh;
  height: 100dvh;
  background: rgba(255, 255, 255, 0.88);
  backdrop-filter: blur(var(--glass-blur, 20px));
  -webkit-backdrop-filter: blur(var(--glass-blur, 20px));
  border-left: 1px solid rgba(255, 255, 255, 0.80);
  box-shadow: -10px 0 30px rgba(15, 23, 42, 0.12);
  display: flex;
  flex-direction: column;
  outline: none;
  overflow: hidden;
  animation: slideIn var(--transition-fast, 150ms) cubic-bezier(0.16, 1, 0.3, 1);
}

/* Responsive Dimensions */
@media (min-width: 768px) and (max-width: 1279px) {
  .technical-drawer-panel {
    width: var(--drawer-width-tablet, 480px) !important;
  }
}

@media (max-width: 767px) {
  .technical-drawer-panel {
    width: 100vw !important;
    border-left: none;
  }
}

/* Header */
.drawer-header {
  padding: var(--space-md, 16px) var(--space-lg, 20px);
  border-bottom: 1px solid rgba(255, 255, 255, 0.65);
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: var(--space-md, 16px);
  background: rgba(255, 255, 255, 0.75);
  backdrop-filter: blur(var(--glass-blur, 20px));
  -webkit-backdrop-filter: blur(var(--glass-blur, 20px));
  flex-shrink: 0;
}

.drawer-title-block {
  flex: 1;
  min-width: 0;
}

.drawer-title {
  font-size: 16px;
  font-weight: 700;
  color: var(--text-primary, #0B1D43);
  margin: 0;
  line-height: 1.35;
  overflow-wrap: anywhere;
  word-break: break-all;
}

.drawer-description {
  font-size: 13px;
  color: var(--text-secondary, #475569);
  margin: 4px 0 0 0;
  line-height: 1.4;
}

.drawer-header-actions {
  display: flex;
  align-items: center;
  gap: var(--space-xs, 8px);
  flex-shrink: 0;
}

/* Close Control (Strictly >= 44x44px Touch Target on Mobile) */
.drawer-close-btn {
  width: 44px;
  height: 44px;
  display: flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--radius-md, 8px);
  border: 1px solid rgba(255, 255, 255, 0.85);
  background: rgba(255, 255, 255, 0.80);
  color: var(--text-secondary, #475569);
  cursor: pointer;
  transition: all var(--transition-fast, 150ms);
}

.drawer-close-btn:hover {
  background: #FFFFFF;
  color: var(--accent-primary, #2563EB);
  border-color: rgba(37, 99, 235, 0.30);
}

.drawer-close-btn:focus-visible {
  outline: 2px solid var(--accent-primary, #2563EB);
  outline-offset: 2px;
}

.close-icon {
  width: 18px;
  height: 18px;
}

/* Scrollable Body with Technical Content Handling */
.drawer-body {
  flex: 1;
  overflow-y: auto;
  overflow-x: hidden;
  padding: var(--space-lg, 20px);
  background: transparent;
  color: var(--text-secondary, #475569);
  font-size: 13.5px;
  line-height: 1.5;
  word-break: break-all;
  overflow-wrap: anywhere;
}

/* Footer */
.drawer-footer {
  padding: var(--space-sm, 12px) var(--space-lg, 20px);
  border-top: 1px solid rgba(255, 255, 255, 0.65);
  background: rgba(255, 255, 255, 0.75);
  backdrop-filter: blur(var(--glass-blur, 20px));
  -webkit-backdrop-filter: blur(var(--glass-blur, 20px));
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: var(--space-sm, 12px);
  flex-shrink: 0;
}

/* Animations */
@keyframes fadeIn {
  from { opacity: 0; }
  to { opacity: 1; }
}

@keyframes slideIn {
  from { transform: translateX(100%); }
  to { transform: translateX(0); }
}

@media (prefers-reduced-motion: reduce) {
  .technical-drawer-panel,
  .drawer-backdrop {
    animation: none !important;
  }
}
</style>
