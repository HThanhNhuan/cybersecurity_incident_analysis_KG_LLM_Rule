<script setup lang="ts">
import { ref, watch, onMounted, onUnmounted, nextTick } from 'vue';
import { X } from 'lucide-vue-next';

const props = withDefaults(
  defineProps<{
    isOpen: boolean;
    title?: string;
    description?: string;
    size?: 'sm' | 'md' | 'lg' | 'xl';
    closeOnEscape?: boolean;
    closeOnBackdrop?: boolean;
    hideCloseButton?: boolean;
    ariaLabelledBy?: string;
    ariaDescribedBy?: string;
  }>(),
  {
    title: '',
    description: '',
    size: 'md',
    closeOnEscape: true,
    closeOnBackdrop: true,
    hideCloseButton: false,
    ariaLabelledBy: undefined,
    ariaDescribedBy: undefined,
  }
);

const emit = defineEmits<{
  (e: 'close'): void;
  (e: 'update:isOpen', value: boolean): void;
}>();

const dialogRef = ref<HTMLElement | null>(null);
const closeButtonRef = ref<HTMLButtonElement | null>(null);
let previouslyFocusedElement: HTMLElement | null = null;

function closeDialog() {
  emit('close');
  emit('update:isOpen', false);
}

function handleBackdropClick(event: MouseEvent) {
  if (props.closeOnBackdrop && event.target === event.currentTarget) {
    closeDialog();
  }
}

function handleKeyDown(event: KeyboardEvent) {
  if (!props.isOpen) return;

  if (props.closeOnEscape && event.key === 'Escape') {
    event.preventDefault();
    closeDialog();
    return;
  }

  // Focus trap
  if (event.key === 'Tab' && dialogRef.value) {
    const focusable = dialogRef.value.querySelectorAll<HTMLElement>(
      'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
    );
    if (focusable.length === 0) return;

    const first = focusable[0];
    const last = focusable[focusable.length - 1];

    if (event.shiftKey) {
      if (document.activeElement === first) {
        event.preventDefault();
        last.focus();
      }
    } else {
      if (document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    }
  }
}

watch(
  () => props.isOpen,
  async (open) => {
    if (open) {
      previouslyFocusedElement = document.activeElement as HTMLElement | null;
      document.body.style.overflow = 'hidden';
      await nextTick();
      if (closeButtonRef.value) {
        closeButtonRef.value.focus();
      } else if (dialogRef.value) {
        dialogRef.value.focus();
      }
    } else {
      document.body.style.overflow = '';
      if (previouslyFocusedElement && typeof previouslyFocusedElement.focus === 'function') {
        previouslyFocusedElement.focus();
      }
    }
  }
);

onMounted(() => {
  window.addEventListener('keydown', handleKeyDown);
  if (props.isOpen) {
    document.body.style.overflow = 'hidden';
  }
});

onUnmounted(() => {
  window.removeEventListener('keydown', handleKeyDown);
  document.body.style.overflow = '';
});
</script>

<template>
  <Teleport to="body">
    <Transition name="dialog-fade">
      <div
        v-if="props.isOpen"
        class="dialog-scrim"
        @click="handleBackdropClick"
      >
        <div
          ref="dialogRef"
          class="dialog-container"
          :class="`size-${props.size}`"
          role="dialog"
          aria-modal="true"
          :aria-labelledby="props.ariaLabelledBy || (props.title ? 'dialog-title' : undefined)"
          :aria-describedby="props.ariaDescribedBy || (props.description ? 'dialog-desc' : undefined)"
          tabindex="-1"
        >
          <!-- Header -->
          <div class="dialog-header">
            <div class="header-titles">
              <h2 v-if="props.title" id="dialog-title" class="dialog-title">
                {{ props.title }}
              </h2>
              <slot name="title" />
              <p v-if="props.description" id="dialog-desc" class="dialog-desc">
                {{ props.description }}
              </p>
              <slot name="description" />
            </div>

            <button
              v-if="!props.hideCloseButton"
              ref="closeButtonRef"
              type="button"
              class="dialog-close-btn"
              aria-label="Close dialog"
              @click="closeDialog"
            >
              <X class="w-4 h-4" aria-hidden="true" />
            </button>
          </div>

          <!-- Body -->
          <div class="dialog-body">
            <slot />
          </div>

          <!-- Footer -->
          <div v-if="$slots.footer" class="dialog-footer">
            <slot name="footer" />
          </div>
        </div>
      </div>
    </Transition>
  </Teleport>
</template>

<style scoped>
.dialog-scrim {
  position: fixed;
  inset: 0;
  z-index: var(--z-dialog, 900);
  background: rgba(15, 23, 42, 0.40);
  backdrop-filter: blur(4px);
  -webkit-backdrop-filter: blur(4px);
  display: flex;
  align-items: center;
  justify-content: center;
  padding: var(--space-md);
}

.dialog-container {
  width: 100%;
  max-height: calc(100vh - 48px);
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-lg);
  box-shadow: 0 20px 25px -5px rgba(15, 23, 42, 0.15), 0 8px 10px -6px rgba(15, 23, 42, 0.10);
  display: flex;
  flex-direction: column;
  overflow: hidden;
  outline: none;
}

/* Sizes */
.size-sm {
  max-width: 420px;
}

.size-md {
  max-width: 560px;
}

.size-lg {
  max-width: 720px;
}

.size-xl {
  max-width: 900px;
}

.dialog-header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  padding: var(--space-lg);
  border-bottom: 1px solid var(--border-subtle);
  background: var(--bg-surface);
  gap: var(--space-md);
}

.header-titles {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
  flex: 1;
}

.dialog-title {
  margin: 0;
  font-size: 17px;
  font-weight: 700;
  color: var(--text-primary);
  line-height: 1.3;
}

.dialog-desc {
  margin: 0;
  font-size: 13px;
  color: var(--text-muted);
  line-height: 1.4;
}

.dialog-close-btn {
  width: 32px;
  height: 32px;
  border-radius: var(--radius-sm);
  background: transparent;
  border: 1px solid transparent;
  color: var(--text-muted);
  display: flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
  transition: all var(--transition-fast);
  flex-shrink: 0;
}

.dialog-close-btn:hover {
  background: var(--bg-secondary);
  color: var(--text-primary);
  border-color: var(--border-subtle);
}

.dialog-close-btn:focus-visible {
  outline: 2px solid var(--accent-primary);
  outline-offset: 2px;
}

.dialog-body {
  padding: var(--space-lg);
  overflow-y: auto;
  flex: 1;
  color: var(--text-secondary);
  font-size: 13.5px;
  line-height: 1.5;
}

.dialog-footer {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: var(--space-sm);
  padding: var(--space-md) var(--space-lg);
  border-top: 1px solid var(--border-subtle);
  background: var(--bg-secondary);
}

/* Animations */
.dialog-fade-enter-active,
.dialog-fade-leave-active {
  transition: opacity 0.2s ease;
}

.dialog-fade-enter-active .dialog-container,
.dialog-fade-leave-active .dialog-container {
  transition: transform 0.2s ease, opacity 0.2s ease;
}

.dialog-fade-enter-from,
.dialog-fade-leave-to {
  opacity: 0;
}

.dialog-fade-enter-from .dialog-container,
.dialog-fade-leave-to .dialog-container {
  transform: scale(0.96) translateY(6px);
  opacity: 0;
}

@media (max-width: 640px) {
  .dialog-scrim {
    padding: var(--space-xs);
  }
  .dialog-container {
    max-height: calc(100vh - 24px);
    border-radius: var(--radius-md);
  }
  .dialog-header {
    padding: var(--space-md);
  }
  .dialog-body {
    padding: var(--space-md);
  }
  .dialog-footer {
    padding: var(--space-sm) var(--space-md);
  }
  .dialog-close-btn {
    min-width: 44px;
    min-height: 44px;
  }
}
</style>
