<script setup lang="ts">
import { computed } from 'vue';
import { Inbox } from 'lucide-vue-next';
import SecondaryButton from '@/components/common/SecondaryButton.vue';

const props = defineProps<{
  title: string;
  description?: string;
  icon?: any;
  actionLabel?: string;
}>();

const emit = defineEmits<{
  (e: 'action'): void;
}>();

const resolvedIcon = computed(() => props.icon || Inbox);
</script>

<template>
  <div class="empty-state" role="status">
    <div class="empty-icon-wrapper" aria-hidden="true">
      <component :is="resolvedIcon" class="empty-icon text-muted" />
    </div>

    <h4 class="empty-title">{{ props.title }}</h4>

    <p v-if="props.description" class="empty-desc text-dim">
      {{ props.description }}
    </p>

    <div v-if="props.actionLabel || $slots.action" class="empty-action">
      <slot name="action">
        <SecondaryButton @click="emit('action')">
          {{ props.actionLabel }}
        </SecondaryButton>
      </slot>
    </div>
  </div>
</template>

<style scoped>
.empty-state {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  padding: var(--space-3xl) var(--space-xl);
  text-align: center;
  min-height: 200px;
}

.empty-icon-wrapper {
  width: 48px;
  height: 48px;
  border-radius: var(--radius-full);
  background: var(--bg-secondary);
  border: 1px solid var(--border-subtle);
  display: flex;
  align-items: center;
  justify-content: center;
  margin-bottom: var(--space-md);
  color: var(--text-muted);
}

.empty-icon {
  width: 22px;
  height: 22px;
}

.empty-title {
  font-size: 15px;
  font-weight: 600;
  color: var(--color-text-primary);
  margin: 0 0 6px 0;
}

.empty-desc {
  font-size: 13px;
  max-width: 420px;
  margin: 0;
  line-height: 1.5;
}

.empty-action {
  margin-top: var(--space-lg);
}
</style>
