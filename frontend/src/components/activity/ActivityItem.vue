<script setup lang="ts">
import { computed } from 'vue';
import { Cpu, AlertTriangle, ShieldCheck, CheckCircle2, Activity } from 'lucide-vue-next';
import StatusBadge from '@/components/common/StatusBadge.vue';
import { formatTimestamp } from '@/utils/formatters';

const props = withDefaults(
  defineProps<{
    eventType: string;
    resourceId: string;
    deliveryStatus: string;
    createdAt: string;
    lastHttpStatus?: number | null;
    selected?: boolean;
  }>(),
  {
    lastHttpStatus: undefined,
    selected: false,
  }
);

const emit = defineEmits<{
  (e: 'click'): void;
}>();

const EVENT_LABEL_MAP: Record<string, string> = {
  'generation.completed': 'Generation Completed',
  'generation.failed': 'Generation Failed',
  'rule.ready': 'Rule Ready',
  'evaluation.completed': 'Evaluation Completed',
  'replay.completed': 'Replay Completed',
};

const humanizedEventLabel = computed(() => {
  return EVENT_LABEL_MAP[props.eventType] || props.eventType;
});

const itemIcon = computed(() => {
  if (props.eventType === 'generation.failed') return AlertTriangle;
  if (props.eventType.startsWith('generation.')) return Cpu;
  if (props.eventType === 'rule.ready') return ShieldCheck;
  if (props.eventType.startsWith('evaluation.') || props.eventType.startsWith('replay.')) return CheckCircle2;
  return Activity;
});

const iconVariant = computed(() => {
  if (props.eventType === 'generation.failed' || props.deliveryStatus === 'FAILED') return 'icon-rose';
  if (props.eventType === 'rule.ready') return 'icon-teal';
  if (props.eventType.startsWith('generation.')) return 'icon-violet';
  return 'icon-cyan';
});
</script>

<template>
  <div
    class="activity-item"
    :class="{ 'is-selected': props.selected }"
    role="button"
    tabindex="0"
    @click="emit('click')"
    @keydown.enter="emit('click')"
  >
    <div class="item-inner-row">
      <div class="item-icon-squircle" :class="iconVariant" aria-hidden="true">
        <component :is="itemIcon" class="item-icon-svg" />
      </div>

      <div class="item-content-wrap">
        <div class="item-header">
          <span class="event-title">{{ humanizedEventLabel }}</span>
          <StatusBadge :status="props.deliveryStatus" size="sm" />
        </div>

        <div class="item-meta font-mono">
          <span class="resource-id text-cyan">{{ props.resourceId }}</span>
          <span v-if="props.lastHttpStatus" class="http-status text-dim">
            HTTP {{ props.lastHttpStatus }}
          </span>
        </div>

        <div class="item-footer">
          <span class="item-time text-dim font-mono">
            {{ formatTimestamp(props.createdAt) }}
          </span>
          <span class="raw-event text-dim font-mono">{{ props.eventType }}</span>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.activity-item {
  padding: 10px 14px;
  background: rgba(15, 23, 42, 0.6);
  border: 1px solid var(--border-default);
  border-radius: var(--radius-md);
  cursor: pointer;
  transition: all var(--transition-fast);
}

.item-inner-row {
  display: flex;
  align-items: flex-start;
  gap: 12px;
}

.item-icon-squircle {
  width: 36px;
  height: 36px;
  border-radius: var(--radius-md);
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
  margin-top: 2px;
  border: 1px solid transparent;
}

.icon-violet {
  background: rgba(139, 92, 246, 0.18);
  border-color: rgba(139, 92, 246, 0.4);
  color: #C084FC;
  box-shadow: 0 0 10px rgba(139, 92, 246, 0.25);
}

.icon-teal {
  background: rgba(45, 212, 191, 0.18);
  border-color: rgba(45, 212, 191, 0.4);
  color: #2DD4BF;
  box-shadow: 0 0 10px rgba(45, 212, 191, 0.25);
}

.icon-cyan {
  background: rgba(34, 211, 238, 0.18);
  border-color: rgba(34, 211, 238, 0.4);
  color: #22D3EE;
  box-shadow: 0 0 10px rgba(34, 211, 238, 0.25);
}

.icon-rose {
  background: rgba(244, 63, 94, 0.18);
  border-color: rgba(244, 63, 94, 0.4);
  color: #FB7185;
  box-shadow: 0 0 10px rgba(244, 63, 94, 0.25);
}

.item-icon-svg {
  width: 18px;
  height: 18px;
}

.item-content-wrap {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.activity-item:hover {
  background: rgba(30, 41, 59, 0.7);
  border-color: rgba(148, 163, 184, 0.3);
}

.activity-item.is-selected {
  background: rgba(139, 92, 246, 0.15);
  border-color: var(--border-highlight);
  box-shadow: 0 0 16px rgba(139, 92, 246, 0.2);
}

.item-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-xs);
}

.event-title {
  font-size: 13px;
  font-weight: 600;
  color: var(--color-text-primary);
}

.item-meta {
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 11px;
}

.resource-id {
  word-break: break-all;
}

.item-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 10px;
  padding-top: 4px;
  border-top: 1px solid rgba(148, 163, 184, 0.08);
}
</style>

