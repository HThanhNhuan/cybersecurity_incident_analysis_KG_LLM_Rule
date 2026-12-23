<script setup lang="ts">
import { RotateCw, X, Activity } from 'lucide-vue-next';
import IconButton from '@/components/common/IconButton.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import LoadingSkeleton from '@/components/common/LoadingSkeleton.vue';
import ErrorPanel from '@/components/common/ErrorPanel.vue';
import ActivityItem from '@/components/activity/ActivityItem.vue';

const props = withDefaults(
  defineProps<{
    open: boolean;
    items?: any[];
    loading?: boolean;
    error?: unknown;
  }>(),
  {
    items: () => [],
    loading: false,
    error: undefined,
  }
);

const emit = defineEmits<{
  (e: 'close'): void;
  (e: 'refresh'): void;
  (e: 'select', item: any): void;
}>();
</script>

<template>
  <Teleport to="body">
    <!-- Backdrop -->
    <Transition name="fade">
      <div
        v-if="props.open"
        class="drawer-backdrop"
        aria-hidden="true"
        @click="emit('close')"
      ></div>
    </Transition>

    <!-- Slide-in Drawer Container -->
    <Transition name="slide-drawer">
      <aside
        v-if="props.open"
        class="activity-drawer glass-panel"
        role="dialog"
        aria-modal="true"
        aria-label="Recent Lifecycle Activity Drawer"
      >
        <!-- Header -->
        <div class="drawer-header">
          <div class="header-title-wrap">
            <Activity class="header-icon text-cyan" aria-hidden="true" />
            <h3 class="drawer-title">Recent Lifecycle Activity</h3>
          </div>

          <div class="drawer-actions">
            <IconButton
              :icon="RotateCw"
              aria-label="Refresh activity feed"
              tooltip="Refresh feed"
              size="sm"
              variant="ghost"
              :disabled="props.loading"
              @click="emit('refresh')"
            />
            <IconButton
              :icon="X"
              aria-label="Close activity drawer"
              tooltip="Close drawer"
              size="sm"
              variant="ghost"
              @click="emit('close')"
            />
          </div>
        </div>

        <!-- Body -->
        <div class="drawer-body">
          <div v-if="props.loading" class="drawer-loading">
            <LoadingSkeleton variant="card" />
            <LoadingSkeleton variant="text" :lines="4" />
          </div>

          <div v-else-if="props.error" class="drawer-error">
            <ErrorPanel :error="props.error" title="Activity Feed Error" retryable @retry="emit('refresh')" />
          </div>

          <div v-else-if="!props.items || props.items.length === 0" class="drawer-empty">
            <EmptyState
              title="No Recent Activity"
              description="No operational lifecycle events or webhook dispatches have occurred recently."
              :icon="Activity"
            />
          </div>

          <div v-else class="drawer-list" role="list">
            <ActivityItem
              v-for="(item, idx) in props.items"
              :key="item.id || idx"
              :event-type="item.eventType || item.event_type || 'activity.event'"
              :resource-id="item.resourceId || item.resource_id || item.id || 'N/A'"
              :delivery-status="item.deliveryStatus || item.delivery_status || 'DELIVERED'"
              :created-at="item.createdAt || item.created_at || ''"
              :last-http-status="item.lastHttpStatus || item.last_http_status"
              @click="emit('select', item)"
            />
          </div>
        </div>

        <!-- Footer -->
        <div class="drawer-footer text-dim font-mono">
          <span>Outbound Webhook Delivery Baseline</span>
        </div>
      </aside>
    </Transition>
  </Teleport>
</template>

<style scoped>
.drawer-backdrop {
  position: fixed;
  inset: 0;
  z-index: var(--z-backdrop);
  background-color: rgba(3, 7, 18, 0.6);
  backdrop-filter: blur(4px);
  -webkit-backdrop-filter: blur(4px);
}

.activity-drawer {
  position: fixed;
  top: 0;
  right: 0;
  bottom: 0;
  width: 380px;
  max-width: 100vw;
  z-index: var(--z-drawer);
  background: var(--bg-secondary);
  border-left: 1px solid var(--border-default);
  box-shadow: -8px 0 32px rgba(0, 0, 0, 0.45);
  display: flex;
  flex-direction: column;
}

.drawer-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: var(--space-md) var(--space-lg);
  border-bottom: 1px solid var(--border-default);
  background: rgba(11, 16, 36, 0.9);
}

.header-title-wrap {
  display: flex;
  align-items: center;
  gap: 8px;
}

.header-icon {
  width: 18px;
  height: 18px;
}

.drawer-title {
  font-size: 14px;
  font-weight: 600;
  margin: 0;
  color: var(--color-text-primary);
}

.drawer-actions {
  display: flex;
  align-items: center;
  gap: 4px;
}

.drawer-body {
  flex: 1;
  overflow-y: auto;
  padding: var(--space-md);
}

.drawer-loading,
.drawer-error,
.drawer-empty {
  padding: var(--space-md) 0;
}

.drawer-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.drawer-footer {
  padding: var(--space-sm) var(--space-lg);
  border-top: 1px solid rgba(148, 163, 184, 0.08);
  font-size: 11px;
  text-align: center;
  background: rgba(7, 11, 26, 0.6);
}

/* Transitions */
.fade-enter-active,
.fade-leave-active {
  transition: opacity var(--transition-drawer);
}

.fade-enter-from,
.fade-leave-to {
  opacity: 0;
}

.slide-drawer-enter-active,
.slide-drawer-leave-active {
  transition: transform var(--transition-drawer);
}

.slide-drawer-enter-from,
.slide-drawer-leave-to {
  transform: translateX(100%);
}
</style>

