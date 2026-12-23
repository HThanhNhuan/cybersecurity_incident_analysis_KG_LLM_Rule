<script setup lang="ts">
import LoadingSkeleton from '@/components/common/LoadingSkeleton.vue';

const props = withDefaults(
  defineProps<{
    title?: string;
    subtitle?: string;
    icon?: any;
    highlight?: 'default' | 'violet' | 'cyan' | 'teal' | 'success' | 'warning' | 'danger';
    padding?: 'compact' | 'normal';
    loading?: boolean;
  }>(),
  {
    title: undefined,
    subtitle: undefined,
    icon: undefined,
    highlight: 'default',
    padding: 'normal',
    loading: false,
  }
);
</script>

<template>
  <section
    class="panel-card glass-panel"
    :class="[
      `highlight-${props.highlight}`,
      `padding-${props.padding}`,
      { 'is-loading': props.loading }
    ]"
    :aria-busy="props.loading ? 'true' : undefined"
  >
    <!-- Top illuminated highlight line -->
    <div class="panel-top-line" aria-hidden="true"></div>

    <!-- Optional Panel Header -->
    <header
      v-if="props.title || $slots.actions || props.icon || $slots.icon"
      class="panel-header"
    >
      <div class="header-main">
        <slot name="icon">
          <div v-if="props.icon" class="panel-icon-wrap" aria-hidden="true">
            <component :is="props.icon" class="panel-icon text-cyan" />
          </div>
        </slot>
        <div class="header-text">
          <h3 v-if="props.title" class="panel-title">{{ props.title }}</h3>
          <p v-if="props.subtitle" class="panel-subtitle text-dim">{{ props.subtitle }}</p>
        </div>
      </div>

      <div v-if="$slots.actions" class="header-actions">
        <slot name="actions" />
      </div>
    </header>

    <!-- Panel Content -->
    <div class="panel-body">
      <div v-if="props.loading" class="panel-skeleton">
        <LoadingSkeleton variant="card" />
      </div>
      <slot v-else />
    </div>

    <!-- Optional Panel Footer -->
    <footer v-if="$slots.footer" class="panel-footer">
      <slot name="footer" />
    </footer>
  </section>
</template>

<style scoped>
.panel-card {
  position: relative;
  display: flex;
  flex-direction: column;
  overflow: hidden;
  border-radius: var(--radius-lg);
  border: 1px solid var(--border-subtle);
  background: var(--bg-surface);
  box-shadow: 0 1px 3px rgba(15, 23, 42, 0.05);
  transition: all var(--transition-fast);
}

.panel-top-line {
  position: absolute;
  top: 0;
  left: 0;
  right: 0;
  height: 2px;
  background: linear-gradient(90deg, transparent 0%, var(--accent-primary) 50%, transparent 100%);
  opacity: 0.85;
}

.padding-normal {
  padding: var(--space-xl);
}

.padding-compact {
  padding: var(--space-md) var(--space-lg);
}

/* Highlights */
.highlight-violet {
  border-color: rgba(139, 92, 246, 0.35);
}
.highlight-violet .panel-top-line {
  background: linear-gradient(90deg, transparent 0%, #8B5CF6 50%, transparent 100%);
}
.highlight-violet :deep(.panel-icon-wrap),
.highlight-violet .panel-icon-wrap {
  background: rgba(139, 92, 246, 0.08);
  border: 1px solid rgba(139, 92, 246, 0.3);
  color: #7C3AED;
}

.highlight-cyan {
  border-color: rgba(14, 165, 233, 0.35);
}
.highlight-cyan .panel-top-line {
  background: linear-gradient(90deg, transparent 0%, #0EA5E9 50%, transparent 100%);
}
.highlight-cyan :deep(.panel-icon-wrap),
.highlight-cyan .panel-icon-wrap {
  background: var(--accent-subtle);
  border: 1px solid rgba(14, 165, 233, 0.3);
  color: var(--accent-primary);
}

.highlight-teal {
  border-color: rgba(16, 185, 129, 0.35);
}
.highlight-teal .panel-top-line {
  background: linear-gradient(90deg, transparent 0%, #10B981 50%, transparent 100%);
}
.highlight-teal :deep(.panel-icon-wrap),
.highlight-teal .panel-icon-wrap {
  background: rgba(16, 185, 129, 0.08);
  border: 1px solid rgba(16, 185, 129, 0.3);
  color: #059669;
}

.highlight-success {
  border-color: rgba(16, 185, 129, 0.35);
}

.highlight-warning {
  border-color: rgba(245, 158, 11, 0.35);
}

.highlight-danger {
  border-color: rgba(239, 68, 68, 0.35);
}

/* Header */
.panel-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-md);
  margin-bottom: var(--space-lg);
  padding-bottom: var(--space-md);
  border-bottom: 1px solid var(--border-subtle);
}

.padding-compact .panel-header {
  margin-bottom: var(--space-sm);
  padding-bottom: var(--space-xs);
}

.header-main {
  display: flex;
  align-items: center;
  gap: var(--space-sm);
  min-width: 0;
}

.panel-icon-wrap {
  width: 34px;
  height: 34px;
  border-radius: var(--radius-md);
  background: var(--bg-secondary);
  border: 1px solid var(--border-subtle);
  display: flex;
  align-items: center;
  justify-content: center;
  color: var(--accent-primary);
  flex-shrink: 0;
}

.panel-icon {
  width: 17px;
  height: 17px;
}

.header-text {
  min-width: 0;
}

.panel-title {
  font-size: 16px;
  font-weight: 700;
  color: var(--text-primary);
  margin: 0;
  line-height: 1.3;
  letter-spacing: -0.015em;
}

.panel-subtitle {
  font-size: 12px;
  margin: 2px 0 0 0;
  line-height: 1.35;
  color: var(--text-muted);
}

.header-actions {
  display: flex;
  align-items: center;
  gap: var(--space-xs);
  flex-shrink: 0;
}

.panel-body {
  flex: 1;
  min-height: 0;
}

.panel-footer {
  margin-top: var(--space-lg);
  padding-top: var(--space-md);
  border-top: 1px solid var(--border-subtle);
  font-size: 12px;
}
</style>
