<script setup lang="ts">
import { computed } from 'vue';
import { AlertOctagon, RotateCw } from 'lucide-vue-next';
import { ApiError } from '@/api/client';
import SecondaryButton from '@/components/common/SecondaryButton.vue';

const props = withDefaults(
  defineProps<{
    error?: unknown;
    title?: string;
    retryable?: boolean;
    compact?: boolean;
  }>(),
  {
    error: undefined,
    title: 'Operation Error',
    retryable: false,
    compact: false,
  }
);

const emit = defineEmits<{
  (e: 'retry'): void;
}>();

interface ParsedError {
  status?: number;
  errorCode: string;
  message: string;
  stage?: string;
  generationRunId?: string;
}

const parsedError = computed<ParsedError>(() => {
  const err = props.error;
  if (!err) {
    return {
      errorCode: 'UNKNOWN_ERROR',
      message: 'An unspecified error occurred.',
    };
  }

  if (err instanceof ApiError) {
    return {
      status: err.status,
      errorCode: err.errorCode || 'API_ERROR',
      message: err.message,
      stage: err.stage,
      generationRunId: err.generationRunId,
    };
  }

  if (err instanceof Error) {
    return {
      errorCode: 'CLIENT_ERROR',
      message: err.message,
    };
  }

  if (typeof err === 'string') {
    return {
      errorCode: 'ERROR',
      message: err,
    };
  }

  if (typeof err === 'object') {
    const obj = err as Record<string, any>;
    return {
      status: typeof obj.status === 'number' ? obj.status : undefined,
      errorCode: String(obj.errorCode || obj.code || 'ERROR'),
      message: String(obj.message || obj.detail || 'An unexpected error occurred.'),
      stage: obj.stage ? String(obj.stage) : undefined,
      generationRunId: obj.generationRunId || obj.generation_run_id ? String(obj.generationRunId || obj.generation_run_id) : undefined,
    };
  }

  return {
    errorCode: 'UNKNOWN_ERROR',
    message: String(err),
  };
});
</script>

<template>
  <div
    class="error-panel glass-panel"
    :class="{ 'is-compact': props.compact }"
    role="alert"
    aria-live="assertive"
  >
    <div class="error-header">
      <div class="error-badge-icon" aria-hidden="true">
        <AlertOctagon class="error-icon text-red" />
      </div>

      <div class="error-title-wrap">
        <div class="error-title-row">
          <h4 class="error-title">{{ props.title }}</h4>
          <span class="error-code font-mono">{{ parsedError.errorCode }}</span>
        </div>
        <p class="error-message">{{ parsedError.message }}</p>
      </div>

      <div v-if="props.retryable" class="error-action">
        <SecondaryButton :icon="RotateCw" @click="emit('retry')">
          Retry
        </SecondaryButton>
      </div>
    </div>

    <!-- Metadata Details Bar (Stage, Run ID, Status) -->
    <div
      v-if="parsedError.stage || parsedError.generationRunId || parsedError.status"
      class="error-metadata font-mono text-dim"
    >
      <span v-if="parsedError.stage" class="meta-item">
        <span class="meta-label">Stage:</span>
        <span class="meta-value text-cyan">{{ parsedError.stage }}</span>
      </span>

      <span v-if="parsedError.generationRunId" class="meta-item">
        <span class="meta-label">Run ID:</span>
        <span class="meta-value">{{ parsedError.generationRunId }}</span>
      </span>

      <span v-if="parsedError.status" class="meta-item">
        <span class="meta-label">HTTP Status:</span>
        <span class="meta-value">{{ parsedError.status }}</span>
      </span>
    </div>
  </div>
</template>

<style scoped>
.error-panel {
  background: rgba(239, 68, 68, 0.05);
  border: 1px solid rgba(239, 68, 68, 0.25);
  box-shadow: 0 1px 3px rgba(15, 23, 42, 0.05);
  padding: var(--space-lg);
  border-radius: var(--radius-md);
}

.error-panel.is-compact {
  padding: var(--space-sm) var(--space-md);
}

.error-header {
  display: flex;
  align-items: flex-start;
  gap: var(--space-md);
}

.error-badge-icon {
  width: 34px;
  height: 34px;
  border-radius: var(--radius-sm);
  background: rgba(239, 68, 68, 0.12);
  border: 1px solid rgba(239, 68, 68, 0.30);
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.error-icon {
  width: 18px;
  height: 18px;
  color: #B91C1C;
}

.error-title-wrap {
  flex: 1;
  min-width: 0;
}

.error-title-row {
  display: flex;
  align-items: center;
  gap: var(--space-sm);
  flex-wrap: wrap;
}

.error-title {
  font-size: 14px;
  font-weight: 700;
  color: #B91C1C;
  margin: 0;
}

.error-code {
  font-size: 11px;
  font-weight: 600;
  padding: 1px 6px;
  border-radius: var(--radius-sm);
  background: rgba(239, 68, 68, 0.12);
  border: 1px solid rgba(239, 68, 68, 0.3);
  color: #B91C1C;
}

.error-message {
  font-size: 13px;
  color: var(--text-secondary);
  margin: 4px 0 0 0;
  line-height: 1.45;
}

.error-action {
  flex-shrink: 0;
}

.error-metadata {
  margin-top: var(--space-sm);
  padding-top: var(--space-xs);
  border-top: 1px solid rgba(239, 68, 68, 0.15);
  display: flex;
  flex-wrap: wrap;
  gap: var(--space-md);
  font-size: 11px;
}

.meta-item {
  display: inline-flex;
  gap: 4px;
}

.meta-label {
  color: var(--text-muted);
}

.meta-value {
  color: var(--text-secondary);
}

.text-cyan {
  color: var(--accent-primary);
}
</style>

