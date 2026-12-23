<script setup lang="ts">
import { ref, watch } from 'vue';
import { Search, Cpu, Clock, Calendar, CheckCircle } from 'lucide-vue-next';
import StatusBadge from '@/components/common/StatusBadge.vue';
import ErrorPanel from '@/components/common/ErrorPanel.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import LoadingSkeleton from '@/components/common/LoadingSkeleton.vue';
import PrimaryButton from '@/components/common/PrimaryButton.vue';
import PipelineStepper, { type PipelineStage } from '@/components/pipeline/PipelineStepper.vue';
import { formatTimestamp, formatDuration } from '@/utils/formatters';

export interface GenerationRunDisplay {
  id: string;
  ticketId?: string;
  caseId?: string;
  status: string;
  currentStage?: string;
  startedAt?: string;
  completedAt?: string;
  totalDurationMs?: number | null;
  ruleId?: string;
  stages?: PipelineStage[];
}

const props = withDefaults(
  defineProps<{
    runId?: string;
    loading?: boolean;
    error?: unknown;
    run?: GenerationRunDisplay | null;
  }>(),
  {
    runId: '',
    loading: false,
    error: undefined,
    run: null,
  }
);

const emit = defineEmits<{
  (e: 'lookup', runId: string): void;
}>();

const inputRunId = ref(props.runId || '');

watch(
  () => props.runId,
  (newId) => {
    inputRunId.value = newId || '';
  }
);

function handleSubmit() {
  const trimmed = inputRunId.value.trim();
  if (trimmed) {
    emit('lookup', trimmed);
  }
}
</script>

<template>
  <div class="generation-run-inspector glass-panel">
    <!-- Inspector Header & Search Bar -->
    <div class="inspector-header">
      <div class="header-title-wrap">
        <Cpu class="header-icon text-cyan" aria-hidden="true" />
        <div>
          <h3 class="inspector-title">Generation Run Inspector</h3>
          <p class="inspector-desc text-dim">
            Inspect the 12-stage AI detection engineering pipeline execution
          </p>
        </div>
      </div>

      <!-- Run ID Lookup Form -->
      <form class="lookup-form" @submit.prevent="handleSubmit">
        <div class="input-wrap">
          <Search class="input-icon text-muted" aria-hidden="true" />
          <input
            v-model="inputRunId"
            type="text"
            class="lookup-input font-mono"
            placeholder="Enter Generation Run ID..."
            aria-label="Generation Run ID input"
          />
        </div>
        <PrimaryButton type="submit" :loading="props.loading">
          Inspect
        </PrimaryButton>
      </form>
    </div>

    <!-- Quick Selection Slot -->
    <div v-if="$slots['recent-runs']" class="recent-runs-slot">
      <slot name="recent-runs" />
    </div>

    <!-- Body States -->
    <div class="inspector-body">
      <!-- Loading State -->
      <div v-if="props.loading" class="inspector-loading">
        <LoadingSkeleton variant="card" />
        <LoadingSkeleton variant="text" :lines="3" />
      </div>

      <!-- Error State -->
      <div v-else-if="props.error" class="inspector-error">
        <ErrorPanel :error="props.error" title="Pipeline Inspection Error" />
      </div>

      <!-- Empty State -->
      <div v-else-if="!props.run" class="inspector-empty">
        <EmptyState
          title="No Generation Run Loaded"
          description="Enter a Generation Run ID above to inspect stage transitions and pipeline provenance."
          :icon="Cpu"
        />
      </div>

      <!-- Run Detail Presentation -->
      <div v-else class="inspector-content">
        <!-- Run Overview Grid -->
        <div class="run-overview-grid">
          <div class="overview-item">
            <span class="overview-label text-dim">Run ID</span>
            <span class="overview-val font-mono text-cyan">{{ props.run.id }}</span>
          </div>

          <div class="overview-item">
            <span class="overview-label text-dim">Overall Status</span>
            <StatusBadge :status="props.run.status" size="sm" />
          </div>

          <div v-if="props.run.ticketId" class="overview-item">
            <span class="overview-label text-dim">Associated Ticket</span>
            <span class="overview-val font-mono">{{ props.run.ticketId }}</span>
          </div>

          <div v-if="props.run.caseId" class="overview-item">
            <span class="overview-label text-dim">Baseline Case</span>
            <span class="overview-val font-mono">{{ props.run.caseId }}</span>
          </div>

          <div class="overview-item">
            <span class="overview-label text-dim">Started At</span>
            <span class="overview-val font-mono text-muted">
              {{ formatTimestamp(props.run.startedAt) }}
            </span>
          </div>

          <div class="overview-item">
            <span class="overview-label text-dim">Total Duration</span>
            <span class="overview-val font-mono">
              {{ formatDuration(props.run.totalDurationMs) }}
            </span>
          </div>
        </div>

        <!-- 12-Stage Pipeline Stepper -->
        <div class="inspector-stepper-wrap">
          <div class="stepper-header text-dim font-mono">12-STAGE PIPELINE TRANSITIONS:</div>
          <PipelineStepper
            :stages="props.run.stages || []"
            :active-stage-name="props.run.currentStage"
          />
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.generation-run-inspector {
  padding: var(--space-xl);
  display: flex;
  flex-direction: column;
  gap: var(--space-lg);
  border-radius: var(--radius-lg);
}

.inspector-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-lg);
  flex-wrap: wrap;
  padding-bottom: var(--space-md);
  border-bottom: 1px solid rgba(148, 163, 184, 0.1);
}

.header-title-wrap {
  display: flex;
  align-items: center;
  gap: var(--space-sm);
}

.header-icon {
  width: 24px;
  height: 24px;
}

.inspector-title {
  font-size: 16px;
  font-weight: 600;
  margin: 0;
  color: var(--color-text-primary);
}

.inspector-desc {
  font-size: 12px;
  margin: 2px 0 0 0;
}

.lookup-form {
  display: flex;
  align-items: center;
  gap: var(--space-xs);
  flex-wrap: wrap;
}

.input-wrap {
  position: relative;
  display: flex;
  align-items: center;
  min-width: 260px;
}

.input-icon {
  position: absolute;
  left: 10px;
  width: 14px;
  height: 14px;
  pointer-events: none;
}

.lookup-input {
  width: 100%;
  height: 38px;
  padding: 0 12px 0 32px;
  background: rgba(15, 23, 42, 0.6);
  border: 1px solid var(--border-default);
  border-radius: var(--radius-md);
  color: var(--color-text-primary);
  font-size: 12px;
  outline: none;
  transition: all var(--transition-fast);
}

.lookup-input:focus {
  border-color: var(--border-highlight);
  box-shadow: 0 0 14px rgba(139, 92, 246, 0.2);
}

.recent-runs-slot {
  display: flex;
  align-items: center;
  gap: var(--space-xs);
}

.inspector-body {
  min-height: 180px;
}

.inspector-loading {
  display: flex;
  flex-direction: column;
  gap: var(--space-md);
}

.run-overview-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: var(--space-md);
  padding: var(--space-md);
  background: rgba(11, 16, 36, 0.6);
  border-radius: var(--radius-md);
  border: 1px solid rgba(148, 163, 184, 0.08);
  margin-bottom: var(--space-lg);
}

.overview-item {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.overview-label {
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
}

.overview-val {
  font-size: 13px;
  font-weight: 500;
  color: var(--color-text-primary);
  word-break: break-all;
}

.inspector-stepper-wrap {
  display: flex;
  flex-direction: column;
  gap: var(--space-xs);
}

.stepper-header {
  font-size: 11px;
  letter-spacing: 0.05em;
}
</style>

