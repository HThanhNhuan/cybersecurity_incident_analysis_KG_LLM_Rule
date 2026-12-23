<script setup lang="ts">
import { computed } from 'vue';
import { HelpCircle, CheckCircle2, AlertTriangle, AlertOctagon, ShieldAlert } from 'lucide-vue-next';
import StatusBadge from '@/components/common/StatusBadge.vue';
import LoadingSkeleton from '@/components/common/LoadingSkeleton.vue';
import EmptyState from '@/components/common/EmptyState.vue';

const props = withDefaults(
  defineProps<{
    tp?: number | null;
    fp?: number | null;
    tn?: number | null;
    fn?: number | null;
    groundTruthAvailable: boolean;
    evaluationStatus?: string | null;
    leakageStatus?: string | null;
    isPartial?: boolean;
    isFailed?: boolean;
    loading?: boolean;
  }>(),
  {
    tp: null,
    fp: null,
    tn: null,
    fn: null,
    groundTruthAvailable: false,
    evaluationStatus: null,
    leakageStatus: null,
    isPartial: false,
    isFailed: false,
    loading: false,
  }
);

const effectivePartial = computed<boolean>(() => {
  if (props.isPartial) return true;
  const s = (props.evaluationStatus || '').toUpperCase();
  return s === 'PARTIAL' || s === 'PARTIALLY_EVALUATED' || s === 'INCOMPLETE';
});

const effectiveFailed = computed<boolean>(() => {
  if (props.isFailed) return true;
  const s = (props.evaluationStatus || '').toUpperCase();
  return s === 'FAILED' || s === 'EVALUATION_FAILED';
});

const effectiveLeakageConfirmed = computed<boolean>(() => {
  const l = (props.leakageStatus || '').toUpperCase();
  return l === 'LEAKAGE_CONFIRMED';
});

const effectiveLeakageUnresolved = computed<boolean>(() => {
  const l = (props.leakageStatus || '').toUpperCase();
  return l === 'UNRESOLVED';
});

const matrixBadgeStatus = computed<string>(() => {
  if (!props.groundTruthAvailable) return 'GROUND_TRUTH_UNAVAILABLE';
  if (effectiveFailed.value || effectiveLeakageConfirmed.value) return 'FAILED';
  if (effectivePartial.value || effectiveLeakageUnresolved.value) return 'WARN';
  return 'PASS';
});

const matrixBadgeLabel = computed<string>(() => {
  if (!props.groundTruthAvailable) return 'GROUND TRUTH UNAVAILABLE';
  if (effectiveFailed.value) return 'EVALUATION FAILED / NOT VERIFIED';
  if (effectiveLeakageConfirmed.value) return 'LEAKAGE CONFIRMED / COMPROMISED';
  if (effectivePartial.value) return 'PARTIAL / NOT VERIFIED';
  if (effectiveLeakageUnresolved.value) return 'UNRESOLVED LEAKAGE / DIAGNOSTIC';
  return 'GROUND TRUTH AVAILABLE';
});

// Format cell value: null !== 0, 0 is a valid scientific number
function formatCellValue(val?: number | null): string {
  if (val === null || val === undefined) return '—';
  return String(val);
}

const totalEvaluated = computed<number | null>(() => {
  if (
    props.tp === null ||
    props.fp === null ||
    props.tn === null ||
    props.fn === null
  ) {
    return null;
  }
  return props.tp + props.fp + props.tn + props.fn;
});
</script>

<template>
  <div class="confusion-matrix-container glass-panel">
    <!-- Header -->
    <div class="matrix-header">
      <div class="header-title-wrap">
        <ShieldAlert class="header-icon text-cyan" aria-hidden="true" />
        <div>
          <h4 class="matrix-title">2x2 Telemetry Confusion Matrix</h4>
          <p class="matrix-subtitle text-dim">
            Empirical telemetry evaluation against authoritative benchmark ground truth
          </p>
        </div>
      </div>

      <div class="header-status">
        <StatusBadge
          :status="matrixBadgeStatus"
          :label="matrixBadgeLabel"
          size="sm"
        />
      </div>
    </div>

    <!-- Notice strip if confirmed leakage -->
    <div
      v-if="effectiveLeakageConfirmed && props.groundTruthAvailable"
      class="matrix-notice-strip strip-failed font-mono"
      data-testid="matrix-leakage-confirmed-notice"
    >
      <AlertOctagon class="w-4 h-4 text-red flex-shrink-0" aria-hidden="true" />
      <span>DATA LEAKAGE CONFIRMED — Benchmark corpus contains observables overlapping with generation inputs. Matrix represents compromised evaluation.</span>
    </div>

    <!-- Notice strip if unresolved leakage -->
    <div
      v-else-if="effectiveLeakageUnresolved && props.groundTruthAvailable && !effectivePartial"
      class="matrix-notice-strip strip-partial font-mono"
      data-testid="matrix-leakage-unresolved-notice"
    >
      <AlertTriangle class="w-4 h-4 text-amber flex-shrink-0" aria-hidden="true" />
      <span>UNRESOLVED LEAKAGE — Historical exposure status is unresolved. Matrix counts represent diagnostic calibration rather than clean benchmark evidence.</span>
    </div>

    <!-- Notice strip if partial -->
    <div
      v-else-if="effectivePartial && props.groundTruthAvailable"
      class="matrix-notice-strip strip-partial font-mono"
      data-testid="matrix-partial-notice"
    >
      <AlertTriangle class="w-4 h-4 text-amber flex-shrink-0" aria-hidden="true" />
      <span>PARTIAL / NOT VERIFIED — Intermediate recorded counts only. Derived scientific metrics are withheld until full evaluation completes.</span>
    </div>

    <!-- Notice strip if failed -->
    <div
      v-else-if="effectiveFailed && props.groundTruthAvailable"
      class="matrix-notice-strip strip-failed font-mono"
      data-testid="matrix-failed-notice"
    >
      <AlertOctagon class="w-4 h-4 text-red flex-shrink-0" aria-hidden="true" />
      <span>EVALUATION FAILED — Execution terminated with error. Matrix counts are unverified and derived metrics are withheld.</span>
    </div>

    <!-- Body Container -->
    <div class="matrix-body">
      <!-- Loading State -->
      <div v-if="props.loading" class="matrix-loading">
        <LoadingSkeleton variant="card" />
      </div>

      <!-- Ground Truth Unavailable State -->
      <div v-else-if="!props.groundTruthAvailable" class="gt-unavailable-panel">
        <EmptyState
          title="Ground Truth Unavailable"
          description="A 2x2 confusion matrix cannot be calculated because this rule does not have authoritative benchmark ground truth telemetry annotations."
          :icon="HelpCircle"
        />
      </div>

      <!-- 2x2 Grid Presentation -->
      <div v-else class="matrix-grid-wrapper">
        <!-- Axis Layout Container -->
        <div class="matrix-axes-layout">
          <!-- Top Horizontal Axis: Predicted -->
          <div class="axis-predicted">
            <span class="axis-main-label font-mono text-dim">PREDICTED BY SIGMA RULE</span>
            <div class="axis-predicted-labels">
              <span class="axis-col-label font-mono text-muted">PREDICTED POSITIVE (MATCH)</span>
              <span class="axis-col-label font-mono text-muted">PREDICTED NEGATIVE (NO MATCH)</span>
            </div>
          </div>

          <!-- Middle Row: Vertical Axis + 2x2 Quadrants -->
          <div class="matrix-row-layout">
            <!-- Left Vertical Axis: Actual -->
            <div class="axis-actual">
              <div class="axis-vertical-label font-mono text-dim">
                <span>ACTUAL (GROUND TRUTH)</span>
              </div>
              <div class="axis-actual-labels">
                <span class="axis-row-label font-mono text-muted">ACTUAL ATTACK</span>
                <span class="axis-row-label font-mono text-muted">ACTUAL BENIGN</span>
              </div>
            </div>

            <!-- The 2x2 Quadrants Grid -->
            <div class="matrix-cells-grid">
              <!-- Cell 1: True Positive (TP) -->
              <div class="cell cell-tp" :class="{ 'is-null': props.tp === null }">
                <div class="cell-header">
                  <span class="cell-abbr font-mono">TP</span>
                  <span class="cell-desc">True Positive</span>
                </div>
                <div class="cell-value font-mono">
                  {{ formatCellValue(props.tp) }}
                </div>
                <div class="cell-meta text-dim font-mono">
                  Correct Detection
                </div>
              </div>

              <!-- Cell 2: False Negative (FN) -->
              <div class="cell cell-fn" :class="{ 'is-null': props.fn === null }">
                <div class="cell-header">
                  <span class="cell-abbr font-mono">FN</span>
                  <span class="cell-desc">False Negative</span>
                </div>
                <div class="cell-value font-mono">
                  {{ formatCellValue(props.fn) }}
                </div>
                <div class="cell-meta text-dim font-mono">
                  Missed Attack
                </div>
              </div>

              <!-- Cell 3: False Positive (FP) -->
              <div class="cell cell-fp" :class="{ 'is-null': props.fp === null }">
                <div class="cell-header">
                  <span class="cell-abbr font-mono">FP</span>
                  <span class="cell-desc">False Positive</span>
                </div>
                <div class="cell-value font-mono">
                  {{ formatCellValue(props.fp) }}
                </div>
                <div class="cell-meta text-dim font-mono">
                  False Alarm
                </div>
              </div>

              <!-- Cell 4: True Negative (TN) -->
              <div class="cell cell-tn" :class="{ 'is-null': props.tn === null }">
                <div class="cell-header">
                  <span class="cell-abbr font-mono">TN</span>
                  <span class="cell-desc">True Negative</span>
                </div>
                <div class="cell-value font-mono">
                  {{ formatCellValue(props.tn) }}
                </div>
                <div class="cell-meta text-dim font-mono">
                  Correct Rejection
                </div>
              </div>
            </div>
          </div>
        </div>

        <!-- Summary Footer -->
        <div class="matrix-footer font-mono text-dim">
          <span>Evaluated Sample Total:</span>
          <span class="text-primary font-mono">
            {{ totalEvaluated !== null ? `${totalEvaluated} events` : '—' }}
          </span>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.confusion-matrix-container {
  overflow: hidden;
  border-radius: var(--radius-lg);
  display: flex;
  flex-direction: column;
}

.matrix-notice-strip {
  display: flex;
  align-items: center;
  gap: var(--space-sm);
  padding: 10px 18px;
  font-size: 0.75rem;
  font-weight: 500;
  border-bottom: 1px solid var(--border-default);
}

.matrix-notice-strip.strip-partial {
  background: rgba(245, 158, 11, 0.12);
  color: var(--amber);
  border-color: rgba(245, 158, 11, 0.3);
}

.matrix-notice-strip.strip-failed {
  background: rgba(239, 68, 68, 0.12);
  color: var(--rose);
  border-color: rgba(239, 68, 68, 0.3);
}

.matrix-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 14px 18px;
  background: rgba(11, 16, 36, 0.85);
  border-bottom: 1px solid var(--border-default);
  gap: var(--space-md);
  flex-wrap: wrap;
}

.header-title-wrap {
  display: flex;
  align-items: center;
  gap: 10px;
}

.header-icon {
  width: 20px;
  height: 20px;
}

.matrix-title {
  font-size: 15px;
  font-weight: 600;
  color: var(--color-text-primary);
  margin: 0;
}

.matrix-subtitle {
  font-size: 12px;
  margin: 2px 0 0 0;
}

.matrix-body {
  padding: var(--space-lg);
}

.matrix-loading {
  padding: var(--space-md);
}

.gt-unavailable-panel {
  padding: var(--space-md) 0;
}

.matrix-grid-wrapper {
  display: flex;
  flex-direction: column;
  gap: var(--space-md);
}

.matrix-axes-layout {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

/* Horizontal Predicted Axis */
.axis-predicted {
  margin-left: 120px;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 4px;
}

.axis-main-label {
  font-size: 11px;
  letter-spacing: 0.08em;
}

.axis-predicted-labels {
  display: grid;
  grid-template-columns: 1fr 1fr;
  width: 100%;
  text-align: center;
  gap: 12px;
}

.axis-col-label {
  font-size: 10px;
  letter-spacing: 0.04em;
}

/* Row Layout */
.matrix-row-layout {
  display: flex;
  gap: 12px;
}

/* Vertical Actual Axis */
.axis-actual {
  display: flex;
  align-items: center;
  gap: 8px;
  width: 110px;
  flex-shrink: 0;
}

.axis-vertical-label {
  writing-mode: vertical-rl;
  transform: rotate(180deg);
  font-size: 11px;
  letter-spacing: 0.08em;
  text-align: center;
}

.axis-actual-labels {
  display: flex;
  flex-direction: column;
  justify-content: space-around;
  height: 100%;
  text-align: right;
  gap: 12px;
}

.axis-row-label {
  font-size: 10px;
  letter-spacing: 0.04em;
  padding: 10px 0;
}

/* 2x2 Cells Grid */
.matrix-cells-grid {
  flex: 1;
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 12px;
}

.cell {
  padding: 16px;
  border-radius: var(--radius-md);
  border: 1px solid transparent;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  min-height: 110px;
  transition: all var(--transition-fast);
}

.cell.is-null {
  opacity: 0.7;
}

.cell-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.cell-abbr {
  font-size: 14px;
  font-weight: 700;
}

.cell-desc {
  font-size: 11px;
  color: var(--color-text-muted);
}

.cell-value {
  font-size: 28px;
  font-weight: 700;
  margin: 6px 0;
}

.cell-meta {
  font-size: 10px;
}

/* Quadrant Styles */
.cell-tp {
  background: rgba(34, 197, 94, 0.12);
  border-color: rgba(34, 197, 94, 0.4);
  color: #4ADE80;
}

.cell-tp .cell-value {
  color: #86EFAC;
}

.cell-fp {
  background: rgba(239, 68, 68, 0.12);
  border-color: rgba(239, 68, 68, 0.4);
  color: #F87171;
}

.cell-fp .cell-value {
  color: #FCA5A5;
}

.cell-tn {
  background: rgba(20, 184, 166, 0.12);
  border-color: rgba(20, 184, 166, 0.4);
  color: #2DD4BF;
}

.cell-tn .cell-value {
  color: #5EEAD4;
}

.cell-fn {
  background: rgba(245, 158, 11, 0.12);
  border-color: rgba(245, 158, 11, 0.4);
  color: #FBBF24;
}

.cell-fn .cell-value {
  color: #FDE68A;
}

.matrix-footer {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  font-size: 11px;
  padding-top: var(--space-sm);
  border-top: 1px solid rgba(148, 163, 184, 0.08);
}
</style>

