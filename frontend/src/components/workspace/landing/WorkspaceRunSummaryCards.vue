<script setup lang="ts">
/**
 * WorkspaceRunSummaryCards.vue
 * 4 KPI Cards for SigmaGen AW-01:
 * - Recorded Runs (total runs)
 * - Completed Runs (successful generation)
 * - Failed Runs (aborted or unverified runs)
 * - Benchmark Cases (authoritative frozen cases)
 *
 * Lineage & Integrity:
 * - Displays complete corpus metrics from useWorkspaceAnalytics.
 */
import { Layers, CheckCircle2, AlertCircle, Bookmark } from 'lucide-vue-next';

defineProps<{
  totalRuns: number;
  completedRuns: number;
  failedRuns: number;
  benchmarkCasesCount: number;
  completedPercent: number;
  failedPercent: number;
  isLoading: boolean;
}>();
</script>

<template>
  <section class="kpis-grid" aria-label="Generation Run Summary Metrics">
    <!-- Card 1: Recorded Runs -->
    <div class="kpi-card" data-testid="kpi-recorded-runs">
      <div class="kpi-top">
        <Layers class="kpi-icon text-blue" />
        <span class="kpi-label">Recorded Runs</span>
      </div>
      <div class="kpi-value text-blue" data-testid="kpi-recorded-value">
        <span v-if="isLoading" class="skeleton-val">…</span>
        <span v-else>{{ totalRuns }}</span>
      </div>
      <div class="kpi-sub">
        Complete corpus · N = {{ totalRuns }}
      </div>
    </div>

    <!-- Card 2: Completed Runs -->
    <div class="kpi-card" data-testid="kpi-completed-runs">
      <div class="kpi-top">
        <CheckCircle2 class="kpi-icon text-green" />
        <span class="kpi-label">Completed Runs</span>
      </div>
      <div class="kpi-value text-green" data-testid="kpi-completed-value">
        <span v-if="isLoading" class="skeleton-val">…</span>
        <span v-else>{{ completedRuns }}</span>
      </div>
      <div class="kpi-sub">
        {{ completedPercent }}% of corpus
      </div>
    </div>

    <!-- Card 3: Failed Runs -->
    <div class="kpi-card" data-testid="kpi-failed-runs">
      <div class="kpi-top">
        <AlertCircle class="kpi-icon text-rose" />
        <span class="kpi-label">Failed Runs</span>
      </div>
      <div class="kpi-value text-rose" data-testid="kpi-failed-value">
        <span v-if="isLoading" class="skeleton-val">…</span>
        <span v-else>{{ failedRuns }}</span>
      </div>
      <div class="kpi-sub">
        {{ failedPercent }}% of corpus
      </div>
    </div>

    <!-- Card 4: Benchmark Cases -->
    <div class="kpi-card" data-testid="kpi-benchmark-cases">
      <div class="kpi-top">
        <Bookmark class="kpi-icon text-purple" />
        <span class="kpi-label">Benchmark Cases</span>
      </div>
      <div class="kpi-value text-purple" data-testid="kpi-benchmark-value">
        <span>{{ benchmarkCasesCount }}</span>
      </div>
      <div class="kpi-sub">
        Frozen representative cases
      </div>
    </div>
  </section>
</template>

<style scoped>
.kpis-grid {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 16px;
  margin-bottom: 20px;
}

.kpi-card {
  background: rgba(246, 248, 255, 0.88);
  backdrop-filter: blur(12px);
  border: 1px solid rgba(255, 255, 255, 0.95);
  border-radius: 18px;
  padding: 20px 22px;
  box-shadow: 0 8px 24px rgba(52, 77, 133, 0.08);
  display: flex;
  flex-direction: column;
}

.kpi-top {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 8px;
}

.kpi-icon {
  width: 18px;
  height: 18px;
}

.kpi-label {
  font-size: 13px;
  font-weight: 600;
  color: #17284b;
}

.kpi-value {
  font-size: 38px;
  font-weight: 800;
  line-height: 1.15;
  margin: 4px 0 6px 0;
  letter-spacing: -1px;
}

.kpi-sub {
  font-size: 12px;
  color: #60718b;
}

.text-blue {
  color: #245ce8;
}

.text-green {
  color: #07957d;
}

.text-rose {
  color: #d34d65;
}

.text-purple {
  color: #7950c8;
}

.skeleton-val {
  opacity: 0.5;
}

@media (max-width: 1100px) {
  .kpis-grid {
    grid-template-columns: repeat(2, 1fr);
  }
}

@media (max-width: 500px) {
  .kpis-grid {
    grid-template-columns: 1fr;
    gap: 12px;
  }
  .kpi-value {
    font-size: 32px;
  }
}
</style>
