<script setup lang="ts">
/**
 * Generation Outcomes by Architecture Component
 * Milestone: SIGMAGEN_DASHBOARD_V05_ANALYTICS_EXTENSION
 *
 * Requirements:
 * - Grouped vertical bar chart (Completed in emerald green, Failed in coral red).
 * - Exact verified run counts aggregated from authoritative backend API (GET /api/v1/generation-runs).
 * - Verified pagination completeness check against backend total.
 * - Non-terminal status and unknown architecture disclosure.
 * - Integer Y-axis ticks, subtle dashed grid lines, accessible tooltips.
 * - Strict non-controlled operational notice (not a claim of detection effectiveness superiority).
 */
import { computed, onMounted, ref } from 'vue';
import { generationService } from '@/services/generationService';
import type { GenerationRunResponse } from '@/types/generation';
import { BarChart3, AlertCircle, RefreshCw, Info } from 'lucide-vue-next';

interface ArchitectureAggregation {
  architecture: string;
  displayName: string;
  completed: number;
  failed: number;
  other: number;
  total: number;
  completedPercent: string;
  failedPercent: string;
}

const runs = ref<GenerationRunResponse[]>([]);
const totalExpected = ref<number | null>(null);
const loading = ref(true);
const error = ref<string | null>(null);
const activeTooltip = ref<{
  arch: string;
  status: 'completed' | 'failed' | 'total';
  count: number;
  pct: string;
  x: number;
  y: number;
} | null>(null);

async function loadCorpusData(): Promise<void> {
  loading.value = true;
  error.value = null;
  try {
    let offset = 0;
    const limit = 100;
    let all: GenerationRunResponse[] = [];
    let reportedTotal = 0;

    while (true) {
      const res = await generationService.listRuns({ limit, offset });
      reportedTotal = res.total;
      all = all.concat(res.items);
      if (all.length >= reportedTotal || res.items.length === 0) {
        break;
      }
      offset += res.items.length;
    }

    runs.value = all;
    totalExpected.value = reportedTotal;
  } catch (e) {
    error.value = e instanceof Error ? e.message : 'Failed to load corpus generation outcomes';
    runs.value = [];
  } finally {
    loading.value = false;
  }
}

// Completeness verification
const isComplete = computed(() => {
  if (totalExpected.value === null) return false;
  return runs.value.length === totalExpected.value;
});

// Aggregate runs by architecture
const aggregations = computed<ArchitectureAggregation[]>(() => {
  if (!runs.value.length) return [];

  const map = new Map<string, { completed: number; failed: number; other: number; total: number }>();

  for (const r of runs.value) {
    const archKey = (r.generation_architecture || r.mode || 'UNKNOWN').trim().toUpperCase();
    const st = (r.status || 'UNKNOWN').trim().toUpperCase();

    let entry = map.get(archKey);
    if (!entry) {
      entry = { completed: 0, failed: 0, other: 0, total: 0 };
      map.set(archKey, entry);
    }

    entry.total++;
    if (st === 'COMPLETED') {
      entry.completed++;
    } else if (st === 'FAILED') {
      entry.failed++;
    } else {
      entry.other++;
    }
  }

  // Pre-sort architectures logically: KG_ASSISTED, FLAT_RETRIEVAL_NO_KG, then others
  const order = ['KG_ASSISTED', 'FLAT_RETRIEVAL_NO_KG', 'FROZEN_DEMO'];
  const keys = Array.from(map.keys()).sort((a, b) => {
    const ia = order.indexOf(a);
    const ib = order.indexOf(b);
    if (ia !== -1 && ib !== -1) return ia - ib;
    if (ia !== -1) return -1;
    if (ib !== -1) return 1;
    return a.localeCompare(b);
  });

  return keys.map((k) => {
    const data = map.get(k)!;
    const cPct = data.total > 0 ? `${((data.completed / data.total) * 100).toFixed(1)}%` : '0%';
    const fPct = data.total > 0 ? `${((data.failed / data.total) * 100).toFixed(1)}%` : '0%';
    let displayName = k;
    if (k === 'KG_ASSISTED') displayName = 'KG_ASSISTED';
    else if (k === 'FLAT_RETRIEVAL_NO_KG') displayName = 'FLAT_RETRIEVAL_NO_KG';
    else if (k === 'FROZEN_DEMO') displayName = 'FROZEN_DEMO (Baseline)';

    return {
      architecture: k,
      displayName,
      completed: data.completed,
      failed: data.failed,
      other: data.other,
      total: data.total,
      completedPercent: cPct,
      failedPercent: fPct,
    };
  });
});

// Corpus totals
const corpusTotal = computed(() => runs.value.length);
const corpusCompleted = computed(() => runs.value.filter((r) => (r.status || '').toUpperCase() === 'COMPLETED').length);
const corpusFailed = computed(() => runs.value.filter((r) => (r.status || '').toUpperCase() === 'FAILED').length);
const corpusAbstained = computed(() => runs.value.filter((r) => (r.status || '').toUpperCase() === 'ABSTAINED').length);
const corpusRunning = computed(() => runs.value.filter((r) => (r.status || '').toUpperCase() === 'RUNNING').length);
const corpusOther = computed(() =>
  runs.value.filter((r) => !['COMPLETED', 'FAILED', 'ABSTAINED', 'RUNNING'].includes((r.status || '').toUpperCase())).length
);

// Chart sizing & scale calculations
const chartMax = computed(() => {
  if (!aggregations.value.length) return 30;
  let max = 0;
  for (const a of aggregations.value) {
    if (a.completed > max) max = a.completed;
    if (a.failed > max) max = a.failed;
  }
  // Round up to nearest multiple of 5 with headroom
  return Math.ceil((max + 2) / 5) * 5;
});

const yTicks = computed(() => {
  const max = chartMax.value;
  const step = max > 20 ? 5 : 2;
  const ticks: number[] = [];
  for (let v = 0; v <= max; v += step) {
    ticks.push(v);
  }
  return ticks;
});

// SVG dimensions
const SVG_WIDTH = 1200;
const SVG_HEIGHT = 320;
const PADDING = { top: 30, right: 40, bottom: 65, left: 65 };
const PLOT_WIDTH = SVG_WIDTH - PADDING.left - PADDING.right;
const PLOT_HEIGHT = SVG_HEIGHT - PADDING.top - PADDING.bottom;

function getY(val: number): number {
  return PADDING.top + PLOT_HEIGHT - (val / chartMax.value) * PLOT_HEIGHT;
}

function getBarHeight(val: number): number {
  return (val / chartMax.value) * PLOT_HEIGHT;
}

// Tooltip handler
function showTooltip(arch: string, status: 'completed' | 'failed' | 'total', count: number, pct: string, event: MouseEvent | FocusEvent): void {
  const target = event.currentTarget as HTMLElement | SVGElement;
  const rect = target.getBoundingClientRect();
  activeTooltip.value = {
    arch,
    status,
    count,
    pct,
    x: rect.left + rect.width / 2,
    y: rect.top - 10,
  };
}

function hideTooltip(): void {
  activeTooltip.value = null;
}

onMounted(() => {
  loadCorpusData();
});
</script>

<template>
  <section
    class="generation-outcomes-card sf-card"
    aria-labelledby="outcomes-heading"
    data-testid="generation-outcomes-section"
  >
    <!-- Header Block -->
    <div class="outcomes-header">
      <div class="outcomes-header-titles">
        <div class="outcomes-eyebrow-row">
          <BarChart3 class="w-4 h-4 text-blue" aria-hidden="true" />
          <span class="outcomes-eyebrow">SIGMAGEN / OPERATIONAL ANALYTICS</span>
        </div>
        <h2 id="outcomes-heading" class="outcomes-title sf-h2">
          Generation Outcomes by Architecture
        </h2>
        <p class="outcomes-subtitle">
          Operational execution outcomes by architecture. Not a controlled scientific comparison of detection effectiveness.
        </p>
      </div>

      <!-- Scope Badge & Refresh Action -->
      <div class="outcomes-meta-cluster">
        <div class="scope-pill font-mono" :class="{ 'is-complete': isComplete, 'is-incomplete': !isComplete }">
          <span v-if="loading">Verifying corpus…</span>
          <span v-else-if="isComplete">{{ corpusTotal }} runs verified (Complete corpus)</span>
          <span v-else>INCOMPLETE ({{ runs.length }} of {{ totalExpected ?? '?' }})</span>
        </div>
        <button
          type="button"
          class="chart-refresh-btn"
          title="Refresh architecture outcomes"
          aria-label="Refresh generation outcomes"
          :disabled="loading"
          @click="loadCorpusData"
        >
          <RefreshCw class="w-3.5 h-3.5" :class="{ 'spin-slow': loading }" aria-hidden="true" />
        </button>
      </div>
    </div>

    <!-- Error State -->
    <div v-if="error" class="chart-error-banner" role="alert" data-testid="outcomes-error">
      <AlertCircle class="w-4 h-4 text-rose" aria-hidden="true" />
      <span>Error loading generation outcomes: {{ error }}</span>
      <button type="button" class="error-retry-btn font-mono" @click="loadCorpusData">Retry</button>
    </div>

    <!-- Loading State -->
    <div v-else-if="loading" class="chart-loading-state" role="status">
      <div class="loading-pulse-box"></div>
      <p class="loading-text sf-meta">Aggregating operational generation outcomes across all architectures…</p>
    </div>

    <!-- Empty State -->
    <div v-else-if="!aggregations.length" class="chart-empty-state" data-testid="outcomes-empty">
      <Info class="w-5 h-5 text-slate" aria-hidden="true" />
      <p>No generation runs recorded in the database.</p>
    </div>

    <!-- SVG Grouped Bar Chart -->
    <div v-else class="chart-canvas-container" data-testid="outcomes-chart-canvas">
      <!-- Legend Bar -->
      <div class="chart-legend-bar" role="navigation" aria-label="Chart legend">
        <div class="legend-item font-mono">
          <span class="legend-swatch swatch-completed" aria-hidden="true"></span>
          <span class="legend-label">COMPLETED</span>
          <span class="legend-count">({{ corpusCompleted }})</span>
        </div>
        <div class="legend-item font-mono">
          <span class="legend-swatch swatch-failed" aria-hidden="true"></span>
          <span class="legend-label">FAILED</span>
          <span class="legend-count">({{ corpusFailed }})</span>
        </div>
        <div v-if="corpusAbstained > 0" class="legend-item font-mono">
          <span class="legend-swatch" style="background: #d97706" aria-hidden="true"></span>
          <span class="legend-label">ABSTAINED</span>
          <span class="legend-count">({{ corpusAbstained }})</span>
        </div>
        <div v-if="corpusRunning > 0" class="legend-item font-mono">
          <span class="legend-swatch" style="background: #4f67d8" aria-hidden="true"></span>
          <span class="legend-label">RUNNING</span>
          <span class="legend-count">({{ corpusRunning }})</span>
        </div>
        <div v-if="corpusOther > 0" class="legend-item font-mono">
          <span class="legend-swatch swatch-other" aria-hidden="true"></span>
          <span class="legend-label">OTHER</span>
          <span class="legend-count">({{ corpusOther }})</span>
        </div>
        <div class="legend-total-tag font-mono">
          <span>Corpus Total: {{ corpusTotal }} Runs</span>
        </div>
      </div>

      <!-- Native Responsive SVG Chart -->
      <svg
        class="outcomes-bar-chart-svg"
        viewBox="0 0 1200 320"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        preserveAspectRatio="xMidYMid meet"
        role="img"
        aria-label="Grouped bar chart showing generation execution outcomes by architecture"
      >
        <!-- Horizontal Subtle Grid Lines & Y-Axis Labels -->
        <g class="chart-grid-group" aria-hidden="true">
          <template v-for="tick in yTicks" :key="tick">
            <line
              :x1="PADDING.left"
              :y1="getY(tick)"
              :x2="SVG_WIDTH - PADDING.right"
              :y2="getY(tick)"
              stroke="#E2E8F0"
              stroke-dasharray="4 4"
              stroke-width="1"
            />
            <text
              :x="PADDING.left - 12"
              :y="getY(tick) + 4"
              text-anchor="end"
              class="axis-tick-text font-mono"
            >
              {{ tick }}
            </text>
          </template>

          <!-- Axes Base Lines -->
          <line
            :x1="PADDING.left"
            :y1="getY(0)"
            :x2="SVG_WIDTH - PADDING.right"
            :y2="getY(0)"
            stroke="#94A3B8"
            stroke-width="1.5"
          />
          <line
            :x1="PADDING.left"
            :y1="PADDING.top"
            :x2="PADDING.left"
            :y2="getY(0)"
            stroke="#94A3B8"
            stroke-width="1.5"
          />
          <text
            :x="PADDING.left + 8"
            :y="PADDING.top - 10"
            class="axis-title-text font-mono"
          >
            Run count
          </text>
        </g>

        <!-- Architecture Groups & Bars -->
        <g class="chart-bars-group">
          <template v-for="(agg, idx) in aggregations" :key="agg.architecture">
            <!-- Group Center Calculation -->
            <!-- We distribute the groups evenly across PLOT_WIDTH -->
            <!-- Group width is ~180px, bar width is 48px, gap is 12px -->
            <g
              :transform="`translate(${PADDING.left + ((idx + 0.5) * (PLOT_WIDTH / aggregations.length))}, 0)`"
              class="architecture-bar-group"
              :data-testid="`bar-group-${agg.architecture}`"
            >
              <!-- Completed Bar (Emerald Green) -->
              <rect
                :x="-54"
                :y="getY(agg.completed)"
                width="48"
                :height="getBarHeight(agg.completed)"
                rx="6"
                class="bar-rect bar-completed"
                role="button"
                tabindex="0"
                :aria-label="`${agg.architecture}: ${agg.completed} completed (${agg.completedPercent})`"
                @mouseenter="showTooltip(agg.architecture, 'completed', agg.completed, agg.completedPercent, $event)"
                @mouseleave="hideTooltip"
                @focus="showTooltip(agg.architecture, 'completed', agg.completed, agg.completedPercent, $event)"
                @blur="hideTooltip"
              />
              <!-- Count Above Completed Bar -->
              <text
                v-if="agg.completed > 0"
                :x="-30"
                :y="getY(agg.completed) - 6"
                text-anchor="middle"
                class="bar-count-label text-emerald font-mono"
              >
                {{ agg.completed }}
              </text>

              <!-- Failed Bar (Coral Red) -->
              <rect
                :x="6"
                :y="getY(agg.failed)"
                width="48"
                :height="getBarHeight(agg.failed)"
                rx="6"
                class="bar-rect bar-failed"
                role="button"
                tabindex="0"
                :aria-label="`${agg.architecture}: ${agg.failed} failed (${agg.failedPercent})`"
                @mouseenter="showTooltip(agg.architecture, 'failed', agg.failed, agg.failedPercent, $event)"
                @mouseleave="hideTooltip"
                @focus="showTooltip(agg.architecture, 'failed', agg.failed, agg.failedPercent, $event)"
                @blur="hideTooltip"
              />
              <!-- Count Above Failed Bar -->
              <text
                v-if="agg.failed > 0"
                :x="30"
                :y="getY(agg.failed) - 6"
                text-anchor="middle"
                class="bar-count-label text-rose font-mono"
              >
                {{ agg.failed }}
              </text>

              <!-- Architecture Label Below X Axis -->
              <text
                :x="0"
                :y="getY(0) + 24"
                text-anchor="middle"
                class="arch-label-text font-mono"
              >
                {{ agg.displayName }}
              </text>
              <text
                :x="0"
                :y="getY(0) + 40"
                text-anchor="middle"
                class="arch-subtotal-text font-mono"
              >
                Total: {{ agg.total }} runs ({{ agg.completedPercent }} completion rate)
              </text>
            </g>
          </template>
        </g>
      </svg>
    </div>

    <!-- Mandatory Scientific Limitations Caption -->
    <div class="outcomes-footer-caption" data-testid="outcomes-caption">
      <span class="caption-lead">Notice:</span>
      <span class="caption-text">
        Operational execution outcomes by architecture. Not a controlled scientific comparison of detection effectiveness.
      </span>
      <span class="caption-extra">
        Different architectures reflect varying pipeline telemetry corpus sizes. Detection quality benchmarks are reported separately in Research Benchmark.
      </span>
    </div>
  </section>
</template>

<style scoped>
.generation-outcomes-card {
  width: 100%;
  background: rgba(255, 255, 255, 0.84);
  backdrop-filter: blur(24px);
  -webkit-backdrop-filter: blur(24px);
  border: 1px solid rgba(255, 255, 255, 0.95);
  border-radius: 20px;
  padding: 20px 24px;
  box-shadow: 0 8px 30px rgba(24, 48, 91, 0.08);
  box-sizing: border-box;
  display: flex;
  flex-direction: column;
  gap: 16px;
  margin-top: 14px;
  margin-bottom: 4px;
}

/* Header */
.outcomes-header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 16px;
  border-bottom: 1px solid rgba(226, 232, 240, 0.8);
  padding-bottom: 12px;
}

.outcomes-header-titles {
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.outcomes-eyebrow-row {
  display: flex;
  align-items: center;
  gap: 6px;
}

.outcomes-eyebrow {
  font-size: 11px;
  font-weight: 750;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: #2563eb;
}

.outcomes-title {
  font-size: 19px;
  font-weight: 850;
  color: #0b1d43;
  margin: 0;
  line-height: 1.25;
}

.outcomes-subtitle {
  font-size: 12.5px;
  font-weight: 500;
  color: #475569;
  margin: 0;
}

.outcomes-meta-cluster {
  display: flex;
  align-items: center;
  gap: 8px;
}

.scope-pill {
  font-size: 11px;
  font-weight: 700;
  padding: 4px 10px;
  border-radius: 9999px;
  white-space: nowrap;
}

.scope-pill.is-complete {
  background: rgba(16, 185, 129, 0.1);
  border: 1px solid rgba(16, 185, 129, 0.3);
  color: #047857;
}

.scope-pill.is-incomplete {
  background: rgba(245, 158, 11, 0.1);
  border: 1px solid rgba(245, 158, 11, 0.3);
  color: #b45309;
}

.chart-refresh-btn {
  background: #ffffff;
  border: 1px solid #cbd5e1;
  border-radius: 8px;
  padding: 6px;
  color: #475569;
  cursor: pointer;
  display: flex;
  align-items: center;
  justify-content: center;
  transition: all 0.2s ease;
}

.chart-refresh-btn:hover:not(:disabled) {
  background: #f8fafc;
  color: #0b1d43;
}

.spin-slow {
  animation: spin 1.2s linear infinite;
}

@keyframes spin {
  100% {
    transform: rotate(360deg);
  }
}

/* Error State */
.chart-error-banner {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 10px 14px;
  background: rgba(254, 226, 226, 0.7);
  border: 1px solid rgba(248, 113, 113, 0.4);
  border-radius: 10px;
  color: #991b1b;
  font-size: 12px;
}

.error-retry-btn {
  margin-left: auto;
  background: #ffffff;
  border: 1px solid #f87171;
  border-radius: 6px;
  padding: 3px 8px;
  font-size: 11px;
  font-weight: 700;
  color: #991b1b;
  cursor: pointer;
}

/* Loading State */
.chart-loading-state {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  padding: 40px 20px;
  gap: 12px;
}

.loading-pulse-box {
  width: 60px;
  height: 60px;
  border-radius: 12px;
  background: linear-gradient(135deg, rgba(37, 99, 235, 0.1) 0%, rgba(124, 58, 237, 0.1) 100%);
  animation: pulse 1.5s ease-in-out infinite;
}

@keyframes pulse {
  0%, 100% { opacity: 0.6; transform: scale(0.96); }
  50% { opacity: 1; transform: scale(1.04); }
}

/* Empty State */
.chart-empty-state {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  padding: 40px;
  color: #64748b;
  font-size: 13px;
}

/* Canvas & Legend */
.chart-canvas-container {
  display: flex;
  flex-direction: column;
  gap: 10px;
  width: 100%;
}

.chart-legend-bar {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 16px;
  padding: 8px 14px;
  background: rgba(248, 250, 252, 0.8);
  border-radius: 10px;
  border: 1px solid rgba(226, 232, 240, 0.8);
}

.legend-item {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 11.5px;
}

.legend-swatch {
  width: 12px;
  height: 12px;
  border-radius: 3px;
}

.swatch-completed {
  background: #10b981;
}

.swatch-failed {
  background: #f43f5e;
}

.swatch-other {
  background: #94a3b8;
}

.legend-label {
  font-weight: 700;
  color: #1e293b;
}

.legend-count {
  color: #64748b;
}

.legend-total-tag {
  margin-left: auto;
  font-size: 11px;
  font-weight: 700;
  color: #475569;
}

/* SVG Chart */
.outcomes-bar-chart-svg {
  width: 100%;
  height: auto;
  min-height: 240px;
  overflow: visible;
}

.axis-tick-text {
  font-size: 11px;
  fill: #64748b;
}

.axis-title-text {
  font-size: 11px;
  font-weight: 700;
  fill: #64748b;
}

.bar-rect {
  transition: opacity 0.2s ease, transform 0.2s ease;
  cursor: pointer;
}

.bar-rect:hover,
.bar-rect:focus-visible {
  opacity: 0.95;
  outline: none;
  filter: drop-shadow(0 2px 6px rgba(0, 0, 0, 0.15));
}

.bar-completed {
  fill: #10b981;
}

.bar-failed {
  fill: #f43f5e;
}

.bar-count-label {
  font-size: 12px;
  font-weight: 800;
}

.text-emerald {
  fill: #047857;
}

.text-rose {
  fill: #be123c;
}

.arch-label-text {
  font-size: 12.5px;
  font-weight: 800;
  fill: #0b1d43;
}

.arch-subtotal-text {
  font-size: 10.5px;
  fill: #64748b;
  font-weight: 600;
}

/* Footer caption */
.outcomes-footer-caption {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px 10px;
  background: rgba(248, 250, 252, 0.9);
  border: 1px solid rgba(226, 232, 240, 0.9);
  border-radius: 10px;
  padding: 8px 14px;
  font-size: 11px;
  color: #475569;
  line-height: 1.35;
}

.caption-lead {
  font-weight: 800;
  color: #0b1d43;
  text-transform: uppercase;
  font-size: 10px;
  letter-spacing: 0.04em;
}

.caption-text {
  font-weight: 600;
  color: #1e293b;
}

.caption-extra {
  color: #64748b;
}

@media (max-width: 768px) {
  .chart-legend-bar {
    font-size: 10.5px;
  }
  .legend-total-tag {
    margin-left: 0;
    width: 100%;
  }
  .outcomes-title {
    font-size: 17px;
  }
  .arch-label-text {
    font-size: 11px;
  }
}
</style>
