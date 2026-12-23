<script setup lang="ts">
import { computed } from 'vue';
import { BarChart3 } from 'lucide-vue-next';
import type { DailyIngestionStat } from '@/composables/useTicketAnalytics';

const props = defineProps<{
  dailyStats: DailyIngestionStat[];
  dateRange: string;
  total: number;
  activeDays: number;
  peakCount: number;
}>();

const yAxisTicks = computed<string[]>(() => {
  const max = props.peakCount > 0 ? props.peakCount : 4;
  return [max, max * 0.75, max * 0.5, max * 0.25, 0].map((v) =>
    Number.isInteger(v) ? String(v) : v.toFixed(1)
  );
});
</script>

<template>
  <section class="st-analytics-panel glass-panel" aria-label="Report Ingestion Activity">
    <div class="panel-header">
      <div class="panel-title-row">
        <BarChart3 class="panel-icon text-blue" aria-hidden="true" />
        <h2 class="panel-title">Report Ingestion Activity</h2>
      </div>
      <small class="panel-subtitle">{{ dateRange || 'No ingestion activity recorded' }}</small>
    </div>

    <!-- Chart Surface with Y-Axis and Dotted Grid Lines -->
    <div class="chart-wrapper">
      <div class="y-axis font-mono" aria-hidden="true">
        <span v-for="(tick, idx) in yAxisTicks" :key="idx">{{ tick }}</span>
      </div>

      <div class="plot-area">
        <div class="grid-lines" aria-hidden="true">
          <div class="grid-line"></div>
          <div class="grid-line"></div>
          <div class="grid-line"></div>
          <div class="grid-line"></div>
          <div class="grid-line baseline"></div>
        </div>

        <div class="bars-container" role="img" aria-label="Ingestion activity vertical bar chart">
          <div
            v-for="item in dailyStats"
            :key="item.date"
            class="bar-column"
          >
            <!-- Track container establishes proportional plotting height -->
            <div class="bar-track">
              <!-- Exact count label positioned directly above the bar -->
              <span
                class="bar-count font-mono"
                :style="{ bottom: `calc(${item.heightPercent}% + 6px)` }"
                :class="{ 'zero-count': item.count === 0 }"
              >
                {{ item.count }}
              </span>

              <i
                v-if="item.count > 0"
                class="bar-fill"
                :style="{ height: `${item.heightPercent}%` }"
                :title="`${item.dayLabel}: ${item.count} reports`"
              ></i>
              <div v-else class="zero-baseline"></div>
            </div>
            <span class="bar-label font-mono">{{ item.dayLabel }}</span>
          </div>
        </div>
      </div>
    </div>

    <!-- 3 Compact Stat Tiles matching visual reference -->
    <div class="panel-footer stat-tiles-row font-mono">
      <div class="stat-tile">
        <span class="tile-val">{{ total }}</span>
        <span class="tile-lbl">Total reports</span>
      </div>
      <div class="stat-tile">
        <span class="tile-val">{{ activeDays }}</span>
        <span class="tile-lbl">Active days</span>
      </div>
      <div class="stat-tile">
        <span class="tile-val">{{ peakCount }}</span>
        <span class="tile-lbl">Daily peak</span>
      </div>
    </div>
  </section>
</template>

<style scoped>
.st-analytics-panel {
  padding: 24px;
  border-radius: 20px;
  background: rgba(255, 255, 255, 0.78);
  backdrop-filter: blur(20px);
  -webkit-backdrop-filter: blur(20px);
  border: 1px solid rgba(255, 255, 255, 0.9);
  box-shadow: 0 8px 28px rgba(65, 90, 155, 0.07);
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  height: 100%;
  box-sizing: border-box;
}

.panel-header {
  margin-bottom: 12px;
}

.panel-title-row {
  display: flex;
  align-items: center;
  gap: 10px;
}

.panel-icon {
  width: 20px;
  height: 20px;
  color: #2563eb;
}

.panel-title {
  font-size: 19px;
  font-weight: 700;
  color: #0b1d43;
  margin: 0;
  letter-spacing: -0.01em;
}

.panel-subtitle {
  font-size: 13px;
  color: #64748b;
  display: block;
  margin-top: 4px;
}

/* Chart Surface */
.chart-wrapper {
  display: flex;
  align-items: stretch;
  gap: 12px;
  height: 220px;
  margin: 12px 0 16px;
  position: relative;
}

.y-axis {
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  align-items: flex-end;
  font-size: 11px;
  color: #64748b;
  padding-bottom: 24px; /* match bar-label height */
  width: 22px;
  user-select: none;
}

.plot-area {
  flex: 1;
  position: relative;
  display: flex;
  flex-direction: column;
}

.grid-lines {
  position: absolute;
  inset: 0 0 24px 0;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  pointer-events: none;
}

.grid-line {
  border-bottom: 1px dashed rgba(203, 213, 225, 0.8);
  width: 100%;
}

.grid-line.baseline {
  border-bottom: 1px solid #cbd5e1;
}

.bars-container {
  display: flex;
  align-items: stretch;
  justify-content: space-around;
  height: 100%;
  position: relative;
  z-index: 1;
}

.bar-column {
  display: flex;
  flex-direction: column;
  align-items: center;
  flex: 1;
  max-width: 60px;
}

.bar-track {
  flex: 1;
  width: 100%;
  position: relative;
  display: flex;
  align-items: flex-end;
  justify-content: center;
}

.bar-count {
  position: absolute;
  font-size: 14px;
  font-weight: 700;
  color: #0b1d43;
  transition: bottom 0.3s ease;
}

.bar-count.zero-count {
  color: #64748b;
}

.bar-fill {
  display: block;
  width: 38px;
  background: linear-gradient(180deg, #818cf8 0%, #3b82f6 100%);
  border-radius: 8px 8px 0 0;
  box-shadow: 0 4px 12px rgba(59, 130, 246, 0.25);
  transition: height 0.4s cubic-bezier(0.16, 1, 0.3, 1);
}

.zero-baseline {
  height: 2px;
  width: 32px;
  background: transparent;
}

.bar-label {
  height: 24px;
  display: flex;
  align-items: flex-end;
  font-size: 12px;
  color: #475569;
  font-weight: 500;
}

/* Stat Tiles */
.stat-tiles-row {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 12px;
  margin-top: auto;
  padding-top: 10px;
}

.stat-tile {
  background: rgba(241, 245, 249, 0.75);
  border: 1px solid rgba(226, 232, 240, 0.8);
  border-radius: 12px;
  padding: 10px 12px;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  text-align: center;
}

.tile-val {
  font-size: 22px;
  font-weight: 800;
  color: #2563eb;
  line-height: 1.1;
}

.tile-lbl {
  font-size: 11px;
  color: #475569;
  font-weight: 600;
  margin-top: 4px;
  font-family: inherit;
}
</style>
