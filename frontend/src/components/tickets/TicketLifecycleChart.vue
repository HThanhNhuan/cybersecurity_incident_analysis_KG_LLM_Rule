<script setup lang="ts">
import { computed } from 'vue';
import { Clock } from 'lucide-vue-next';
import type { StatusStat } from '@/composables/useTicketAnalytics';

const props = defineProps<{
  stats: StatusStat[];
  total: number;
}>();

// Compute conic gradient based on status counts
const conicGradient = computed(() => {
  if (props.total === 0) {
    return 'conic-gradient(#cbd5e1 0% 100%)';
  }

  let acc = 0;
  const stops: string[] = [];

  for (const item of props.stats) {
    const startPct = (acc / props.total) * 100;
    acc += item.count;
    const endPct = (acc / props.total) * 100;
    stops.push(`${item.color} ${startPct.toFixed(1)}% ${endPct.toFixed(1)}%`);
  }

  return `conic-gradient(${stops.join(', ')})`;
});
</script>

<template>
  <section class="st-analytics-panel glass-panel" aria-label="Ticket Lifecycle Distribution">
    <div class="panel-header">
      <div class="panel-title-row">
        <Clock class="panel-icon text-purple" aria-hidden="true" />
        <h2 class="panel-title">Ticket Lifecycle Distribution</h2>
      </div>
    </div>

    <div class="split">
      <div class="donut-wrapper">
        <div class="donut" :style="{ background: conicGradient }" role="img" aria-label="Ticket lifecycle donut chart">
          <div class="donut-hole font-mono">
            <span class="donut-total">{{ total }}</span>
            <small class="donut-unit">Total reports</small>
          </div>
        </div>
      </div>

      <div class="status-legend-container">
        <div
          v-for="item in stats"
          :key="item.status"
          class="legend-row"
        >
          <div class="legend-left">
            <span class="legend-dot" :style="{ background: item.color }"></span>
            <span class="legend-label">{{ item.label }}</span>
          </div>
          <div class="legend-right font-mono">
            <span class="count">{{ item.count }}</span>
            <span class="sep"></span>
            <span class="pct">{{ total > 0 ? ((item.count / total) * 100).toFixed(item.count / total * 100 % 1 === 0 ? 0 : 1) : 0 }}%</span>
          </div>
        </div>
      </div>
    </div>

    <div class="panel-footer">
      <small class="footer-note">Persisted ticket states</small>
      <span class="sr-only">Persisted states, not live execution progress.</span>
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
  margin-bottom: 16px;
}

.panel-title-row {
  display: flex;
  align-items: center;
  gap: 10px;
}

.panel-icon {
  width: 20px;
  height: 20px;
  color: #7554cc;
}

.panel-title {
  font-size: 19px;
  font-weight: 700;
  color: #0b1d43;
  margin: 0;
  letter-spacing: -0.01em;
}

.split {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 28px;
  margin: 10px 0 20px;
}

.donut-wrapper {
  flex-shrink: 0;
}

.donut {
  width: 190px;
  height: 190px;
  border-radius: 50%;
  display: grid;
  place-items: center;
  box-shadow: 0 6px 20px rgba(0, 0, 0, 0.06);
  position: relative;
}

.donut-hole {
  background: #ffffff;
  width: 132px;
  height: 132px;
  border-radius: 50%;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  box-shadow: inset 0 2px 5px rgba(0, 0, 0, 0.05);
}

.donut-total {
  font-size: 34px;
  font-weight: 800;
  color: #0b1d43;
  line-height: 1;
}

.donut-unit {
  font-size: 12px;
  color: #64748b;
  margin-top: 4px;
  font-weight: 500;
}

.status-legend-container {
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.legend-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.legend-left {
  display: flex;
  align-items: center;
  gap: 10px;
}

.legend-dot {
  width: 11px;
  height: 11px;
  border-radius: 50%;
  flex-shrink: 0;
}

.legend-label {
  font-size: 14px;
  font-weight: 500;
  color: #334155;
}

.legend-right {
  display: flex;
  align-items: center;
  gap: 10px;
}

.legend-right .count {
  font-size: 15px;
  font-weight: 700;
  color: #0f172a;
  min-width: 22px;
  text-align: right;
}

.legend-right .pct {
  font-size: 13px;
  font-weight: 500;
  color: #64748b;
  min-width: 38px;
  text-align: right;
}

.panel-footer {
  border-top: 1px solid rgba(226, 232, 240, 0.8);
  padding-top: 14px;
  margin-top: auto;
}

.footer-note {
  font-size: 13px;
  color: #64748b;
}

@media (max-width: 600px) {
  .split {
    flex-direction: column;
    align-items: center;
  }
  .donut {
    width: 160px;
    height: 160px;
  }
  .donut-hole {
    width: 110px;
    height: 110px;
  }
  .donut-total {
    font-size: 28px;
  }
}
</style>
