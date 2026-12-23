<script setup lang="ts">
import { ListFilter } from 'lucide-vue-next';
import type { SeverityStat } from '@/composables/useTicketAnalytics';

defineProps<{
  stats: SeverityStat[];
  total: number;
  highAndCritical?: number;
}>();
</script>

<template>
  <section class="st-analytics-panel glass-panel" aria-label="Threat Severity Distribution">
    <div class="panel-header">
      <div class="panel-title-row">
        <ListFilter class="panel-icon text-sky" aria-hidden="true" />
        <h2 class="panel-title">Threat Severity Distribution</h2>
      </div>
      <small class="panel-subtitle">{{ total }} incident reports</small>
    </div>

    <div class="severity-bars-container">
      <div
        v-for="item in stats"
        :key="item.severity"
        class="severity-line"
      >
        <span class="severity-name">{{ item.label }}</span>
        <div class="track" :title="`${item.label}: ${item.count} (${item.percentage.toFixed(1)}%)`">
          <i
            :style="{
              width: `${item.percentage}%`,
              background: item.color
            }"
          ></i>
        </div>
        <div class="severity-stats font-mono">
          <span class="count">{{ item.count }}</span>
          <span class="pct">{{ item.percentage.toFixed(1) }}%</span>
        </div>
      </div>
    </div>

    <div class="panel-footer">
      <div v-if="highAndCritical !== undefined" class="highlight-summary">
        <span>High &amp; Critical: <b>{{ highAndCritical }} reports</b> · {{ total > 0 ? ((highAndCritical / total) * 100).toFixed(0) : 0 }}%</span>
      </div>
      <div v-else class="highlight-summary">
        <span>Complete corpus · N = {{ total }}</span>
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

.severity-bars-container {
  display: flex;
  flex-direction: column;
  gap: 16px;
  margin: 8px 0 20px;
}

.severity-line {
  display: grid;
  grid-template-columns: 88px 1fr 90px;
  gap: 16px;
  align-items: center;
}

.severity-name {
  font-size: 15px;
  font-weight: 600;
  color: #1e293b;
}

.track {
  height: 13px;
  background: #f1f5f9;
  border-radius: 10px;
  overflow: hidden;
  display: flex;
  box-shadow: inset 0 1px 2px rgba(0, 0, 0, 0.05);
}

.track i {
  display: block;
  height: 100%;
  border-radius: 10px;
  transition: width 0.4s cubic-bezier(0.16, 1, 0.3, 1);
}

.severity-stats {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 10px;
}

.severity-stats .count {
  font-size: 15px;
  font-weight: 700;
  color: #0f172a;
  min-width: 20px;
  text-align: right;
}

.severity-stats .pct {
  font-size: 13px;
  font-weight: 500;
  color: #64748b;
  min-width: 44px;
  text-align: right;
}

.panel-footer {
  border-top: 1px solid rgba(226, 232, 240, 0.8);
  padding-top: 14px;
  margin-top: auto;
}

.highlight-summary {
  font-size: 13px;
  color: #475569;
}

.highlight-summary b {
  color: #0b1d43;
  font-weight: 700;
}
</style>
