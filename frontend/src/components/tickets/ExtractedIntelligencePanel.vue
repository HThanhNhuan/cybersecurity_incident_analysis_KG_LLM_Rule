<script setup lang="ts">
import { Network } from 'lucide-vue-next';
import type { ThreatIntelligenceAnalytics } from '@/composables/useTicketAnalytics';

defineProps<{
  intelligence: ThreatIntelligenceAnalytics;
  totalReports: number;
}>();
</script>

<template>
  <section class="st-registry-panel glass-panel intel-panel">
    <div class="panel-header">
      <div class="panel-title-row">
        <div class="flex items-center gap-2">
          <Network class="panel-icon text-teal" aria-hidden="true" />
          <h2 class="panel-title">Extracted Threat Intelligence</h2>
        </div>
        <span class="total-obs-badge font-mono">{{ intelligence.totalObservables }} observables</span>
      </div>
    </div>

    <!-- Dual color track -->
    <div class="track" aria-hidden="true">
      <i
        :style="{
          width: `${intelligence.techniquePercentage}%`,
          background: '#5084e9'
        }"
        :title="`ATT&CK technique IDs: ${intelligence.attackTechniqueCount}`"
      ></i>
      <i
        :style="{
          width: `${intelligence.referencePercentage}%`,
          background: '#a78bfa'
        }"
        :title="`CTI references: ${intelligence.ctiReferenceCount}`"
      ></i>
    </div>

    <!-- Sub-legend -->
    <div class="legend-row font-mono">
      <span class="tech-text">ATT&CK IDs · {{ intelligence.attackTechniqueCount }}</span>
      <span class="ref-text">CTI References · {{ intelligence.ctiReferenceCount }}</span>
    </div>

    <!-- Footer summary -->
    <div class="panel-footer">
      <small class="footer-note">
        {{ intelligence.reportsWithObservables }} reports with observables · {{ intelligence.reportsWithoutObservables }} empty arrays
      </small>
    </div>
  </section>
</template>

<style scoped>
.intel-panel {
  padding: 22px;
  border-radius: 20px;
  background: rgba(255, 255, 255, 0.78);
  backdrop-filter: blur(20px);
  -webkit-backdrop-filter: blur(20px);
  border: 1px solid rgba(255, 255, 255, 0.9);
  box-shadow: 0 8px 28px rgba(65, 90, 155, 0.07);
}

.panel-header {
  margin-bottom: 6px;
}

.panel-title-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.panel-icon {
  width: 17px;
  height: 17px;
  color: #07849d;
}

.panel-title {
  font-size: 16px;
  font-weight: 700;
  color: #0B1D43;
  margin: 0;
}

.total-obs-badge {
  font-size: 13px;
  color: #64748b;
  font-weight: 500;
}

.track {
  height: 9px;
  background: #e6ebf5;
  border-radius: 9px;
  overflow: hidden;
  display: flex;
  margin: 14px 0 10px;
}

.track i {
  display: block;
  height: 100%;
  transition: width 0.3s ease;
}

.legend-row {
  display: flex;
  justify-content: space-between;
  font-size: 13px;
  font-weight: 600;
}

.tech-text {
  color: #3b82f6;
}

.ref-text {
  color: #8b5cf6;
}

.panel-footer {
  margin-top: 12px;
  padding-top: 8px;
  border-top: 1px solid rgba(226, 232, 240, 0.6);
}

.footer-note {
  font-size: 12px;
  color: #64748b;
}
</style>
