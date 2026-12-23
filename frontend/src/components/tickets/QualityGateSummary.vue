<script setup lang="ts">
import { computed } from 'vue';
import { ShieldCheck } from 'lucide-vue-next';
import type { QualityGateAnalytics } from '@/composables/useTicketAnalytics';

const props = defineProps<{
  qualityGate: QualityGateAnalytics;
}>();

// Semicircle gauge calculation:
// Arc from (30, 110) to (210, 110), Radius = 90
// Circumference of full circle = 2 * PI * 90 = 565.487
// Semicircle arc length = PI * 90 = 282.743
const gaugeLength = 282.743;
const strokeDashoffset = computed(() => {
  if (props.qualityGate.meanScore === null) return gaugeLength;
  const ratio = Math.max(0, Math.min(1, props.qualityGate.meanScore));
  return gaugeLength * (1 - ratio);
});
</script>

<template>
  <section class="st-analytics-panel glass-panel" aria-label="ST-1 Input Quality Assessment">
    <div class="panel-header">
      <div class="panel-title-row">
        <ShieldCheck class="panel-icon text-purple" aria-hidden="true" />
        <h2 class="panel-title">ST-1 Input Quality Assessment</h2>
      </div>
      <small class="panel-subtitle">
        {{ qualityGate.nonEmptyPayloadCount }} gate records · {{ qualityGate.scoredReportsCount }} numerically scored
      </small>
    </div>

    <!-- Redesigned Large Semicircular SVG Gauge -->
    <div class="gauge-card-wrapper" role="img" aria-label="Quality score semicircular gauge">
      <svg width="240" height="135" viewBox="0 0 240 135" class="gauge-svg">
        <defs>
          <linearGradient id="gaugeGradient" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stop-color="#3b82f6" />
            <stop offset="100%" stop-color="#8b5cf6" />
          </linearGradient>
        </defs>

        <!-- Background neutral arc -->
        <path
          d="M 30 115 A 90 90 0 0 1 210 115"
          fill="none"
          stroke="#e2e8f0"
          stroke-width="18"
          stroke-linecap="round"
        />

        <!-- Foreground gradient score arc -->
        <path
          d="M 30 115 A 90 90 0 0 1 210 115"
          fill="none"
          stroke="url(#gaugeGradient)"
          stroke-width="18"
          stroke-linecap="round"
          :stroke-dasharray="gaugeLength"
          :stroke-dashoffset="strokeDashoffset"
          class="gauge-fill"
        />

        <!-- Scale endpoints -->
        <text x="30" y="132" text-anchor="middle" class="scale-point font-mono">0.0</text>
        <text x="210" y="132" text-anchor="middle" class="scale-point font-mono">1.0</text>
      </svg>

      <!-- Center Typography strictly non-overlapping -->
      <div class="gauge-center-text">
        <div class="mean-score font-mono">
          {{ qualityGate.meanScore !== null ? qualityGate.meanScore.toFixed(3) : 'N/A' }}
        </div>
        <div class="mean-label">Mean quality score</div>
      </div>
    </div>

    <!-- Min & Max Score Compact Statistics Tiles -->
    <div class="score-bounds-row font-mono">
      <div class="bound-tile">
        <span class="bound-lbl">Minimum score</span>
        <span class="bound-val">{{ qualityGate.minScore !== null ? qualityGate.minScore.toFixed(3) : 'N/A' }}</span>
      </div>
      <div class="bound-tile">
        <span class="bound-lbl">Maximum score</span>
        <span class="bound-val">{{ qualityGate.maxScore !== null ? qualityGate.maxScore.toFixed(3) : 'N/A' }}</span>
      </div>
    </div>

    <!-- Outcome Categories Breakdown -->
    <div class="outcome-legend-container">
      <div class="legend-row">
        <div class="legend-left">
          <span class="legend-dot dot-pass"></span>
          <span class="legend-label">PASS</span>
          <span class="sr-only">Pass</span>
        </div>
        <b class="legend-count font-mono">{{ qualityGate.passCount }}</b>
      </div>

      <div class="legend-row">
        <div class="legend-left">
          <span class="legend-dot dot-warn"></span>
          <span class="legend-label">PASS_WITH_WARNINGS</span>
          <span class="sr-only">Warnings</span>
        </div>
        <b class="legend-count font-mono">{{ qualityGate.passWithWarningsCount }}</b>
      </div>

      <div class="legend-row">
        <div class="legend-left">
          <span class="legend-dot dot-reject"></span>
          <span class="legend-label">REJECT</span>
        </div>
        <b class="legend-count font-mono">{{ qualityGate.rejectCount }}</b>
      </div>

      <div class="legend-row">
        <div class="legend-left">
          <span class="legend-dot dot-legacy"></span>
          <span class="legend-label">Legacy outcome</span>
          <span class="sr-only">Legacy</span>
        </div>
        <b class="legend-count font-mono">{{ qualityGate.legacyUnscoredCount }}</b>
      </div>

      <div class="legend-row">
        <div class="legend-left">
          <span class="legend-dot dot-none"></span>
          <span class="legend-label">No gate record</span>
          <span class="sr-only">No record</span>
        </div>
        <b class="legend-count font-mono">{{ qualityGate.noGateRecordCount }}</b>
      </div>
    </div>

    <div class="panel-footer">
      <small class="footer-note">Input quality only — not detection effectiveness.</small>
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
  margin-bottom: 8px;
}

.panel-title-row {
  display: flex;
  align-items: center;
  gap: 10px;
}

.panel-icon {
  width: 20px;
  height: 20px;
  color: #7c3aed;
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

/* Gauge Area */
.gauge-card-wrapper {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  position: relative;
  margin: 8px auto 14px;
  width: 240px;
}

.gauge-svg {
  overflow: visible;
}

.gauge-fill {
  transition: stroke-dashoffset 0.6s cubic-bezier(0.16, 1, 0.3, 1);
}

.scale-point {
  font-size: 11px;
  fill: #64748b;
}

.gauge-center-text {
  position: absolute;
  top: 52px;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
}

.mean-score {
  font-size: 38px;
  font-weight: 800;
  color: #7c3aed;
  line-height: 1;
  letter-spacing: -0.02em;
}

.mean-label {
  font-size: 12px;
  font-weight: 500;
  color: #64748b;
  margin-top: 4px;
}

/* Score Bounds Row */
.score-bounds-row {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 12px;
  margin-bottom: 14px;
}

.bound-tile {
  background: rgba(241, 245, 249, 0.7);
  border: 1px solid rgba(226, 232, 240, 0.8);
  border-radius: 10px;
  padding: 8px 12px;
  display: flex;
  flex-direction: column;
  align-items: center;
  text-align: center;
}

.bound-lbl {
  font-size: 11px;
  color: #64748b;
  font-weight: 500;
  font-family: inherit;
}

.bound-val {
  font-size: 16px;
  font-weight: 700;
  color: #0f172a;
  margin-top: 2px;
}

/* Outcome Legend */
.outcome-legend-container {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-bottom: 12px;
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
  gap: 8px;
}

.legend-dot {
  width: 9px;
  height: 9px;
  border-radius: 50%;
  flex-shrink: 0;
}

.dot-pass { background: #10b981; }
.dot-warn { background: #f59e0b; }
.dot-reject { background: #ef4444; }
.dot-legacy { background: #64748b; }
.dot-none { background: #94a3b8; }

.legend-label {
  font-size: 13px;
  color: #334155;
  font-weight: 500;
}

.legend-count {
  font-size: 14px;
  color: #0f172a;
  font-weight: 700;
}

.panel-footer {
  border-top: 1px solid rgba(226, 232, 240, 0.8);
  padding-top: 12px;
  margin-top: auto;
}

.footer-note {
  font-size: 12px;
  color: #64748b;
}
</style>
