<script setup lang="ts">
import { Copy, ShieldAlert, ShieldCheck, Network } from 'lucide-vue-next';
import type { TicketCorpusAnalytics, AggregationState } from '@/composables/useTicketAnalytics';

defineProps<{
  analytics: TicketCorpusAnalytics;
  state: AggregationState;
}>();
</script>

<template>
  <div class="ticket-overview-cards grid four">
    <!-- Card 1: Total Reports -->
    <section class="st-card glass-panel">
      <div class="card-top-icon">
        <Copy class="card-icon text-sky" aria-hidden="true" />
      </div>
      <small class="card-label">Total Reports</small>
      <div class="card-number font-mono">
        <span v-if="state === 'LOADING'" class="card-loading">...</span>
        <span v-else-if="state === 'NOT_AVAILABLE' || state === 'ERROR'" class="card-loading">—</span>
        <span v-else>{{ analytics.totalReports }}</span>
      </div>
      <p class="card-sub">Complete corpus</p>
    </section>

    <!-- Card 2: High & Critical Severity -->
    <section class="st-card glass-panel">
      <div class="card-top-icon">
        <ShieldAlert class="card-icon text-amber" aria-hidden="true" />
      </div>
      <small class="card-label">High &amp; Critical</small>
      <div class="card-number font-mono num-amber">
        <span v-if="state === 'LOADING'" class="card-loading">...</span>
        <span v-else-if="state === 'NOT_AVAILABLE' || state === 'ERROR'" class="card-loading">—</span>
        <span v-else>{{ analytics.highAndCriticalCount }}</span>
      </div>
      <p class="card-sub">{{ analytics.highCount }} High · {{ analytics.criticalCount }} Critical</p>
    </section>

    <!-- Card 3: Quality Gate Records -->
    <section class="st-card glass-panel">
      <div class="card-top-icon">
        <ShieldCheck class="card-icon text-purple" aria-hidden="true" />
      </div>
      <small class="card-label">Gate Records</small>
      <div class="card-number font-mono num-violet">
        <span v-if="state === 'LOADING'" class="card-loading">...</span>
        <span v-else-if="state === 'NOT_AVAILABLE' || state === 'ERROR'" class="card-loading">—</span>
        <span v-else>{{ analytics.qualityGateRecordsCount }}/{{ analytics.totalReports }}</span>
      </div>
      <div class="track" aria-hidden="true">
        <i
          :style="{
            width: `${analytics.totalReports > 0 ? (analytics.qualityGateRecordsCount / analytics.totalReports) * 100 : 0}%`,
            background: '#9879e8'
          }"
        ></i>
      </div>
      <small class="card-sub-foot">{{ analytics.qualityGate.scoredReportsCount }} scored reports</small>
    </section>

    <!-- Card 4: Extracted Observables -->
    <section class="st-card glass-panel">
      <div class="card-top-icon">
        <Network class="card-icon text-teal" aria-hidden="true" />
      </div>
      <small class="card-label">Observables</small>
      <div class="card-number font-mono num-teal">
        <span v-if="state === 'LOADING'" class="card-loading">...</span>
        <span v-else-if="state === 'NOT_AVAILABLE' || state === 'ERROR'" class="card-loading">—</span>
        <span v-else>{{ analytics.totalObservables }}</span>
      </div>
      <p class="card-sub">Across {{ analytics.reportsWithObservables }} reports</p>
    </section>
  </div>
</template>

<style scoped>
.ticket-overview-cards {
  display: grid;
  gap: 16px;
  margin-top: 16px;
}

.four {
  grid-template-columns: repeat(4, 1fr);
}

.st-card {
  padding: 20px 22px;
  border-radius: 20px;
  background: rgba(255, 255, 255, 0.78);
  backdrop-filter: blur(20px);
  -webkit-backdrop-filter: blur(20px);
  border: 1px solid rgba(255, 255, 255, 0.9);
  box-shadow: 0 8px 28px rgba(65, 90, 155, 0.07);
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  min-height: 140px;
}

.card-top-icon {
  margin-bottom: 8px;
}

.card-icon {
  width: 20px;
  height: 20px;
}

.text-sky {
  color: #2563eb;
}

.text-amber {
  color: #b45309;
}

.text-purple {
  color: #7554cc;
}

.text-teal {
  color: #07849d;
}

.card-label {
  font-size: 13px;
  color: #536580;
  font-weight: 500;
}

.card-number {
  font-size: 36px;
  font-weight: 700;
  letter-spacing: -1px;
  color: #0B1D43;
  margin: 4px 0 6px;
  line-height: 1.1;
}

.card-loading {
  color: #94a3b8;
}

.num-amber {
  color: #b45309;
}

.num-violet {
  color: #7554cc;
}

.num-teal {
  color: #07849d;
}

.card-sub,
.card-sub-foot {
  font-size: 12px;
  color: #536580;
  margin: 0;
}

.track {
  height: 7px;
  background: #e6ebf5;
  border-radius: 9px;
  overflow: hidden;
  display: flex;
  margin: 6px 0;
}

.track i {
  display: block;
  height: 100%;
  border-radius: 9px;
  transition: width 0.3s ease;
}

@media (max-width: 1000px) {
  .four {
    grid-template-columns: repeat(2, 1fr);
  }
}

@media (max-width: 650px) {
  .ticket-overview-cards {
    gap: 10px;
  }
  .four {
    grid-template-columns: 1fr;
  }
  .st-card {
    padding: 16px;
    min-height: auto;
  }
  .card-number {
    font-size: 28px;
  }
}
</style>
