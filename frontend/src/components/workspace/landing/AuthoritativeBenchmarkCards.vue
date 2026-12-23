<script setup lang="ts">
/**
 * AuthoritativeBenchmarkCards.vue (AW-01 V06 3-Column Horizontal Grid)
 * Authoritative Benchmark Cases cards for AW-01.
 * Matches approved V06 horizontal 3-card layout on desktop with equal heights
 * and aligned Investigate buttons.
 */
import { RouterLink } from 'vue-router';
import { Terminal, Network, Globe, Play } from 'lucide-vue-next';
import type { AuthoritativeCaseItem } from '@/components/workspace/InvestigationSelector.vue';

defineProps<{
  cases: AuthoritativeCaseItem[];
  casesLoading: boolean;
}>();

const emit = defineEmits<{
  (e: 'investigate', caseItem: AuthoritativeCaseItem): void;
}>();

function getCaseTheme(idx: number): { artBg: string; textCol: string; headerCol: string; borderTop: string } {
  if (idx === 0) {
    return { artBg: '#eef2ff', textCol: '#2563eb', headerCol: '#2563eb', borderTop: '#2f6bdb' };
  } else if (idx === 1) {
    return { artBg: '#f5f3ff', textCol: '#7c3aed', headerCol: '#7c3aed', borderTop: '#7b4fd0' };
  } else {
    return { artBg: '#ecfeff', textCol: '#0891b2', headerCol: '#0891b2', borderTop: '#0e8fa8' };
  }
}
</script>

<template>
  <section class="cases-section" aria-labelledby="ws-benchmark-cases-h">
    <div class="cases-header">
      <div>
        <h2 id="ws-benchmark-cases-h" class="cases-title">Authoritative Benchmark Cases</h2>
        <p class="cases-subtitle">Frozen representative research cases · quick start</p>
      </div>
      <RouterLink class="view-library-link" to="/cases">
        View library ↗
      </RouterLink>
    </div>

    <div class="cases-horizontal-grid">
      <article
        v-for="(c, idx) in cases"
        :key="c.caseId"
        class="case-card"
        :style="{ borderTopColor: getCaseTheme(idx).borderTop }"
        :data-testid="'case-card-' + c.caseId.toLowerCase()"
      >
        <div class="case-card-inner">
          <div class="case-header-row">
            <span
              class="case-tag font-mono text-xs font-bold"
              :style="{ color: getCaseTheme(idx).headerCol }"
              :data-testid="'case-provenance-' + c.caseId.toLowerCase()"
            >
              {{ c.caseId }} · {{ c.isLiveApi ? 'API-LINKED' : 'FROZEN' }}
            </span>
            <div class="case-art-icon" :style="{ background: getCaseTheme(idx).artBg, color: getCaseTheme(idx).textCol }">
              <Terminal v-if="idx === 0" class="w-4 h-4" />
              <Network v-else-if="idx === 1" class="w-4 h-4" />
              <Globe v-else class="w-4 h-4" />
            </div>
          </div>

          <h3 class="case-name">{{ c.title }}</h3>
          <p class="case-arm-desc font-mono">{{ c.arm }}</p>
        </div>

        <div class="case-bottom-row">
          <span class="technique-label font-mono font-bold" :style="{ color: getCaseTheme(idx).headerCol }">
            {{ c.technique }}
          </span>

          <button
            type="button"
            class="investigate-btn"
            :data-testid="'investigate-' + (c.backendCaseId || c.caseId)"
            @click="emit('investigate', c)"
          >
            <Play class="w-3.5 h-3.5 fill-current" />
            <span>Investigate →</span>
          </button>
        </div>
      </article>
    </div>
  </section>
</template>

<style scoped>
.cases-section {
  margin-bottom: 24px;
}

.cases-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}

.cases-title {
  margin: 0 0 2px 0;
  font-size: 20px;
  font-weight: 700;
  color: #17284b;
  letter-spacing: -0.3px;
}

.cases-subtitle {
  margin: 0;
  font-size: 13px;
  color: #5b6c87;
}

.view-library-link {
  font-size: 13px;
  font-weight: 600;
  color: #245ce8;
  text-decoration: none;
  transition: color 0.15s ease;
}

.view-library-link:hover {
  text-decoration: underline;
  color: #1a4ec8;
}

.cases-horizontal-grid {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 16px;
}

.case-card {
  background: rgba(255, 255, 255, 0.95);
  border: 1px solid #dbe4f4;
  border-top: 3px solid #7898d5;
  border-radius: 14px;
  padding: 16px 18px;
  box-shadow: 0 4px 16px rgba(52, 77, 133, 0.05);
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  height: 100%;
  box-sizing: border-box;
  transition: transform 0.15s ease, box-shadow 0.15s ease;
}

.case-card:hover {
  transform: translateY(-2px);
  box-shadow: 0 6px 20px rgba(52, 77, 133, 0.09);
}

.case-header-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 8px;
}

.case-tag {
  letter-spacing: 0.5px;
}

.case-art-icon {
  width: 28px;
  height: 28px;
  border-radius: 6px;
  display: flex;
  align-items: center;
  justify-content: center;
}

.case-name {
  margin: 0 0 6px 0;
  font-size: 15px;
  font-weight: 700;
  color: #0b1d43;
  line-height: 1.35;
}

.case-arm-desc {
  margin: 0 0 16px 0;
  font-size: 12px;
  color: #526783;
}

.case-bottom-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding-top: 12px;
  border-top: 1px solid #edf2f9;
  margin-top: auto;
}

.technique-label {
  font-size: 13px;
}

.investigate-btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 6px 12px;
  border-radius: 6px;
  font-size: 12.5px;
  font-weight: 600;
  background: #2563eb;
  color: #ffffff;
  border: none;
  cursor: pointer;
  transition: background 0.15s ease;
}

.investigate-btn:hover {
  background: #1d4ed8;
}

@media (max-width: 900px) {
  .cases-horizontal-grid {
    grid-template-columns: 1fr;
  }
}
</style>
