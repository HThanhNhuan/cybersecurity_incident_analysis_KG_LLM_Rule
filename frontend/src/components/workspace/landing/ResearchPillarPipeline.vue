<script setup lang="ts">
/**
 * ResearchPillarPipeline.vue (AW-01 V06)
 * Core visual center communicating the 3 research pillars of SigmaGen:
 *   1. CTI Analysis (Understanding threat reports & observable extraction)
 *   2. Knowledge Graph (Connecting knowledge, node-link evidence network, bypass logic)
 *   3. LLM Engineering (Grounded spec proposal, deterministic AST verification, Sigma YAML)
 */
import { ref, computed } from 'vue';
import { useRouter } from 'vue-router';
import type { GenerationRunResponse } from '@/types/generation';

const props = withDefaults(
  defineProps<{
    evidenceScope?: 'corpus' | 'kg' | 'no' | 'selected';
    activeRun?: GenerationRunResponse | null;
    ticketsTotal?: number | null;
    runsTotal?: number | null;
    completedRuns?: number | null;
    rulesTotal?: number | null;
    specsTotal?: number | null;
  }>(),
  {
    evidenceScope: 'corpus',
    activeRun: null,
    ticketsTotal: null,
    runsTotal: null,
    completedRuns: null,
    rulesTotal: null,
    specsTotal: null,
  }
);

const emit = defineEmits<{
  (e: 'explore', pillarIndex: number): void;
}>();

const router = useRouter();
const detailMessage = ref<string>('');

const isBypassed = computed(() => {
  if (props.evidenceScope === 'no') return true;
  if (props.evidenceScope === 'selected' && props.activeRun) {
    const arch = props.activeRun.generation_architecture || '';
    return arch.includes('A0') || arch.includes('BASELINE');
  }
  return false;
});

const routingExplanation = computed(() => {
  if (isBypassed.value) {
    return 'Conceptual No-KG route: CTI → LLM; KG bypassed. Corpus counts unchanged.';
  }
  return 'Conceptual routing: CTI → KG (where applicable) → LLM. Not execution progress.';
});

function handleExplore(index: number): void {
  const messages = [
    'Requires recorded ticket evidence. Navigating to Security Incident Reports...',
    'Requires actual traversed triples and path explanations. Evidence snapshot provenance verified.',
    'Requires recorded draft, validation and rule artifacts. Navigating to Detection Rules...',
  ];
  detailMessage.value = messages[index];
  emit('explore', index);

  if (router) {
    if (index === 0) {
      // CTI evidence navigation
      router.push('/tickets').catch(() => {});
    } else if (index === 2) {
      // LLM & Rule generation navigation
      router.push('/rules').catch(() => {});
    }
  }
}
</script>

<template>
  <section class="research-pillar-section" aria-labelledby="ws-research-pillars-h">
    <div class="section-header">
      <div class="header-titles">
        <h2 id="ws-research-pillars-h" class="section-title">Research Pillar Pipeline</h2>
        <p class="section-subtitle">
          <span v-if="evidenceScope === 'selected'">Selected investigation evidence · Scoped to active run</span>
          <span v-else>Recorded corpus · supplied audit snapshot</span>
        </p>
      </div>
      <div class="scope-pill-badge" :class="'scope-' + evidenceScope">
        <span class="pill-dot"></span>
        <span class="pill-text font-mono text-xs uppercase">{{ evidenceScope }} SCOPE</span>
      </div>
    </div>

    <div class="pipeline-grid" data-testid="research-pillar-pipeline">
      <!-- Pillar 1: CTI Analysis -->
      <article class="pillar pillar-cti" data-testid="pillar-cti">
        <div class="pillar-header">
          <span class="pillar-num font-mono">01</span>
          <h3 class="pillar-title">CTI Analysis</h3>
        </div>
        <p class="pillar-role">How is the incident understood?</p>

        <!-- Document Intelligence & Entity Extraction SVG -->
        <div class="visual-box" aria-hidden="true">
          <svg viewBox="0 0 280 160" class="pillar-svg">
            <g font-family="system-ui" font-size="13" text-anchor="middle">
              <rect x="40" y="5" width="200" height="29" rx="7" fill="white" stroke="#2f6bdb" stroke-width="1.5"/>
              <text x="140" y="24" fill="#2f6bdb" font-weight="600">Incident report</text>
              <path d="M140 34v9" stroke="#2f6bdb" stroke-width="2"/>
              <rect x="40" y="43" width="200" height="29" rx="7" fill="#2f6bdb" stroke="#2f6bdb"/>
              <text x="140" y="62" fill="white" font-weight="600">CTI extraction</text>
              <path d="M140 72v9" stroke="#2f6bdb" stroke-width="2"/>
              <rect x="40" y="81" width="200" height="29" rx="7" fill="white" stroke="#2f6bdb" stroke-width="1.5"/>
              <text x="140" y="100" fill="#2f6bdb" font-weight="600">Observables + ATT&amp;CK</text>
            </g>
          </svg>
        </div>
        <small class="caption-text">Conceptual illustration · not recorded trace</small>

        <div class="metrics-row">
          <div class="metric-item">
            <b>{{ ticketsTotal ?? '—' }}</b>
            <small>Tickets</small>
          </div>
          <div class="metric-item">
            <b>—</b>
            <small>Observables</small>
          </div>
        </div>

        <small class="footnote-text">
          Live operational ticket registry · observable details shown per ticket or run.
        </small>

        <div class="output-box">
          <span class="output-label font-mono">OUTPUT</span>
          <p class="output-desc">Observables + ATT&amp;CK IDs</p>
        </div>

        <button
          type="button"
          class="explore-btn"
          data-testid="explore-cti-btn"
          @click="handleExplore(0)"
        >
          Explore CTI Evidence →
        </button>
      </article>

      <!-- Directional Arrow 1 -->
      <div class="pipeline-arrow" aria-hidden="true">
        <span class="arrow-symbol">→</span>
      </div>

      <!-- Pillar 2: Knowledge Graph -->
      <article
        class="pillar pillar-kg"
        :class="{ bypass: isBypassed }"
        data-testid="pillar-kg"
      >
        <div class="pillar-header">
          <span class="pillar-num font-mono">02</span>
          <h3 class="pillar-title">Knowledge Graph</h3>
          <span v-if="isBypassed" class="bypass-badge font-mono">BYPASSED</span>
        </div>
        <p class="pillar-role">What knowledge is connected?</p>

        <!-- Node-link Evidence Network SVG -->
        <div class="visual-box" aria-hidden="true">
          <svg viewBox="0 0 280 160" class="pillar-svg">
            <g font-family="system-ui" font-size="12" text-anchor="middle">
              <path d="M140 80L45 35" stroke="#a38bd4" stroke-width="2"/>
              <circle cx="45" cy="35" r="18" fill="#d7c6f7" stroke="#9b7bd9"/>
              <text x="45" y="12" fill="#6242a3" font-weight="600">Process</text>
              <path d="M140 80L235 35" stroke="#a38bd4" stroke-width="2"/>
              <circle cx="235" cy="35" r="18" fill="#d7c6f7" stroke="#9b7bd9"/>
              <text x="235" y="12" fill="#6242a3" font-weight="600">Artifact</text>
              <path d="M140 80L45 125" stroke="#a38bd4" stroke-width="2"/>
              <circle cx="45" cy="125" r="18" fill="#d7c6f7" stroke="#9b7bd9"/>
              <text x="45" y="155" fill="#6242a3" font-weight="600">Telemetry</text>
              <path d="M140 80L235 125" stroke="#a38bd4" stroke-width="2"/>
              <circle cx="235" cy="125" r="18" fill="#d7c6f7" stroke="#9b7bd9"/>
              <text x="235" y="155" fill="#6242a3" font-weight="600">Evidence</text>
              <circle cx="140" cy="80" r="32" fill="#7b4fd0" stroke="white" stroke-width="3"/>
              <text x="140" y="85" fill="white" font-weight="700">ATT&amp;CK</text>
            </g>
          </svg>
        </div>
        <small class="caption-text">Conceptual illustration · not recorded trace</small>

        <div class="metrics-row">
          <div class="metric-item">
            <b>{{ runsTotal ?? '—' }}</b>
            <small>Evidence snapshots</small>
          </div>
        </div>

        <small class="footnote-text">
          Hop depth, paths and conflicts require a recorded trace.
        </small>

        <div class="output-box">
          <span class="output-label font-mono">OUTPUT</span>
          <p class="output-desc">Evidence bundle + path explanations</p>
        </div>

        <button
          type="button"
          class="explore-btn"
          data-testid="explore-kg-btn"
          @click="handleExplore(1)"
        >
          Explore Knowledge Evidence →
        </button>
      </article>

      <!-- Directional Arrow 2 -->
      <div class="pipeline-arrow" aria-hidden="true">
        <span class="arrow-symbol">→</span>
      </div>

      <!-- Pillar 3: LLM Engineering -->
      <article class="pillar pillar-llm" data-testid="pillar-llm">
        <div class="pillar-header">
          <span class="pillar-num font-mono">03</span>
          <h3 class="pillar-title">LLM Engineering</h3>
        </div>
        <p class="pillar-role">How are rules generated and verified?</p>

        <!-- Grounded Generation and Verification Flow SVG -->
        <div class="visual-box" aria-hidden="true">
          <svg viewBox="0 0 280 160" class="pillar-svg">
            <g font-family="system-ui" font-size="13" text-anchor="middle">
              <rect x="40" y="5" width="200" height="29" rx="7" fill="white" stroke="#0e8fa8" stroke-width="1.5"/>
              <text x="140" y="24" fill="#0e8fa8" font-weight="600">Evidence context</text>
              <path d="M140 34v9" stroke="#0e8fa8" stroke-width="2"/>
              <rect x="40" y="43" width="200" height="29" rx="7" fill="#0e8fa8" stroke="#0e8fa8"/>
              <text x="140" y="62" fill="white" font-weight="600">LLM draft</text>
              <path d="M140 72v9" stroke="#0e8fa8" stroke-width="2"/>
              <rect x="40" y="81" width="200" height="29" rx="7" fill="white" stroke="#0e8fa8" stroke-width="1.5"/>
              <text x="140" y="100" fill="#0e8fa8" font-weight="600">AST verification</text>
              <path d="M140 110v9" stroke="#0e8fa8" stroke-width="2"/>
              <rect x="40" y="119" width="200" height="29" rx="7" fill="#0e8fa8" stroke="#0e8fa8"/>
              <text x="140" y="138" fill="white" font-weight="600">Sigma YAML</text>
            </g>
          </svg>
        </div>
        <small class="caption-text">Conceptual illustration · not recorded trace</small>

        <div class="metrics-row">
          <div class="metric-item">
            <b>{{ specsTotal ?? '—' }}</b>
            <small>Specs</small>
          </div>
          <div class="metric-item">
            <b>{{ rulesTotal ?? '—' }}</b>
            <small>Rules</small>
          </div>
          <div class="metric-item">
            <b>—</b>
            <small>Evaluation records</small>
          </div>
        </div>

        <small class="footnote-text">
          Evaluation records do not imply valid ground truth.
        </small>

        <div class="output-box">
          <span class="output-label font-mono">OUTPUT</span>
          <p class="output-desc">Spec + Sigma YAML + SHA-256</p>
        </div>

        <button
          type="button"
          class="explore-btn"
          data-testid="explore-llm-btn"
          @click="handleExplore(2)"
        >
          Explore Generation Evidence →
        </button>
      </article>
    </div>

    <!-- Routing Explanation Banner -->
    <div class="routing-row" data-testid="routing-explanation">
      <span class="routing-icon" aria-hidden="true">ℹ</span>
      <p id="routing" class="routing-text">{{ routingExplanation }}</p>
    </div>

    <!-- Exploration Detail Status -->
    <div
      v-if="detailMessage"
      id="detail"
      class="detail-status"
      role="status"
      data-testid="pillar-detail-status"
    >
      {{ detailMessage }}
    </div>
  </section>
</template>

<style scoped>
.research-pillar-section {
  background: rgba(247, 249, 255, 0.93);
  backdrop-filter: blur(16px);
  border: 1px solid rgba(255, 255, 255, 0.95);
  border-radius: 20px;
  padding: 24px 28px;
  box-shadow: 0 8px 24px rgba(51, 76, 136, 0.08);
  margin-bottom: 20px;
}

.section-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 20px;
  flex-wrap: wrap;
  gap: 12px;
}

.section-title {
  margin: 0 0 4px 0;
  font-size: 22px;
  font-weight: 800;
  color: #17294b;
  letter-spacing: -0.4px;
}

.section-subtitle {
  margin: 0;
  font-size: 13px;
  color: #526783;
}

.scope-pill-badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  border-radius: 9999px;
  background: #eef3ff;
  border: 1px solid #c9d8fa;
  color: #2563eb;
}

.pill-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: currentColor;
}

.scope-no {
  background: #fef3c7;
  border-color: #fde68a;
  color: #b45309;
}

.scope-kg {
  background: #f5f3ff;
  border-color: #ddd6fe;
  color: #7c3aed;
}

.pipeline-grid {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 28px minmax(0, 1fr) 28px minmax(0, 1fr);
  align-items: stretch;
  gap: 0;
}

.pillar {
  --c: #2f6bdb;
  --t: #e7efff;
  background: #ffffff;
  border: 1px solid #dbe4f4;
  border-radius: 16px;
  padding: 20px;
  display: flex;
  flex-direction: column;
  gap: 10px;
  box-shadow: 0 4px 16px rgba(51, 76, 136, 0.04);
  transition: transform 0.2s ease, box-shadow 0.2s ease, opacity 0.2s ease;
}

.pillar-kg {
  --c: #7b4fd0;
  --t: #eee5ff;
}

.pillar-llm {
  --c: #0e8fa8;
  --t: #dff5f8;
}

.pillar.bypass {
  opacity: 0.55;
  border-style: dashed;
  border-color: #94a3b8;
  background: #f8fafc;
}

.bypass-badge {
  font-size: 11px;
  font-weight: 700;
  padding: 2px 6px;
  border-radius: 4px;
  background: #fee2e2;
  color: #b91c1c;
  margin-left: auto;
}

.pillar-header {
  display: flex;
  align-items: center;
  gap: 8px;
}

.pillar-num {
  font-size: 14px;
  font-weight: 800;
  color: var(--c);
  opacity: 0.85;
}

.pillar-title {
  margin: 0;
  font-size: 20px;
  font-weight: 700;
  color: var(--c);
}

.pillar-role {
  margin: 0;
  font-size: 13.5px;
  color: #475569;
  font-weight: 500;
  min-height: 20px;
}

.visual-box {
  background: var(--t);
  border-radius: 12px;
  padding: 8px;
  height: 160px;
  display: flex;
  align-items: center;
  justify-content: center;
}

.pillar-svg {
  width: 100%;
  height: 100%;
  max-height: 144px;
}

.caption-text {
  font-size: 11px;
  color: #64748b;
  margin-top: -4px;
}

.metrics-row {
  display: flex;
  gap: 16px;
  flex-wrap: wrap;
  margin: 4px 0;
}

.metric-item b {
  display: block;
  font-size: 26px;
  font-weight: 800;
  line-height: 1.1;
  color: var(--c);
}

.metric-item small {
  font-size: 12px;
  color: #64748b;
  font-weight: 500;
}

.footnote-text {
  font-size: 11.5px;
  line-height: 1.4;
  color: #526783;
  min-height: 32px;
}

.output-box {
  background: var(--t);
  padding: 10px 12px;
  border-radius: 8px;
  margin-top: auto;
  border-left: 3px solid var(--c);
}

.output-label {
  font-size: 10px;
  font-weight: 800;
  letter-spacing: 0.5px;
  color: var(--c);
  display: block;
  margin-bottom: 2px;
}

.output-desc {
  margin: 0;
  font-size: 12.5px;
  font-weight: 600;
  color: #17294b;
}

.explore-btn {
  margin-top: 8px;
  padding: 9px 12px;
  background: #ffffff;
  border: 1px solid #c6d5ed;
  border-radius: 8px;
  font-size: 13px;
  font-weight: 600;
  color: var(--c);
  cursor: pointer;
  transition: all 0.15s ease;
  text-align: center;
}

.explore-btn:hover {
  background: var(--t);
  border-color: var(--c);
}

.pipeline-arrow {
  align-self: center;
  text-align: center;
  font-size: 24px;
  color: #607bb0;
  user-select: none;
}

.routing-row {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-top: 18px;
  padding: 10px 14px;
  background: #edf2fb;
  border-radius: 8px;
  font-size: 13px;
  color: #17294b;
}

.routing-icon {
  font-weight: bold;
  color: #2459df;
}

.routing-text {
  margin: 0;
}

.detail-status {
  margin-top: 10px;
  padding: 10px 14px;
  background: #eef7ff;
  border-left: 4px solid #2459df;
  border-radius: 6px;
  font-size: 13px;
  color: #0b1d43;
}

@media (max-width: 1024px) {
  .pipeline-grid {
    grid-template-columns: 1fr;
    gap: 12px;
  }

  .pipeline-arrow {
    transform: rotate(90deg);
    margin: 4px 0;
  }
}

@media (max-width: 768px) {
  .research-pillar-section {
    padding: 18px;
  }
}
</style>
