<script setup lang="ts">
/**
 * WorkspacePhaseNav.vue (AW-02 V06 Research Analysis Studio)
 * Zone 2: 5-Phase Interactive Workspace Navigation Stepper.
 * Provides accessible, keyboard-operable switching between the 5 narrative phases
 * with custom phase accent colors from the approved design reference.
 */
import { computed } from 'vue';

const props = defineProps<{
  activePhase: number;
}>();

const emit = defineEmits<{
  (e: 'select-phase', phase: number): void;
}>();

export interface PhaseNavItem {
  number: number;
  title: string;
  shortTitle: string;
  mobileTitle: string;
  stageMapping: string;
  accentColor: string;
  description: string;
}

const PHASES: PhaseNavItem[] = [
  {
    number: 1,
    title: 'Incident Intake',
    shortTitle: '01 Intake',
    mobileTitle: '01 Intake',
    stageMapping: 'Stages 1–3',
    accentColor: '#2f6bdb',
    description: 'Incident Intake & Input Quality',
  },
  {
    number: 2,
    title: 'Intelligence & Evidence',
    shortTitle: '02 Intelligence',
    mobileTitle: '02 Intel',
    stageMapping: 'Stages 4–7',
    accentColor: '#7b4fd0',
    description: 'Intelligence & Evidence Expansion',
  },
  {
    number: 3,
    title: 'Detection Proposal',
    shortTitle: '03 Proposal',
    mobileTitle: '03 Proposal',
    stageMapping: 'Stage 8',
    accentColor: '#0e8fa8',
    description: 'Detection Proposal & LLM Draft',
  },
  {
    number: 4,
    title: 'Verification & Sigma Rule',
    shortTitle: '04 Verification',
    mobileTitle: '04 Verify',
    stageMapping: 'Stages 9–12',
    accentColor: '#0e8fa8',
    description: 'Deterministic Verification & Sigma Rule',
  },
  {
    number: 5,
    title: 'Detection Evaluation',
    shortTitle: '05 Evaluation',
    mobileTitle: '05 Eval',
    stageMapping: 'Downstream',
    accentColor: '#64748b',
    description: 'Downstream Empirical Evaluation',
  },
];

function handleKeydown(e: KeyboardEvent, currentPhase: number): void {
  if (e.key === 'ArrowRight' && currentPhase < 5) {
    emit('select-phase', currentPhase + 1);
  } else if (e.key === 'ArrowLeft' && currentPhase > 1) {
    emit('select-phase', currentPhase - 1);
  }
}
</script>

<template>
  <nav
    class="phases-stepper-glass"
    id="phases"
    aria-label="Incident-to-Detection Investigation Phases"
  >
    <div class="phases-grid" role="tablist">
      <button
        v-for="p in PHASES"
        :key="p.number"
        type="button"
        role="tab"
        :id="`phase-tab-${p.number}`"
        :aria-selected="activePhase === p.number ? 'true' : 'false'"
        :aria-controls="`phase-panel-${p.number}`"
        :aria-current="activePhase === p.number ? 'true' : 'false'"
        :data-testid="`phase-nav-btn-${p.number}`"
        class="phase-tab-btn phase-nav-btn"
        :class="{
          'is-active': activePhase === p.number,
          'is-past': activePhase > p.number,
        }"
        :style="{ '--c': p.accentColor }"
        @click="emit('select-phase', p.number)"
        @keydown="handleKeydown($event, p.number)"
      >
        <i class="phase-circle font-mono">0{{ p.number }}</i>
        <div class="phase-meta">
          <strong class="phase-title">{{ p.title }}</strong>
          <small class="phase-sub">{{ activePhase === p.number ? 'Viewing phase' : (p.number === 5 ? 'Downstream' : p.stageMapping) }}</small>
        </div>
      </button>
    </div>
  </nav>
</template>

<style scoped>
.phases-stepper-glass {
  background: rgba(249, 251, 255, 0.94);
  backdrop-filter: blur(20px);
  -webkit-backdrop-filter: blur(20px);
  border: 1px solid rgba(255, 255, 255, 0.9);
  border-radius: 12px;
  box-shadow: 0 4px 16px rgba(34, 59, 117, 0.06);
  padding: 6px;
  margin: 4px 0 12px;
}

.phases-grid {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 5px;
}

.phase-tab-btn {
  text-align: left;
  display: flex;
  align-items: center;
  gap: 9px;
  padding: 8px 10px;
  border: 1px solid transparent;
  border-radius: 8px;
  background: transparent;
  color: var(--c);
  cursor: pointer;
  transition: all 0.15s ease;
  user-select: none;
  min-width: 0;
}

.phase-tab-btn:hover {
  background: color-mix(in srgb, var(--c) 6%, white);
}

.phase-tab-btn.is-active,
.phase-tab-btn[aria-current='true'],
.phase-tab-btn[aria-current='step'] {
  background: color-mix(in srgb, var(--c) 8%, white);
  border-color: var(--c);
  box-shadow: 0 1px 4px color-mix(in srgb, var(--c) 15%, transparent);
}

.phase-circle {
  font-style: normal;
  border-radius: 50%;
  width: 29px;
  height: 29px;
  display: grid;
  place-items: center;
  background: color-mix(in srgb, var(--c) 12%, white);
  color: var(--c);
  font-weight: 700;
  font-size: 12px;
  flex-shrink: 0;
  transition: all 0.15s ease;
}

.phase-tab-btn.is-active .phase-circle,
.phase-tab-btn[aria-current='true'] .phase-circle,
.phase-tab-btn[aria-current='step'] .phase-circle {
  background: var(--c);
  color: #ffffff;
}

.phase-meta {
  display: flex;
  flex-direction: column;
  min-width: 0;
}

.phase-title {
  display: block;
  font-size: 12px;
  font-weight: 700;
  color: #0b1d43;
  line-height: 1.25;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.phase-sub {
  font-size: 10.5px;
  color: #61738e;
  margin-top: 1px;
}

@media (max-width: 1200px) {
  .phase-tab-btn {
    gap: 6px;
    padding: 10px 8px;
  }
  .phase-title {
    font-size: 12px;
  }
  .phase-sub {
    font-size: 10px;
  }
}

@media (max-width: 900px) {
  .phases-grid {
    grid-template-columns: repeat(5, 1fr);
  }
  .phase-tab-btn {
    flex-direction: column;
    text-align: center;
    padding: 8px 4px;
    gap: 4px;
  }
  .phase-sub {
    display: none;
  }
  .phase-title {
    font-size: 11px;
  }
}

@media (max-width: 600px) {
  .phases-stepper-glass {
    padding: 8px 6px;
    overflow-x: auto;
  }
  .phases-grid {
    grid-template-columns: repeat(5, minmax(88px, 1fr));
  }
}
</style>