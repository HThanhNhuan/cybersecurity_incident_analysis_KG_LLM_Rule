<script setup lang="ts">
/**
 * IncidentWorkflowMap.vue (AW-01 V06 Compact Methodology Strip)
 * Five-phase Investigation Methodology strip:
 *   01 Intake — CTI (#2f6bdb)
 *   02 Intelligence — CTI & KG (#7b4fd0)
 *   03 Proposal — LLM (#0e8fa8)
 *   04 Verification — Deterministic validator & compiler (#0e8fa8)
 *   05 Evaluation — Downstream empirical evaluation (#64748b)
 */

interface WorkflowPhase {
  id: string;
  number: string;
  title: string;
  subtitle: string;
  stages: string;
  borderColor: string;
}

const phases: WorkflowPhase[] = [
  {
    id: 'intake',
    number: '01',
    title: 'Intake',
    subtitle: 'CTI Analysis',
    stages: 'Stages 1–3',
    borderColor: '#2f6bdb',
  },
  {
    id: 'intelligence',
    number: '02',
    title: 'Intelligence',
    subtitle: 'CTI & KG Evidence',
    stages: 'Stages 4–7',
    borderColor: '#7b4fd0',
  },
  {
    id: 'proposal',
    number: '03',
    title: 'Proposal',
    subtitle: 'LLM Detection Proposal',
    stages: 'Stage 8',
    borderColor: '#0e8fa8',
  },
  {
    id: 'verification',
    number: '04',
    title: 'Verification',
    subtitle: 'Deterministic AST & Rule',
    stages: 'Stages 9–12',
    borderColor: '#0e8fa8',
  },
  {
    id: 'evaluation',
    number: '05',
    title: 'Evaluation',
    subtitle: 'Empirical Ground Truth',
    stages: 'Downstream',
    borderColor: '#64748b',
  },
];
</script>

<template>
  <section class="methodology-card" aria-label="Five-phase Investigation Methodology">
    <div class="methodology-header">
      <h2 class="methodology-title">Five-phase Investigation Methodology</h2>
      <p class="methodology-subtitle">Conceptual methodology · not execution progress</p>
    </div>

    <div class="steps-grid">
      <div
        v-for="phase in phases"
        :key="phase.id"
        class="step-item"
        :style="{ borderTopColor: phase.borderColor }"
      >
        <div class="step-top-row">
          <span class="hex font-mono" :style="{ color: phase.borderColor }">{{ phase.number }}</span>
          <span class="step-stages font-mono text-xs">{{ phase.stages }}</span>
        </div>
        <strong class="step-title" :style="{ color: phase.borderColor }">{{ phase.title }}</strong>
        <span class="step-sub">{{ phase.subtitle }}</span>
      </div>
    </div>

    <div class="workflow-notice font-mono text-xs">
      Architecture overview · Conceptual methodology, not active execution progress
    </div>
  </section>
</template>

<style scoped>
.methodology-card {
  background: rgba(247, 249, 255, 0.92);
  backdrop-filter: blur(16px);
  border: 1px solid rgba(255, 255, 255, 0.95);
  border-radius: 20px;
  padding: 20px 24px;
  box-shadow: 0 8px 24px rgba(52, 77, 133, 0.08);
  margin-bottom: 20px;
}

.methodology-header {
  margin-bottom: 14px;
}

.methodology-title {
  margin: 0 0 2px 0;
  font-size: 19px;
  font-weight: 700;
  color: #17284b;
  letter-spacing: -0.3px;
}

.methodology-subtitle {
  margin: 0;
  font-size: 12.5px;
  color: #5b6c87;
}

.steps-grid {
  display: grid;
  grid-template-columns: repeat(5, 1fr);
  gap: 12px;
  margin-bottom: 12px;
}

.step-item {
  background: #ffffff;
  padding: 12px 14px;
  border-radius: 10px;
  border: 1px solid #dbe4f4;
  border-top: 3px solid;
  display: flex;
  flex-direction: column;
  gap: 4px;
  box-shadow: 0 2px 8px rgba(52, 77, 133, 0.04);
  transition: transform 0.15s ease;
}

.step-item:hover {
  transform: translateY(-1px);
}

.step-top-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.hex {
  font-size: 14px;
  font-weight: 800;
}

.step-stages {
  font-size: 10.5px;
  color: #64748b;
}

.step-title {
  font-size: 15px;
  font-weight: 700;
  line-height: 1.2;
}

.step-sub {
  font-size: 11.5px;
  color: #526783;
  line-height: 1.3;
}

.workflow-notice {
  color: #64748b;
  font-size: 11px;
  text-align: right;
  opacity: 0.9;
}

@media (max-width: 1000px) {
  .steps-grid {
    grid-template-columns: repeat(2, 1fr);
  }
}

@media (max-width: 640px) {
  .steps-grid {
    grid-template-columns: 1fr;
  }
}
</style>
