<script setup lang="ts">
/**
 * Detection Engineering Workflow Component (FINAL06E)
 * Aligned 5-phase user-facing presentation mapped cleanly to the canonical 12-stage backend pipeline
 * plus the independent downstream Detection Evaluation process.
 */
import { FileText, Search, Cpu, ShieldCheck, BarChart3, ArrowRight } from 'lucide-vue-next';

interface WorkflowPhase {
  number: string;
  title: string;
  mapping: string;
  summary: string;
  icon: typeof FileText;
  isIndependent?: boolean;
}

const workflowPhases: WorkflowPhase[] = [
  {
    number: '01',
    title: 'Incident Intake',
    mapping: 'Backend Stages 1–3',
    summary: 'Ingest, normalize, and quality-gate security ticket observations.',
    icon: FileText,
  },
  {
    number: '02',
    title: 'Intelligence & Evidence',
    mapping: 'Backend Stages 4–7',
    summary: 'Retrieve CTI references, expand KG context, and fuse evidence.',
    icon: Search,
  },
  {
    number: '03',
    title: 'Detection Proposal',
    mapping: 'Backend Stage 8',
    summary: 'Constrained LLM candidate selection and specification drafting.',
    icon: Cpu,
  },
  {
    number: '04',
    title: 'Verification & Sigma Rule',
    mapping: 'Backend Stages 9–12',
    summary: 'C0/behavioral verification, deterministic compilation, and pySigma validation.',
    icon: ShieldCheck,
  },
  {
    number: '05',
    title: 'Detection Evaluation',
    mapping: 'Independent Downstream Process',
    summary: 'Telemetry replay and ground-truth evaluation (separate from generation stages 1–12).',
    icon: BarChart3,
    isIndependent: true,
  },
];
</script>

<template>
  <section class="workflow-section sf-section" aria-labelledby="workflow-h2" data-testid="detection-workflow">
    <div class="workflow-head">
      <div>
        <h2 id="workflow-h2" class="sf-h2">Detection Engineering Workflow</h2>
        <p class="workflow-sub">
          Five user-facing investigation phases mapped to the canonical 12-stage generation pipeline and independent downstream evaluation.
        </p>
      </div>
    </div>

    <div class="workflow-grid">
      <template v-for="(phase, idx) in workflowPhases" :key="phase.number">
        <div
          v-if="idx > 0"
          class="workflow-connector"
          :class="{ 'is-downstream-sep': phase.isIndependent }"
          aria-hidden="true"
        >
          <ArrowRight v-if="!phase.isIndependent" class="w-4 h-4 text-primary" />
          <span v-else class="downstream-sep-line" title="Independent downstream evaluation"></span>
        </div>
        <article
          class="workflow-card"
          :class="{ 'is-independent': phase.isIndependent }"
        >
          <div class="workflow-card-top">
            <span class="workflow-num font-mono">{{ phase.number }}</span>
            <span class="workflow-map font-mono">{{ phase.mapping }}</span>
          </div>
          <div class="workflow-title-row">
            <component :is="phase.icon" class="workflow-icon" aria-hidden="true" />
            <h3 class="workflow-title">{{ phase.title }}</h3>
          </div>
          <p class="workflow-desc">{{ phase.summary }}</p>
        </article>
      </template>
    </div>
  </section>
</template>

<style scoped>
.workflow-section {
  background: #FFFFFF;
  border: 1px solid #DCE3F5;
  border-radius: 12px;
  padding: 20px;
}
.workflow-head {
  margin-bottom: 14px;
}
.workflow-head h2 {
  margin: 0 0 4px;
  font-size: 16px;
  font-weight: 700;
  color: #303F69;
}
.workflow-sub {
  margin: 0;
  font-size: 13px;
  color: #475569;
}
.workflow-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
  gap: 10px;
  align-items: stretch;
}
.workflow-connector {
  display: none;
}
@media (min-width: 1180px) {
  .workflow-grid {
    display: flex;
    align-items: stretch;
    gap: 8px;
  }
  .workflow-card {
    flex: 1 1 0;
    min-width: 0;
  }
  .workflow-connector {
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    width: 18px;
  }
  .workflow-connector.is-downstream-sep {
    width: 14px;
    padding: 4px 0;
  }
  .downstream-sep-line {
    display: block;
    width: 2px;
    height: 75%;
    border-left: 2px dashed #B4C4F0;
  }
}
.workflow-card {
  background: #F5F7FD;
  border: 1px solid #DCE3F5;
  border-radius: 10px;
  padding: 14px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.workflow-card.is-independent {
  background: #F8F9FF;
  border-style: dashed;
  border-color: #B4C4F0;
}
.workflow-card-top {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 6px;
}
.workflow-num {
  font-size: 11px;
  font-weight: 700;
  color: #4F67D8;
  background: #E3E9FF;
  padding: 2px 7px;
  border-radius: 999px;
}
.workflow-map {
  font-size: 10.5px;
  color: #64748B;
}
.workflow-title-row {
  display: flex;
  align-items: center;
  gap: 7px;
}
.workflow-icon {
  width: 16px;
  height: 16px;
  color: #4F67D8;
  flex-shrink: 0;
}
.workflow-title {
  margin: 0;
  font-size: 13.5px;
  font-weight: 700;
  color: #303F69;
}
.workflow-desc {
  margin: 0;
  font-size: 12.5px;
  line-height: 1.45;
  color: #475569;
}
</style>
