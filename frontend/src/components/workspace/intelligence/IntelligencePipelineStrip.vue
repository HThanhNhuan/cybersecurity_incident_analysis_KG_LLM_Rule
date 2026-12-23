<script setup lang="ts">
/**
 * IntelligencePipelineStrip.vue
 * Renders the 4 canonical Phase 2 stages:
 * - Stage 4: RETRIEVAL_COMPLETED (Hybrid retrieval)
 * - Stage 5: KG_COMPLETED (Knowledge graph traversal)
 * - Stage 6: FUSION_COMPLETED (Evidence fusion)
 * - Stage 7: CONTEXT_BUILT (Context construction)
 */
import { computed } from 'vue';
import type { GenerationRunResponse } from '@/types/generation';
import type { ResearchIntegrationTrace } from '@/types/research';
import { formatDuration, calculatePhase2TotalDuration } from '@/utils/scientificSemantics';
import { Search, Network, Layers, Cpu, CheckCircle2, XCircle, AlertTriangle, Clock } from 'lucide-vue-next';

const props = defineProps<{
  run: GenerationRunResponse | null;
  trace: ResearchIntegrationTrace | null;
}>();

const emit = defineEmits<{
  (e: 'inspect-stage', stageName: string): void;
}>();

interface StageDisplayInfo {
  key: string;
  stageNumber: number;
  title: string;
  subTitle: string;
  status: string;
  executionMode: string;
  durationMs: number | null;
  summaryNote: string;
  icon: any;
}

const stages = computed<StageDisplayInfo[]>(() => {
  const steps = props.run?.steps || (props.run as any)?.generation_steps || [];
  const stepMap = new Map<string, any>();
  for (const s of steps) {
    if (s && s.stage_name) {
      stepMap.set(s.stage_name, s);
    }
  }

  const s4Step = stepMap.get('RETRIEVAL_COMPLETED');
  const s5Step = stepMap.get('KG_COMPLETED');
  const s6Step = stepMap.get('FUSION_COMPLETED');
  const s7Step = stepMap.get('CONTEXT_BUILT');

  const s4Trace = props.trace?.retrieval;
  const s5Trace = props.trace?.knowledge_graph;
  const s6Trace = props.trace?.fusion;
  const s7Trace = props.trace?.context;

  // S4
  let s4Status = s4Step?.status || s4Trace?.retrieval_status || 'NOT_AVAILABLE';
  if (s4Status === 'FAILED') s4Status = 'RETRIEVAL_FAILED';
  const s4Mode = s4Step?.execution_mode || (s4Status === 'SUCCESS' ? 'EXECUTED' : s4Status);
  const s4Count = s4Trace?.retrieved_count ?? s4Step?.step_metadata?.retrieved_count;
  const s4Note = s4Count !== undefined ? `${s4Count} candidates pool` : 'Status: ' + s4Status;

  // S5
  const s5Status = s5Step?.status || s5Trace?.kg_execution_status || 'NOT_AVAILABLE';
  const s5Mode = s5Step?.execution_mode || (s5Status === 'SUCCESS' ? 'EXECUTED' : s5Status);
  const s5Edges = s5Trace?.edge_count ?? (s5Trace?.traversed_edges ? s5Trace.traversed_edges.length : s5Step?.step_metadata?.traversed_edges?.length);
  const s5Reason = s5Step?.step_metadata?.reason;
  let s5Note = s5Edges !== undefined && s5Status === 'SUCCESS' ? `${s5Edges} traversed edges` : s5Status;
  if (s5Reason === 'RUNTIME_KG_NOT_AVAILABLE') s5Note = 'Runtime KG unavailable';

  // S6
  const s6Status = s6Step?.status || s6Trace?.fusion_status || 'NOT_AVAILABLE';
  const s6Mode = s6Step?.execution_mode || (s6Status === 'SUCCESS' ? 'EXECUTED' : s6Status);
  const s6Selected = s6Trace?.selected_evidence_count ?? s6Step?.step_metadata?.supporting_evidence_count;
  const s6Note = s6Selected !== undefined && s6Status === 'SUCCESS' ? `${s6Selected} selected items` : s6Status;

  // S7
  let s7Status = s7Step?.status || s7Trace?.context_status || 'NOT_AVAILABLE';
  if (s7Status === 'FAILED') s7Status = 'CONTEXT_BUILD_FAILED';
  const s7Mode = s7Step?.execution_mode || (s7Status === 'SUCCESS' ? 'EXECUTED' : s7Status);
  const s7Slots = s7Trace?.evidence_item_count ?? s7Step?.step_metadata?.evidence_items_count;
  const s7Note = s7Slots !== undefined && s7Status === 'SUCCESS' ? `${s7Slots}/10 context slots` : s7Status;

  return [
    {
      key: 'RETRIEVAL_COMPLETED',
      stageNumber: 4,
      title: 'Hybrid Retrieval',
      subTitle: 'Lexical + Dense RRF',
      status: s4Status,
      executionMode: s4Mode,
      durationMs: s4Step?.duration_ms ?? null,
      summaryNote: s4Note,
      icon: Search,
    },
    {
      key: 'KG_COMPLETED',
      stageNumber: 5,
      title: 'KG Traversal',
      subTitle: 'Relational Graph Expansion',
      status: s5Status,
      executionMode: s5Mode,
      durationMs: s5Step?.duration_ms ?? null,
      summaryNote: s5Note,
      icon: Network,
    },
    {
      key: 'FUSION_COMPLETED',
      stageNumber: 6,
      title: 'Evidence Fusion',
      subTitle: 'Prioritization & Bundling',
      status: s6Status,
      executionMode: s6Mode,
      durationMs: s6Step?.duration_ms ?? null,
      summaryNote: s6Note,
      icon: Layers,
    },
    {
      key: 'CONTEXT_BUILT',
      stageNumber: 7,
      title: 'Context Construction',
      subTitle: 'Top-10 Grounded Slots',
      status: s7Status,
      executionMode: s7Mode,
      durationMs: s7Step?.duration_ms ?? null,
      summaryNote: s7Note,
      icon: Cpu,
    },
  ];
});

const totalDurationInfo = computed(() => {
  return calculatePhase2TotalDuration(
    stages.value.map((s) => s.durationMs),
    stages.value.map((s) => s.status)
  );
});

function getStatusBadgeClass(status: string): string {
  switch (status) {
    case 'SUCCESS':
    case 'EXECUTED':
    case 'COMPLETED':
      return 'badge-success';
    case 'FAILED':
      return 'badge-failed';
    case 'SKIPPED':
      return 'badge-skipped';
    case 'NOT_AVAILABLE_FLAT_RETRIEVAL':
    case 'NOT_AVAILABLE':
    default:
      return 'badge-neutral';
  }
}
</script>

<template>
  <div class="pipeline-strip-container" data-testid="intelligence-pipeline-strip">
    <div class="pipeline-heading">
      <div class="pipeline-title-group">
        <span class="sf-eyebrow font-mono">PHASE 02 · EXECUTION PIPELINE</span>
        <h3 class="pipeline-title">Scientific Evidence Extraction &amp; Context Pipeline</h3>
      </div>
      <div class="pipeline-meta-group">
        <span class="pipeline-meta-chip font-mono">STAGES 4 → 7</span>
        <span v-if="totalDurationInfo.value !== null" class="duration-aggregate-chip font-mono" data-testid="p2-aggregate-duration">
          Σ {{ totalDurationInfo.label }}
        </span>
      </div>
    </div>

    <div class="pipeline-cards-grid">
      <div
        v-for="stage in stages"
        :key="stage.key"
        class="pipeline-card sf-card"
        :class="['card-' + stage.status.toLowerCase(), { 'is-failed': stage.status === 'FAILED' }]"
        :data-testid="'stage-card-' + stage.key.toLowerCase()"
      >
        <div class="card-header">
          <div class="stage-badge-wrap">
            <span class="stage-num font-mono">STAGE 0{{ stage.stageNumber }}</span>
            <component :is="stage.icon" class="stage-icon" :size="16" />
          </div>
          <span class="status-pill font-mono" :class="getStatusBadgeClass(stage.status)" :data-testid="'stage-' + stage.stageNumber + '-status'">
            {{ stage.status }}
          </span>
        </div>

        <div class="card-body">
          <h4 class="card-title">{{ stage.title }}</h4>
          <p class="card-subtitle">{{ stage.subTitle }}</p>
          <div class="card-metric-line">
            <span class="metric-label font-mono">Output:</span>
            <span class="metric-value font-mono font-bold">{{ stage.summaryNote }}</span>
          </div>
        </div>

        <div class="card-footer">
          <div class="duration-wrap font-mono" :data-testid="'stage-' + stage.stageNumber + '-duration'">
            <Clock :size="12" class="duration-icon" />
            <span>{{ formatDuration(stage.durationMs) }}</span>
          </div>
          <button
            type="button"
            class="stage-evidence-btn font-mono"
            :data-testid="'btn-inspect-stage-' + stage.key.toLowerCase()"
            @click="emit('inspect-stage', stage.key)"
          >
            Inspect
          </button>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.pipeline-strip-container {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.pipeline-heading {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.pipeline-title {
  font-size: 16px;
  font-weight: 700;
  color: var(--text-primary, #0B1D43);
  margin: 0;
}

.pipeline-meta-group {
  display: flex;
  align-items: center;
  gap: 8px;
}

.duration-aggregate-chip {
  font-size: 11px;
  font-weight: 700;
  color: #059669;
  background: rgba(16, 185, 129, 0.08);
  border: 1px solid rgba(16, 185, 129, 0.2);
  padding: 3px 8px;
  border-radius: 6px;
}

.pipeline-meta-chip {
  font-size: 11px;
  font-weight: 700;
  color: var(--accent-primary, #2563EB);
  background: rgba(37, 99, 235, 0.08);
  border: 1px solid rgba(37, 99, 235, 0.18);
  padding: 3px 8px;
  border-radius: 6px;
}

.pipeline-cards-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}

.pipeline-card {
  padding: 14px;
  border-radius: 12px;
  background: var(--bg-surface, rgba(255, 255, 255, 0.75));
  border: 1px solid rgba(255, 255, 255, 0.85);
  box-shadow: 0 4px 16px rgba(11, 29, 67, 0.04);
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 10px;
  transition: transform 0.15s ease, box-shadow 0.15s ease;
}

.pipeline-card:hover {
  transform: translateY(-2px);
  box-shadow: 0 6px 20px rgba(11, 29, 67, 0.08);
}

.card-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
}

.stage-badge-wrap {
  display: flex;
  align-items: center;
  gap: 6px;
}

.stage-num {
  font-size: 11px;
  font-weight: 700;
  color: var(--text-muted, #64748B);
  letter-spacing: 0.05em;
}

.stage-icon {
  color: var(--accent-primary, #2563EB);
}

.status-pill {
  font-size: 10px;
  font-weight: 700;
  padding: 2px 7px;
  border-radius: 5px;
  letter-spacing: 0.03em;
}

.badge-success {
  background: #E1F5ED;
  color: #14765C;
  border: 1px solid rgba(20, 118, 92, 0.2);
}

.badge-failed {
  background: #FCE6E9;
  color: #AD3549;
  border: 1px solid rgba(173, 53, 73, 0.2);
}

.badge-skipped {
  background: #FEF3C7;
  color: #B45309;
  border: 1px solid rgba(180, 83, 9, 0.2);
}

.badge-neutral {
  background: #EDE8FC;
  color: #6451A8;
  border: 1px solid rgba(100, 81, 168, 0.2);
}

.card-title {
  font-size: 14px;
  font-weight: 700;
  color: var(--text-primary, #0B1D43);
  margin: 0 0 2px;
}

.card-subtitle {
  font-size: 11px;
  color: var(--text-muted, #64748B);
  margin: 0 0 6px;
}

.card-metric-line {
  display: flex;
  gap: 6px;
  font-size: 12px;
}

.metric-label {
  color: var(--text-muted, #64748B);
}

.metric-value {
  color: var(--text-primary, #0B1D43);
}

.card-footer {
  display: flex;
  justify-content: space-between;
  align-items: center;
  border-top: 1px solid rgba(226, 232, 240, 0.6);
  padding-top: 8px;
}

.duration-wrap {
  display: flex;
  align-items: center;
  gap: 4px;
  font-size: 11px;
  color: var(--text-muted, #64748B);
}

.stage-evidence-btn {
  font-size: 11px;
  font-weight: 600;
  color: var(--accent-primary, #2563EB);
  background: rgba(37, 99, 235, 0.06);
  border: 1px solid rgba(37, 99, 235, 0.15);
  padding: 3px 8px;
  border-radius: 6px;
  cursor: pointer;
  transition: all 0.15s ease;
}

.stage-evidence-btn:hover {
  background: rgba(37, 99, 235, 0.12);
  border-color: rgba(37, 99, 235, 0.3);
}

@media (max-width: 1024px) {
  .pipeline-cards-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 640px) {
  .pipeline-cards-grid {
    grid-template-columns: 1fr;
  }
}
</style>
