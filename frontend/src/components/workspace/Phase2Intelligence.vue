<script setup lang="ts">
/**
 * Phase 2: Intelligence & Knowledge Graph Studio (AW-04 V01 Correction 01)
 * Canonical Stages 4–7: RETRIEVAL_COMPLETED, KG_COMPLETED, FUSION_COMPLETED, CONTEXT_BUILT
 * Demonstrating Hybrid Retrieval, KG Traversal, Evidence Fusion, and Context Construction.
 *
 * Full-width 7-level vertical layout:
 * 1. Compact Phase 2 Studio Header
 * 2. Four-Stage Execution Pipeline Strip
 * 3. Full-width Knowledge Graph Explorer (75% Canvas + 25% Inspector)
 * 4. Full-width Hybrid Retrieval Ledger
 * 5. Balanced 2-Column Grid: Evidence Fusion & Context Construction
 * 6. Collapsible Scientific Methodology & Evaluation Guardrails
 * 7. Previous / Next Phase Navigation
 */
import { ref, computed, watch } from 'vue';
import type { ResearchIntegrationTrace } from '@/types/research';
import type { GenerationRunResponse } from '@/types/generation';
import { deriveUniqueEndpoints, type GraphEdge } from '@/utils/graphTopology';
import { resolveContextStatus } from '@/utils/scientificSemantics';
import { derivePhase2OriginCounts } from '@/utils/e2Presentation';
import { ArrowLeft, ArrowRight } from 'lucide-vue-next';

// Modular AW-04 subcomponents
import IntelligencePipelineStrip from './intelligence/IntelligencePipelineStrip.vue';
import KnowledgeGraphExplorer from './intelligence/KnowledgeGraphExplorer.vue';
import HybridRetrievalLedger from './intelligence/HybridRetrievalLedger.vue';
import EvidenceFusionCard from './intelligence/EvidenceFusionCard.vue';
import ContextConstructionCard from './intelligence/ContextConstructionCard.vue';
import MethodologyProvenanceSection from './intelligence/MethodologyProvenanceSection.vue';
import RawJsonModal from './intelligence/RawJsonModal.vue';

const props = withDefaults(
  defineProps<{
    trace?: ResearchIntegrationTrace | null;
    researchTrace?: Record<string, any> | null;
    run?: GenerationRunResponse | null;
    e2Investigation?: Record<string, any> | null;
  }>(),
  {
    trace: null,
    researchTrace: null,
    run: null,
    e2Investigation: null,
  }
);

const emit = defineEmits<{
  (e: 'next-phase'): void;
  (e: 'prev-phase'): void;
  (e: 'navigate-phase', phase: number): void;
}>();

const effectiveTrace = computed<ResearchIntegrationTrace | null>(() => {
  return props.trace || (props.researchTrace as unknown as ResearchIntegrationTrace) || null;
});

const e2OriginCounts = computed(() => derivePhase2OriginCounts(props.e2Investigation));
const isE2ModelRequestConstructed = computed<boolean>(() => {
  if (!props.e2Investigation) return false;
  const artifacts = props.e2Investigation.artifacts_present as Record<string, boolean> | undefined;
  if (artifacts && typeof artifacts.selection_request === 'boolean') {
    return artifacts.selection_request;
  }
  return Boolean(props.e2Investigation.effective_model_request);
});

// Graph selection state shared between Explorer and Inspector
const selectedNode = ref<{ id: string; category: string; relationships: any[] } | null>(null);
const selectedEdge = ref<GraphEdge | null>(null);

function handleSelectNode(node: { id: string; category: string; relationships: any[] } | null) {
  console.log('[PHASE2] handleSelectNode called with node:', node?.id);
  selectedNode.value = node;
  selectedEdge.value = null;
}

function handleSelectEdge(edge: GraphEdge | null) {
  selectedEdge.value = edge;
  selectedNode.value = null;
}

function handleSelectNodeId(nodeId: string) {
  const edges = effectiveTrace.value?.knowledge_graph?.traversed_edges || [];
  const relevantEdges = edges.filter(
    (e: any) => (e.source || e.source_node) === nodeId || (e.target || e.target_node) === nodeId
  );
  selectedNode.value = {
    id: nodeId,
    category: 'unknown',
    relationships: relevantEdges,
  };
  selectedEdge.value = null;
}

function handleClearSelection() {
  selectedNode.value = null;
  selectedEdge.value = null;
}

// Watch for investigation / run changes to guarantee state isolation
watch(
  () => [props.run?.id, effectiveTrace.value?.generation_run_id],
  () => {
    handleClearSelection();
    closeModal();
  }
);

// Modal State
const modalState = ref<{
  show: boolean;
  title: string;
  subtitle?: string;
  data: any;
}>({
  show: false,
  title: '',
  subtitle: undefined,
  data: null,
});

function openModal(title: string, data: any, subtitle?: string) {
  modalState.value = {
    show: true,
    title,
    subtitle,
    data,
  };
}

function closeModal() {
  modalState.value.show = false;
}

// Inspect triggers
function inspectStage(stageName: string) {
  const stageMap: Record<string, { name: string; data: any }> = {
    RETRIEVAL_COMPLETED: { name: 'Stage 4: Hybrid Retrieval', data: effectiveTrace.value?.retrieval || null },
    KG_COMPLETED: { name: 'Stage 5: Knowledge Graph Traversal', data: effectiveTrace.value?.knowledge_graph || null },
    FUSION_COMPLETED: { name: 'Stage 6: Evidence Fusion', data: effectiveTrace.value?.fusion || null },
    CONTEXT_BUILT: { name: 'Stage 7: Context Construction', data: effectiveTrace.value?.context || null },
  };
  const target = stageMap[stageName] || { name: `Stage: ${stageName}`, data: null };
  openModal(target.name, target.data, `${stageName} Execution Record`);
}

function inspectEvidenceItem(item: any) {
  const e2Ref = (props.e2Investigation?.reference_evidence as any[] | undefined)?.find(
    (r) => r.evidence_id === item.evidence_id || r.evidence_id === item.id
  );
  const enrichedItem = e2Ref
    ? {
        ...item,
        canonical_text: e2Ref.canonical_text || item.canonical_text || item.summary || item.excerpt,
        record_kind: e2Ref.record_kind || item.record_kind,
        retrieval_origin: e2Ref.retrieval_origin || e2Ref.origin || item.retrieval_origin,
      }
    : item;
  openModal(
    `Evidence Item: ${enrichedItem.evidence_id || enrichedItem.id || 'N/A'}`,
    enrichedItem,
    enrichedItem.source_dataset || enrichedItem.record_kind || 'Evidence Payload'
  );
}

function inspectFullTrace() {
  openModal('Authoritative Research Integration Trace', effectiveTrace.value, 'Full JSON Telemetry Export');
}

// Retrieval evidence items
const retrievalItems = computed(() => {
  return effectiveTrace.value?.retrieval?.evidence_items || [];
});

// Traversed edges
const traversedEdges = computed(() => {
  return effectiveTrace.value?.knowledge_graph?.traversed_edges || [];
});

// Candidate nodes
const candidateNodes = computed(() => {
  return effectiveTrace.value?.knowledge_graph?.candidate_node_ids || [];
});

// Derived unique endpoint vertices
const derivedVertices = computed(() => {
  return deriveUniqueEndpoints(traversedEdges.value);
});

// Configured hop bound
const boundedHopDepth = computed<string>(() => {
  const depth = effectiveTrace.value?.knowledge_graph?.bounded_hop_depth;
  if (depth !== undefined && depth !== null) return `${depth} hops`;
  return 'NOT_RECORDED';
});

// Paths count
const pathCount = computed<number>(() => {
  return (
    effectiveTrace.value?.knowledge_graph?.path_count ??
    effectiveTrace.value?.knowledge_graph?.path_explanations?.length ??
    0
  );
});

// Included context evidence IDs
const selectedEvidenceIds = computed(() => {
  return effectiveTrace.value?.context?.included_evidence_ids || [];
});

// Status resolution adhering to empirical semantics
const contextStatusInfo = computed(() => {
  return resolveContextStatus(effectiveTrace.value);
});

// Reset interactive states on investigation / run change
watch(
  [
    () => props.trace?.generation_run_id,
    () => (props.researchTrace as any)?.generation_run_id,
    () => props.run?.id,
  ],
  () => {
    handleClearSelection();
    closeModal();
  }
);
</script>

<template>
  <div class="phase-panel aw04-studio-container" role="tabpanel" id="phase-panel-2" aria-labelledby="phase-tab-2" data-testid="phase-2-intelligence">
    <!-- 1. Studio Header Bar -->
    <div class="studio-header-card">
      <div class="studio-title-block">
        <div class="phase-badge font-mono">PHASE 02</div>
        <div>
          <h2 class="studio-main-title">Intelligence &amp; Knowledge Graph Studio</h2>
          <div class="studio-subtitle">
            Explainable inspection of Hybrid Retrieval, Knowledge Graph Traversal, Evidence Fusion, and Context Construction
          </div>
        </div>
      </div>
      <div class="studio-status-block">
        <span
          class="sf-chip font-mono"
          :class="contextStatusInfo.badgeClass"
          data-testid="p2-status-badge"
        >
          {{ contextStatusInfo.badgeText }}
        </span>
      </div>
    </div>

    <!-- 2. Four-Stage Execution Pipeline Strip (Stages 4-7) -->
    <IntelligencePipelineStrip
      :trace="effectiveTrace"
      :run="run"
      @inspect-stage="inspectStage"
    />

    <!-- Architectural Guard Banner: Accurate Code-Grounded Semantics -->
    <div class="distinction-banner" role="note">
      <div class="distinction-content">
        <span class="text-violet font-bold">Architecture Guard:</span>
        <span>
          Recorded KG telemetry contains {{ candidateNodes.length }} candidate node{{ candidateNodes.length === 1 ? '' : 's' }}, {{ derivedVertices.length }} unique edge endpoint vertices, {{ traversedEdges.length }} traversed edges and {{ pathCount }} relational paths (bounded hop depth {{ boundedHopDepth }}).
          <template v-if="e2Investigation">
            Flat retrieved: {{ retrievalItems.length }},
            Fusion pool: {{ effectiveTrace?.fusion?.candidate_count ?? 'NOT_RECORDED' }},
            Fusion selected: {{ effectiveTrace?.fusion?.selected_evidence_count ?? (selectedEvidenceIds.length > 0 ? selectedEvidenceIds.length : 'NOT_RECORDED') }}.
            E2 Evidence Origin — Flat: {{ e2OriginCounts.flat ?? 'NOT_RECORDED' }},
            Graph-Only: {{ e2OriginCounts.graphOnly ?? 'NOT_RECORDED' }},
            Dual: {{ e2OriginCounts.dual ?? 'NOT_RECORDED' }},
            Unknown: {{ e2OriginCounts.unknown ?? 'NOT_RECORDED' }}.
            Model-Request Context Slots:
            <strong v-if="!isE2ModelRequestConstructed && run?.status !== 'SUCCEEDED' && e2Investigation?.run_status !== 'SUCCEEDED'">0/10 (MODEL_REQUEST_NOT_CONSTRUCTED — preflight abstained before LLM context construction)</strong>
            <strong v-else-if="!isE2ModelRequestConstructed">NOT_RECORDED_IN_REPLAY_PROJECTION</strong>
            <strong v-else>{{ e2OriginCounts.graphInPrompt !== null ? `${e2OriginCounts.graphInPrompt} graph entries in effective model request` : 'NOT_RECORDED' }}</strong>.
            <div
              v-if="traversedEdges.length === 0 && e2Investigation?.aliases?.graph_alias_to_item && Object.keys(e2Investigation.aliases.graph_alias_to_item).length > 0"
              style="margin-top: 6px; font-size: 11px; color: #475569;"
            >
              Recorded Graph References (no standalone KG paths persisted):
              <span
                v-for="(gItem, gAlias) in e2Investigation.aliases.graph_alias_to_item"
                :key="String(gAlias)"
                class="font-mono"
                style="display: inline-block; margin-right: 8px; padding: 1px 6px; border-radius: 4px; background: #EEF2FF; border: 1px solid #C7D2FE; color: #3730A3;"
              >
                {{ gAlias }}: {{ gItem.evidence_id }} ({{ gItem.record_kind }})
              </span>
            </div>
          </template>
          <template v-else>
            Stage 7 selects top-k context slots ({{ selectedEvidenceIds.length }} slots) by rank. Inclusion does not imply downstream prompt injection verification, which remains unrecorded.
          </template>
        </span>
      </div>
      <div class="distinction-badge font-mono">
        {{ e2Investigation && !isE2ModelRequestConstructed ? 'NOT_RECORDED' : e2Investigation && selectedEvidenceIds.length === 0 ? (e2OriginCounts.graphInPrompt !== null ? `${e2OriginCounts.graphInPrompt} graph in prompt` : 'NOT_RECORDED') : `${selectedEvidenceIds.length}/10 selected` }}
      </div>
    </div>

    <!-- 3. Full-width Knowledge Graph Explorer (75% Canvas + 25% Adjacent Inspector) -->
    <div class="full-width-section">
      <KnowledgeGraphExplorer
        :kg-trace="effectiveTrace?.knowledge_graph || null"
        :selected-node="selectedNode"
        :selected-edge="selectedEdge"
        :path-explanations="effectiveTrace?.knowledge_graph?.path_explanations || []"
        @select-node="handleSelectNode"
        @select-edge="handleSelectEdge"
        @select-node-id="handleSelectNodeId"
        @clear-selection="handleClearSelection"
      />
    </div>

    <!-- 4. Full-width Hybrid Retrieval Ledger -->
    <div class="full-width-section">
      <HybridRetrievalLedger
        :retrieval-trace="effectiveTrace?.retrieval || null"
        @inspect-item="inspectEvidenceItem"
      />
    </div>

    <!-- 5. Balanced 2-Column Grid: Evidence Fusion & Context Construction -->
    <div class="fusion-context-grid">
      <EvidenceFusionCard
        :fusion-trace="effectiveTrace?.fusion || null"
        :retrieval-items="retrievalItems"
        @inspect-item="inspectEvidenceItem"
      />
      <ContextConstructionCard
        :context-trace="effectiveTrace?.context || null"
        :grounding-trace="effectiveTrace?.grounding || null"
        :retrieval-items="retrievalItems"
        @inspect-item="inspectEvidenceItem"
      />
    </div>

    <!-- 6. Collapsible Scientific Methodology & Evaluation Guardrails -->
    <div class="full-width-section">
      <MethodologyProvenanceSection
        :trace="effectiveTrace"
        :run="run"
        @inspect-raw-trace="inspectFullTrace"
      />
    </div>

    <!-- 7. Phase Navigation Action Bar -->
    <div class="phase-action-bar">
      <button
        type="button"
        class="btn btn-outline"
        data-testid="p2-btn-prev"
        @click="emit('prev-phase')"
      >
        <ArrowLeft class="w-4 h-4 mr-1 inline-icon" />
        Phase 1: Incident Intake
      </button>

      <button
        type="button"
        class="btn btn-primary"
        data-testid="p2-btn-next"
        @click="emit('next-phase')"
      >
        Phase 3: Detection Proposal
        <ArrowRight class="w-4 h-4 ml-1 inline-icon" />
      </button>
    </div>

    <!-- Universal Raw JSON Inspection Modal -->
    <RawJsonModal
      :show="modalState.show"
      :title="modalState.title"
      :subtitle="modalState.subtitle"
      :data="modalState.data"
      @close="closeModal"
    />
  </div>
</template>

<style scoped>
.aw04-studio-container {
  display: flex;
  flex-direction: column;
  gap: 1.25rem;
  padding-bottom: 2.5rem;
  width: 100%;
}

/* Studio Header */
.studio-header-card {
  background: #ffffff;
  border: 1px solid #e2e8f0;
  border-radius: 12px;
  padding: 1rem 1.25rem;
  display: flex;
  justify-content: space-between;
  align-items: center;
  box-shadow: 0 1px 3px rgba(0, 0, 0, 0.05);
}

.studio-title-block {
  display: flex;
  align-items: center;
  gap: 1rem;
}

.phase-badge {
  background: #f1f5f9;
  color: #475569;
  border: 1px solid #cbd5e1;
  font-size: 0.75rem;
  font-weight: 700;
  padding: 0.25rem 0.6rem;
  border-radius: 6px;
  letter-spacing: 0.05em;
}

.studio-main-title {
  font-size: 1.15rem;
  font-weight: 700;
  color: #0f172a;
  margin: 0;
  letter-spacing: -0.01em;
}

.studio-subtitle {
  font-size: 0.8rem;
  color: #64748b;
  margin-top: 0.15rem;
}

/* Architecture Distinction Banner */
.distinction-banner {
  background: linear-gradient(135deg, rgba(245, 243, 255, 0.9) 0%, rgba(238, 242, 255, 0.9) 100%);
  border: 1px solid #c7d2fe;
  border-left: 4px solid #6366f1;
  border-radius: 8px;
  padding: 0.75rem 1rem;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 1rem;
  font-size: 0.8rem;
  line-height: 1.45;
  color: #312e81;
}

.distinction-content {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  flex-wrap: wrap;
}

.distinction-badge {
  background: #ffffff;
  border: 1px solid #a5b4fc;
  color: #4338ca;
  font-size: 0.7rem;
  font-weight: 700;
  padding: 0.2rem 0.5rem;
  border-radius: 4px;
  white-space: nowrap;
}

/* Full-width sections */
.full-width-section {
  width: 100%;
}

/* 2-Column Balanced Grid for Fusion and Context */
.fusion-context-grid {
  display: grid;
  grid-template-columns: repeat(2, 1fr);
  gap: 1.25rem;
  width: 100%;
}

@media (max-width: 1024px) {
  .fusion-context-grid {
    grid-template-columns: 1fr;
  }
}

/* Phase Navigation Action Bar */
.phase-action-bar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding-top: 1rem;
  border-top: 1px solid #e2e8f0;
}

.btn {
  display: inline-flex;
  align-items: center;
  font-size: 0.85rem;
  font-weight: 600;
  padding: 0.55rem 1.1rem;
  border-radius: 8px;
  cursor: pointer;
  transition: all 0.15s ease;
}

.btn-outline {
  background: #ffffff;
  border: 1px solid #cbd5e1;
  color: #334155;
}

.btn-outline:hover {
  background: #f8fafc;
  border-color: #94a3b8;
}

.btn-primary {
  background: #2563eb;
  border: 1px solid #1d4ed8;
  color: #ffffff;
}

.btn-primary:hover {
  background: #1d4ed8;
}

.inline-icon {
  vertical-align: middle;
}

/* Status Chips */
.sf-chip {
  font-size: 0.75rem;
  font-weight: 700;
  padding: 0.25rem 0.65rem;
  border-radius: 6px;
  letter-spacing: 0.04em;
}

.sf-chip-success {
  background: #ecfdf5;
  color: #059669;
  border: 1px solid #a7f3d0;
}

.sf-chip-failed {
  background: #fef2f2;
  color: #dc2626;
  border: 1px solid #fecaca;
}

.sf-chip-skipped {
  background: #fffbeb;
  color: #d97706;
  border: 1px solid #fde68a;
}

.sf-chip-amber {
  background: #fffbeb;
  color: #b45309;
  border: 1px solid #fde68a;
}

.sf-chip-neutral {
  background: #f1f5f9;
  color: #64748b;
  border: 1px solid #cbd5e1;
}

.sf-chip-muted {
  background: #f8fafc;
  color: #94a3b8;
  border: 1px solid #e2e8f0;
}
</style>
