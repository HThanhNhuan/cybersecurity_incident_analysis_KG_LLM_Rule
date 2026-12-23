<script setup lang="ts">
/**
 * GraphInspector.vue
 * Contextual inspector for selected graph nodes and edges.
 * Strictly presents recorded metadata; zero fictional URLs or synthetic confidence scores.
 */
import { ref } from 'vue';
import type { GraphEdge } from '@/utils/graphTopology';
import { classifyNode } from '@/utils/graphTopology';
import { parsePathExplanation, matchesEdgeInPath, matchesNodeInPath } from '@/utils/scientificSemantics';
import { Copy, Check, X, ArrowRight, CornerDownRight, Network, FileCode } from 'lucide-vue-next';

const props = defineProps<{
  selectedNode: { id: string; category: string; relationships: GraphEdge[] } | null;
  selectedEdge: GraphEdge | null;
  pathExplanations?: string[];
}>();

const emit = defineEmits<{
  (e: 'select-node-id', nodeId: string): void;
  (e: 'clear-selection'): void;
}>();

const copied = ref(false);
const showRawJson = ref(false);

function copyToClipboard(text: string) {
  navigator.clipboard.writeText(text).then(() => {
    copied.value = true;
    setTimeout(() => {
      copied.value = false;
    }, 1800);
  });
}

function getNodeNeighbors(nodeId: string, edges: any[]) {
  const outbound: { relation: string; target: string }[] = [];
  const inbound: { relation: string; source: string }[] = [];

  for (const e of edges || []) {
    const s = e.source_node || e.source;
    const t = e.target_node || e.target;
    if (s === nodeId) {
      outbound.push({ relation: e.relation, target: t });
    }
    if (t === nodeId) {
      inbound.push({ relation: e.relation, source: s });
    }
  }

  return { outbound, inbound };
}

function getMatchingPathsForEdge(edge: any, paths: string[] = []): string[] {
  if (!paths || !Array.isArray(paths) || !edge) return [];
  return paths.filter((p) => {
    const parsed = parsePathExplanation(p);
    return matchesEdgeInPath(edge, parsed);
  });
}

function getMatchingPathsForNode(nodeId: string, paths: string[] = []): string[] {
  if (!paths || !Array.isArray(paths) || !nodeId) return [];
  return paths.filter((p) => {
    const parsed = parsePathExplanation(p);
    return matchesNodeInPath(nodeId, parsed);
  });
}
</script>

<template>
  <div class="graph-inspector-panel sf-card" data-testid="graph-inspector">
    <div class="inspector-header">
      <div class="header-left">
        <Network :size="15" class="text-violet" />
        <h4 class="inspector-title">Graph Entity Inspector</h4>
      </div>
      <button
        v-if="selectedNode || selectedEdge"
        type="button"
        class="btn-close-sel"
        title="Clear selection"
        @click="emit('clear-selection')"
        data-testid="btn-inspector-close"
      >
        <X :size="14" />
      </button>
    </div>

    <!-- State A: Selected Node -->
    <div v-if="selectedNode" class="inspector-content" data-testid="inspector-node-details">
      <div class="entity-badge-line">
        <span class="cat-pill font-mono" :style="{ backgroundColor: classifyNode(selectedNode.id).color + '22', color: classifyNode(selectedNode.id).color, borderColor: classifyNode(selectedNode.id).color + '55' }">
          {{ selectedNode.category }}
        </span>
        <span class="derived-pill font-mono" title="Node representation derived from traversed edge endpoints">
          Derived Representation
        </span>
        <button
          type="button"
          class="btn-copy-id font-mono"
          title="Copy node ID"
          @click="copyToClipboard(selectedNode.id)"
          data-testid="btn-copy-node-id"
        >
          <component :is="copied ? Check : Copy" :size="12" />
          <span>{{ copied ? 'Copied' : 'Copy ID' }}</span>
        </button>
      </div>

      <div class="node-id-box font-mono break-all" data-testid="inspector-node-id">
        {{ selectedNode.id }}
      </div>

      <!-- Neighbor relationships -->
      <div class="relations-section">
        <span class="section-label font-mono">Connected Traversal Edges ({{ selectedNode.relationships.length }}):</span>

        <!-- Outbound -->
        <div v-if="getNodeNeighbors(selectedNode.id, selectedNode.relationships).outbound.length > 0" class="rel-group">
          <span class="rel-dir-label font-mono text-emerald">Outbound (→):</span>
          <div
            v-for="(outRel, oIdx) in getNodeNeighbors(selectedNode.id, selectedNode.relationships).outbound"
            :key="`out-${oIdx}`"
            class="rel-card font-mono"
          >
            <span class="rel-tag">{{ outRel.relation }}</span>
            <button
              type="button"
              class="target-link break-all"
              title="Click to inspect neighbor"
              @click="emit('select-node-id', outRel.target)"
            >
              {{ outRel.target }}
            </button>
          </div>
        </div>

        <!-- Inbound -->
        <div v-if="getNodeNeighbors(selectedNode.id, selectedNode.relationships).inbound.length > 0" class="rel-group">
          <span class="rel-dir-label font-mono text-cyan">Inbound (←):</span>
          <div
            v-for="(inRel, iIdx) in getNodeNeighbors(selectedNode.id, selectedNode.relationships).inbound"
            :key="`in-${iIdx}`"
            class="rel-card font-mono"
          >
            <button
              type="button"
              class="target-link break-all"
              title="Click to inspect neighbor"
              @click="emit('select-node-id', inRel.source)"
            >
              {{ inRel.source }}
            </button>
            <span class="rel-tag">{{ inRel.relation }}</span>
          </div>
        </div>
      </div>

      <!-- Associated traversal paths for this node -->
      <div v-if="getMatchingPathsForNode(selectedNode.id, pathExplanations).length > 0" class="edge-paths-section">
        <span class="section-label font-mono">Associated Traversal Paths ({{ getMatchingPathsForNode(selectedNode.id, pathExplanations).length }}):</span>
        <div
          v-for="(pathText, pIdx) in getMatchingPathsForNode(selectedNode.id, pathExplanations)"
          :key="`node-p-${pIdx}`"
          class="path-box font-mono break-all"
        >
          <CornerDownRight :size="12" class="text-violet flex-shrink-0" />
          <span>{{ pathText }}</span>
        </div>
      </div>

      <!-- Raw JSON viewer toggle -->
      <div class="raw-toggle-wrap">
        <button
          type="button"
          class="btn-raw-toggle font-mono"
          @click="showRawJson = !showRawJson"
          data-testid="btn-node-raw-json"
        >
          <FileCode :size="13" />
          <span>{{ showRawJson ? 'Hide Derived JSON' : 'View Derived Node JSON' }}</span>
        </button>
        <pre v-if="showRawJson" class="raw-json-block font-mono">{{ JSON.stringify({ provenance: 'DERIVED_REPRESENTATION_FROM_EDGE_ENDPOINTS', ...selectedNode }, null, 2) }}</pre>
      </div>
    </div>

    <!-- State B: Selected Edge -->
    <div v-else-if="selectedEdge" class="inspector-content" data-testid="inspector-edge-content">
      <div class="entity-badge-line">
        <span class="cat-pill font-mono pill-edge">
          Traversed Relational Edge
        </span>
        <button
          type="button"
          class="btn-copy-id font-mono"
          title="Copy edge JSON"
          @click="copyToClipboard(JSON.stringify(selectedEdge))"
          data-testid="btn-copy-edge-json"
        >
          <component :is="copied ? Check : Copy" :size="12" />
          <span>{{ copied ? 'Copied' : 'Copy JSON' }}</span>
        </button>
      </div>

      <div class="edge-detail-box font-mono" data-testid="inspector-edge-detail">
        <div class="edge-prop">
          <span class="prop-k">Source:</span>
          <button
            type="button"
            class="prop-v node-link break-all"
            @click="emit('select-node-id', selectedEdge.source_node || (selectedEdge as any).source)"
          >
            {{ selectedEdge.source_node || (selectedEdge as any).source }}
          </button>
        </div>
        <div class="edge-prop">
          <span class="prop-k">Relation:</span>
          <span class="prop-v rel-highlight font-bold">{{ selectedEdge.relation }}</span>
        </div>
        <div class="edge-prop">
          <span class="prop-k">Target:</span>
          <button
            type="button"
            class="prop-v node-link break-all"
            @click="emit('select-node-id', selectedEdge.target_node || (selectedEdge as any).target)"
          >
            {{ selectedEdge.target_node || (selectedEdge as any).target }}
          </button>
        </div>
      </div>

      <!-- Matching path explanations for this edge -->
      <div v-if="getMatchingPathsForEdge(selectedEdge, pathExplanations).length > 0" class="edge-paths-section">
        <span class="section-label font-mono">Associated Traversal Paths ({{ getMatchingPathsForEdge(selectedEdge, pathExplanations).length }}):</span>
        <div
          v-for="(pathText, pIdx) in getMatchingPathsForEdge(selectedEdge, pathExplanations)"
          :key="`edge-p-${pIdx}`"
          class="path-box font-mono break-all"
        >
          <CornerDownRight :size="12" class="text-violet flex-shrink-0" />
          <span>{{ pathText }}</span>
        </div>
      </div>

      <!-- Raw JSON viewer toggle -->
      <div class="raw-toggle-wrap">
        <button
          type="button"
          class="btn-raw-toggle font-mono"
          @click="showRawJson = !showRawJson"
          data-testid="btn-edge-raw-json"
        >
          <FileCode :size="13" />
          <span>{{ showRawJson ? 'Hide Raw JSON' : 'View Edge JSON' }}</span>
        </button>
        <pre v-if="showRawJson" class="raw-json-block font-mono">{{ JSON.stringify(selectedEdge, null, 2) }}</pre>
      </div>
    </div>

    <!-- State C: No Selection -->
    <div v-else class="inspector-placeholder" data-testid="inspector-empty-placeholder" data-test="inspector-empty-state">
      <div data-testid="inspector-empty-state" class="empty-state-inner">
        <Network :size="28" class="text-muted" />
        <p class="placeholder-title">No Element Selected</p>
        <p class="placeholder-desc">
          Click on any node circle or directed relationship line in the graph canvas to inspect its exact attributes, connected entities, and reasoning paths.
        </p>
      </div>
    </div>
  </div>
</template>

<style scoped>
.graph-inspector-panel {
  background: var(--bg-surface, rgba(255, 255, 255, 0.75));
  border: 1px solid rgba(255, 255, 255, 0.85);
  border-radius: 12px;
  padding: 16px;
  display: flex;
  flex-direction: column;
  gap: 12px;
  max-height: 520px;
  overflow-y: auto;
  box-shadow: 0 4px 16px rgba(11, 29, 67, 0.04);
}

.inspector-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  border-bottom: 1px solid #E2E8F0;
  padding-bottom: 8px;
}

.header-left {
  display: flex;
  align-items: center;
  gap: 6px;
}

.inspector-title {
  font-size: 14px;
  font-weight: 700;
  color: var(--text-primary, #0B1D43);
  margin: 0;
}

.btn-close-sel {
  border: none;
  background: transparent;
  color: var(--text-muted, #64748B);
  cursor: pointer;
  padding: 2px;
  border-radius: 4px;
}

.btn-close-sel:hover {
  background: #F1F5F9;
  color: #DC2626;
}

.inspector-content {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.entity-badge-line {
  display: flex;
  justify-content: space-between;
  align-items: center;
}

.cat-pill {
  font-size: 10px;
  font-weight: 700;
  padding: 3px 8px;
  border-radius: 5px;
  border: 1px solid;
}

.derived-pill {
  font-size: 10px;
  font-weight: 600;
  color: #64748b;
  background: #f1f5f9;
  border: 1px solid #cbd5e1;
  padding: 2px 6px;
  border-radius: 4px;
}

.pill-edge {
  background: #EDE8FC;
  color: #6451A8;
  border-color: rgba(100, 81, 168, 0.2);
}

.btn-copy-id {
  font-size: 11px;
  display: flex;
  align-items: center;
  gap: 4px;
  padding: 3px 8px;
  border-radius: 5px;
  border: 1px solid #D8E0ED;
  background: #FFFFFF;
  color: var(--text-secondary, #475569);
  cursor: pointer;
}

.btn-copy-id:hover {
  background: #F1F5F9;
}

.node-id-box {
  padding: 8px 10px;
  background: #F8FAFC;
  border: 1px solid #E2E8F0;
  border-radius: 6px;
  font-size: 11px;
  word-break: break-all;
  color: var(--text-primary, #0B1D43);
}

.relations-section {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.section-label {
  font-size: 11px;
  font-weight: 700;
  color: var(--text-muted, #64748B);
}

.rel-group {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.rel-dir-label {
  font-size: 10px;
  font-weight: 700;
}

.rel-card {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 11px;
  padding: 4px 6px;
  background: #FFFFFF;
  border: 1px solid #E2E8F0;
  border-radius: 5px;
  overflow: hidden;
}

.rel-tag {
  color: var(--text-muted, #64748B);
  background: #F1F5F9;
  padding: 2px 5px;
  border-radius: 4px;
  white-space: nowrap;
}

.target-link, .node-link {
  color: var(--accent-primary, #2563EB);
  background: transparent;
  border: none;
  cursor: pointer;
  text-align: left;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  padding: 0;
  font-size: 11px;
}

.target-link:hover, .node-link:hover {
  text-decoration: underline;
}

.edge-detail-box {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 8px 10px;
  background: #F8FAFC;
  border: 1px solid #E2E8F0;
  border-radius: 6px;
  font-size: 11px;
}

.edge-prop {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.prop-k {
  color: var(--text-muted, #64748B);
  font-size: 10px;
}

.prop-v {
  color: var(--text-primary, #0B1D43);
  word-break: break-all;
}

.rel-highlight {
  font-weight: 700;
  color: #7C3AED;
}

.edge-paths-section {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.path-box {
  display: flex;
  align-items: flex-start;
  gap: 6px;
  padding: 6px 8px;
  background: #FAF5FF;
  border: 1px solid #E9D5FF;
  border-radius: 5px;
  font-size: 10px;
  color: #581C87;
  word-break: break-all;
}

.raw-toggle-wrap {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin-top: 4px;
}

.btn-raw-toggle {
  display: flex;
  align-items: center;
  gap: 5px;
  font-size: 11px;
  background: transparent;
  border: 1px dashed #CBD5E1;
  padding: 4px 8px;
  border-radius: 5px;
  color: var(--text-muted, #64748B);
  cursor: pointer;
  width: fit-content;
}

.btn-raw-toggle:hover {
  background: #F8FAFC;
  color: var(--text-primary, #0B1D43);
}

.raw-json-block {
  padding: 8px;
  background: #0F172A;
  color: #E2E8F0;
  border-radius: 6px;
  font-size: 10px;
  max-height: 160px;
  overflow: auto;
  margin: 0;
}

.inspector-placeholder {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  height: 220px;
  text-align: center;
  padding: 16px;
}

.placeholder-title {
  font-size: 13px;
  font-weight: 700;
  color: var(--text-primary, #0B1D43);
  margin: 8px 0 4px;
}

.placeholder-desc {
  font-size: 11px;
  color: var(--text-muted, #64748B);
  line-height: 1.4;
  margin: 0;
  max-width: 32ch;
}
</style>
