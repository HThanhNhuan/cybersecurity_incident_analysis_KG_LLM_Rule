<script setup lang="ts">
/**
 * KnowledgeGraphExplorer.vue (AW-04 V01 Correction 01)
 * Full-width Knowledge Graph Traversal studio component with:
 * - 75% Graph Canvas / Edge Ledger / Path Explanations + 25% adjacent Graph Inspector.
 * - Explicit 5-metric topology strip: Candidate Nodes, Derived Endpoints, Edges, Paths, Configured Hop Bound.
 * - View tabs: Graph View, Edge Ledger, Path Explanations.
 * - Robust pan, zoom, fit to view, search, relation filter, and category pills.
 * - Clear distinction for Runtime KG Unavailable vs Intentional Bypass.
 */
import { ref, computed, watch } from 'vue';
import type { KnowledgeGraphTrace } from '@/types/research';
import {
  deriveUniqueEndpoints,
  classifyNode,
  filterGraphEdges,
  computeGraphLayout,
  findConnectedNeighbors,
  type GraphEdge,
} from '@/utils/graphTopology';
import { resolveKgProvenanceNote, parsePathExplanation } from '@/utils/scientificSemantics';
import GraphInspector from './GraphInspector.vue';
import {
  Network,
  Search,
  Filter,
  ZoomIn,
  ZoomOut,
  RotateCcw,
  XCircle,
  Table,
  Route,
  Share2,
  Copy,
  Check,
  ChevronRight,
  ExternalLink,
} from 'lucide-vue-next';

const props = defineProps<{
  kgTrace: KnowledgeGraphTrace | null;
  selectedNode: { id: string; category: string; relationships: any[] } | null;
  selectedEdge: GraphEdge | null;
  pathExplanations?: string[];
}>();

const emit = defineEmits<{
  (e: 'select-node', node: { id: string; category: string; relationships: any[] } | null): void;
  (e: 'select-edge', edge: GraphEdge | null): void;
  (e: 'select-node-id', nodeId: string): void;
  (e: 'clear-selection'): void;
}>();

// Active View Tab: 'graph' | 'ledger' | 'paths'
const activeTab = ref<'graph' | 'ledger' | 'paths'>('graph');

// Filter & search states
const searchQuery = ref('');
const selectedRelation = ref('');
const selectedCategory = ref('all');

// Reset investigation-specific filters and view on trace change
watch(
  () => props.kgTrace,
  () => {
    searchQuery.value = '';
    selectedRelation.value = '';
    selectedCategory.value = 'all';
    resetView();
  }
);

// Viewport zoom & pan states
const zoom = ref(1);
const panX = ref(0);
const panY = ref(10);
const isPanning = ref(false);
const startPan = ref({ x: 0, y: 0, initX: 0, initY: 0 });

// Authoritative edges from trace
const rawEdges = computed<GraphEdge[]>(() => {
  if (!props.kgTrace?.traversed_edges || !Array.isArray(props.kgTrace.traversed_edges)) {
    return [];
  }
  return props.kgTrace.traversed_edges.map((e: any) => ({
    source_node: e.source_node || e.source || '',
    relation: e.relation || '',
    target_node: e.target_node || e.target || '',
  }));
});

// Distinct relations present in the recorded subgraph
const distinctRelations = computed<string[]>(() => {
  const set = new Set<string>();
  for (const e of rawEdges.value) {
    if (e.relation) set.add(e.relation);
  }
  return Array.from(set).sort();
});

// Derived unique endpoint count across ALL recorded edges
const totalUniqueEndpoints = computed<number>(() => {
  return deriveUniqueEndpoints(rawEdges.value).length;
});

// Separate candidate node count
const candidateNodesCountDisplay = computed<string>(() => {
  if (!props.kgTrace) return 'NOT_RECORDED';
  if (props.kgTrace.kg_execution_status === 'NOT_AVAILABLE') return 'N/A';
  if (Array.isArray(props.kgTrace.candidate_node_ids)) {
    return String(props.kgTrace.candidate_node_ids.length);
  }
  if ((props.kgTrace as any).candidate_count !== undefined && (props.kgTrace as any).candidate_count !== null) {
    return String((props.kgTrace as any).candidate_count);
  }
  return 'NOT_RECORDED';
});

// Unique endpoints display
const derivedEndpointsDisplay = computed<string>(() => {
  if (!props.kgTrace) return 'NOT_RECORDED';
  if (props.kgTrace.kg_execution_status === 'NOT_AVAILABLE' && rawEdges.value.length === 0) return 'N/A';
  if (!Array.isArray(props.kgTrace.traversed_edges)) return 'NOT_RECORDED';
  return String(totalUniqueEndpoints.value);
});

// Edges count display
const edgesCountDisplay = computed<string>(() => {
  if (!props.kgTrace) return 'NOT_RECORDED';
  if (props.kgTrace.kg_execution_status === 'NOT_AVAILABLE' && rawEdges.value.length === 0) return 'N/A';
  if (!Array.isArray(props.kgTrace.traversed_edges)) return 'NOT_RECORDED';
  return String(rawEdges.value.length);
});

// Paths count display
const pathsCountDisplay = computed<string>(() => {
  if (!props.kgTrace) return 'NOT_RECORDED';
  if (props.kgTrace.kg_execution_status === 'NOT_AVAILABLE') return 'N/A';
  if (props.kgTrace.path_count !== undefined && props.kgTrace.path_count !== null && Number.isFinite(props.kgTrace.path_count)) {
    return String(props.kgTrace.path_count);
  }
  if (Array.isArray(props.kgTrace.path_explanations)) {
    return String(props.kgTrace.path_explanations.length);
  }
  return 'NOT_RECORDED';
});

// Hop bound display (strictly NO default fallback of 2)
const hopBoundDisplay = computed<string>(() => {
  if (!props.kgTrace) return 'NOT_RECORDED';
  const bound = props.kgTrace.bounded_hop_depth;
  if (bound !== null && bound !== undefined) {
    return `${bound}-Hop Bound`;
  }
  return 'NOT_RECORDED';
});

// Provenance status note
const provenanceNote = computed(() => {
  return resolveKgProvenanceNote({ knowledge_graph: props.kgTrace } as any);
});

// Filtered edges based on user filters
const filteredResult = computed(() => {
  return filterGraphEdges(rawEdges.value, {
    query: searchQuery.value,
    relation: selectedRelation.value,
    category: selectedCategory.value,
  });
});

const visibleEdges = computed(() => filteredResult.value.visibleEdges);
const visibleNodeIds = computed(() => filteredResult.value.visibleNodeIds);

// Filtered paths based on search query
const filteredPaths = computed<string[]>(() => {
  const paths = props.pathExplanations || [];
  if (!searchQuery.value.trim()) return paths;
  const q = searchQuery.value.trim().toLowerCase();
  return paths.filter((p) => p.toLowerCase().includes(q));
});

// Layout coordinates for visible nodes
const nodePositions = computed(() => {
  return computeGraphLayout(visibleNodeIds.value, 900, 520);
});

// Active internal selection state synced with props
const activeNode = ref<{ id: string; category: string; relationships: any[] } | null>(props.selectedNode || null);
const activeEdge = ref<GraphEdge | null>(props.selectedEdge || null);

watch(() => props.selectedNode, (val) => {
  activeNode.value = val;
});

watch(() => props.selectedEdge, (val) => {
  activeEdge.value = val;
});

// Connected neighbor sets for the currently selected node
const connectedInfo = computed(() => {
  if (!activeNode.value?.id) {
    return { neighborNodeIds: new Set<string>(), connectedEdgeIndices: new Set<number>() };
  }
  return findConnectedNeighbors(activeNode.value.id, visibleEdges.value);
});

// Zoom and pan functions
function zoomIn() {
  zoom.value = Math.min(4.5, Number((zoom.value * 1.2).toFixed(2)));
}

function zoomOut() {
  zoom.value = Math.max(0.35, Number((zoom.value / 1.2).toFixed(2)));
}

function resetView() {
  zoom.value = 1;
  panX.value = 0;
  panY.value = 10;
  searchQuery.value = '';
  selectedRelation.value = '';
  selectedCategory.value = 'all';
  emit('clear-selection');
}

function onWheel(e: WheelEvent) {
  e.preventDefault();
  const delta = e.deltaY > 0 ? 0.9 : 1.1;
  zoom.value = Math.max(0.35, Math.min(4.5, Number((zoom.value * delta).toFixed(2))));
}

function onPointerDown(e: PointerEvent) {
  const target = e.target as HTMLElement;
  if (target && target.closest('.graph-node, .graph-edge-hit')) {
    return;
  }
  isPanning.value = true;
  startPan.value = {
    x: e.clientX,
    y: e.clientY,
    initX: panX.value,
    initY: panY.value,
  };
}

function onPointerMove(e: PointerEvent) {
  if (!isPanning.value) return;
  const dx = (e.clientX - startPan.value.x) * (900 / (e.currentTarget as HTMLElement).clientWidth);
  const dy = (e.clientY - startPan.value.y) * (520 / (e.currentTarget as HTMLElement).clientHeight);
  panX.value = Math.round(startPan.value.initX + dx);
  panY.value = Math.round(startPan.value.initY + dy);
}

function onPointerUp() {
  isPanning.value = false;
}

// Node and Edge click handlers
function handleNodeClick(nodeId: string) {
  const nodeInfo = classifyNode(nodeId);
  const relatedEdges = rawEdges.value.filter(
    (e) => (e.source_node || (e as any).source) === nodeId || (e.target_node || (e as any).target) === nodeId
  );
  const sel = {
    id: nodeId,
    category: nodeInfo.categoryLabel,
    relationships: relatedEdges,
  };
  activeNode.value = sel;
  activeEdge.value = null;
  emit('select-node', sel);
  emit('select-edge', null);
}

function handleEdgeClick(edge: GraphEdge) {
  activeEdge.value = edge;
  activeNode.value = null;
  emit('select-edge', edge);
  emit('select-node', null);
}

function handleSelectNodeId(nodeId: string) {
  const nodeInfo = classifyNode(nodeId);
  const relatedEdges = rawEdges.value.filter(
    (e) => (e.source_node || (e as any).source) === nodeId || (e.target_node || (e as any).target) === nodeId
  );
  const sel = {
    id: nodeId,
    category: nodeInfo.categoryLabel,
    relationships: relatedEdges,
  };
  activeNode.value = sel;
  activeEdge.value = null;
  emit('select-node-id', nodeId);
  emit('select-node', sel);
  emit('select-edge', null);
}

function clearSelection() {
  activeNode.value = null;
  activeEdge.value = null;
  emit('clear-selection');
}

// Reset view on investigation / trace change
watch(
  () => props.kgTrace,
  () => {
    resetView();
    activeTab.value = 'graph';
    searchQuery.value = '';
    selectedRelation.value = '';
    selectedCategory.value = 'all';
    clearSelection();
  }
);
</script>

<template>
  <div class="kg-explorer-card sf-card" data-testid="knowledge-graph-explorer">
    <!-- Header with status badge & architectural guard -->
    <div class="explorer-header">
      <div class="title-group">
        <span class="sf-eyebrow font-mono">STAGE 5 · KNOWLEDGE GRAPH EXPLORER</span>
        <h3 class="explorer-title">Knowledge Graph Traversal &amp; Threat Ontology Expansion</h3>
        <p class="explorer-subtitle">
          Relational entity traversal expanding observed observables to ATT&amp;CK tactics, techniques, and adversary tooling.
        </p>
      </div>

      <div class="header-status-badge">
        <span
          class="status-chip font-mono"
          :class="rawEdges.length > 0 ? 'badge-success' : 'badge-neutral'"
          data-testid="kg-status-badge"
        >
          {{ provenanceNote.label }}
        </span>
      </div>
    </div>

    <!-- 5-Metric Summary Strip: Candidate Nodes vs Derived Endpoints vs Edges vs Paths vs Hop Bound -->
    <div class="kg-metrics-strip" data-testid="kg-metrics-strip">
      <div class="metric-box">
        <span class="m-label font-mono">Recorded Candidate Nodes:</span>
        <span class="m-value font-mono text-cyan" data-testid="kg-metric-candidate-nodes">
          {{ candidateNodesCountDisplay }}
        </span>
        <span class="m-sub font-mono">Candidate entities</span>
      </div>
      <div class="metric-box">
        <span class="m-label font-mono">Endpoint Vertices:</span>
        <span class="m-value font-mono text-violet" data-testid="kg-metric-vertices">
          {{ derivedEndpointsDisplay }}
        </span>
        <span class="m-sub font-mono">Unique edge endpoint vertices</span>
      </div>
      <div class="metric-box">
        <span class="m-label font-mono">Recorded Edges:</span>
        <span class="m-value font-mono text-emerald" data-testid="kg-metric-edges">
          {{ edgesCountDisplay }}
        </span>
        <span class="m-sub font-mono">Traversed relationships</span>
      </div>
      <div class="metric-box">
        <span class="m-label font-mono">Recorded Paths:</span>
        <span class="m-value font-mono text-amber" data-testid="kg-metric-paths">
          {{ pathsCountDisplay }}
        </span>
        <span class="m-sub font-mono">Recorded relational paths</span>
      </div>
      <div class="metric-box">
        <span class="m-label font-mono">Configured Hop Bound:</span>
        <span class="m-value font-mono text-dim" data-testid="kg-metric-hop-bound">
          {{ hopBoundDisplay }}
        </span>
        <span class="m-sub font-mono">Configured traversal bound</span>
      </div>
    </div>

    <!-- Toolbar: View Switcher Tabs + Search + Relation Filter + Zoom & Fit Controls -->
    <div v-if="rawEdges.length > 0" class="graph-toolbar" data-testid="kg-toolbar">
      <div class="view-tabs-group">
        <button
          type="button"
          class="view-tab-btn font-mono"
          :class="{ active: activeTab === 'graph' }"
          data-testid="tab-graph-view"
          @click="activeTab = 'graph'"
        >
          <Share2 :size="13" class="inline-icon" />
          <span>Graph View</span>
        </button>
        <button
          type="button"
          class="view-tab-btn font-mono"
          :class="{ active: activeTab === 'ledger' }"
          data-testid="tab-edge-ledger"
          @click="activeTab = 'ledger'"
        >
          <Table :size="13" class="inline-icon" />
          <span>Edge Ledger ({{ rawEdges.length }})</span>
        </button>
        <button
          type="button"
          class="view-tab-btn font-mono"
          :class="{ active: activeTab === 'paths' }"
          data-testid="tab-path-explanations"
          @click="activeTab = 'paths'"
        >
          <Route :size="13" class="inline-icon" />
          <span>Path Explanations ({{ pathExplanations?.length || 0 }})</span>
        </button>
      </div>

      <div class="toolbar-actions-group">
        <div class="search-wrap">
          <Search :size="13" class="search-icon" />
          <input
            v-model="searchQuery"
            type="text"
            placeholder="Search node or relation…"
            class="toolbar-input font-mono"
            data-testid="input-kg-search"
          />
        </div>

        <div class="filter-wrap">
          <Filter :size="13" class="filter-icon" />
          <select v-model="selectedRelation" class="toolbar-select font-mono" data-testid="select-kg-relation">
            <option value="">All Relations ({{ distinctRelations.length }})</option>
            <option v-for="rel in distinctRelations" :key="rel" :value="rel">
              {{ rel }}
            </option>
          </select>
        </div>

        <div class="category-pills-wrap">
          <button
            type="button"
            class="cat-pill font-mono"
            :class="{ active: selectedCategory === 'all' }"
            @click="selectedCategory = 'all'"
          >
            All
          </button>
          <button
            type="button"
            class="cat-pill font-mono pill-evidence"
            :class="{ active: selectedCategory === 'evidence' }"
            @click="selectedCategory = 'evidence'"
          >
            Evidence
          </button>
          <button
            type="button"
            class="cat-pill font-mono pill-technique"
            :class="{ active: selectedCategory === 'technique' }"
            @click="selectedCategory = 'technique'"
          >
            Technique
          </button>
          <button
            type="button"
            class="cat-pill font-mono pill-tool"
            :class="{ active: selectedCategory === 'tool' }"
            @click="selectedCategory = 'tool'"
          >
            Tool
          </button>
        </div>

        <div v-if="activeTab === 'graph'" class="zoom-controls">
          <button type="button" class="zoom-btn" title="Zoom in" @click="zoomIn" data-testid="btn-zoom-in">
            <ZoomIn :size="13" />
          </button>
          <button type="button" class="zoom-btn" title="Zoom out" @click="zoomOut" data-testid="btn-zoom-out">
            <ZoomOut :size="13" />
          </button>
          <button type="button" class="zoom-btn btn-fit font-mono" title="Fit graph to view" @click="resetView" data-testid="btn-fit-graph">
            <RotateCcw :size="12" />
            <span>Fit Graph</span>
          </button>
          <button
            v-if="activeNode || activeEdge"
            type="button"
            class="zoom-btn btn-clear-sel font-mono"
            title="Clear selection"
            @click="clearSelection"
            data-testid="btn-clear-selection"
          >
            <XCircle :size="12" />
            <span>Clear Selection</span>
          </button>
        </div>
      </div>
    </div>

    <!-- Active Graph Workspace: 75% Viewport + 25% Adjacent Graph Inspector -->
    <div class="kg-workspace-grid">
      <!-- Main Content Viewport (~75%) -->
      <div class="kg-main-viewport">
        <!-- TAB 1: Graph View -->
        <div v-show="activeTab === 'graph'" class="canvas-viewport" data-testid="graph-canvas-container">
          <!-- Compact Graph Legend with exact supported entity categories -->
          <div v-if="rawEdges.length > 0" class="graph-legend font-mono" data-testid="graph-legend">
            <span class="legend-title">Legend:</span>
            <div class="legend-item"><span class="legend-dot" style="background-color: #06b6d4;"></span><span>Evidence</span></div>
            <div class="legend-item"><span class="legend-dot" style="background-color: #10b981;"></span><span>ATT&amp;CK Technique</span></div>
            <div class="legend-item"><span class="legend-dot" style="background-color: #8b5cf6;"></span><span>ATT&amp;CK Tactic</span></div>
            <div class="legend-item"><span class="legend-dot" style="background-color: #f59e0b;"></span><span>Detection Strategy</span></div>
            <div class="legend-item"><span class="legend-dot" style="background-color: #f43f5e;"></span><span>Tool / Software</span></div>
            <div class="legend-item"><span class="legend-dot" style="background-color: #64748b;"></span><span>Other Entity</span></div>
          </div>

          <!-- Empty / Unavailable State Banner -->
          <div v-if="rawEdges.length === 0" class="graph-empty-state" data-testid="kg-no-graph-banner">
            <Network :size="44" class="empty-icon text-muted" />
            <h4 class="empty-title">
              {{ provenanceNote.label }}
            </h4>
            <p class="empty-desc">
              {{ provenanceNote.description }}
            </p>
          </div>

          <!-- Live Interactive SVG Graph -->
          <svg
            v-else
            viewBox="0 0 900 520"
            class="graph-svg"
            data-testid="kg-svg-canvas"
            @wheel="onWheel"
            @pointerdown="onPointerDown"
            @pointermove="onPointerMove"
            @pointerup="onPointerUp"
          >
            <defs>
              <marker
                id="kg-arrowhead"
                markerWidth="8"
                markerHeight="8"
                refX="7"
                refY="4"
                orient="auto"
              >
                <polygon points="0 0, 8 4, 0 8" fill="#94A3B8" />
              </marker>
              <marker
                id="kg-arrowhead-active"
                markerWidth="9"
                markerHeight="9"
                refX="8"
                refY="4.5"
                orient="auto"
              >
                <polygon points="0 0, 9 4.5, 0 9" fill="#0891b2" />
              </marker>
            </defs>

            <!-- Transformed Zoom/Pan Container -->
            <g :transform="`translate(${panX}, ${panY}) scale(${zoom})`" class="graph-zoom-layer">
              <!-- Edges Layer -->
              <g class="edges-layer">
                <template v-for="(e, idx) in visibleEdges" :key="`edge-${e.source_node}-${e.relation}-${e.target_node}-${idx}`">
                  <line
                    v-if="nodePositions[e.source_node] && nodePositions[e.target_node]"
                    :x1="nodePositions[e.source_node].x"
                    :y1="nodePositions[e.source_node].y"
                    :x2="nodePositions[e.target_node].x"
                    :y2="nodePositions[e.target_node].y"
                    class="graph-edge-line"
                    :class="{
                      'is-active': activeEdge && (activeEdge.source_node || (activeEdge as any).source) === e.source_node && (activeEdge.target_node || (activeEdge as any).target) === e.target_node,
                      'is-connected': connectedInfo.connectedEdgeIndices.has(idx),
                      'is-dimmed': (activeNode && !connectedInfo.connectedEdgeIndices.has(idx)) || (activeEdge && !((activeEdge.source_node || (activeEdge as any).source) === e.source_node && (activeEdge.target_node || (activeEdge as any).target) === e.target_node)),
                    }"
                    :marker-end="(activeEdge && (activeEdge.source_node || (activeEdge as any).source) === e.source_node && (activeEdge.target_node || (activeEdge as any).target) === e.target_node) || connectedInfo.connectedEdgeIndices.has(idx) ? 'url(#kg-arrowhead-active)' : 'url(#kg-arrowhead)'"
                  />
                  <!-- Thicker transparent hit line for easy clicking -->
                  <line
                    v-if="nodePositions[e.source_node] && nodePositions[e.target_node]"
                    :x1="nodePositions[e.source_node].x"
                    :y1="nodePositions[e.source_node].y"
                    :x2="nodePositions[e.target_node].x"
                    :y2="nodePositions[e.target_node].y"
                    class="graph-edge-hit"
                    @click.stop="handleEdgeClick(e)"
                  />
                </template>
              </g>

              <!-- Nodes Layer -->
              <g class="nodes-layer">
                <g
                  v-for="nodeId in visibleNodeIds"
                  :key="`node-${nodeId}`"
                  v-show="nodePositions[nodeId]"
                  class="graph-node"
                  :class="{
                    'is-selected': activeNode && activeNode.id === nodeId,
                    'is-neighbor': connectedInfo.neighborNodeIds.has(nodeId),
                    'is-dimmed': activeNode && activeNode.id !== nodeId && !connectedInfo.neighborNodeIds.has(nodeId),
                  }"
                  :transform="`translate(${nodePositions[nodeId]?.x || 0}, ${nodePositions[nodeId]?.y || 0})`"
                  @click.stop="handleNodeClick(nodeId)"
                >
                  <circle
                    r="12"
                    :fill="classifyNode(nodeId).color"
                    class="node-circle"
                    data-testid="graph-node-circle"
                    @click.stop="handleNodeClick(nodeId)"
                  />
                  <text
                    dy="22"
                    text-anchor="middle"
                    class="node-label font-mono"
                  >
                    {{ classifyNode(nodeId).shortLabel }}
                  </text>
                </g>
              </g>
            </g>
          </svg>
        </div>

        <!-- TAB 2: Edge Ledger View -->
        <div v-show="activeTab === 'ledger'" class="edge-ledger-view" data-testid="edge-ledger-view">
          <div class="ledger-table-wrap">
            <table class="ledger-table font-mono" aria-label="Traversed Knowledge Graph Edges">
              <thead>
                <tr>
                  <th scope="col" class="w-10">#</th>
                  <th scope="col">Source Entity</th>
                  <th scope="col">Relationship</th>
                  <th scope="col">Target Entity</th>
                  <th scope="col" class="w-20 text-right">Inspect</th>
                </tr>
              </thead>
              <tbody>
                <tr v-if="visibleEdges.length === 0">
                  <td colspan="5" class="empty-cell">No matching edges found.</td>
                </tr>
                <tr
                  v-for="(edge, eIdx) in visibleEdges"
                  :key="`ledger-edge-${edge.source_node}-${edge.relation}-${edge.target_node}-${eIdx}`"
                  class="ledger-row"
                  :class="{ 'is-selected': activeEdge && activeEdge.source_node === edge.source_node && activeEdge.target_node === edge.target_node }"
                  @click="handleEdgeClick(edge)"
                >
                  <td class="text-dim">#{{ eIdx + 1 }}</td>
                  <td class="font-bold">
                    <span class="cat-dot" :style="{ backgroundColor: classifyNode(edge.source_node).color }"></span>
                    <span :title="edge.source_node">{{ edge.source_node }}</span>
                  </td>
                  <td>
                    <span class="rel-tag">{{ edge.relation }}</span>
                  </td>
                  <td class="font-bold">
                    <span class="cat-dot" :style="{ backgroundColor: classifyNode(edge.target_node).color }"></span>
                    <span :title="edge.target_node">{{ edge.target_node }}</span>
                  </td>
                  <td class="text-right">
                    <button
                      type="button"
                      class="btn-inspect-edge"
                      title="Inspect this edge in inspector"
                      @click.stop="handleEdgeClick(edge)"
                    >
                      Inspect
                    </button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <!-- TAB 3: Path Explanations View -->
        <div v-show="activeTab === 'paths'" class="path-explanations-view" data-testid="path-explanations-view">
          <div v-if="filteredPaths.length === 0" class="empty-paths">
            <Route :size="32" class="text-muted" />
            <p v-if="!pathExplanations || pathExplanations.length === 0">No multi-hop path explanations recorded for this run.</p>
            <p v-else>No path explanations match "{{ searchQuery }}".</p>
          </div>
          <div v-else class="paths-list">
            <div
              v-for="(pathStr, pIdx) in filteredPaths"
              :key="`path-${pIdx}`"
              class="path-card font-mono"
              :data-testid="'path-card-' + (pIdx + 1)"
            >
              <div class="path-card-head">
                <span class="path-index">Path #{{ pIdx + 1 }}</span>
                <div class="path-badges-wrap">
                  <span
                    class="path-raw-len"
                    :data-testid="'path-' + (pIdx + 1) + '-hop-count'"
                  >
                    {{ parsePathExplanation(pathStr, kgTrace?.bounded_hop_depth).hopLabel }}
                  </span>
                  <span
                    v-if="parsePathExplanation(pathStr, kgTrace?.bounded_hop_depth).exceedsBound"
                    class="path-bound-warning font-mono"
                    data-testid="path-exceeds-bound-warning"
                  >
                    Exceeds Bound ({{ kgTrace?.bounded_hop_depth }}-Hop)
                  </span>
                </div>
              </div>
              <div class="path-sequence">
                {{ pathStr }}
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- Adjacent Graph Inspector (~25% beside canvas) -->
      <div class="kg-inspector-sidebar">
        <GraphInspector
          :selected-node="activeNode"
          :selected-edge="activeEdge"
          :path-explanations="pathExplanations || []"
          @select-node-id="handleSelectNodeId"
          @clear-selection="clearSelection"
        />
      </div>
    </div>
  </div>
</template>

<style scoped>
.kg-explorer-card {
  background: #ffffff;
  border: 1px solid #e2e8f0;
  border-radius: 12px;
  padding: 1.25rem;
  display: flex;
  flex-direction: column;
  gap: 1rem;
  box-shadow: 0 1px 3px rgba(0, 0, 0, 0.04);
}

/* Header */
.explorer-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 1rem;
}

.title-group {
  display: flex;
  flex-direction: column;
  gap: 0.25rem;
}

.sf-eyebrow {
  font-size: 0.7rem;
  font-weight: 700;
  color: #7c3aed;
  letter-spacing: 0.05em;
}

.explorer-title {
  margin: 0;
  font-size: 1.15rem;
  font-weight: 700;
  color: #0f172a;
}

.explorer-subtitle {
  margin: 0;
  font-size: 0.8rem;
  color: #64748b;
  line-height: 1.4;
}

.status-chip {
  padding: 0.25rem 0.6rem;
  font-size: 0.75rem;
  font-weight: 600;
  border-radius: 6px;
  background: #f1f5f9;
  color: #475569;
  border: 1px solid #cbd5e1;
  white-space: nowrap;
}

.badge-success {
  background: rgba(16, 185, 129, 0.1);
  color: #059669;
  border-color: rgba(16, 185, 129, 0.25);
}

.badge-neutral {
  background: #f1f5f9;
  color: #64748b;
}

/* 5-Metric Summary Strip */
.kg-metrics-strip {
  display: grid;
  grid-template-columns: repeat(5, 1fr);
  gap: 0.75rem;
  background: #f8fafc;
  border: 1px solid #e2e8f0;
  border-radius: 10px;
  padding: 0.75rem 1rem;
}

.metric-box {
  display: flex;
  flex-direction: column;
  gap: 0.2rem;
}

.m-label {
  font-size: 0.7rem;
  color: #64748b;
  font-weight: 600;
}

.m-value {
  font-size: 1.1rem;
  font-weight: 700;
  line-height: 1.2;
}

.m-sub {
  font-size: 0.65rem;
  color: #94a3b8;
}

/* Toolbar */
.graph-toolbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 0.75rem;
  flex-wrap: wrap;
  padding: 0.5rem 0;
  border-bottom: 1px solid #f1f5f9;
}

.view-tabs-group {
  display: flex;
  gap: 0.25rem;
  background: #f1f5f9;
  padding: 0.2rem;
  border-radius: 8px;
}

.view-tab-btn {
  display: inline-flex;
  align-items: center;
  gap: 0.35rem;
  padding: 0.35rem 0.65rem;
  border-radius: 6px;
  font-size: 0.75rem;
  font-weight: 600;
  color: #64748b;
  background: transparent;
  border: none;
  cursor: pointer;
  transition: all 0.15s ease;
}

.view-tab-btn.active {
  background: #ffffff;
  color: #0f172a;
  box-shadow: 0 1px 3px rgba(0, 0, 0, 0.08);
}

.toolbar-actions-group {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  flex-wrap: wrap;
}

.search-wrap,
.filter-wrap {
  position: relative;
  display: flex;
  align-items: center;
}

.search-icon,
.filter-icon {
  position: absolute;
  left: 0.6rem;
  color: #94a3b8;
  pointer-events: none;
}

.toolbar-input {
  padding: 0.35rem 0.6rem 0.35rem 1.8rem;
  border: 1px solid #cbd5e1;
  border-radius: 6px;
  font-size: 0.75rem;
  width: 170px;
  background: #ffffff;
  color: #0f172a;
}

.toolbar-select {
  padding: 0.35rem 0.6rem 0.35rem 1.8rem;
  border: 1px solid #cbd5e1;
  border-radius: 6px;
  font-size: 0.75rem;
  background: #ffffff;
  color: #0f172a;
  cursor: pointer;
}

.category-pills-wrap {
  display: flex;
  gap: 0.25rem;
}

.cat-pill {
  padding: 0.25rem 0.5rem;
  font-size: 0.7rem;
  font-weight: 600;
  border: 1px solid #e2e8f0;
  border-radius: 6px;
  background: #ffffff;
  color: #64748b;
  cursor: pointer;
}

.cat-pill.active {
  background: #0f172a;
  color: #ffffff;
  border-color: #0f172a;
}

.cat-pill.pill-evidence.active {
  background: #0284c7;
  border-color: #0284c7;
}

.cat-pill.pill-technique.active {
  background: #7c3aed;
  border-color: #7c3aed;
}

.cat-pill.pill-tool.active {
  background: #0891b2;
  border-color: #0891b2;
}

.zoom-controls {
  display: flex;
  align-items: center;
  gap: 0.25rem;
}

.zoom-btn {
  display: inline-flex;
  align-items: center;
  gap: 0.3rem;
  padding: 0.35rem 0.5rem;
  border: 1px solid #cbd5e1;
  border-radius: 6px;
  background: #ffffff;
  color: #475569;
  font-size: 0.75rem;
  font-weight: 600;
  cursor: pointer;
}

.zoom-btn:hover {
  background: #f8fafc;
  border-color: #94a3b8;
}

.btn-fit {
  color: #2563eb;
  border-color: #bfdbfe;
  background: #eff6ff;
}

.btn-clear-sel {
  color: #dc2626;
  border-color: #fecaca;
  background: #fef2f2;
}

/* 75% / 25% Side-by-Side Workspace Layout */
.kg-workspace-grid {
  display: grid;
  grid-template-columns: minmax(0, 3fr) minmax(280px, 1fr);
  gap: 1rem;
  align-items: stretch;
}

.kg-main-viewport {
  min-width: 0;
  display: flex;
  flex-direction: column;
}

.kg-inspector-sidebar {
  min-width: 0;
}

/* SVG Canvas Viewport */
.canvas-viewport {
  position: relative;
  height: 520px;
  background: radial-gradient(#e2e8f0 1.2px, transparent 1.2px) 0 0 / 20px 20px, #ffffff;
  border: 1px solid #cbd5e1;
  border-radius: 10px;
  overflow: hidden;
  user-select: none;
}

/* Compact Graph Legend */
.graph-legend {
  position: absolute;
  top: 0.75rem;
  left: 0.75rem;
  z-index: 5;
  background: rgba(255, 255, 255, 0.92);
  backdrop-filter: blur(4px);
  border: 1px solid #e2e8f0;
  border-radius: 6px;
  padding: 0.35rem 0.6rem;
  display: flex;
  align-items: center;
  gap: 0.75rem;
  flex-wrap: wrap;
  font-size: 0.68rem;
  box-shadow: 0 1px 3px rgba(0, 0, 0, 0.05);
}

.legend-title {
  font-weight: 700;
  color: #475569;
}

.legend-item {
  display: inline-flex;
  align-items: center;
  gap: 0.3rem;
  color: #334155;
  font-weight: 500;
}

.legend-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex-shrink: 0;
}

.graph-svg {
  width: 100%;
  height: 100%;
  cursor: grab;
}

.graph-svg:active {
  cursor: grabbing;
}

.graph-empty-state {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  height: 100%;
  padding: 2rem;
  text-align: center;
}

.empty-title {
  margin: 0.75rem 0 0.25rem 0;
  font-size: 1rem;
  font-weight: 700;
  color: #1e293b;
}

.empty-desc {
  margin: 0;
  font-size: 0.8rem;
  color: #64748b;
  max-width: 480px;
  line-height: 1.45;
}

/* Node & Edge Styles */
.graph-edge-line {
  stroke: #94a3b8;
  stroke-width: 1.5;
  transition: all 0.2s ease;
}

.graph-edge-line.is-connected {
  stroke: #0891b2;
  stroke-width: 2.2;
}

.graph-edge-line.is-active {
  stroke: #2563eb;
  stroke-width: 3;
}

.graph-edge-line.is-dimmed {
  opacity: 0.2;
}

.graph-edge-hit {
  stroke: transparent;
  stroke-width: 14;
  cursor: pointer;
}

.graph-node {
  cursor: pointer;
  transition: transform 0.15s ease, opacity 0.2s ease;
}

.node-circle {
  stroke: #ffffff;
  stroke-width: 2;
  transition: stroke 0.2s ease, r 0.2s ease;
}

.graph-node.is-selected .node-circle {
  stroke: #0f172a;
  stroke-width: 3.5;
  r: 15;
}

.graph-node.is-neighbor .node-circle {
  stroke: #0891b2;
  stroke-width: 3;
}

.graph-node.is-dimmed {
  opacity: 0.25;
}

.node-label {
  fill: #0f172a;
  font-size: 10px;
  font-weight: 600;
  pointer-events: none;
  paint-order: stroke;
  stroke: #ffffff;
  stroke-width: 3px;
  stroke-linecap: round;
  stroke-linejoin: round;
}

/* TAB 2: Edge Ledger Styles */
.edge-ledger-view {
  min-height: 280px;
  max-height: 520px;
  border: 1px solid #cbd5e1;
  border-radius: 10px;
  background: #ffffff;
  overflow-y: auto;
}

.ledger-table-wrap {
  width: 100%;
}

.ledger-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.75rem;
}

.ledger-table th {
  position: sticky;
  top: 0;
  background: #f8fafc;
  padding: 0.6rem 0.75rem;
  border-bottom: 1px solid #e2e8f0;
  text-align: left;
  font-weight: 700;
  color: #475569;
  z-index: 2;
}

.ledger-row {
  cursor: pointer;
  border-bottom: 1px solid #f1f5f9;
  transition: background 0.15s ease;
}

.ledger-row:hover {
  background: #f8fafc;
}

.ledger-row.is-selected {
  background: #eff6ff;
}

.ledger-table td {
  padding: 0.6rem 0.75rem;
  vertical-align: middle;
}

.cat-dot {
  display: inline-block;
  width: 8px;
  height: 8px;
  border-radius: 50%;
  margin-right: 0.4rem;
}

.rel-tag {
  background: #f1f5f9;
  border: 1px solid #e2e8f0;
  color: #64748b;
  padding: 0.15rem 0.45rem;
  border-radius: 4px;
  font-size: 0.7rem;
  font-weight: 600;
}

.btn-inspect-edge {
  padding: 0.25rem 0.5rem;
  font-size: 0.7rem;
  border-radius: 4px;
  background: #ffffff;
  border: 1px solid #cbd5e1;
  color: #334155;
  cursor: pointer;
}

.btn-inspect-edge:hover {
  background: #eff6ff;
  border-color: #93c5fd;
  color: #1d4ed8;
}

/* TAB 3: Path Explanations Styles */
.path-explanations-view {
  min-height: 280px;
  max-height: 520px;
  border: 1px solid #cbd5e1;
  border-radius: 10px;
  background: #ffffff;
  overflow-y: auto;
  padding: 0.75rem;
}

.path-badges-wrap {
  display: flex;
  align-items: center;
  gap: 0.5rem;
}

.path-bound-warning {
  font-size: 0.65rem;
  font-weight: 700;
  color: #b45309;
  background: #fef3c7;
  border: 1px solid #fde68a;
  padding: 0.1rem 0.4rem;
  border-radius: 4px;
}

.empty-paths {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  height: 100%;
  color: #94a3b8;
  font-size: 0.85rem;
}

.paths-list {
  display: flex;
  flex-direction: column;
  gap: 0.6rem;
}

.path-card {
  background: #f8fafc;
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  padding: 0.6rem 0.75rem;
  font-size: 0.75rem;
}

.path-card-head {
  display: flex;
  justify-content: space-between;
  margin-bottom: 0.35rem;
}

.path-index {
  font-weight: 700;
  color: #7c3aed;
}

.path-raw-len {
  font-size: 0.7rem;
  color: #64748b;
}

.path-sequence {
  color: #0f172a;
  line-height: 1.4;
  word-break: break-all;
}

/* Responsive Stacking */
@media (max-width: 1100px) {
  .kg-workspace-grid {
    grid-template-columns: 1fr;
  }
  .kg-metrics-strip {
    grid-template-columns: repeat(2, 1fr);
  }
  .canvas-viewport,
  .edge-ledger-view,
  .path-explanations-view {
    height: 420px;
  }
}

@media (max-width: 640px) {
  .kg-metrics-strip {
    grid-template-columns: 1fr;
  }
}
</style>
