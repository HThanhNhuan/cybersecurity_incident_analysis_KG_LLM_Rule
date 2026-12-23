<script setup lang="ts">
import { computed, watch } from 'vue';
import ResearchMetricCard from '@/components/research/aw08/ResearchMetricCard.vue';
import ResearchChartPanel from '@/components/research/aw08/ResearchChartPanel.vue';
import ResearchDetailSection from '@/components/research/aw08/ResearchDetailSection.vue';
import ScientificBoundary from '@/components/research/aw08/ScientificBoundary.vue';
import {
  badgeClass,
  fmtInt,
  fmtNum,
} from '@/utils/aw08Formatting';
import type { Aw08TabUiState } from '@/composables/useAw08Research';
import type {
  Aw08ChartBarItem,
  Aw08KgSubgraphNode,
  Aw08ResearchBundle,
  InspectorTarget,
} from '@/types/aw08Research';

const props = defineProps<{
  bundle: Aw08ResearchBundle;
  uiState: Aw08TabUiState;
}>();

const emit = defineEmits<{
  (e: 'inspect', target: InspectorTarget, triggerEl?: HTMLElement | null): void;
}>();

const NODE_COLORS: Readonly<Record<string, string>> = {
  attack_technique: '#06b6d4',
  threat_actor: '#f43f5e',
  analytic: '#6366f1',
  detection_strategy: '#10b981',
  malware: '#f59e0b',
  tool: '#eab308',
  evidence: '#94a3b8',
};

const kg = computed(() => props.bundle.kg_detail);
const er = computed(() => props.bundle.er_detail);

const distAllNodeTypes = computed(() => kg.value.node_type_distribution);
const distShownNodes = computed(() => distAllNodeTypes.value.slice(0, 7));
const omittedNodeCount = computed(() =>
  distAllNodeTypes.value.slice(7).reduce((acc, row) => acc + row.count, 0),
);

const distBars = computed<Aw08ChartBarItem[]>(() => {
  if (props.uiState.kgDistView === 'nodes') {
    return distShownNodes.value.map((d) => ({
      id: `node-${d.type}`,
      label: d.type,
      value: d.count,
      displayValue: fmtInt(d.count),
      color: NODE_COLORS[d.type] ?? '#6366f1',
      target: { kind: 'observation', id: 'KGC-RUNTIME-NODES' },
    }));
  }
  if (props.uiState.kgDistView === 'edges') {
    return kg.value.edge_relation_distribution.map((d) => ({
      id: `edge-${d.relation}`,
      label: d.relation,
      value: d.count,
      displayValue: fmtInt(d.count),
      color: d.relation === 'EVIDENCE_REFERS_TO' ? '#10b981' : '#38bdf8',
      target: { kind: 'observation', id: 'KGC-RUNTIME-EDGES' },
    }));
  }
  return er.value.breakdown_by_entity_type.map((d) => ({
    id: `er-${d.entity_type}`,
    label: d.entity_type,
    value: d.count,
    displayValue: fmtInt(d.count),
    color: '#f59e0b',
    target: { kind: 'detail', id: 'DETAIL-ER-CANONICAL' },
  }));
});

const distChartTitle = computed(() => {
  if (props.uiState.kgDistView === 'nodes') {
    const totalSum = distAllNodeTypes.value.reduce((a, b) => a + b.count, 0);
    const omittedTypes = distAllNodeTypes.value.length - distShownNodes.value.length;
    return `Runtime Node Types (Top ${distShownNodes.value.length} of ${distAllNodeTypes.value.length}, Total=${fmtInt(totalSum)}; ${omittedTypes} omitted=${fmtInt(omittedNodeCount.value)})`;
  }
  if (props.uiState.kgDistView === 'edges') {
    const totalSum = kg.value.edge_relation_distribution.reduce((a, b) => a + b.count, 0);
    return `Runtime Edge Relations (All ${kg.value.edge_relation_distribution.length} types, Total=${fmtInt(totalSum)})`;
  }
  return `Canonical Entity Types (All ${er.value.breakdown_by_entity_type.length} types, Total=${fmtInt(er.value.total_canonical_entities)})`;
});

// Bounded Subgraph Explorer
const sg = computed(() => kg.value.bounded_subgraph);
const nodeTypes = computed(() => ['ALL', ...Array.from(new Set(sg.value.nodes.map((n) => n.type)))]);

const visibleNodes = computed(() =>
  props.uiState.kgGraphTypeFilter === 'ALL'
    ? sg.value.nodes
    : sg.value.nodes.filter((n) => n.type === props.uiState.kgGraphTypeFilter || n.is_seed),
);

const visibleNodeIds = computed(() => new Set(visibleNodes.value.map((n) => n.node_id)));

const visibleEdges = computed(() =>
  sg.value.edges.filter(
    (e) => visibleNodeIds.value.has(e.source_id) && visibleNodeIds.value.has(e.target_id),
  ),
);

watch(
  visibleNodes,
  (nodes) => {
    if (!nodes.some((n) => n.node_id === props.uiState.kgSelectedNodeId)) {
      props.uiState.kgSelectedNodeId =
        nodes.find((n) => n.node_id === 'entity:attack_technique:T1059.001')?.node_id ??
        nodes[0]?.node_id ??
        '';
    }
  },
  { immediate: true },
);

const activeLegendTypes = computed(() => Array.from(new Set(visibleNodes.value.map((n) => n.type))));

const baseW = 640;
const baseH = 390;
const viewBoxStr = computed(() => {
  const vw = baseW / props.uiState.kgZoom;
  const vh = baseH / props.uiState.kgZoom;
  const vx = (baseW - vw) / 2 + props.uiState.kgPanX;
  const vy = (baseH - vh) / 2 + props.uiState.kgPanY;
  return `${vx.toFixed(1)} ${vy.toFixed(1)} ${vw.toFixed(1)} ${vh.toFixed(1)}`;
});

const nodePositions = computed(() => {
  const map = new Map<string, { x: number; y: number }>();
  const cx = baseW / 2;
  const cy = baseH / 2;
  const seeds = visibleNodes.value.filter((n) => n.is_seed);
  const neighbors = visibleNodes.value.filter((n) => !n.is_seed);
  seeds.forEach((n, i) => {
    const ang = (2 * Math.PI * i) / Math.max(seeds.length, 1) - Math.PI / 2;
    map.set(n.node_id, { x: cx + 78 * Math.cos(ang), y: cy + 68 * Math.sin(ang) });
  });
  neighbors.forEach((n, i) => {
    const ang = (2 * Math.PI * i) / Math.max(neighbors.length, 1) - Math.PI / 4;
    map.set(n.node_id, { x: cx + 235 * Math.cos(ang), y: cy + 152 * Math.sin(ang) });
  });
  return map;
});

function getCanonicalDisplayLabel(node: Aw08KgSubgraphNode): string {
  if (node.historical_alias && node.canonical_value && node.canonical_entity_id) {
    return `${node.canonical_entity_id.split(':').pop()} - ${node.canonical_value}`;
  }
  return node.label;
}

const positionedNodes = computed(() =>
  visibleNodes.value.map((n) => {
    const p = nodePositions.value.get(n.node_id) ?? { x: baseW / 2, y: baseH / 2 };
    const displayLabel = getCanonicalDisplayLabel(n);
    const shortLabel = displayLabel.length > 22 ? `${displayLabel.slice(0, 21)}…` : displayLabel;
    const aliasTag = n.historical_alias
      ? ` [canonical ${n.canonical_entity_id.split(':').pop()}; historical alias ${n.historical_alias}]`
      : '';
    return {
      ...n,
      x: p.x,
      y: p.y,
      r: n.is_seed ? 11 : 7,
      color: NODE_COLORS[n.type] ?? '#a78bfa',
      isSelected: n.node_id === props.uiState.kgSelectedNodeId,
      displayLabel,
      shortLabel,
      hoverInfo: `${n.node_id} (${n.type}) · Canonical Label: ${displayLabel}${aliasTag}`,
    };
  }),
);

const positionedEdges = computed(() =>
  visibleEdges.value.map((e) => {
    const a = nodePositions.value.get(e.source_id);
    const b = nodePositions.value.get(e.target_id);
    const hl = e.source_id === props.uiState.kgSelectedNodeId || e.target_id === props.uiState.kgSelectedNodeId;
    const isOp = e.graph_scope === 'OPERATIONAL';
    return {
      ...e,
      x1: a?.x ?? 0,
      y1: a?.y ?? 0,
      x2: b?.x ?? 0,
      y2: b?.y ?? 0,
      stroke: hl ? '#2563eb' : isOp ? 'rgba(5,150,105,0.72)' : 'rgba(100,116,139,0.52)',
      dash: isOp ? undefined : '4 3',
      strokeWidth: hl ? 2.2 : 1.25,
      hoverInfo: `${e.source_id} --[${e.relation_type} · ${e.graph_scope}]--> ${e.target_id}`,
    };
  }),
);

const selectedNode = computed(() =>
  visibleNodes.value.find((n) => n.node_id === props.uiState.kgSelectedNodeId) ?? null,
);
const selectedNodeEdges = computed(() =>
  visibleEdges.value.filter(
    (e) =>
      e.source_id === props.uiState.kgSelectedNodeId ||
      e.target_id === props.uiState.kgSelectedNodeId,
  ),
);

function resetGraphView() {
  props.uiState.kgZoom = 1.0;
  props.uiState.kgPanX = 0;
  props.uiState.kgPanY = 0;
}
</script>

<template>
  <section
    id="aw08-panel-tab02"
    role="tabpanel"
    aria-labelledby="aw08-nav-btn-tab02"
    class="aw08-tab-panel"
  >
    <div class="aw08-level-header">
      <div>
        <div class="aw08-level-kicker">Level 1 · Knowledge Graph &amp; Entity Resolution</div>
        <h2 class="aw08-level-title">Entity Resolution &amp; Runtime Knowledge Graph</h2>
        <p class="aw08-level-summary">
          Separates distinct-unit ER reduction ({{ fmtInt(er.total_evidence_records) }} records → {{ fmtInt(er.total_evidence_entity_refs) }} refs → {{ fmtInt(er.total_canonical_entities) }} entities), confirms zero evaluation-only edge leakage, and exposes a bounded real runtime subgraph.
        </p>
      </div>
      <span class="aw08-pill ok">ISOLATION_VERIFIED</span>
    </div>

    <div class="aw08-kpi-grid">
      <ResearchMetricCard
        label="Runtime KG Size"
        :value="`${fmtInt(kg.runtime_totals.total_nodes)} / ${fmtInt(kg.runtime_totals.total_edges)}`"
        :subtext="`${fmtInt(kg.runtime_totals.operational_edges)} OPERATIONAL · ${fmtInt(kg.runtime_totals.reference_edges)} REFERENCE edges`"
        @inspect="(el) => emit('inspect', { kind: 'observation', id: 'KGC-RUNTIME-NODES' }, el)"
      />
      <ResearchMetricCard
        label="Eval-Only Edges in Runtime"
        :value="fmtInt(kg.runtime_totals.evaluation_only_edges)"
        :subtext="`${fmtInt(kg.evaluation_store_totals.evaluation_edges)} evaluation edges isolated in separate label store`"
        tone="success"
        @inspect="(el) => emit('inspect', { kind: 'observation', id: 'KGC-EVAL-ONLY-EDGES' }, el)"
      />
      <ResearchMetricCard
        label="KG-4B Strong-Edge Uplift"
        :value="`${fmtInt(kg.kg4b.tier2_specific_summary.queries_using_strong_paths)} / ${fmtInt(kg.kg4b.query_count)} queries`"
        :subtext="`${fmtInt(kg.kg4b.tier2_specific_summary.strong_edges_added)} strong edges activated · net delta = 0`"
        @inspect="(el) => emit('inspect', { kind: 'detail', id: 'DETAIL-KG4B-STRONG-QUERY' }, el)"
      />
      <ResearchMetricCard
        label="Cross-Source Entity Overlap"
        :value="`${fmtInt(er.cross_source_overlap.cti_realm_and_mitre_attack)} shared`"
        :subtext="`${fmtInt(er.cross_source_overlap.cti_mitre_shared_techniques)} techniques + ${fmtInt(er.cross_source_overlap.cti_mitre_shared_threat_entities)} threat entities (CTI×MITRE)`"
        @inspect="(el) => emit('inspect', { kind: 'detail', id: 'DETAIL-ER-OVERLAP' }, el)"
      />
    </div>

    <!-- ER Counting-Unit Pipeline & KG Mechanism -->
    <div class="aw08-card">
      <div class="aw08-card-header">
        <div>
          <h3 class="aw08-card-title">Entity Resolution Pipeline &amp; Triple Construction Mechanism</h3>
          <p class="aw08-card-subtitle">Each ER stage carries a distinct counting unit; KG triples separate OPERATIONAL vs REFERENCE scopes</p>
        </div>
        <button
          type="button"
          class="aw08-btn aw08-btn-sm"
          @click="(ev) => emit('inspect', { kind: 'experiment', id: 'EXP-ER-01' }, ev.currentTarget as HTMLElement)"
        >
          Inspect EXP-ER-01
        </button>
      </div>

      <div class="aw08-process-grid">
        <div
          class="aw08-process-step"
          tabindex="0"
          @click="(ev) => emit('inspect', { kind: 'detail', id: 'DETAIL-ER-CANONICAL' }, ev.currentTarget as HTMLElement)"
        >
          <div class="n">Stage 1 · Unit: Evidence Records</div>
          <div class="v">{{ fmtInt(er.total_evidence_records) }}</div>
          <div class="u">Normalized evidence rows ingested</div>
        </div>
        <div
          class="aw08-process-step"
          tabindex="0"
          @click="(ev) => emit('inspect', { kind: 'detail', id: 'DETAIL-ER-CANONICAL' }, ev.currentTarget as HTMLElement)"
        >
          <div class="n">Stage 2 · Unit: Mention References</div>
          <div class="v">{{ fmtInt(er.total_evidence_entity_refs) }}</div>
          <div class="u">Extracted entity mentions pre-merge</div>
        </div>
        <div
          class="aw08-process-step"
          tabindex="0"
          @click="(ev) => emit('inspect', { kind: 'detail', id: 'DETAIL-ER-CANONICAL' }, ev.currentTarget as HTMLElement)"
        >
          <div class="n">Stage 3 · Unit: Canonical Entities</div>
          <div class="v">{{ fmtInt(er.total_canonical_entities) }}</div>
          <div class="u">{{ fmtInt(er.merge_operation_count) }} merges ({{ fmtInt(er.deterministic_merge_count) }} det + {{ fmtInt(er.strong_merge_count) }} strong)</div>
        </div>
        <div
          class="aw08-process-step"
          tabindex="0"
          @click="(ev) => emit('inspect', { kind: 'detail', id: 'DETAIL-ER-OVERLAP' }, ev.currentTarget as HTMLElement)"
        >
          <div class="n">Stage 4 · Multi-Source Grounding</div>
          <div class="v">{{ fmtInt(er.correlated_canonical_entity_count) }} corr.</div>
          <div class="u">{{ fmtInt(er.unresolved_single_source_count) }} single-source (DigitalSide overlap = 0)</div>
        </div>
      </div>

      <div class="aw08-mechanism-flow">
        <div v-for="step in kg.kg_mechanism.pipeline_stages" :key="step.stage" class="aw08-mechanism-step">
          <strong>{{ step.stage }}</strong>
          <span>{{ step.desc }}</span>
        </div>
      </div>
      <div class="aw08-mechanism-flow" style="margin-top:4px;">
        <div v-for="exp in kg.kg_mechanism.exposure_distinction" :key="exp.label" class="aw08-mechanism-step">
          <strong>{{ exp.label }}</strong>
          <span>{{ exp.detail }}</span>
        </div>
      </div>
    </div>

    <!-- Topology Distributions -->
    <div class="aw08-card">
      <div class="aw08-card-header">
        <div>
          <h3 class="aw08-card-title">{{ distChartTitle }}</h3>
          <p class="aw08-card-subtitle">Computed dynamically from serialized runtime JSONL and ER JSON artifacts</p>
        </div>
        <div class="aw08-seg-group" role="group" aria-label="Knowledge graph distribution toggle">
          <button
            type="button"
            class="aw08-seg-btn"
            :class="{ 'is-active': uiState.kgDistView === 'nodes' }"
            @click="uiState.kgDistView = 'nodes'"
          >
            KG Node Types
          </button>
          <button
            type="button"
            class="aw08-seg-btn"
            :class="{ 'is-active': uiState.kgDistView === 'edges' }"
            @click="uiState.kgDistView = 'edges'"
          >
            KG Edge Types
          </button>
          <button
            type="button"
            class="aw08-seg-btn"
            :class="{ 'is-active': uiState.kgDistView === 'er_types' }"
            @click="uiState.kgDistView = 'er_types'"
          >
            ER Entity Types
          </button>
        </div>
      </div>

      <ResearchChartPanel
        mode="horizontal"
        :bars="distBars"
        :width="720"
        :row-h="25"
        :label-w="195"
        :val-w="84"
        :aria-label="distChartTitle"
        @inspect="(t, el) => emit('inspect', t, el)"
      />

      <ResearchDetailSection title="Level 2 Details: Degree Distribution, Components & Serialized Isolation Boundary">
        <ScientificBoundary kind="info" title="Isolation Boundary">
          Zero <code>evaluation_only</code> edges in <code>runtime_edges.jsonl</code> confirms serialized artifact isolation
          (<code>{{ fmtInt(kg.evaluation_store_totals.evaluation_edges) }}</code> evaluation labels stay in <code>EvaluationLabelStore</code>);
          this does not by itself prove universal benchmark anti-leakage independence.
        </ScientificBoundary>
        <div class="aw08-table-scroll">
          <table class="aw08-data-table">
            <thead><tr><th>Topology Metric</th><th>Source-Backed Value</th></tr></thead>
            <tbody>
              <tr tabindex="0" @click="(ev) => emit('inspect', { kind: 'detail', id: 'DETAIL-KG-TOPOLOGY-DEGREE' }, ev.currentTarget as HTMLElement)">
                <td>Average Total / In / Out Degree</td>
                <td class="mono">{{ fmtNum(kg.degree_summary.average_total_degree) }} / {{ fmtNum(kg.degree_summary.average_in_degree) }} / {{ fmtNum(kg.degree_summary.average_out_degree) }}</td>
              </tr>
              <tr tabindex="0" @click="(ev) => emit('inspect', { kind: 'detail', id: 'DETAIL-KG-TOPOLOGY-DEGREE' }, ev.currentTarget as HTMLElement)">
                <td>Max In-Degree / Max Out-Degree</td>
                <td class="mono">{{ fmtInt(kg.degree_summary.max_in_degree) }} / {{ fmtInt(kg.degree_summary.max_out_degree) }}</td>
              </tr>
              <tr tabindex="0" @click="(ev) => emit('inspect', { kind: 'detail', id: 'DETAIL-KG-TOPOLOGY-DEGREE' }, ev.currentTarget as HTMLElement)">
                <td>Connected Components / Total WCCs</td>
                <td class="mono">{{ fmtInt(kg.connectivity_summary.connected_components_count) }} non-isolated / {{ fmtInt(kg.connectivity_summary.weakly_connected_components_count) }} total (max={{ fmtInt(kg.connectivity_summary.largest_component_size) }})</td>
              </tr>
              <tr tabindex="0" @click="(ev) => emit('inspect', { kind: 'observation', id: 'KGC-EVAL-ONLY-EDGES' }, ev.currentTarget as HTMLElement)">
                <td>Eval-Only Edges in Runtime</td>
                <td class="mono">{{ fmtInt(kg.runtime_totals.evaluation_only_edges) }} ({{ fmtInt(kg.evaluation_store_totals.scenario_nodes) }} scenarios isolated)</td>
              </tr>
            </tbody>
          </table>
        </div>
      </ResearchDetailSection>
    </div>

    <!-- Bounded Runtime Knowledge Graph Explorer -->
    <div class="aw08-card">
      <div class="aw08-card-header">
        <div>
          <h3 class="aw08-card-title">Bounded Runtime Knowledge Graph Explorer</h3>
          <p class="aw08-card-subtitle">
            Real subgraph slice: <strong>{{ visibleNodes.length }}</strong> nodes &amp; <strong>{{ visibleEdges.length }}</strong> edges
            ({{ sg.subgraph_node_count }}/{{ fmtInt(sg.full_nodes) }} full nodes; zoom {{ uiState.kgZoom.toFixed(2) }}×)
          </p>
        </div>
        <div class="aw08-toolbar">
          <select v-model="uiState.kgGraphTypeFilter" class="aw08-select" aria-label="Filter graph node types">
            <option v-for="t in nodeTypes" :key="t" :value="t">
              {{ t === 'ALL' ? 'Node Types: All' : t }}
            </option>
          </select>
          <button type="button" class="aw08-btn aw08-btn-sm" title="Zoom In" @click="uiState.kgZoom = Math.min(2.4, uiState.kgZoom + 0.25)">+</button>
          <button type="button" class="aw08-btn aw08-btn-sm" title="Zoom Out" @click="uiState.kgZoom = Math.max(0.6, uiState.kgZoom - 0.25)">−</button>
          <button type="button" class="aw08-btn aw08-btn-sm" title="Pan Left" @click="uiState.kgPanX -= 35">◀</button>
          <button type="button" class="aw08-btn aw08-btn-sm" title="Pan Right" @click="uiState.kgPanX += 35">▶</button>
          <button type="button" class="aw08-btn aw08-btn-sm" title="Pan Up" @click="uiState.kgPanY -= 30">▲</button>
          <button type="button" class="aw08-btn aw08-btn-sm" title="Pan Down" @click="uiState.kgPanY += 30">▼</button>
          <button type="button" class="aw08-btn aw08-btn-sm" @click="resetGraphView">Reset</button>
        </div>
      </div>

      <div class="aw08-graph-explorer-grid">
        <div class="aw08-graph-svg-box">
          <div class="aw08-graph-legend" aria-label="Dynamic graph legend">
            <span v-for="t in activeLegendTypes" :key="t" class="aw08-legend-item">
              <span class="aw08-legend-dot" :style="{ background: NODE_COLORS[t] ?? '#a78bfa' }" />
              {{ t }}
            </span>
            <span class="aw08-legend-item"><span class="aw08-legend-line" style="background:#059669;" />OPERATIONAL</span>
            <span class="aw08-legend-item"><span class="aw08-legend-line" style="border-top:2px dashed #64748b;" />REFERENCE</span>
          </div>

          <svg id="aw08-kg-explorer-svg" :viewBox="viewBoxStr" class="aw08-svg-chart" role="img" aria-label="Bounded Runtime Knowledge Graph Subgraph">
            <line
              v-for="e in positionedEdges"
              :key="e.edge_id"
              :x1="e.x1.toFixed(1)"
              :y1="e.y1.toFixed(1)"
              :x2="e.x2.toFixed(1)"
              :y2="e.y2.toFixed(1)"
              :stroke="e.stroke"
              :stroke-dasharray="e.dash"
              :stroke-width="e.strokeWidth"
              style="cursor:pointer;"
              @mouseenter="uiState.kgHoverText = e.hoverInfo"
            >
              <title>{{ e.source_id }} — {{ e.relation_type }} ({{ e.graph_scope }}) → {{ e.target_id }}</title>
            </line>

            <g
              v-for="n in positionedNodes"
              :key="n.node_id"
              tabindex="0"
              role="button"
              :aria-label="`Select KG node ${n.displayLabel}`"
              style="cursor:pointer;"
              @click="uiState.kgSelectedNodeId = n.node_id"
              @keydown.enter.prevent="uiState.kgSelectedNodeId = n.node_id"
              @keydown.space.prevent="uiState.kgSelectedNodeId = n.node_id"
              @mouseenter="uiState.kgHoverText = n.hoverInfo"
            >
              <title>{{ n.hoverInfo }}</title>
              <circle
                :cx="n.x.toFixed(1)"
                :cy="n.y.toFixed(1)"
                :r="n.r"
                :fill="n.color"
                :stroke="n.isSelected ? '#0b1d43' : '#ffffff'"
                :stroke-width="n.isSelected ? 2.5 : 1.4"
              />
              <text
                v-if="n.is_seed || n.isSelected"
                :x="n.x.toFixed(1)"
                :y="(n.y + n.r + 12).toFixed(1)"
                text-anchor="middle"
                fill="#0b1d43"
                font-size="10.5"
                font-weight="600"
                font-family="Inter, Segoe UI, sans-serif"
              >
                {{ n.shortLabel }}
              </text>
            </g>
          </svg>
          <div id="aw08-kg-hover-hud" class="aw08-graph-hover-hud">{{ uiState.kgHoverText }}</div>
        </div>

        <div class="aw08-subcard">
          <strong>Selected Node &amp; Canonical Identity Check</strong>
          <template v-if="selectedNode">
            <div class="aw08-chip-list">
              <span class="aw08-pill info">{{ selectedNode.type }}</span>
              <span v-if="selectedNode.is_seed" class="aw08-pill ok">SEED_NODE</span>
              <span v-if="selectedNode.historical_alias" class="aw08-pill warn">HISTORICAL_ALIAS_REVOKED</span>
            </div>
            <div class="mono" style="font-size:11.5px;color:var(--aw08-text-primary);">{{ selectedNode.node_id }}</div>
            <div style="font-size:12.5px;">
              Canonical Display: <strong>{{ getCanonicalDisplayLabel(selectedNode) }}</strong>
              <template v-if="selectedNode.historical_alias">
                · Recorded Legacy Label: <span class="mono">{{ selectedNode.label }}</span>
              </template>
              · Source: <span class="mono">{{ selectedNode.source }}</span>
            </div>

            <div v-if="selectedNode.historical_alias" class="aw08-notice warn" style="font-size:11.5px;">
              <strong>Confirmed Historical Alias (T02-02):</strong> Canonical ID is <code>{{ selectedNode.canonical_entity_id }}</code>
              (<code>{{ selectedNode.canonical_value }}</code>). Source merged MITRE revoked object
              <code>{{ selectedNode.historical_alias }}</code> (<code>{{ selectedNode.stix_id }}</code>;
              flags: <code>{{ selectedNode.quality_flags.join(', ') }}</code>).
              <button
                type="button"
                class="aw08-chip-btn"
                style="margin-top:4px;"
                @click="(ev) => emit('inspect', { kind: 'detail', id: 'DETAIL-T1059-T1086-IDENTITY' }, ev.currentTarget as HTMLElement)"
              >
                Inspect Alias Record
              </button>
            </div>

            <div class="aw08-table-scroll" style="max-height:200px;">
              <table class="aw08-data-table">
                <thead><tr><th>Relation</th><th>Neighbor</th><th>Scope</th></tr></thead>
                <tbody>
                  <tr
                    v-for="e in selectedNodeEdges"
                    :key="e.edge_id"
                    tabindex="0"
                    @click="uiState.kgSelectedNodeId = e.source_id === selectedNode.node_id ? e.target_id : e.source_id"
                  >
                    <td class="mono">{{ e.source_id === selectedNode.node_id ? '→' : '←' }} {{ e.relation_type }}</td>
                    <td class="mono" style="font-size:11px;">{{ e.source_id === selectedNode.node_id ? e.target_id : e.source_id }}</td>
                    <td><span class="aw08-pill" :class="badgeClass(e.graph_scope)">{{ e.graph_scope }}</span></td>
                  </tr>
                </tbody>
              </table>
            </div>
          </template>
          <ScientificBoundary v-else kind="warn" title="No Node Selected" message="Select any node in the graph to inspect its edges." />
        </div>
      </div>
    </div>
  </section>
</template>
