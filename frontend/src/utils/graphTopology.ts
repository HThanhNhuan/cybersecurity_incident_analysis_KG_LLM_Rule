/**
 * Knowledge Graph topology parsing, node classification, and layout utilities.
 * Strictly adheres to zero-fabrication rules: all nodes and edges originate from authoritative records.
 */

export interface GraphEdge {
  source_node: string;
  relation: string;
  target_node: string;
}

export type NodeCategory = 'evidence' | 'technique' | 'tool' | 'logsource' | 'strategy' | 'entity' | 'unknown';

export interface ClassifiedNode {
  id: string;
  category: NodeCategory;
  categoryLabel: string;
  color: string;
  shortLabel: string;
}

/**
 * Derives the unique set of vertex identifiers from recorded edge endpoints.
 * V(G) = { u, v | (u, v) in traversed_edges }
 */
export function deriveUniqueEndpoints(edges: any[]): string[] {
  if (!edges || !Array.isArray(edges)) return [];
  const set = new Set<string>();
  for (const e of edges) {
    if (!e) continue;
    const s = e.source_node || e.source;
    const t = e.target_node || e.target;
    if (s) set.add(String(s));
    if (t) set.add(String(t));
  }
  return Array.from(set).sort();
}

/**
 * Classifies a node identifier by its deterministic URI prefix.
 */
export function classifyNode(id: string): ClassifiedNode {
  if (!id || typeof id !== 'string') {
    return {
      id: String(id || ''),
      category: 'unknown',
      categoryLabel: 'Unknown Entity',
      color: '#94A3B8',
      shortLabel: String(id || ''),
    };
  }

  const clean = id.trim();

  if (clean.startsWith('evidence:') || clean.startsWith('ev:')) {
    const rawId = clean.replace(/^(evidence:|ev:)/, '');
    return {
      id: clean,
      category: 'evidence',
      categoryLabel: 'Evidence Observable',
      color: '#7CC4FA', // Sky Blue
      shortLabel: rawId.length > 8 ? rawId.slice(0, 8) + '…' : rawId,
    };
  }

  if (clean.startsWith('entity:attack_technique:') || clean.startsWith('attack_technique:') || /^T\d{4}(\.\d{3})?$/i.test(clean)) {
    const rawId = clean.replace(/^(entity:attack_technique:|attack_technique:)/, '');
    return {
      id: clean,
      category: 'technique',
      categoryLabel: 'ATT&CK Technique',
      color: '#A794F8', // Lavender
      shortLabel: rawId,
    };
  }

  if (clean.startsWith('entity:tool:') || clean.startsWith('tool:')) {
    const rawId = clean.replace(/^(entity:tool:|tool:)/, '');
    return {
      id: clean,
      category: 'tool',
      categoryLabel: 'Adversary Tool',
      color: '#84DCE8', // Glacier Cyan
      shortLabel: rawId,
    };
  }

  if (clean.startsWith('entity:logsource:') || clean.startsWith('logsource:')) {
    const rawId = clean.replace(/^(entity:logsource:|logsource:)/, '');
    return {
      id: clean,
      category: 'logsource',
      categoryLabel: 'Log Source',
      color: '#38BDF8', // Cyan Blue
      shortLabel: rawId,
    };
  }

  if (clean.startsWith('strategy:') || clean.startsWith('detection_strategy:')) {
    const rawId = clean.replace(/^(strategy:|detection_strategy:)/, '');
    return {
      id: clean,
      category: 'strategy',
      categoryLabel: 'Detection Strategy',
      color: '#818CF8', // Indigo
      shortLabel: rawId,
    };
  }

  if (clean.startsWith('entity:')) {
    const parts = clean.split(':');
    const label = parts.slice(1).join(':');
    return {
      id: clean,
      category: 'entity',
      categoryLabel: 'System Entity',
      color: '#A794F8',
      shortLabel: parts[parts.length - 1] || label,
    };
  }

  // Fallback for general identifiers
  const lastSegment = clean.split(':').pop() || clean;
  return {
    id: clean,
    category: 'unknown',
    categoryLabel: 'Named Entity',
    color: '#94A3B8',
    shortLabel: lastSegment.length > 12 ? lastSegment.slice(0, 12) + '…' : lastSegment,
  };
}

/**
 * Filter graph edges by search query, relationship type, and node category.
 */
export function filterGraphEdges(
  edges: GraphEdge[],
  options: {
    query?: string;
    relation?: string;
    category?: string;
  }
): {
  visibleEdges: GraphEdge[];
  visibleNodeIds: string[];
} {
  if (!edges || !Array.isArray(edges)) {
    return { visibleEdges: [], visibleNodeIds: [] };
  }

  const query = (options.query || '').trim().toLowerCase();
  const relation = (options.relation || '').trim();
  const category = (options.category || '').trim().toLowerCase();

  const filteredEdges = edges.map((e: any) => ({
    source_node: e.source_node || e.source || '',
    relation: e.relation || '',
    target_node: e.target_node || e.target || '',
  })).filter((e) => {
    // 1. Relation filter
    if (relation && e.relation !== relation) return false;

    // 2. Query filter
    if (query) {
      const matchSource = e.source_node.toLowerCase().includes(query);
      const matchTarget = e.target_node.toLowerCase().includes(query);
      const matchRel = e.relation.toLowerCase().includes(query);
      if (!matchSource && !matchTarget && !matchRel) return false;
    }

    // 3. Category filter
    if (category && category !== 'all') {
      const srcCat = classifyNode(e.source_node).category;
      const tgtCat = classifyNode(e.target_node).category;
      if (srcCat !== category && tgtCat !== category) return false;
    }

    return true;
  });

  const visibleNodeIds = deriveUniqueEndpoints(filteredEdges);
  return { visibleEdges: filteredEdges, visibleNodeIds };
}

/**
 * Computes deterministic concentric 2D coordinates for graph nodes.
 * Separates evidence nodes into an outer ring and entities/techniques into an inner ring.
 */
export function computeGraphLayout(
  nodeIds: string[],
  width = 900,
  height = 560
): Record<string, { x: number; y: number }> {
  const pos: Record<string, { x: number; y: number }> = {};
  if (!nodeIds || nodeIds.length === 0) return pos;

  const cx = width / 2;
  const cy = height / 2;

  const evidenceGroup = nodeIds.filter((id) => id.startsWith('evidence:'));
  const entityGroup = nodeIds.filter((id) => !id.startsWith('evidence:'));

  // Outer ring for evidence
  if (evidenceGroup.length > 0) {
    const rOuter = Math.min(width, height) * 0.40;
    const step = (2 * Math.PI) / evidenceGroup.length;
    evidenceGroup.forEach((id, i) => {
      const angle = i * step - Math.PI / 2;
      pos[id] = {
        x: Math.round(cx + Math.cos(angle) * rOuter * 1.3),
        y: Math.round(cy + Math.sin(angle) * rOuter),
      };
    });
  }

  // Inner ring for techniques, tools, strategies
  if (entityGroup.length > 0) {
    const rInner = Math.min(width, height) * 0.22;
    const step = (2 * Math.PI) / entityGroup.length;
    entityGroup.forEach((id, i) => {
      const angle = i * step - Math.PI / 2;
      pos[id] = {
        x: Math.round(cx + Math.cos(angle) * rInner * 1.25),
        y: Math.round(cy + Math.sin(angle) * rInner),
      };
    });
  }

  return pos;
}

/**
 * Finds adjacent neighbors and connected edge indices for a selected node.
 */
export function findConnectedNeighbors(
  selectedNodeId: string,
  edges: GraphEdge[]
): {
  neighborNodeIds: Set<string>;
  connectedEdgeIndices: Set<number>;
} {
  const neighborNodeIds = new Set<string>();
  const connectedEdgeIndices = new Set<number>();

  if (!selectedNodeId || !edges) return { neighborNodeIds, connectedEdgeIndices };

  edges.forEach((e, idx) => {
    if (e.source_node === selectedNodeId) {
      connectedEdgeIndices.add(idx);
      neighborNodeIds.add(e.target_node);
    } else if (e.target_node === selectedNodeId) {
      connectedEdgeIndices.add(idx);
      neighborNodeIds.add(e.source_node);
    }
  });

  return { neighborNodeIds, connectedEdgeIndices };
}
