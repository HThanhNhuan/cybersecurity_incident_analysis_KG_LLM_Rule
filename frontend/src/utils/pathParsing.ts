/**
 * pathParsing.ts
 * Rigorous parser for Knowledge Graph relational path explanations.
 * Calculates path length using validated relational transitions rather than raw arrow character counts.
 *
 * Supports:
 * - Forward relationships: Entity1 -> RELATION -> Entity2
 * - Reverse relationships: Entity1 <- RELATION <- Entity2
 * - Mixed-direction paths: Entity1 -> REL1 -> Entity2 <- REL2 <- Entity3
 * - Malformed / incomplete path explanations: displays HOP_COUNT_NOT_AVAILABLE
 * - Configured hop bound comparison without truncation or silent zeroing.
 */

export interface PathTransition {
  source: string;
  relation: string;
  target: string;
  direction: 'forward' | 'reverse';
  rawRelation: string;
}

export interface ParsedPath {
  raw: string;
  hopCount: number | null;
  hopLabel: string;
  transitions: PathTransition[];
  nodes: string[];
  isMalformed: boolean;
  exceedsBound?: boolean;
}

/**
 * Parses a serialized path explanation string into structured transitions and exact hop count.
 */
export function parsePathExplanation(pathStr: string | null | undefined, hopBound?: number | null): ParsedPath {
  if (!pathStr || typeof pathStr !== 'string' || !pathStr.trim()) {
    return {
      raw: pathStr || '',
      hopCount: null,
      hopLabel: 'HOP_COUNT_NOT_AVAILABLE',
      transitions: [],
      nodes: [],
      isMalformed: true,
    };
  }

  const raw = pathStr.trim();

  // Match arrow tokens (-> or <-)
  const arrowRegex = /\s*(->|<-)\s*/g;
  const parts: string[] = [];
  const arrows: string[] = [];
  let lastIndex = 0;
  let match: RegExpExecArray | null;

  while ((match = arrowRegex.exec(raw)) !== null) {
    parts.push(raw.slice(lastIndex, match.index).trim());
    arrows.push(match[1]);
    lastIndex = arrowRegex.lastIndex;
  }
  parts.push(raw.slice(lastIndex).trim());

  // In a valid relational path:
  // For each transition, there are 2 arrows and 1 relation between 2 nodes:
  // e.g. Node1 -> Rel1 -> Node2 (parts: [Node1, Rel1, Node2], arrows: ['->', '->'])
  // Length of parts must be odd and >= 3: 3 for 1 hop, 5 for 2 hops, etc.
  // Number of arrows must equal parts.length - 1 and be even (2 arrows per hop).
  if (parts.length < 3 || parts.length % 2 === 0 || arrows.length !== parts.length - 1) {
    return {
      raw,
      hopCount: null,
      hopLabel: 'HOP_COUNT_NOT_AVAILABLE',
      transitions: [],
      nodes: parts.filter((p) => p.length > 0),
      isMalformed: true,
    };
  }

  // Validate that arrows come in matching pairs for each hop: ('->', '->') or ('<-', '<-')
  const hopCount = (parts.length - 1) / 2;
  const transitions: PathTransition[] = [];
  const nodes: string[] = [parts[0]];

  for (let i = 0; i < hopCount; i++) {
    const fromNode = parts[i * 2];
    const arrowIn = arrows[i * 2];
    const rel = parts[i * 2 + 1];
    const arrowOut = arrows[i * 2 + 1];
    const toNode = parts[i * 2 + 2];

    nodes.push(toNode);

    if (!fromNode || !rel || !toNode) {
      return {
        raw,
        hopCount: null,
        hopLabel: 'HOP_COUNT_NOT_AVAILABLE',
        transitions: [],
        nodes: [],
        isMalformed: true,
      };
    }

    if (arrowIn === '->' && arrowOut === '->') {
      // Forward transition: fromNode -[rel]-> toNode
      transitions.push({
        source: fromNode,
        relation: rel,
        target: toNode,
        direction: 'forward',
        rawRelation: rel,
      });
    } else if (arrowIn === '<-' && arrowOut === '<-') {
      // Reverse transition: toNode -[rel]-> fromNode (represented as toNode pointing left to fromNode)
      transitions.push({
        source: toNode,
        relation: rel,
        target: fromNode,
        direction: 'reverse',
        rawRelation: rel,
      });
    } else {
      // Arrow direction mismatch (e.g. -> Rel <-), malformed path
      return {
        raw,
        hopCount: null,
        hopLabel: 'HOP_COUNT_NOT_AVAILABLE',
        transitions: [],
        nodes: [],
        isMalformed: true,
      };
    }
  }

  const hopLabel = hopCount === 1 ? '1 Hop' : `${hopCount} Hops`;
  const exceedsBound = typeof hopBound === 'number' && hopBound > 0 ? hopCount > hopBound : false;

  return {
    raw,
    hopCount,
    hopLabel,
    transitions,
    nodes,
    isMalformed: false,
    exceedsBound,
  };
}

/**
 * Checks if a specific graph edge matches a path using exact relational transition identity and direction.
 */
export function matchesEdgeInPath(
  edge: { source_node?: string; source?: string; relation: string; target_node?: string; target?: string } | null,
  parsedPath: ParsedPath
): boolean {
  if (!edge || parsedPath.isMalformed || !parsedPath.transitions.length) {
    return false;
  }

  const edgeSrc = (edge.source_node || edge.source || '').trim();
  const edgeTgt = (edge.target_node || edge.target || '').trim();
  const edgeRel = (edge.relation || '').trim().toUpperCase();

  for (const t of parsedPath.transitions) {
    const tSrc = t.source.trim();
    const tTgt = t.target.trim();
    const tRel = t.relation.trim().toUpperCase();

    if (tRel === edgeRel && tSrc === edgeSrc && tTgt === edgeTgt) {
      return true;
    }
  }

  return false;
}

/**
 * Checks if a specific node ID is an endpoint vertex in the parsed path.
 */
export function matchesNodeInPath(nodeId: string | null | undefined, parsedPath: ParsedPath): boolean {
  if (!nodeId || parsedPath.isMalformed || !parsedPath.nodes.length) {
    return false;
  }
  const cleanId = nodeId.trim();
  return parsedPath.nodes.some((n) => n.trim() === cleanId);
}
