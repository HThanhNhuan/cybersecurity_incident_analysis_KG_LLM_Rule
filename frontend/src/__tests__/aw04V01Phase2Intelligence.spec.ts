import { describe, it, expect, vi } from 'vitest';
import { mount } from '@vue/test-utils';
import Phase2Intelligence from '@/components/workspace/Phase2Intelligence.vue';
import KnowledgeGraphExplorer from '@/components/workspace/intelligence/KnowledgeGraphExplorer.vue';
import GraphInspector from '@/components/workspace/intelligence/GraphInspector.vue';
import HybridRetrievalLedger from '@/components/workspace/intelligence/HybridRetrievalLedger.vue';
import EvidenceFusionCard from '@/components/workspace/intelligence/EvidenceFusionCard.vue';
import ContextConstructionCard from '@/components/workspace/intelligence/ContextConstructionCard.vue';
import RawJsonModal from '@/components/workspace/intelligence/RawJsonModal.vue';
import { deriveUniqueEndpoints, classifyNode, filterGraphEdges } from '@/utils/graphTopology';
import {
  formatDuration,
  formatCount,
  resolveContextStatus,
  resolveKgProvenanceNote,
  resolveKgPromptInjectionExplanation,
  calculatePhase2TotalDuration,
  parsePathExplanation,
  matchesEdgeInPath,
  matchesNodeInPath,
} from '@/utils/scientificSemantics';

// Read all 8 representative JSON exports + Rundll32 test fixture
import runAExport from '../../../AW_04_V01/data/RUN_A_RICHEST_KG.json';
import runBExport from '../../../AW_04_V01/data/RUN_B_COMPLETE_HISTORICAL.json';
import runCExport from '../../../AW_04_V01/data/RUN_C_NO_KG_BYPASS.json';
import runD1Export from '../../../AW_04_V01/data/RUN_D1_FAILED_STAGE4.json';
import runD2Export from '../../../AW_04_V01/data/RUN_D2_FAILED_STAGE7.json';
import runEExport from '../../../AW_04_V01/data/RUN_E_FROZEN_CASE01.json';
import runFExport from '../../../AW_04_V01/data/RUN_F_FROZEN_CASE02.json';
import runGExport from '../../../AW_04_V01/data/RUN_G_FROZEN_CASE03.json';
import runRundll32Export from '../../../AW_04_V01/data/RUN_RUNDLL32_TEST.json';

describe('AW-04 V01 Phase 2 Intelligence & Knowledge Graph Studio (Final Correction 02)', () => {
  describe('P0 — Path Hop Calculation & Relational Transitions', () => {
    it('correctly calculates hop counts as relational transitions, not arrow character count', () => {
      // 1 Hop Forward: 2 arrows, 1 relation
      const p1 = parsePathExplanation('evidence:123 -> EVIDENCE_REFERS_TO -> entity:attack_technique:T1218');
      expect(p1.hopCount).toBe(1);
      expect(p1.hopLabel).toBe('1 Hop');
      expect(p1.isMalformed).toBe(false);

      // 1 Hop Reverse: 2 arrows, 1 relation
      const pReverse = parsePathExplanation('entity:T1218 <- DETECTS <- strategy:DET001');
      expect(pReverse.hopCount).toBe(1);
      expect(pReverse.hopLabel).toBe('1 Hop');
      expect(pReverse.isMalformed).toBe(false);

      // 2 Hops Forward: 4 arrows, 2 relations
      const p2 = parsePathExplanation('evidence:123 -> EVIDENCE_REFERS_TO -> entity:T1218 -> BELONGS_TO -> entity:TA0005');
      expect(p2.hopCount).toBe(2);
      expect(p2.hopLabel).toBe('2 Hops');
      expect(p2.isMalformed).toBe(false);

      // 2 Hops Mixed: 1 forward arrow pair, 1 reverse arrow pair
      const pMixed = parsePathExplanation('evidence:123 -> EVIDENCE_REFERS_TO -> entity:T1218 <- DETECTS <- strategy:DET0475');
      expect(pMixed.hopCount).toBe(2);
      expect(pMixed.hopLabel).toBe('2 Hops');
      expect(pMixed.isMalformed).toBe(false);
    });

    it('accurately parses all 6 Rundll32 paths to: 1, 1, 2, 2, 2, 2 hops with correct singular/plural labels', () => {
      const rundll32Paths = (runRundll32Export.research_trace_api_response as any).knowledge_graph.path_explanations;
      expect(rundll32Paths.length).toBe(6);

      const parsed = rundll32Paths.map((p: string) => parsePathExplanation(p, 2));
      const hopCounts = parsed.map((p: any) => p.hopCount);
      const hopLabels = parsed.map((p: any) => p.hopLabel);

      expect(hopCounts).toEqual([1, 1, 2, 2, 2, 2]);
      expect(hopLabels).toEqual(['1 Hop', '1 Hop', '2 Hops', '2 Hops', '2 Hops', '2 Hops']);
    });

    it('handles malformed, incomplete, and empty paths gracefully with HOP_COUNT_NOT_AVAILABLE', () => {
      expect(parsePathExplanation('').hopLabel).toBe('HOP_COUNT_NOT_AVAILABLE');
      expect(parsePathExplanation(null).hopLabel).toBe('HOP_COUNT_NOT_AVAILABLE');
      expect(parsePathExplanation('evidence:123 -> entity:T1218').hopLabel).toBe('HOP_COUNT_NOT_AVAILABLE');
      expect(parsePathExplanation('evidence:123 -> REL ->').hopLabel).toBe('HOP_COUNT_NOT_AVAILABLE');
      expect(parsePathExplanation('random text without arrows').hopLabel).toBe('HOP_COUNT_NOT_AVAILABLE');
    });

    it('reports discrepancy when path exceeds configured hop bound without truncating', () => {
      const p3 = parsePathExplanation('A -> R1 -> B -> R2 -> C -> R3 -> D', 2);
      expect(p3.hopCount).toBe(3);
      expect(p3.hopLabel).toBe('3 Hops');
      expect(p3.exceedsBound).toBe(true);
    });

    it('matches edge in path by exact relational transition identity and direction', () => {
      const p = parsePathExplanation('evidence:123 -> EVIDENCE_REFERS_TO -> entity:T1218 <- DETECTS <- strategy:DET0475');

      // Forward edge: evidence:123 -> EVIDENCE_REFERS_TO -> entity:T1218
      expect(matchesEdgeInPath({
        source_node: 'evidence:123',
        relation: 'EVIDENCE_REFERS_TO',
        target_node: 'entity:T1218'
      }, p)).toBe(true);

      // Reverse edge in path: strategy:DET0475 -> DETECTS -> entity:T1218
      expect(matchesEdgeInPath({
        source_node: 'strategy:DET0475',
        relation: 'DETECTS',
        target_node: 'entity:T1218'
      }, p)).toBe(true);

      // Non-matching edge
      expect(matchesEdgeInPath({
        source_node: 'entity:T1218',
        relation: 'BELONGS_TO',
        target_node: 'entity:TA0005'
      }, p)).toBe(false);
    });

    it('matches node in path by exact endpoint vertex', () => {
      const p = parsePathExplanation('evidence:123 -> EVIDENCE_REFERS_TO -> entity:T1218');
      expect(matchesNodeInPath('evidence:123', p)).toBe(true);
      expect(matchesNodeInPath('entity:T1218', p)).toBe(true);
      expect(matchesNodeInPath('entity:TA0005', p)).toBe(false);
    });
  });

  describe('P0 — KG Prompt Injection Semantics', () => {
    it('strictly resolves KG prompt injection explanation when status is NOT_RECORDED', () => {
      const expl = resolveKgPromptInjectionExplanation('KG_PROMPT_INJECTION_NOT_RECORDED');
      expect(expl).toBe('Available execution telemetry does not establish whether Knowledge Graph reasoning paths were injected into the LLM prompt.');

      const explNull = resolveKgPromptInjectionExplanation(null);
      expect(explNull).toBe('Available execution telemetry does not establish whether Knowledge Graph reasoning paths were injected into the LLM prompt.');
    });

    it('renders positive and negative injection explanations when explicitly recorded', () => {
      expect(resolveKgPromptInjectionExplanation('INJECTED')).toBe(
        'Knowledge Graph reasoning paths were recorded as injected into the LLM prompt.'
      );
      expect(resolveKgPromptInjectionExplanation('NOT_INJECTED')).toBe(
        'Knowledge Graph reasoning paths were explicitly recorded as not injected into the LLM prompt.'
      );
    });

    it('ContextConstructionCard displays updated title and verified prompt injection explanation', () => {
      const trace = runRundll32Export.research_trace_api_response as any;
      const wrapper = mount(ContextConstructionCard, {
        props: {
          contextTrace: trace.context,
          groundingTrace: trace.grounding,
          retrievalItems: trace.retrieval?.evidence_items || []
        }
      });

      expect(wrapper.find('.card-title').text()).toBe('Evidence Context Construction & Grounding');
      expect(wrapper.find('[data-testid="context-prompt-injection-explanation"]').text()).toBe(
        'Available execution telemetry does not establish whether Knowledge Graph reasoning paths were injected into the LLM prompt.'
      );
    });
  });

  describe('P0 — Candidate Nodes vs Seeds vs Endpoints Semantics', () => {
    it('separates Recorded Candidate Nodes from Traversal Seeds and Endpoint Vertices in 5-metric strip', () => {
      const trace = runRundll32Export.research_trace_api_response as any;
      const wrapper = mount(KnowledgeGraphExplorer, {
        props: {
          kgTrace: trace.knowledge_graph,
          selectedNode: null,
          selectedEdge: null,
          pathExplanations: trace.knowledge_graph.path_explanations
        }
      });

      const strip = wrapper.find('[data-testid="kg-metrics-strip"]');
      expect(strip.text()).toContain('Recorded Candidate Nodes:');
      expect(strip.text()).toContain('Endpoint Vertices:');
      expect(strip.text()).toContain('Recorded Edges:');
      expect(strip.text()).toContain('Recorded Paths:');
      expect(strip.text()).toContain('Configured Hop Bound:');

      // Verify no misleading 'Target seeds' or 'causal chains' labels
      expect(strip.text()).not.toContain('Target seeds');
      expect(strip.text()).not.toContain('Recorded causal chains');
    });

    it('Phase2Intelligence Architecture Guard displays field-specific grounded description', () => {
      const trace = runRundll32Export.research_trace_api_response as any;
      const wrapper = mount(Phase2Intelligence, {
        props: { trace, run: null }
      });

      const guard = wrapper.find('.distinction-banner');
      expect(guard.text()).toContain('Recorded KG telemetry contains 1 candidate node, 9 unique edge endpoint vertices, 7 traversed edges and 6 relational paths.');
      expect(guard.text()).toContain('The configured traversal bound is 2 hops.');
    });
  });

  describe('P1 — Stage Durations & Pipeline Strip', () => {
    it('reads actual stage durations from run.steps and displays them accurately', () => {
      const trace = runRundll32Export.research_trace_api_response as any;
      const mockRun = {
        id: '0e7d9af9-a78a-4022-a524-b7fbd765ac39',
        steps: [
          { stage_name: 'RETRIEVAL_COMPLETED', duration_ms: 26, status: 'SUCCESS' },
          { stage_name: 'KG_COMPLETED', duration_ms: 1, status: 'SUCCESS' },
          { stage_name: 'FUSION_COMPLETED', duration_ms: 2, status: 'SUCCESS' },
          { stage_name: 'CONTEXT_BUILT', duration_ms: 1, status: 'SUCCESS' },
        ]
      } as any;

      const wrapper = mount(Phase2Intelligence, {
        props: { trace, run: mockRun }
      });

      expect(wrapper.find('[data-testid="stage-4-duration"]').text()).toContain('26 ms');
      expect(wrapper.find('[data-testid="stage-5-duration"]').text()).toContain('1 ms');
      expect(wrapper.find('[data-testid="stage-6-duration"]').text()).toContain('2 ms');
      expect(wrapper.find('[data-testid="stage-7-duration"]').text()).toContain('1 ms');
      expect(wrapper.find('[data-testid="p2-aggregate-duration"]').text()).toContain('Σ 30 ms');
    });

    it('calculates total duration strictly: labels partial when some stages are unrecorded or statuses missing', () => {
      const totalAllValid = calculatePhase2TotalDuration(
        [26, 1, 2, 1],
        ['SUCCESS', 'SUCCESS', 'SUCCESS', 'SUCCESS']
      );
      expect(totalAllValid.value).toBe(30);
      expect(totalAllValid.label).toBe('30 ms');
      expect(totalAllValid.isPartial).toBe(false);

      // Missing statuses array -> labeled partial
      const totalNoStatuses = calculatePhase2TotalDuration([26, 1, 2, 1]);
      expect(totalNoStatuses.value).toBe(30);
      expect(totalNoStatuses.label).toBe('30 ms (partial)');
      expect(totalNoStatuses.isPartial).toBe(true);

      const totalPartial = calculatePhase2TotalDuration(
        [26, null, 2, 1],
        ['SUCCESS', 'SUCCESS', 'SUCCESS', 'SUCCESS']
      );
      expect(totalPartial.value).toBe(29);
      expect(totalPartial.label).toBe('29 ms (partial)');
      expect(totalPartial.isPartial).toBe(true);

      const totalNone = calculatePhase2TotalDuration([null, null, null, null]);
      expect(totalNone.value).toBeNull();
      expect(totalNone.label).toBe('NOT_RECORDED');
    });
  });

  describe('P1 — Knowledge Graph Legend & Tab-Specific Controls', () => {
    const trace = runRundll32Export.research_trace_api_response as any;

    it('renders compact graph legend in Graph View with supported categories', () => {
      const wrapper = mount(KnowledgeGraphExplorer, {
        props: {
          kgTrace: trace.knowledge_graph,
          selectedNode: null,
          selectedEdge: null,
          pathExplanations: trace.knowledge_graph.path_explanations
        }
      });

      const legend = wrapper.find('[data-testid="graph-legend"]');
      expect(legend.exists()).toBe(true);
      expect(legend.text()).toContain('Evidence');
      expect(legend.text()).toContain('ATT&CK Technique');
      expect(legend.text()).toContain('ATT&CK Tactic');
      expect(legend.text()).toContain('Detection Strategy');
      expect(legend.text()).toContain('Tool / Software');
    });

    it('hides zoom and fit controls when viewing Edge Ledger or Path Explanations tabs', async () => {
      const wrapper = mount(KnowledgeGraphExplorer, {
        props: {
          kgTrace: trace.knowledge_graph,
          selectedNode: null,
          selectedEdge: null,
          pathExplanations: trace.knowledge_graph.path_explanations
        }
      });

      // On Graph View tab, zoom controls are visible
      expect(wrapper.find('[data-testid="btn-zoom-in"]').exists()).toBe(true);

      // Switch to Edge Ledger tab
      await wrapper.find('[data-testid="tab-edge-ledger"]').trigger('click');
      expect(wrapper.find('[data-testid="btn-zoom-in"]').exists()).toBe(false);

      // Switch to Path Explanations tab
      await wrapper.find('[data-testid="tab-path-explanations"]').trigger('click');
      expect(wrapper.find('[data-testid="btn-zoom-in"]').exists()).toBe(false);
    });

    it('renders exact hop counts for Rundll32 in Path Explanations tab', async () => {
      const wrapper = mount(KnowledgeGraphExplorer, {
        props: {
          kgTrace: trace.knowledge_graph,
          selectedNode: null,
          selectedEdge: null,
          pathExplanations: trace.knowledge_graph.path_explanations
        }
      });

      await wrapper.find('[data-testid="tab-path-explanations"]').trigger('click');

      expect(wrapper.find('[data-testid="path-1-hop-count"]').text()).toBe('1 Hop');
      expect(wrapper.find('[data-testid="path-2-hop-count"]').text()).toBe('1 Hop');
      expect(wrapper.find('[data-testid="path-3-hop-count"]').text()).toBe('2 Hops');
      expect(wrapper.find('[data-testid="path-4-hop-count"]').text()).toBe('2 Hops');
      expect(wrapper.find('[data-testid="path-5-hop-count"]').text()).toBe('2 Hops');
      expect(wrapper.find('[data-testid="path-6-hop-count"]').text()).toBe('2 Hops');
    });
  });

  describe('P1 & P2 — Graph Inspector & RawJsonModal Polish', () => {
    it('labels node metadata as Derived Representation in GraphInspector', () => {
      const wrapper = mount(GraphInspector, {
        props: {
          selectedNode: {
            id: 'entity:attack_technique:T1218.011',
            category: 'technique',
            relationships: []
          },
          selectedEdge: null,
          pathExplanations: []
        }
      });

      expect(wrapper.find('.derived-pill').text()).toBe('Derived Representation');
      expect(wrapper.find('[data-testid="btn-node-raw-json"]').text()).toContain('Derived');
    });

    it('RawJsonModal provides optional Word Wrap control and copy functionality', async () => {
      const wrapper = mount(RawJsonModal, {
        props: {
          show: true,
          title: 'Test Modal',
          data: { sample: 'long_string_without_spaces_123456789' }
        }
      });

      const wrapBtn = wrapper.find('[data-testid="btn-modal-word-wrap"]');
      expect(wrapBtn.exists()).toBe(true);
      expect(wrapBtn.text()).toBe('Wrap: OFF');

      await wrapBtn.trigger('click');
      expect(wrapBtn.text()).toBe('Wrap: ON');
      expect(wrapper.find('.json-content').classes()).toContain('wrap-active');
    });
  });

  describe('P0 — Closure Gate Edge Cases (Missing Data, Durations & Lineage)', () => {
    it('preserves valid 0 ms duration and rejects negative or non-finite numbers', () => {
      expect(formatDuration(0)).toBe('0 ms');
      expect(formatDuration(15)).toBe('15 ms');
      expect(formatDuration(-5)).toBe('INVALID_DURATION');
      expect(formatDuration(NaN)).toBe('INVALID_DURATION');
      expect(formatDuration(Infinity)).toBe('INVALID_DURATION');
      expect(formatDuration(null)).toBe('NOT_RECORDED');
      expect(formatDuration(undefined)).toBe('NOT_RECORDED');
    });

    it('requires all 4 canonical Phase 2 stages and successful statuses to report a complete total duration', () => {
      // Complete: 4 stages, all valid numbers, all SUCCESS
      const completeRes = calculatePhase2TotalDuration(
        [26, 1, 2, 1],
        ['SUCCESS', 'SUCCESS', 'SUCCESS', 'SUCCESS']
      );
      expect(completeRes.value).toBe(30);
      expect(completeRes.label).toBe('30 ms');
      expect(completeRes.isPartial).toBe(false);

      // Partial: one stage missing duration
      const partialRes = calculatePhase2TotalDuration(
        [26, null, 2, 1],
        ['SUCCESS', 'SUCCESS', 'SUCCESS', 'SUCCESS']
      );
      expect(partialRes.value).toBe(29);
      expect(partialRes.label).toBe('29 ms (partial)');
      expect(partialRes.isPartial).toBe(true);

      // Partial: one stage failed
      const failedRes = calculatePhase2TotalDuration(
        [26, 1, 2, 1],
        ['SUCCESS', 'SUCCESS', 'SUCCESS', 'FAILED']
      );
      expect(failedRes.value).toBe(30);
      expect(failedRes.label).toBe('30 ms (partial)');
      expect(failedRes.isPartial).toBe(true);

      // Partial: only 3 stages provided
      const shortRes = calculatePhase2TotalDuration([10, 20, 30]);
      expect(shortRes.label).toContain('(partial)');
      expect(shortRes.isPartial).toBe(true);
    });

    it('does not report missing arrays as recorded zero counts in KnowledgeGraphExplorer', () => {
      const wrapper = mount(KnowledgeGraphExplorer, {
        props: {
          kgTrace: {
            kg_execution_status: 'EXECUTED',
            candidate_node_ids: undefined as any,
            traversed_edges: undefined as any,
            path_explanations: undefined as any,
            path_count: undefined as any,
            bounded_hop_depth: null,
          } as any,
          selectedNode: null,
          selectedEdge: null,
        }
      });

      expect(wrapper.find('[data-testid="kg-metric-candidate-nodes"]').text()).toBe('NOT_RECORDED');
      expect(wrapper.find('[data-testid="kg-metric-vertices"]').text()).toBe('NOT_RECORDED');
      expect(wrapper.find('[data-testid="kg-metric-edges"]').text()).toBe('NOT_RECORDED');
      expect(wrapper.find('[data-testid="kg-metric-paths"]').text()).toBe('NOT_RECORDED');
    });

    it('does not hardcode context capacity as 10 unless supported by applicable contract', () => {
      // Case 1: contract specifies top_k = 15
      const wrapperContract = mount(ContextConstructionCard, {
        props: {
          contextTrace: {
            context_status: 'SUCCESS',
            included_evidence_ids: ['e1', 'e2', 'e3'],
            top_k: 15,
          } as any,
          groundingTrace: null,
        }
      });
      expect(wrapperContract.find('[data-testid="context-slot-count"]').text()).toBe('3/15 Slots');

      // Case 2: contract does not specify capacity, reports count without hardcoded /10
      const wrapperNoContract = mount(ContextConstructionCard, {
        props: {
          contextTrace: {
            context_status: 'SUCCESS',
            included_evidence_ids: ['e1', 'e2', 'e3'],
          } as any,
          groundingTrace: null,
        }
      });
      expect(wrapperNoContract.find('[data-testid="context-slot-count"]').text()).toBe('3 Slots');
    });

    it('distinguishes EXECUTED from SUCCESS in Stage 7 context status with distinct status and neutral badgeClass', () => {
      const resExecuted = resolveContextStatus({
        mode: 'LIVE_GENERATION',
        context: {
          context_status: 'EXECUTED',
          included_evidence_ids: ['e1', 'e2'],
        }
      } as any);
      expect(resExecuted.status).toBe('EXECUTED');
      expect(resExecuted.badgeText).toBe('CONTEXT_CONSTRUCTION_EXECUTED (2 SLOTS)');
      expect(resExecuted.badgeClass).toBe('sf-chip-neutral');

      const resSuccess = resolveContextStatus({
        mode: 'LIVE_GENERATION',
        context: {
          context_status: 'SUCCESS',
          included_evidence_ids: ['e1', 'e2'],
        }
      } as any);
      expect(resSuccess.status).toBe('SUCCESS');
      expect(resSuccess.badgeText).toBe('CONTEXT_CONSTRUCTION_SUCCESS (2 SLOTS)');
      expect(resSuccess.badgeClass).toBe('sf-chip-success');
    });

    it('requires explicit authoritative evidence for KG provenance notes and does not speculate', () => {
      // 1. SKIPPED alone does not claim upstream retrieval blocked without evidence
      const skippedAlone = resolveKgProvenanceNote({
        knowledge_graph: { kg_execution_status: 'SKIPPED' },
        retrieval: { retrieval_status: 'SUCCESS' }
      } as any);
      expect(skippedAlone.label).toBe('Stage 5 Skipped');
      expect(skippedAlone.description).not.toContain('Hybrid Retrieval encountered an application blocker');

      // 2. SKIPPED with explicit retrieval failure establishes upstream blocked
      const skippedUpstream = resolveKgProvenanceNote({
        knowledge_graph: { kg_execution_status: 'SKIPPED' },
        retrieval: { retrieval_status: 'FAILED' }
      } as any);
      expect(skippedUpstream.label).toBe('Stage 5 Skipped (Upstream Retrieval Blocked)');

      // 3. NOT_AVAILABLE alone does not claim frozen demo without frozen mode or case ID
      const naAlone = resolveKgProvenanceNote({
        knowledge_graph: { kg_execution_status: 'NOT_AVAILABLE' },
        mode: 'LIVE_GENERATION'
      } as any);
      expect(naAlone.label).toBe('Stage 5 Artifacts Not Available');
      expect(naAlone.description).not.toContain('Frozen demo benchmark cases');

      // 4. Missing or unknown status does not establish recorded traversal
      const missingStatus = resolveKgProvenanceNote({
        knowledge_graph: { kg_execution_status: undefined }
      } as any);
      expect(missingStatus.label).toBe('Stage 5 Telemetry Not Recorded');
      expect(missingStatus.isUnavailable).toBe(true);

      // 5. Intentional No-KG ablation baseline
      const noKgAblation = resolveKgProvenanceNote({
        knowledge_graph: { kg_execution_status: 'SKIPPED' },
        generation_architecture: 'NO_KG_BASELINE'
      } as any);
      expect(noKgAblation.isIntentionalBypass).toBe(true);
      expect(noKgAblation.label).toBe('Intentional No-KG ablation baseline');
    });

    it('missing stage statuses must never produce an authoritative complete Phase 2 duration', () => {
      // 4 valid durations but MISSING stageStatuses array -> must be labeled partial
      const noStatuses = calculatePhase2TotalDuration([26, 1, 2, 1]);
      expect(noStatuses.isPartial).toBe(true);
      expect(noStatuses.label).toBe('30 ms (partial)');

      // 4 valid durations with complete SUCCESS statuses -> authoritative complete total
      const withSuccessStatuses = calculatePhase2TotalDuration(
        [26, 1, 2, 1],
        ['SUCCESS', 'SUCCESS', 'SUCCESS', 'SUCCESS']
      );
      expect(withSuccessStatuses.isPartial).toBe(false);
      expect(withSuccessStatuses.label).toBe('30 ms');
    });
  });

  describe('Cross-Case Verification (Representative Runs)', () => {
    it('verifies RUN A richest graph topology and retrieval metrics', () => {
      const trace = runAExport.research_trace_api_response as any;
      const wrapper = mount(Phase2Intelligence, {
        props: { trace, run: null }
      });

      expect(wrapper.find('[data-testid="kg-metric-candidate-nodes"]').text()).toContain('20');
      expect(wrapper.find('[data-testid="kg-metric-edges"]').text()).toContain('48');
      expect(wrapper.find('[data-testid="kg-metric-vertices"]').text()).toContain('49');
      expect(wrapper.find('[data-testid="kg-metric-paths"]').text()).toContain('34');
      expect(wrapper.find('[data-testid="metric-retrieved-pool"]').text()).toContain('50');
      expect(wrapper.find('[data-testid="metric-detailed-rows"]').text()).toContain('20');
      expect(wrapper.find('[data-testid="metric-top-selected"]').text()).toContain('10');
      expect(wrapper.find('[data-testid="p2-status-badge"]').text()).toBe('CONTEXT_CONSTRUCTION_SUCCESS (10 SLOTS)');
    });

    it('verifies RUN C flat retrieval fallback banner without graph nodes', () => {
      const trace = runCExport.research_trace_api_response as any;
      const wrapper = mount(Phase2Intelligence, {
        props: { trace, run: null }
      });

      expect(wrapper.find('[data-testid="kg-status-badge"]').text()).toContain('Runtime KG unavailable — flat retrieval fallback');
      expect(wrapper.find('[data-testid="kg-no-graph-banner"]').exists()).toBe(true);
    });

    it('verifies RUN D1 Stage 4 failure box', () => {
      const trace = runD1Export.research_trace_api_response as any;
      const wrapper = mount(Phase2Intelligence, {
        props: { trace, run: null }
      });

      expect(wrapper.text()).toContain('RETRIEVAL_FAILED');
    });

    it('verifies RUN D2 Stage 7 context construction failure', () => {
      const trace = runD2Export.research_trace_api_response as any;
      const wrapper = mount(Phase2Intelligence, {
        props: { trace, run: null }
      });

      expect(wrapper.find('[data-testid="p2-status-badge"]').text()).toBe('CONTEXT_CONSTRUCTION_FAILED');
    });

    it('verifies Frozen CASE-01, CASE-02, CASE-03 with NOT_AVAILABLE status', () => {
      const traceE = runEExport.research_trace_api_response as any;
      const wrapperE = mount(Phase2Intelligence, { props: { trace: traceE, run: null } });
      expect(wrapperE.find('[data-testid="p2-status-badge"]').text()).toBe('NOT_AVAILABLE');

      const traceF = runFExport.research_trace_api_response as any;
      const wrapperF = mount(Phase2Intelligence, { props: { trace: traceF, run: null } });
      expect(wrapperF.find('[data-testid="p2-status-badge"]').text()).toBe('NOT_AVAILABLE');

      const traceG = runGExport.research_trace_api_response as any;
      const wrapperG = mount(Phase2Intelligence, { props: { trace: traceG, run: null } });
      expect(wrapperG.find('[data-testid="p2-status-badge"]').text()).toBe('NOT_AVAILABLE');
    });
  });
});
