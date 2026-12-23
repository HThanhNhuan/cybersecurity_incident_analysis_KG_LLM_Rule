/**
 * Comprehensive Automated Test Suite for AW-05 V02:
 * "Detection Reasoning & Specification"
 *
 * Verifies 5-Area Information Architecture:
 * - Area 1: Intelligence-to-Detection Pipeline (4 steps)
 * - Area 2: Detection Strategy & Structured Specification
 * - Area 3: Evidence-to-Detection Mapping & KG Contribution
 * - Area 4: Generation Transparency & Prompt Provenance
 * - Area 5: Compact Verification Handoff & Technical Audit Dialog
 *
 * Tests all 9 outcome scenarios with strict missing-data semantics.
 */

import { describe, it, expect, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import Phase3Proposal from '@/components/workspace/Phase3Proposal.vue';
import { evidenceService } from '@/services/evidenceService';
import {
  resolvePromptTelemetry,
  resolveArtifactOrigin,
  resolveCompilationGate,
  parseBooleanCondition,
  resolveEvidenceReference,
} from '@/utils/phase3Semantics';

describe('AW-05 V02: Detection Reasoning & Specification Studio', () => {
  const runBPayload = {
    id: '5922df6c-0079-4b2c-8ff2-6a50662e67b3',
    mode: 'LIVE_GENERATION',
    generation_architecture: 'KG_ASSISTED',
    detection_specification: {
      title: 'Suspicious PowerShell Execution',
      logsource: { category: 'process_creation', product: 'windows' },
      selection_conditions: [
        { selection_id: 'sel_cmd', field: 'CommandLine', operator: 'contains', value: '-enc', evidence_ids: ['b63d6735-d1f0-55de-b1c5-114b4be46366'], rationale: 'Detects encoded command execution.' },
      ],
      attack_techniques: [
        { attack_id: 'T1059.001', technique_name: 'PowerShell', evidence_ids: ['b63d6735-d1f0-55de-b1c5-114b4be46366'] },
      ],
      condition: 'sel_cmd',
    },
    steps: [
      { stage_name: 'DRAFT_GENERATED', status: 'SUCCESS', duration_ms: 8, execution_mode: 'EXECUTED', step_metadata: { provider_class: 'ControlledDemoLLMProvider', provider_mode: 'CONTROLLED_TEST_PROVIDER', model_identifier: 'controlled-deterministic-v1' } },
      { stage_name: 'SPEC_VERIFIED', status: 'SUCCESS', duration_ms: 0, execution_mode: 'EXECUTED', step_metadata: { validation_status: 'VERIFIED', validated_confidence: 0.85 } },
    ],
  };

  const runBTrace = {
    generation_run_id: '5922df6c-0079-4b2c-8ff2-6a50662e67b3',
    mode: 'LIVE_GENERATION',
    generation_architecture: 'KG_ASSISTED',
    llm_draft: {
      provider_class: 'ControlledDemoLLMProvider',
      provider_mode: 'CONTROLLED_TEST_PROVIDER',
      model_identifier: 'controlled-deterministic-v1',
      draft_generated: true,
      draft_title: 'Suspicious PowerShell Execution',
    },
    context: {
      bounded_token_estimate: 'approx 450 tokens',
      included_evidence_ids: ['b63d6735-d1f0-55de-b1c5-114b4be46366'],
      context_selected_evidence_ids: ['b63d6735-d1f0-55de-b1c5-114b4be46366'],
      required_fields: ['CommandLine'],
      required_log_sources: ['process_creation'],
      kg_prompt_injection_status: 'KG_TRIPLES_INJECTED = 0',
      kg_triples_injected_count: 0,
      prompt_text_sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', // Synthetic 64-char hex SHA-256 test data
    },
    knowledge_graph: {
      kg_status: 'SUCCESS',
      kg_execution_status: 'SUCCESS',
      traversal_executed: true,
      path_count: 3,
      edge_count: 4,
    },
    validation: {
      validation_status: 'VERIFIED',
      confidence: 0.85,
      sigma_compilation_blocked: false,
    },
    retrieval: {
      evidence_items: [
        {
          evidence_id: 'b63d6735-d1f0-55de-b1c5-114b4be46366',
          source_dataset: 'mitre_attack',
          retrieval_score: 1.0279,
          rrf_score: 0.027888,
          bm25_score: 1.0,
          dense_score: 1.0,
        },
      ],
    },
  };

  it('renders V02 Header Bar and Area 1 Pipeline Stepper for RUN B', () => {
    const wrapper = mount(Phase3Proposal, {
      props: {
        run: runBPayload as any,
        trace: runBTrace as any,
      },
    });

    // Heading Bar
    expect(wrapper.text()).toContain('Detection Reasoning & Specification');
    expect(wrapper.text()).toContain('From bounded intelligence to structured detection logic.');
    expect(wrapper.find('#audit').exists()).toBe(true);

    // Area 1 Pipeline Stepper
    expect(wrapper.find('[data-testid="zone-pipeline-stepper"]').exists()).toBe(true);
    expect(wrapper.text()).toContain('Incident observable');
    expect(wrapper.text()).toContain('Bounded context');
    expect(wrapper.text()).toContain('Knowledge graph');
    expect(wrapper.text()).toContain('Structured synthesis');
    expect(wrapper.text()).toContain('Stage 8 · 8 ms');
  });

  it('renders Area 2 Detection Strategy with interactive component buttons and boolean condition', () => {
    const wrapper = mount(Phase3Proposal, {
      props: {
        run: runBPayload as any,
        trace: runBTrace as any,
      },
    });

    expect(wrapper.find('[data-testid="zone-specification-studio"]').exists()).toBe(true);
    expect(wrapper.text()).toContain('Structured specification');
    expect(wrapper.text()).toContain('Suspicious PowerShell Execution');
    expect(wrapper.text()).toContain('STAGE 9 SPEC FALLBACK');

    // Component Buttons
    expect(wrapper.text()).toContain('CommandLine');
    expect(wrapper.text()).toContain('-enc');
    expect(wrapper.text()).toContain('Detects encoded command execution.');
    expect(wrapper.text()).toContain('1 recorded references');

    // Boolean Logic
    expect(wrapper.text()).toContain('Boolean expression');
    expect(wrapper.text()).toContain('Consult persisted specification before integration.');
  });

  it('renders Area 3 Evidence Inspector with composite retrieval score 1.0279 and RRF score 0.027888', () => {
    const wrapper = mount(Phase3Proposal, {
      props: {
        run: runBPayload as any,
        trace: runBTrace as any,
      },
    });

    expect(wrapper.find('[data-testid="zone-evidence-inspector"]').exists()).toBe(true);
    expect(wrapper.text()).toContain('MITRE ATT&CK · CATALOG LOOKUP');
    expect(wrapper.text()).toContain('T1059.001 · PowerShell');
    expect(wrapper.text()).toContain('b63d6735-d1f0-55de-b1c5-114b4be46366');
    expect(wrapper.text()).toContain('Adversaries may abuse PowerShell');
    expect(wrapper.text()).toContain('Original MITRE source ↗');

    // Mathematical reconciliation check
    expect(wrapper.text()).toContain('Composite retrieval score');
    expect(wrapper.text()).toContain('1.0279');
    expect(wrapper.text()).toContain('RRF score (reported)');
    expect(wrapper.text()).toContain('0.027888');
    expect(wrapper.text()).toContain('Not established by citation alone');
  });

  it('renders Area 3 Knowledge Graph Outranked Candidate Box (T1059.003) for RUN B', () => {
    const wrapper = mount(Phase3Proposal, {
      props: {
        run: runBPayload as any,
        trace: runBTrace as any,
      },
    });

    expect(wrapper.text()).toContain('KG contribution · T1059.003 candidate');
    expect(wrapper.text()).toContain('Discovered');
    expect(wrapper.text()).toContain('YES');
    expect(wrapper.text()).toContain('Selected by fusion');
    expect(wrapper.text()).toContain('NO');
    expect(wrapper.text()).toContain('Included in context');
    expect(wrapper.text()).toContain('Cited in verified spec');
    expect(wrapper.text()).toContain('Stage 9 taxonomy checks use independent STIX authority.');
  });

  it('renders Area 4 Generation Transparency with controlled provider disclaimer', () => {
    const wrapper = mount(Phase3Proposal, {
      props: {
        run: runBPayload as any,
        trace: runBTrace as any,
      },
    });

    expect(wrapper.text()).toContain('ControlledDemoLLMProvider');
    expect(wrapper.text()).toContain('controlled-deterministic-v1');
    expect(wrapper.text()).toContain('CONTROLLED_TEST_PROVIDER');
    expect(wrapper.text()).toContain('8 ms');
    expect(wrapper.text()).toContain('Controlled provider execution is not external LLM execution.');
    expect(wrapper.text()).toContain('Grounded Prompt Context Budget:');
  });

  it('renders Area 5 Verification Handoff with confidence score and Phase 4 inspect button', () => {
    const wrapper = mount(Phase3Proposal, {
      props: {
        run: runBPayload as any,
        trace: runBTrace as any,
      },
    });

    expect(wrapper.find('[data-testid="section-validation-handoff"]').exists()).toBe(true);
    expect(wrapper.text()).toContain('STAGE 9: VERIFIED');
    expect(wrapper.text()).toContain('0.85 (85.0%)');
    expect(wrapper.text()).toContain('PERMITTED');
    expect(wrapper.find('#handoff').exists()).toBe(true);
    expect(document.body.querySelector('#dialog')).not.toBeNull();
  });

  it('Scenario G: renders historical Stage 9 rejection (RUN D5) with honest unpersisted draft notice', () => {
    const wrapper = mount(Phase3Proposal, {
      props: {
        run: {
          id: 'ef868095-2b6d-401a-9e7e-9d5714bc1141',
          mode: 'LIVE_GENERATION',
          steps: [
            { stage_name: 'DRAFT_GENERATED', status: 'SUCCESS', duration_ms: 13, execution_mode: 'EXECUTED' },
            {
              stage_name: 'SPEC_VERIFIED',
              status: 'FAILED',
              duration_ms: 0,
              execution_mode: 'EXECUTED',
              step_metadata: {
                validation_status: 'NEEDS_REVISION',
                validated_confidence: 0.40,
                validation_messages: ["Subtechnique flag mismatch for 'T1059.001': spec has subtechnique=False, authoritative is True."],
              },
            },
          ],
        } as any,
        trace: {
          generation_run_id: 'ef868095-2b6d-401a-9e7e-9d5714bc1141',
          llm_draft: { draft_generated: true },
          validation: {
            validation_status: 'NEEDS_REVISION',
            confidence: 0.40,
            public_validation_reasons: ["Subtechnique flag mismatch for 'T1059.001': spec has subtechnique=False, authoritative is True."],
          },
        } as any,
      },
    });

    expect(wrapper.find('[data-testid="validation-rejected-badge"]').exists()).toBe(true);
    expect(wrapper.text()).toContain('Downstream Stage 9 Validation Rejected');
    expect(wrapper.text()).toContain('Subtechnique flag mismatch for \'T1059.001\'');
    expect(wrapper.text()).toContain('STAGE 9: NEEDS_REVISION');
    expect(wrapper.text()).toContain('0.40 (40.0%)');
    expect(wrapper.text()).toContain('BLOCKED');
  });

  it('verifies parseBooleanCondition and AST clause mapping', async () => {
    // RUN 2cda case: sel_image and sel_cmd
    const run2cdaWrapper = mount(Phase3Proposal, {
      props: {
        run: {
          id: '2cda433c-d82c-4599-8a86-4f531f021dcd',
          mode: 'LIVE_GENERATION',
          detection_specification: {
            title: 'PowerShell Encoded Script Execution',
            condition: 'sel_image and sel_cmd',
            selection_conditions: [
              { selection_id: 'sel_image', field: 'Image', operator: 'endswith', value: '\\powershell.exe' },
              { selection_id: 'sel_cmd', field: 'CommandLine', operator: 'contains', value: '-enc' },
            ],
          },
          steps: [
            { stage_name: 'DRAFT_GENERATED', status: 'SUCCESS', duration_ms: 13 },
            { stage_name: 'SPEC_VERIFIED', status: 'SUCCESS', step_metadata: { validation_status: 'VERIFIED', validated_confidence: 0.95 } },
            { stage_name: 'RULE_COMPILED', status: 'SUCCESS', duration_ms: 5 },
          ],
        } as any,
      },
    });

    // Switch to Detection Logic tab
    const tabs = run2cdaWrapper.findAll('.tab-btn');
    const logicTab = tabs.find(t => t.text().includes('Detection Logic'));
    expect(logicTab).toBeDefined();
    await logicTab!.trigger('click');

    expect(run2cdaWrapper.text()).toContain('sel_image and sel_cmd');
    expect(run2cdaWrapper.text()).toContain('PARSED AST');
    expect(run2cdaWrapper.text()).toContain("Requires both 'sel_image' and 'sel_cmd' to evaluate to true simultaneously (conjunctive AND)");
    expect(run2cdaWrapper.text()).toContain('PERMITTED');
    expect(run2cdaWrapper.text()).toContain('0.95 (95.0%)');
  });

  it('verifies canonical prompt telemetry consistency across all visible representations when unrecorded', () => {
    // Rundll32 scenario: 10 context selected, empty draft evidence ids, unverified/unrecorded capture
    const rundll32Wrapper = mount(Phase3Proposal, {
      props: {
        run: {
          id: '9b35c2fc-7d9a-4d4a-8b37-0fbabe657822',
          mode: 'LIVE_GENERATION',
          generation_architecture: 'KG_ASSISTED',
          detection_specification: {
            title: 'Grounded Detection Rule for rundll32.exe',
            condition: 'sel_img and sel_cmd',
            selection_conditions: [
              { selection_id: 'sel_img', field: 'Image', operator: 'endswith', value: '\\rundll32.exe' },
              { selection_id: 'sel_cmd', field: 'CommandLine', operator: 'contains', value: '/dump' },
            ],
          },
          steps: [
            { stage_name: 'DRAFT_GENERATED', status: 'SUCCESS' },
            { stage_name: 'SPEC_VERIFIED', status: 'SUCCESS' },
          ],
        } as any,
        trace: {
          generation_run_id: '9b35c2fc-7d9a-4d4a-8b37-0fbabe657822',
          context: {
            included_evidence_ids: ['ev-01', 'ev-02', 'ev-03', 'ev-04', 'ev-05', 'ev-06', 'ev-07', 'ev-08', 'ev-09', 'ev-10'],
          },
          llm_draft: {
            prompt_capture_status: 'NOT_RECORDED',
            prompt_injected_evidence_ids: [], // empty list must NOT establish actual 0 injected
          },
        } as any,
      },
    });

    const text = rundll32Wrapper.text();
    // 1. Pipeline Stepper shows injection: NOT_RECORDED
    expect(text).toContain('Stage 7 · injection: NOT_RECORDED');
    expect(text).toContain('10 selected');

    // 2. Headline and grid cell show NOT_RECORDED
    expect(text).toContain('Confirmed Injected Evidence Slots (NOT_RECORDED)');
    expect(text).toContain('10 item(s)');

    // 3. Raw Evidence Ledger shows 10 selected / NOT_RECORDED (NEVER "10 selected / 0 injected")
    expect(text).toContain('Inspect Raw Evidence Ledger (10 selected / NOT_RECORDED)');
    expect(text).not.toContain('10 selected / 0 injected');
    expect(text).not.toContain('10 selected / 0 confirmed');

    // 4. Ledger body indicates unrecorded telemetry
    expect(text).toContain('Confirmed Injected Slots: NOT_RECORDED (prompt injection telemetry unrecorded).');
    expect(text).toContain('Stage 7 Context Selected Evidence IDs (10):');
  });

  it('verifies verified zero injection only displays zero when prompt capture is explicitly CAPTURED', () => {
    const verifiedZeroWrapper = mount(Phase3Proposal, {
      props: {
        run: {
          id: 'verified-zero-run-001',
          mode: 'LIVE_GENERATION',
          steps: [{ stage_name: 'DRAFT_GENERATED', status: 'SUCCESS' }],
        } as any,
        trace: {
          generation_run_id: 'verified-zero-run-001',
          context: {
            included_evidence_ids: ['ev-01'],
          },
          llm_draft: {
            prompt_capture_status: 'CAPTURED',
            prompt_serialized_sha256: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef', // Synthetic 64-char hex
            prompt_injected_evidence_ids: [], // genuinely confirmed 0 slots
          },
        } as any,
      },
    });

    const text = verifiedZeroWrapper.text();
    expect(text).toContain('Stage 7 · injection: 0 confirmed slot(s)');
    expect(text).toContain('Inspect Raw Evidence Ledger (1 selected / 0 confirmed)');
    expect(text).toContain('Confirmed Injected Slots: 0 (verified zero slots injected into prompt).');
  });

  it('Scenario I: suppresses downstream panels on cross-run lineage contradiction', () => {
    const wrapper = mount(Phase3Proposal, {
      props: {
        run: { id: 'run-legitimate-01', mode: 'LIVE_GENERATION' } as any,
        trace: { generation_run_id: 'run-contradictory-99', mode: 'LIVE_GENERATION' } as any,
      },
    });

    expect(wrapper.find('[data-testid="lineage-contradiction-banner"]').exists()).toBe(true);
    expect(wrapper.text()).toContain('Cross-Run Lineage Contradiction Detected');
    expect(wrapper.find('[data-testid="zone-specification-studio"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="zone-evidence-inspector"]').exists()).toBe(false);
  });

  it('P0 Spot Check: handles malformed Boolean expressions gracefully with error notice', async () => {
    const malformedWrapper = mount(Phase3Proposal, {
      props: {
        run: {
          id: 'malformed-run-001',
          mode: 'LIVE_GENERATION',
          detection_specification: {
            title: 'Malformed Spec',
            condition: 'sel_image and',
            selection_conditions: [
              { selection_id: 'sel_image', field: 'Image', operator: 'endswith', value: '\\cmd.exe' },
            ],
          },
          steps: [{ stage_name: 'DRAFT_GENERATED', status: 'SUCCESS' }],
        } as any,
      },
    });

    const tabs = malformedWrapper.findAll('.tab-btn');
    const logicTab = tabs.find(t => t.text().includes('Detection Logic'));
    await logicTab!.trigger('click');

    expect(malformedWrapper.text()).toContain('STRUCTURED INTERPRETATION UNAVAILABLE');
    expect(malformedWrapper.text()).toContain('sel_image and');
  });

  it('P0 Spot Check: highlights unknown referenced selection identifiers in Boolean condition', async () => {
    const unknownSelWrapper = mount(Phase3Proposal, {
      props: {
        run: {
          id: 'unknown-sel-001',
          mode: 'LIVE_GENERATION',
          detection_specification: {
            title: 'Unknown Sel Spec',
            condition: 'sel_image and unknown_selector',
            selection_conditions: [
              { selection_id: 'sel_image', field: 'Image', operator: 'endswith', value: '\\powershell.exe' },
            ],
          },
          steps: [{ stage_name: 'DRAFT_GENERATED', status: 'SUCCESS' }],
        } as any,
      },
    });

    const tabs = unknownSelWrapper.findAll('.tab-btn');
    const logicTab = tabs.find(t => t.text().includes('Detection Logic'));
    await logicTab!.trigger('click');

    expect(unknownSelWrapper.text()).toContain('PARSED AST');
    expect(unknownSelWrapper.text()).toContain('unknown_selector');
    expect(unknownSelWrapper.text()).toContain('UNKNOWN');
  });

  it('P1 Synthetic Test Data: strengthens evidence isolation across Fixture A (scored) and Fixture B (unscored global catalog)', async () => {
    // Synthetic test data: explicitly identified as synthetic fixtures, not historical observations
    const syntheticEvidenceId = 'synthetic-ev-cross-test-01';

    const fixtureA_Scored = {
      run: {
        id: 'synthetic-run-scored-001',
        mode: 'LIVE_GENERATION',
        detection_specification: {
          title: 'Synthetic Scored Spec',
          condition: 'sel_cmd',
          selection_conditions: [
            {
              selection_id: 'sel_cmd',
              field: 'CommandLine',
              operator: 'contains',
              value: '-enc',
              evidence_ids: [syntheticEvidenceId],
            },
          ],
        },
        steps: [{ stage_name: 'DRAFT_GENERATED', status: 'SUCCESS' }],
      },
      trace: {
        generation_run_id: 'synthetic-run-scored-001',
        mode: 'LIVE_GENERATION',
        retrieval: {
          evidence_items: [
            {
              evidence_id: syntheticEvidenceId,
              retrieval_score: 0.9421,
              rrf_score: 0.016393,
              source_dataset: 'synthetic_eval_catalog',
            },
          ],
        },
      },
    };

    const fixtureB_Unscored = {
      run: {
        id: 'synthetic-run-unscored-002',
        mode: 'LIVE_GENERATION',
        detection_specification: {
          title: 'Synthetic Unscored Spec',
          condition: 'sel_cmd',
          selection_conditions: [
            {
              selection_id: 'sel_cmd',
              field: 'CommandLine',
              operator: 'contains',
              value: '-enc',
              evidence_ids: [syntheticEvidenceId], // References the SAME evidence ID
            },
          ],
        },
        steps: [{ stage_name: 'DRAFT_GENERATED', status: 'SUCCESS' }],
      },
      trace: {
        generation_run_id: 'synthetic-run-unscored-002',
        mode: 'LIVE_GENERATION',
        retrieval: {
          evidence_items: [], // No run-scoped retrieval items
        },
      },
    };

    // 1. Mount Fixture A: evidence is visible and displays its recorded retrieval scores
    const wrapperA = mount(Phase3Proposal, {
      props: {
        run: fixtureA_Scored.run as any,
        trace: fixtureA_Scored.trace as any,
      },
    });

    expect(wrapperA.text()).toContain(syntheticEvidenceId);
    expect(wrapperA.text()).toContain('0.9421');
    expect(wrapperA.text()).toContain('0.016393');

    // 2. Mount Fixture B: same evidence is visible, but does NOT inherit Fixture A's retrieval scores
    const wrapperB = mount(Phase3Proposal, {
      props: {
        run: fixtureB_Unscored.run as any,
        trace: fixtureB_Unscored.trace as any,
      },
    });

    expect(wrapperB.text()).toContain(syntheticEvidenceId);
    expect(wrapperB.text()).not.toContain('0.9421');
    expect(wrapperB.text()).not.toContain('0.016393');
    expect(wrapperB.text()).toContain('NOT_RECORDED');

    // 3. Dynamic investigation switching: switching props clears stale evidence state
    await wrapperA.setProps({
      run: fixtureB_Unscored.run as any,
      trace: fixtureB_Unscored.trace as any,
    });

    expect(wrapperA.text()).toContain(syntheticEvidenceId);
    expect(wrapperA.text()).not.toContain('0.9421');
    expect(wrapperA.text()).not.toContain('0.016393');
  });

  it('P1 Synthetic Test Data: prevents delayed response from previous investigation from overwriting active investigation', async () => {
    // Test race-condition safety: simulated delayed promise from old run does not leak into current run
    let delayedResolve: (val: any) => void = () => {};
    const delayedPromise = new Promise((resolve) => {
      delayedResolve = resolve;
    });

    vi.spyOn(evidenceService, 'getPhase3ScientificTrace').mockImplementation((runId: string) => {
      if (runId === 'stale-run-001') {
        return delayedPromise as any;
      }
      return Promise.resolve({
        generation_run_id: 'current-run-002',
        retrieval: {
          items: [
            {
              evidence_id: 'current-ev-002',
              retrieval_score: 0.7777,
              rrf_score: 0.005555,
            },
          ],
        },
      } as any);
    });

    const wrapper = mount(Phase3Proposal, {
      props: {
        fetchLiveTrace: true,
        run: {
          id: 'stale-run-001',
          mode: 'LIVE_GENERATION',
          detection_specification: {
            title: 'Stale Spec',
            condition: 'sel_cmd',
            selection_conditions: [
              { selection_id: 'sel_cmd', field: 'CommandLine', operator: 'contains', value: '-enc', evidence_ids: ['stale-ev-001'] },
            ],
          },
          steps: [{ stage_name: 'DRAFT_GENERATED', status: 'SUCCESS' }],
        } as any,
      },
    });

    // Switch investigation to current-run-002 before stale promise resolves
    await wrapper.setProps({
      run: {
        id: 'current-run-002',
        mode: 'LIVE_GENERATION',
        detection_specification: {
          title: 'Current Spec',
          condition: 'sel_cmd',
          selection_conditions: [
            { selection_id: 'sel_cmd', field: 'CommandLine', operator: 'contains', value: '-enc', evidence_ids: ['current-ev-002'] },
          ],
        },
        steps: [{ stage_name: 'DRAFT_GENERATED', status: 'SUCCESS' }],
      } as any,
    });

    await flushPromises();

    // Now resolve the stale delayed response
    delayedResolve({
      generation_run_id: 'stale-run-001',
      retrieval: {
        items: [
          {
            evidence_id: 'stale-ev-001',
            retrieval_score: 0.9999,
            rrf_score: 0.099999,
          },
        ],
      },
    });

    await flushPromises();

    // Verify current-run-002 was NOT overwritten by stale-run-001 delayed payload
    expect(wrapper.text()).not.toContain('0.9999');
    expect(wrapper.text()).not.toContain('0.099999');
    expect(wrapper.text()).toContain('0.7777');
    expect(wrapper.text()).toContain('current-ev-002');
  });

  // =========================================================================
  // P0.1 - P0.4 SCIENTIFIC SEMANTICS CLOSURE TARGETED TESTS
  // =========================================================================

  describe('P0.1: Prompt Telemetry Contract', () => {
    const validSha256Hex = 'a1b2c3d4e5f67890123456789abcdef0123456789abcdef0123456789abcdef0'; // Synthetic 64-char hex

    it('never infers successful prompt capture solely from hash presence', () => {
      const res = resolvePromptTelemetry(
        { included_evidence_ids: ['ev-01', 'ev-02'] },
        { prompt_serialized_sha256: validSha256Hex } // capture status NOT provided
      );
      expect(res.promptCaptureStatus).toBe('NOT_RECORDED');
      expect(res.actualEvidenceInjectionStatus).toBe('NOT_RECORDED');
      expect(res.actualEvidenceInjectionCount).toBeNull();
    });

    it('validates 64-character hexadecimal format and marks invalid hash as INCOMPLETE with contradiction', () => {
      const res = resolvePromptTelemetry(
        { included_evidence_ids: ['ev-01'] },
        {
          prompt_capture_status: 'CAPTURED',
          prompt_serialized_sha256: 'invalid_short_hash', // Not 64 hex characters
          prompt_injected_evidence_ids: ['ev-01'],
        }
      );
      expect(res.promptCaptureStatus).toBe('INCOMPLETE');
      expect(res.actualEvidenceInjectionStatus).toBe('INCOMPLETE');
      expect(res.isContradictory).toBe(true);
      expect(res.contradictionNotice).toContain('invalid');
    });

    it('preserves NOT_RECORDED for missing selected evidence count, never manufacturing zero', () => {
      const res = resolvePromptTelemetry(
        {}, // No included_evidence_ids
        { prompt_capture_status: 'NOT_RECORDED' }
      );
      expect(res.contextSelectedCount).toBeNull();
      expect(res.ledgerSummary).toContain('NOT_RECORDED / NOT_RECORDED');
    });

    it('detects structurally malformed list items in prompt_injected_evidence_ids', () => {
      const res = resolvePromptTelemetry(
        { included_evidence_ids: ['ev-01'] },
        {
          prompt_capture_status: 'CAPTURED',
          prompt_serialized_sha256: validSha256Hex,
          prompt_injected_evidence_ids: [123 as any, ''], // Malformed items
        }
      );
      expect(res.actualEvidenceInjectionStatus).toBe('INCOMPLETE');
      expect(res.isContradictory).toBe(true);
      expect(res.contradictionNotice).toContain('malformed');
    });

    it('does not equate evidence-ID injection with evidence-body injection', () => {
      const res = resolvePromptTelemetry(
        { included_evidence_ids: ['ev-01', 'ev-02', 'ev-03'] },
        {
          prompt_capture_status: 'CAPTURED',
          prompt_serialized_sha256: validSha256Hex,
          prompt_injected_evidence_ids: ['ev-01', 'ev-02', 'ev-03'],
          prompt_evidence_body_included_ids: ['ev-01'], // Only 1 body included
        }
      );
      expect(res.actualEvidenceInjectionCount).toBe(3);
      expect(res.actualBodyInjectionCount).toBe(1);
    });

    it('detects contradiction between KG injection status and numeric count', () => {
      const res = resolvePromptTelemetry(
        {
          included_evidence_ids: ['ev-01'],
          kg_prompt_injection_status: 'KG_TRIPLES_INJECTED = 0',
          kg_triples_injected_count: 5, // Contradiction
        },
        { prompt_capture_status: 'NOT_RECORDED' }
      );
      expect(res.actualKgTripleInjectionCount).toBe(5);
      expect(res.isContradictory).toBe(true);
      expect(res.contradictionNotice).toContain('KG injection contradiction');
    });
  });

  describe('P0.2: Artifact Origin and Compilation Gate', () => {
    it('classifies unverified specification as UNVERIFIED_SPECIFICATION when Stage 9 verification provenance is absent', () => {
      const res = resolveArtifactOrigin(
        {
          id: 'run-unverified-spec',
          mode: 'LIVE_GENERATION',
          detection_specification: { title: 'Unverified Spec' } as any,
          steps: [{ stage_name: 'DRAFT_GENERATED', status: 'SUCCESS' }], // No Stage 9 step
        } as any,
        { generation_run_id: 'run-unverified-spec' } as any
      );
      expect(res.state).toBe('UNVERIFIED_SPECIFICATION');
      expect(res.badgeLabel).toBe('UNVERIFIED_SPECIFICATION');
      expect(res.isSpecFallback).toBe(false);
    });

    it('does not infer validation outcome from generic execution status in resolveCompilationGate', () => {
      const res = resolveCompilationGate(
        { id: 'run-test' },
        { stage_name: 'SPEC_VERIFIED', status: 'SUCCESS' }, // SUCCESS but no validation_status metadata
        null,
        {} // No validation_status
      );
      expect(res.stage9ExecutionStatus).toBe('SUCCESS');
      expect(res.stage9ValidationOutcome).toBe('NOT_RECORDED');
    });

    it('preserves valid zero validator score (0.0)', () => {
      const res = resolveCompilationGate(
        { id: 'run-zero' },
        { stage_name: 'SPEC_VERIFIED', status: 'SUCCESS', step_metadata: { validation_status: 'VERIFIED', validated_confidence: 0.0 } },
        null,
        { validation_status: 'VERIFIED', confidence: 0.0 }
      );
      expect(res.recordedValidatorScore).toBe(0);
      expect(res.scoreText).toBe('0.00 (0.0%)');
    });

    it('rejects out-of-domain validator score (> 1.0 or < 0)', () => {
      const res = resolveCompilationGate(
        { id: 'run-invalid-score' },
        { stage_name: 'SPEC_VERIFIED', status: 'SUCCESS', step_metadata: { validation_status: 'VERIFIED', validated_confidence: 1.5 } },
        null,
        { validation_status: 'VERIFIED', confidence: 1.5 }
      );
      expect(res.recordedValidatorScore).toBeNull();
      expect(res.scoreText).toBe('INVALID_SCORE');
    });
  });

  describe('P0.3: Boolean Explanation Fidelity', () => {
    it('interprets wildcard quantifier "any of selection*" as disjunctive OR, not conjunctive AND', () => {
      const res = parseBooleanCondition('any of selection*');
      expect(res.isParsed).toBe(true);
      expect(res.clauseExplanations[0].description).toContain('disjunctively: at least 1 must match (disjunctive OR)');
      expect(res.clauseExplanations[0].description).not.toContain('conjunctively (AND)');
      expect(res.evaluationSummary).toContain('Requires at least one defined selection condition block to match (disjunctive OR)');
    });

    it('interprets wildcard quantifier "any of them" as disjunctive OR', () => {
      const res = parseBooleanCondition('any of them');
      expect(res.isParsed).toBe(true);
      expect(res.clauseExplanations[0].description).toContain('disjunctively: at least 1 must match (disjunctive OR)');
    });

    it('interprets wildcard quantifier "all of selection*" as conjunctive AND', () => {
      const res = parseBooleanCondition('all of selection*');
      expect(res.isParsed).toBe(true);
      expect(res.clauseExplanations[0].description).toContain('all defined selection condition blocks conjunctively (AND)');
      expect(res.evaluationSummary).toContain('Requires all defined selection condition blocks to match simultaneously (conjunctive AND)');
    });

    it('never substitutes an unrecorded operator with "equals"', () => {
      const res = parseBooleanCondition('sel_test', [
        { selection_id: 'sel_test', field: 'CommandLine' /* no operator */, value: 'foo' },
      ]);
      expect(res.clauseExplanations[0].description).toContain('OPERATOR_NOT_RECORDED');
      expect(res.clauseExplanations[0].description).not.toContain('equals');
    });

    it('never substitutes missing values with empty strings', () => {
      const res = parseBooleanCondition('sel_test', [
        { selection_id: 'sel_test', field: 'CommandLine', operator: 'contains' /* no value */ },
      ]);
      expect(res.clauseExplanations[0].description).toContain('VALUE_NOT_RECORDED');
      expect(res.clauseExplanations[0].description).not.toContain('""');
    });

    it('correctly parses AND, OR, NOT, and grouping in condition expression', () => {
      const res = parseBooleanCondition('(sel_a or sel_b) and not flt_c', [
        { selection_id: 'sel_a', field: 'Image', operator: 'endswith', value: 'cmd.exe' },
        { selection_id: 'sel_b', field: 'Image', operator: 'endswith', value: 'powershell.exe' },
      ], [
        { filter_id: 'flt_c', field: 'User', operator: 'equals', value: 'SYSTEM' },
      ]);
      expect(res.isParsed).toBe(true);
      expect(res.referencedSelectionIds).toEqual(['sel_a', 'sel_b', 'flt_c']);
      expect(res.clauseExplanations.length).toBe(3);
    });

    it('reports structured interpretation unavailable for unsupported syntax', () => {
      const res = parseBooleanCondition('sel_a ?? sel_b');
      expect(res.isParsed).toBe(false);
      expect(res.evaluationSummary).toContain('Structured interpretation unavailable');
    });
  });

  describe('P0.4: Evidence Provenance', () => {
    it('does not establish catalog or frozen provenance from identifier pattern alone', () => {
      const res = resolveEvidenceReference('ev_custom_pattern_001', [
        { evidence_id: 'ev_custom_pattern_001', source_dataset: 'custom_source' },
      ]);
      expect(res.sourceProvenance).not.toBe('FROZEN_FIXTURE_LOOKUP');
      expect(res.sourceProvenance).toBe('LOCAL_CATALOG_LOOKUP');
    });

    it('does not infer semantic claim support from reference resolution', () => {
      const res = resolveEvidenceReference('ev_resolved_001', [
        { evidence_id: 'ev_resolved_001', source_dataset: 'mitre_attack', retrieval_score: 1.0 },
      ]);
      expect(res.resolutionStatus).toBe('REFERENCE_RESOLVED');
      expect(res.claimSupportStatus).toBe('CLAIM_SUPPORT_NOT_RECORDED');
    });
  });
});
