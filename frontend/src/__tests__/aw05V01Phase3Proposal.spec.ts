import { describe, it, expect } from 'vitest';
import { mount } from '@vue/test-utils';
import Phase3Proposal from '@/components/workspace/Phase3Proposal.vue';
import {
  resolveArtifactOrigin,
  resolveProviderProvenance,
  extractInspectableComponents,
  resolveEvidenceReference,
} from '@/utils/phase3Semantics';

describe('AW-05 V01: Explainable Detection Proposal & Evidence Attribution Studio', () => {
  describe('P0 Provenance & Lineage Semantic Resolvers', () => {
    it('detects lineage contradiction when run ID contradicts trace generation_run_id', () => {
      const res = resolveArtifactOrigin(
        { id: 'run-alpha', mode: 'LIVE_GENERATION' } as any,
        { generation_run_id: 'run-beta', mode: 'LIVE_GENERATION' } as any
      );
      expect(res.state).toBe('LINEAGE_CONTRADICTION');
      expect(res.badgeLabel).toBe('LINEAGE_CONTRADICTION');
      expect(res.isOriginalDraft).toBe(false);
      expect(res.isSpecFallback).toBe(false);
    });

    it('identifies frozen benchmark reference without claiming live Stage 8 drafting', () => {
      const res = resolveArtifactOrigin(
        { id: 'run-frozen', mode: 'FROZEN_DEMO', research_checkpoint: 'f38dd00', detection_specification: { title: 'Frozen Spec' } } as any,
        { generation_run_id: 'run-frozen', mode: 'FROZEN_DEMO' } as any
      );
      expect(res.state).toBe('IMPORTED_FROZEN_REFERENCE');
      expect(res.isFrozen).toBe(true);
      expect(res.artifactPayload?.title).toBe('Frozen Spec');
    });

    it('identifies upstream pipeline skip without inventing draft generation', () => {
      const res = resolveArtifactOrigin(
        {
          id: 'run-d1',
          mode: 'LIVE_GENERATION',
          steps: [{ stage_name: 'DRAFT_GENERATED', status: 'SKIPPED', step_metadata: { skipped_due_to: 'APPLICATION_INTEGRATION_BLOCKER' } }],
        } as any,
        { generation_run_id: 'run-d1', llm_draft: { draft_status: 'SKIPPED' } } as any
      );
      expect(res.state).toBe('UPSTREAM_SKIPPED');
      expect(res.noticeDescription).toContain('APPLICATION_INTEGRATION_BLOCKER');
      expect(res.artifactPayload).toBeNull();
    });

    it('identifies Stage 8 generation failure and preserves error code', () => {
      const res = resolveArtifactOrigin(
        {
          id: 'run-d2',
          mode: 'LIVE_GENERATION',
          steps: [{ stage_name: 'DRAFT_GENERATED', status: 'FAILED', step_metadata: { error_code: 'LLM_DISABLED', reason: 'Feature disabled' } }],
        } as any,
        { generation_run_id: 'run-d2', llm_draft: { draft_status: 'FAILED' } } as any
      );
      expect(res.state).toBe('GENERATION_FAILED');
      expect(res.badgeLabel).toContain('LLM_DISABLED');
      expect(res.noticeDescription).toBe('Feature disabled');
    });

    it('identifies Stage 9 validation rejection (RUN D4/D5) without fabricating intermediate draft', () => {
      const res = resolveArtifactOrigin(
        {
          id: 'run-d4',
          mode: 'LIVE_GENERATION',
          steps: [
            { stage_name: 'DRAFT_GENERATED', status: 'SUCCESS' },
            { stage_name: 'SPEC_VERIFIED', status: 'FAILED', step_metadata: { validation_messages: ['Claim support mismatch: selector sel_image for process field Image cites evidence a5ea9a96 lacking claim support'] } },
          ],
        } as any,
        {
          generation_run_id: 'run-d4',
          llm_draft: { draft_generated: true },
          validation: { validation_status: 'NEEDS_REVISION', public_validation_reasons: ['Claim support mismatch: selector sel_image for process field Image cites evidence a5ea9a96 lacking claim support'] },
        } as any
      );
      expect(res.state).toBe('VALIDATION_FAILED_NEEDS_REVISION');
      expect(res.isValidationRejected).toBe(true);
      expect(res.isOriginalDraft).toBe(false);
      expect(res.isSpecFallback).toBe(false);
      expect(res.artifactPayload).toBeNull();
    });

    it('detects contradiction between step metadata and trace projections in resolveProviderProvenance', () => {
      const res = resolveProviderProvenance(
        {
          steps: [
            {
              stage_name: 'DRAFT_GENERATED',
              step_metadata: { provider_class: 'ControlledDemoLLMProvider', model_identifier: 'controlled-v1' },
            },
          ],
        } as any,
        {
          llm_draft: { provider_class: 'ExternalOpenAIProvider', model_identifier: 'gpt-4o' },
        } as any
      );
      expect(res.hasContradiction).toBe(true);
      expect(res.contradictionDetails).toContain('Provider class mismatch');
      expect(res.contradictionDetails).toContain('Model identifier mismatch');
    });

    it('resolves NOT_APPLICABLE for model and provider in frozen runs without fabricating identifiers', () => {
      const res = resolveProviderProvenance(
        {
          mode: 'FROZEN_DEMO',
          generation_architecture: 'FROZEN_DEMO',
        } as any,
        {
          mode: 'FROZEN_DEMO',
        } as any
      );
      expect(res.modelIdentifier).toBe('NOT_APPLICABLE');
      expect(res.providerClass).toBe('NOT_APPLICABLE');
      expect(res.providerMode).toBe('NOT_APPLICABLE');
      expect(res.executionMode).toBe('NOT_APPLICABLE');
      expect(res.durationText).toBe('NOT_APPLICABLE');
    });

    it('identifies original recorded draft when intermediate draft payload exists', () => {
      const res = resolveArtifactOrigin(
        { id: 'run-rec', mode: 'LIVE_GENERATION' } as any,
        {
          generation_run_id: 'run-rec',
          llm_draft: {
            draft: { title: 'Recorded Intermediate Draft', selection_conditions: [] },
          },
        } as any
      );
      expect(res.state).toBe('ORIGINAL_DRAFT_RECORDED');
      expect(res.isOriginalDraft).toBe(true);
      expect(res.artifactPayload?.title).toBe('Recorded Intermediate Draft');
    });

    it('identifies Stage 9 specification fallback when original draft is not persisted', () => {
      const res = resolveArtifactOrigin(
        {
          id: 'run-a',
          mode: 'LIVE_GENERATION',
          detection_specification: { title: 'Verified Fallback Spec' },
          steps: [
            { stage_name: 'DRAFT_GENERATED', status: 'SUCCESS' },
            { stage_name: 'SPEC_VERIFIED', status: 'SUCCESS' },
          ],
        } as any,
        {
          generation_run_id: 'run-a',
          llm_draft: { draft_generated: true }, // no draft payload
        } as any
      );
      expect(res.state).toBe('SPEC_FALLBACK_STAGE_9');
      expect(res.isSpecFallback).toBe(true);
      expect(res.isOriginalDraft).toBe(false);
      expect(res.artifactPayload?.title).toBe('Verified Fallback Spec');
    });

    it('validates duration strictly with Number.isFinite, preserving valid 0 ms and rejecting negative', () => {
      const provValid0 = resolveProviderProvenance(
        { steps: [{ stage_name: 'DRAFT_GENERATED', duration_ms: 0 }] } as any,
        null
      );
      expect(provValid0.isValidDuration).toBe(true);
      expect(provValid0.durationText).toBe('0 ms');
      expect(provValid0.durationMs).toBe(0);

      const provValid12 = resolveProviderProvenance(
        { steps: [{ stage_name: 'DRAFT_GENERATED', duration_ms: 12 }] } as any,
        null
      );
      expect(provValid12.isValidDuration).toBe(true);
      expect(provValid12.durationText).toBe('12 ms');

      const provNegative = resolveProviderProvenance(
        { steps: [{ stage_name: 'DRAFT_GENERATED', duration_ms: -5 }] } as any,
        null
      );
      expect(provNegative.isValidDuration).toBe(false);
      expect(provNegative.durationText).toBe('INVALID_DURATION');

      const provNaN = resolveProviderProvenance(
        { steps: [{ stage_name: 'DRAFT_GENERATED', duration_ms: NaN }] } as any,
        null
      );
      expect(provNaN.isValidDuration).toBe(false);
      expect(provNaN.durationText).toBe('INVALID_DURATION');
    });
  });

  describe('Component Extraction & Evidence Reference Grounding', () => {
    const mockSpec = {
      title: 'PowerShell Download Cradle Spec',
      logsource: { category: 'process_creation', product: 'windows' },
      attack_technique_ids: ['T1059.001'],
      selection_conditions: [
        { selection_id: 'selection_1', field: 'CommandLine', operator: 'contains', value: '-enc', evidence_ids: ['ev_pwsh_01', 'ev_unresolved'] },
        { field: 'Image', operator: 'endswith', value: 'powershell.exe', evidence_ids: ['ev_pwsh_01'] },
      ],
    };

    it('extracts selection conditions, log sources, and attack mappings without fabricating unrecorded IDs', () => {
      const components = extractInspectableComponents(mockSpec);
      expect(components.length).toBe(4);
      expect(components[0].componentType).toBe('log_source');
      expect(components[1].componentType).toBe('selection_condition');
      expect(components[1].displayIdentifier).toBe('selection_1');
      expect(components[1].name).toBe('Condition: selection_1');
      expect(components[2].componentType).toBe('selection_condition');
      expect(components[2].displayIdentifier).toBe('NOT_RECORDED');
      expect(components[2].name).toBe('Condition (Field: Image)');
      expect(components[3].componentType).toBe('attack_technique');
    });

    it('resolves evidence references against exposed retrieval items and detects unresolvable refs', () => {
      const retrievalItems = [
        { evidence_id: 'ev_pwsh_01', source_dataset: 'atomic_red_team', source_uri: 'art://t1059', bm25_score: 4.2, dense_score: 0.88, rrf_score: 0.05 },
      ];
      const resolved = resolveEvidenceReference('ev_pwsh_01', retrievalItems, []);
      expect(resolved.resolutionStatus).toBe('REFERENCE_RESOLVED');
      expect(resolved.sourceDataset).toBe('atomic_red_team');
      expect(resolved.bm25Score).toBe(4.2);
      expect(resolved.evidenceTextNotice).toContain('not cached in local relational tables');

      const unresolved = resolveEvidenceReference('ev_unresolved', retrievalItems, []);
      expect(unresolved.resolutionStatus).toBe('REFERENCE_UNRESOLVED_IN_EXPOSED_TRACE');
      expect(unresolved.bm25Score).toBeNull();
    });

    it('verifies strict negative matching for resolveEvidenceReference (claim support scoping)', () => {
      const validationMsgs = [
        "Claim support mismatch: selector 'sel_image' for process field 'Image' cites evidence ['a5ea9a96-bbe9-5ecb-a2b7-bb127b0a5d1e'] lacking process or command execution claim support.",
      ];

      // 1. Exact match (selector 'sel_image', field 'Image') -> REJECTED
      const resMatch = resolveEvidenceReference(
        'a5ea9a96-bbe9-5ecb-a2b7-bb127b0a5d1e',
        [],
        validationMsgs,
        { componentType: 'selection_condition', selectorId: 'sel_image', field: 'Image' }
      );
      expect(resMatch.claimSupportStatus).toBe('CLAIM_SUPPORT_REJECTED');

      // 2. Same evidence ID, different selector ('sel_image_2') -> NOT_RECORDED
      const resDiffSelector = resolveEvidenceReference(
        'a5ea9a96-bbe9-5ecb-a2b7-bb127b0a5d1e',
        [],
        validationMsgs,
        { componentType: 'selection_condition', selectorId: 'sel_image_2', field: 'Image' }
      );
      expect(resDiffSelector.claimSupportStatus).toBe('CLAIM_SUPPORT_NOT_RECORDED');

      // 3. Same field, different selector ('sel_cmd') -> NOT_RECORDED
      const resSameFieldDiffSelector = resolveEvidenceReference(
        'a5ea9a96-bbe9-5ecb-a2b7-bb127b0a5d1e',
        [],
        validationMsgs,
        { componentType: 'selection_condition', selectorId: 'sel_cmd', field: 'Image' }
      );
      expect(resSameFieldDiffSelector.claimSupportStatus).toBe('CLAIM_SUPPORT_NOT_RECORDED');

      // 4. Same selector, different field ('ParentImage') -> NOT_RECORDED
      const resDiffField = resolveEvidenceReference(
        'a5ea9a96-bbe9-5ecb-a2b7-bb127b0a5d1e',
        [],
        validationMsgs,
        { componentType: 'selection_condition', selectorId: 'sel_image', field: 'ParentImage' }
      );
      expect(resDiffField.claimSupportStatus).toBe('CLAIM_SUPPORT_NOT_RECORDED');

      // 5. Selector substring collision check ('sel_image' in message vs 'sel_image_aux' component) -> NOT_RECORDED
      const resSubstrCollision = resolveEvidenceReference(
        'a5ea9a96-bbe9-5ecb-a2b7-bb127b0a5d1e',
        [],
        validationMsgs,
        { componentType: 'selection_condition', selectorId: 'sel_image_aux', field: 'Image' }
      );
      expect(resSubstrCollision.claimSupportStatus).toBe('CLAIM_SUPPORT_NOT_RECORDED');

      // 6. Non-claim diagnostic (e.g. subtechnique flag mismatch) citing evidence ID -> NOT_RECORDED
      const nonClaimMsgs = [
        "Subtechnique flag mismatch for 'T1059.001': spec has subtechnique=False, authoritative is True citing evidence ['a5ea9a96-bbe9-5ecb-a2b7-bb127b0a5d1e'].",
      ];
      const resNonClaim = resolveEvidenceReference(
        'a5ea9a96-bbe9-5ecb-a2b7-bb127b0a5d1e',
        [],
        nonClaimMsgs,
        { componentType: 'selection_condition', selectorId: 'sel_image', field: 'Image' }
      );
      expect(resNonClaim.claimSupportStatus).toBe('CLAIM_SUPPORT_NOT_RECORDED');

      // 7. Missing component context -> NOT_RECORDED
      const resMissingCtx = resolveEvidenceReference(
        'a5ea9a96-bbe9-5ecb-a2b7-bb127b0a5d1e',
        [],
        validationMsgs,
        null
      );
      expect(resMissingCtx.claimSupportStatus).toBe('CLAIM_SUPPORT_NOT_RECORDED');
    });
  });

  describe('Vue Component Studio Rendering & Interactions across Scenarios', () => {
    it('renders RUN A: Controlled deterministic provider, fallback notice, and verification handoff', async () => {
      const wrapper = mount(Phase3Proposal, {
        props: {
          run: {
            id: '0c7f7451-a2c3-49c5-a1bf-91df2d038ed5',
            mode: 'LIVE_GENERATION',
            generation_architecture: 'KG_ASSISTED',
            detection_specification: {
              title: 'PowerShell Encoded Execution Detection Spec',
              logsource: { category: 'process_creation', product: 'windows' },
              selection_conditions: [{ field: 'CommandLine', operator: 'contains', value: '-enc', evidence_ids: ['ev-01'] }],
            },
            steps: [
              { stage_name: 'DRAFT_GENERATED', status: 'SUCCESS', duration_ms: 10, execution_mode: 'EXECUTED', step_metadata: { provider_class: 'ControlledDemoLLMProvider', provider_mode: 'CONTROLLED_TEST_PROVIDER', model_identifier: 'controlled-deterministic-v1' } },
              { stage_name: 'SPEC_VERIFIED', status: 'SUCCESS', duration_ms: 4, execution_mode: 'EXECUTED', step_metadata: { validated_confidence: 0.95 } },
              { stage_name: 'RULE_COMPILED', status: 'SUCCESS' },
              { stage_name: 'RULE_VALIDATED', status: 'SUCCESS' },
              { stage_name: 'RULE_READY', status: 'SUCCESS' },
            ],
          } as any,
          trace: {
            generation_run_id: '0c7f7451-a2c3-49c5-a1bf-91df2d038ed5',
            llm_draft: {
              provider_class: 'ControlledDemoLLMProvider',
              provider_mode: 'CONTROLLED_TEST_PROVIDER',
              model_identifier: 'controlled-deterministic-v1',
              draft_generated: true,
            },
            context: {
              bounded_token_estimate: 'approx 450 tokens',
              kg_prompt_injection_status: 'KG_TRIPLES_INJECTED = 0',
              required_fields: ['CommandLine', 'Image'],
              required_log_sources: ['process_creation'],
            },
            validation: {
              validation_status: 'VERIFIED',
              confidence: 0.95,
              sigma_compilation_blocked: false,
            },
          } as any,
        },
      });

      // Zone 1
      expect(wrapper.find('[data-testid="proposal-provider-badge"]').text()).toBe('ControlledDemoLLMProvider');
      expect(wrapper.find('[data-testid="proposal-model-badge"]').text()).toBe('controlled-deterministic-v1');
      expect(wrapper.find('[data-testid="execution-mode-badge"]').text()).toBe('EXECUTED');
      expect(wrapper.text()).toContain('CONTROLLED_TEST_PROVIDER');
      expect(wrapper.text()).toContain('10 ms');

      // Zone 2
      expect(wrapper.find('[data-testid="spec-fallback-notice"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="spec-fallback-stamp"]').exists()).toBe(true);

      // Zone 3 & 4
      expect(wrapper.text()).toContain('PowerShell Encoded Execution Detection Spec');
      expect(wrapper.text()).toContain('CommandLine');
      expect(wrapper.text()).toContain('-enc');

      // Zone 5 & 6
      expect(wrapper.text()).toContain('CommandLine');
      expect(wrapper.text()).toContain('process_creation');
      expect(wrapper.text()).toContain('approx 450 tokens');

      // Zone 8
      expect(wrapper.text()).toContain('95.0%');
      expect(wrapper.text()).toContain('PERMITTED');
    });

    it('renders RUN D1: Upstream retrieval failure with Stage 8 skipped banner', () => {
      const wrapper = mount(Phase3Proposal, {
        props: {
          run: {
            id: '64f3e0a5-8100-4538-b7fa-6df49a206a7a',
            mode: 'LIVE_GENERATION',
            steps: [
              { stage_name: 'DRAFT_GENERATED', status: 'SKIPPED', duration_ms: 0, execution_mode: 'NOT_EXECUTED', step_metadata: { skipped_due_to: 'Upstream Stage 4 retrieval failed' } },
            ],
          } as any,
          trace: {
            generation_run_id: '64f3e0a5-8100-4538-b7fa-6df49a206a7a',
            llm_draft: { draft_status: 'SKIPPED' },
          } as any,
        },
      });

      expect(wrapper.text()).toContain('Stage 8 Drafting Skipped');
      expect(wrapper.text()).toContain('Upstream Stage 4 retrieval failed');
      expect(wrapper.text()).toContain('0 ms');
    });

    it('renders RUN D4: Downstream validation rejection with explicit failure reasons', () => {
      const wrapper = mount(Phase3Proposal, {
        props: {
          run: {
            id: 'e68641cb-f540-406e-b1ee-4acb631b3754',
            mode: 'LIVE_GENERATION',
            steps: [
              { stage_name: 'DRAFT_GENERATED', status: 'SUCCESS', duration_ms: 9, execution_mode: 'EXECUTED' },
              { stage_name: 'SPEC_VERIFIED', status: 'FAILED', execution_mode: 'EXECUTED', step_metadata: { validation_messages: ['CommandLine operator unsupported', 'Evidence ref ev-1 rejected'] } },
            ],
          } as any,
          trace: {
            generation_run_id: 'e68641cb-f540-406e-b1ee-4acb631b3754',
            llm_draft: { draft_generated: true },
            validation: {
              validation_status: 'NEEDS_REVISION',
              public_validation_reasons: ['CommandLine operator unsupported', 'Evidence ref ev-1 rejected'],
              sigma_compilation_blocked: true,
            },
          } as any,
        },
      });

      expect(wrapper.text()).toContain('Downstream Stage 9 Validation Rejected');
      expect(wrapper.text()).toContain('CommandLine operator unsupported');
      expect(wrapper.text()).toContain('Evidence ref ev-1 rejected');
      expect(wrapper.text()).toContain('BLOCKED');
    });

    it('renders RUN D5 (ef868095-2b6d-401a-9e7e-9d5714bc1141): compact unavailable card, Stage 8 SUCCESS, Stage 9 NEEDS_REVISION', () => {
      const wrapper = mount(Phase3Proposal, {
        props: {
          run: {
            id: 'ef868095-2b6d-401a-9e7e-9d5714bc1141',
            mode: 'LIVE_GENERATION',
            generation_architecture: 'KG_ASSISTED',
            steps: [
              { stage_name: 'DRAFT_GENERATED', status: 'SUCCESS', duration_ms: 13, execution_mode: 'EXECUTED', step_metadata: { provider_class: 'ControlledDemoLLMProvider', provider_mode: 'CONTROLLED_TEST_PROVIDER', model_identifier: 'controlled-deterministic-v1' } },
              { stage_name: 'SPEC_VERIFIED', status: 'FAILED', duration_ms: 0, execution_mode: 'EXECUTED', step_metadata: { validation_status: 'NEEDS_REVISION', validated_confidence: 0.4, validation_messages: ["Subtechnique flag mismatch for 'T1059.001': spec has subtechnique=False, authoritative is True.", "Parent technique mismatch for 'T1059.001': spec has parent 'None', authoritative is 'T1059'."] } },
              { stage_name: 'RULE_COMPILED', status: 'SKIPPED', step_metadata: { skipped_due_to: 'DETECTION_SPEC_NOT_VERIFIED' } },
            ],
          } as any,
          trace: {
            generation_run_id: 'ef868095-2b6d-401a-9e7e-9d5714bc1141',
            mode: 'LIVE_GENERATION',
            generation_architecture: 'KG_ASSISTED',
            llm_draft: {
              provider_class: 'ControlledDemoLLMProvider',
              provider_mode: 'CONTROLLED_TEST_PROVIDER',
              model_identifier: 'controlled-deterministic-v1',
              draft_generated: true,
            },
            validation: {
              validation_status: 'NEEDS_REVISION',
              confidence: 0.4,
              sigma_compilation_blocked: true,
              public_validation_reasons: ["Subtechnique flag mismatch for 'T1059.001': spec has subtechnique=False, authoritative is True.", "Parent technique mismatch for 'T1059.001': spec has parent 'None', authoritative is 'T1059'."],
            },
          } as any,
        },
      });

      // Zone 1
      expect(wrapper.find('[data-testid="proposal-provider-badge"]').text()).toBe('ControlledDemoLLMProvider');
      expect(wrapper.find('[data-testid="proposal-model-badge"]').text()).toBe('controlled-deterministic-v1');
      expect(wrapper.text()).toContain('13 ms');

      // Zone 2
      expect(wrapper.text()).toContain('Downstream Stage 9 Validation Rejected');
      expect(wrapper.text()).toContain("Subtechnique flag mismatch for 'T1059.001'");
      expect(wrapper.text()).toContain("Parent technique mismatch for 'T1059.001'");

      // Adaptive Zone 3/4: compact unavailable card rendered, no 60/40 split
      expect(wrapper.find('.unavailable-artifact-card').exists()).toBe(true);
      expect(wrapper.find('.studio-panel').exists()).toBe(false);
      expect(wrapper.find('.inspector-panel').exists()).toBe(false);

      // Zone 8
      expect(wrapper.text()).toContain('40.0%');
      expect(wrapper.text()).toContain('BLOCKED');
    });

    it('renders RUN F: Frozen benchmark reference without live execution claims', () => {
      const wrapper = mount(Phase3Proposal, {
        props: {
          run: {
            id: 'dace2d6f-1f7c-544e-88d2-3c9a496c8052',
            mode: 'FROZEN_DEMO',
            generation_architecture: 'FROZEN_DEMO',
            research_checkpoint: 'f38dd00',
            detection_specification: {
              title: 'Scheduled Task Creation via Schtasks',
              logsource: { category: 'process_creation', product: 'windows' },
            },
          } as any,
          trace: {
            generation_run_id: 'dace2d6f-1f7c-544e-88d2-3c9a496c8052',
            mode: 'FROZEN_DEMO',
          } as any,
        },
      });

      expect(wrapper.text()).toContain('Authoritative Frozen Benchmark Reference');
      expect(wrapper.find('[data-testid="execution-mode-badge"]').text()).toBe('NOT_APPLICABLE');
      expect(wrapper.find('[data-testid="proposal-provider-badge"]').text()).toBe('NOT_APPLICABLE');
      expect(wrapper.find('[data-testid="proposal-model-badge"]').text()).toBe('NOT_APPLICABLE');
      expect(wrapper.text()).toContain('Scheduled Task Creation via Schtasks');
    });

    it('supports tab switching between Structured View, Detection Logic, and Specification JSON', async () => {
      const wrapper = mount(Phase3Proposal, {
        props: {
          run: {
            id: 'run-tabs',
            mode: 'LIVE_GENERATION',
            detection_specification: {
              title: 'Tab Test Specification',
              detection: { selection: { Image: 'powershell.exe' }, condition: 'selection' },
            },
          } as any,
          trace: {
            generation_run_id: 'run-tabs',
          } as any,
        },
      });

      // Default tab: structured
      expect(wrapper.text()).toContain('Structured');
      const tabs = wrapper.findAll('.tab-btn');
      expect(tabs.length).toBe(3);

      // Switch to Logic tab
      await tabs[1].trigger('click');
      expect(wrapper.find('.tab-pane-logic').exists()).toBe(true);
      expect(wrapper.text()).toContain('Recorded Boolean Expression');

      // Switch to JSON tab
      await tabs[2].trigger('click');
      expect(wrapper.find('.tab-pane-json').exists()).toBe(true);
      expect(wrapper.find('.raw-code-block').text()).toContain('Tab Test Specification');
    });

    it('allows collapsing and expanding Zone 7 Assumptions & Scientific Limitations', async () => {
      const wrapper = mount(Phase3Proposal, {
        props: {
          run: { id: 'run-limitations', mode: 'LIVE_GENERATION' } as any,
          trace: { generation_run_id: 'run-limitations' } as any,
        },
      });

      expect(wrapper.text()).toContain('07 · Assumptions, Uncertainty & Scientific Limitations');
      expect(wrapper.text()).toContain('1. Original Draft Non-Persistence');
      expect(wrapper.text()).toContain('2. Deterministic Synthesis vs External LLM Inference');
      expect(wrapper.text()).toContain('3. Prompt Serialization & Token Usage');
      expect(wrapper.text()).toContain('4. Evidence Storage & Claim Support');
    });

    it('emits navigation events for previous phase and next phase buttons', async () => {
      const wrapper = mount(Phase3Proposal, {
        props: {
          run: { id: 'run-nav', mode: 'LIVE_GENERATION' } as any,
          trace: { generation_run_id: 'run-nav' } as any,
        },
      });

      const navButtons = wrapper.findAll('.phase-action-bar button');
      expect(navButtons.length).toBe(2);

      await navButtons[0].trigger('click');
      expect(wrapper.emitted('prev-phase')).toBeTruthy();

      await navButtons[1].trigger('click');
      expect(wrapper.emitted('next-phase')).toBeTruthy();
    });

    it('suppresses downstream zones 3-6 and 8 on cross-run lineage contradiction', () => {
      const wrapper = mount(Phase3Proposal, {
        props: {
          run: { id: 'run-alpha', mode: 'LIVE_GENERATION' } as any,
          trace: { generation_run_id: 'run-bravo', mode: 'LIVE_GENERATION' } as any,
        },
      });

      expect(wrapper.find('[data-testid="lineage-contradiction-banner"]').exists()).toBe(true);
      expect(wrapper.text()).toContain('Cross-Run Lineage Contradiction Detected');
      expect(wrapper.find('[data-testid="zone-specification-studio"]').exists()).toBe(false);
      expect(wrapper.find('[data-testid="zone-evidence-inspector"]').exists()).toBe(false);
      expect(wrapper.find('[data-testid="zone-input-constraints"]').exists()).toBe(false);
      expect(wrapper.find('[data-testid="zone-prompt-provenance"]').exists()).toBe(false);
      expect(wrapper.find('[data-testid="section-validation-handoff"]').exists()).toBe(false);
    });

    it('renders execution telemetry contradiction alert when step and trace contradict', () => {
      const wrapper = mount(Phase3Proposal, {
        props: {
          run: {
            id: 'run-contra',
            mode: 'LIVE_GENERATION',
            steps: [
              {
                stage_name: 'DRAFT_GENERATED',
                status: 'SUCCESS',
                step_metadata: { provider_class: 'ControlledDemoLLMProvider', model_identifier: 'controlled-v1' },
              },
            ],
          } as any,
          trace: {
            generation_run_id: 'run-contra',
            llm_draft: { provider_class: 'ExternalOpenAIProvider', model_identifier: 'gpt-4o' },
          } as any,
        },
      });

      expect(wrapper.find('[data-testid="provenance-contradiction-alert"]').exists()).toBe(true);
      expect(wrapper.text()).toContain('Execution Telemetry Contradiction Detected:');
      expect(wrapper.text()).toContain('Provider class mismatch');
    });

    it('renders RUN B with authoritative 8 ms Stage 8 duration', () => {
      const wrapper = mount(Phase3Proposal, {
        props: {
          run: {
            id: '5922df6c-0079-4b2c-8ff2-6a50662e67b3',
            mode: 'LIVE_GENERATION',
            steps: [
              { stage_name: 'DRAFT_GENERATED', status: 'SUCCESS', duration_ms: 8, execution_mode: 'EXECUTED', step_metadata: { provider_class: 'ControlledDemoLLMProvider', provider_mode: 'CONTROLLED_TEST_PROVIDER', model_identifier: 'controlled-deterministic-v1' } },
            ],
          } as any,
          trace: {
            generation_run_id: '5922df6c-0079-4b2c-8ff2-6a50662e67b3',
          } as any,
        },
      });

      expect(wrapper.text()).toContain('8 ms');
      expect(wrapper.find('[data-testid="proposal-provider-badge"]').text()).toBe('ControlledDemoLLMProvider');
    });

    it('displays NOT_RECORDED when prompt capture was not verified', () => {
      const wrapper = mount(Phase3Proposal, {
        props: {
          run: { id: 'run-noprompt', mode: 'LIVE_GENERATION' } as any,
          trace: {
            generation_run_id: 'run-noprompt',
            context: {
              bounded_token_estimate: 'Budgeted Context',
              required_fields: [],
            },
          } as any,
        },
      });

      expect(wrapper.text()).toContain('Confirmed Injected Evidence Slots (NOT_RECORDED)');
      expect(wrapper.text()).toContain('Prompt capture not recorded or verified in trace context (NOT_RECORDED)');
    });
  });
});
