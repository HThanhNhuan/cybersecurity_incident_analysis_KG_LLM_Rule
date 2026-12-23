import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mount } from '@vue/test-utils';
import Phase4Verification from '@/components/workspace/Phase4Verification.vue';
import { phase4Service } from '@/services/phase4Service';

// Mock phase4Service endpoints
vi.mock('@/services/phase4Service', () => ({
  phase4Service: {
    getStage9Diagnostics: vi.fn(),
    getRunTransformationTrace: vi.fn(),
    getRunConformanceEvidence: vi.fn(),
    getRunRuleIntegrity: vi.fn(),
    getRuleTransformationTrace: vi.fn(),
    getRuleConformanceEvidence: vi.fn(),
    getRuleArtifactIntegrity: vi.fn(),
  },
}));

describe('Phase 4 Verification Scientific Correctness Suite (AW-06 Final Production Closure - 20 Scenarios)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  const mockRunSuccess = {
    id: 'run-b-success-uuid',
    ticket_id: 'TICKET-2026-0042',
    status: 'COMPLETED',
    detection_specification: {
      specification_id: 'spec-test-01',
      title: 'Suspicious Rundll32 Execution',
      selection_conditions: [
        { selection_id: 'sel_image', field: 'Image', operator: 'endswith', value: '\\rundll32.exe' },
        { selection_id: 'sel_cmd', field: 'CommandLine', operator: 'contains', value: 'javascript:' }
      ]
    },
    steps: [
      { step_order: 9, step_name: 'SPEC_VERIFIED', status: 'SUCCESS', duration_ms: 12 },
      { step_order: 10, step_name: 'RULE_COMPILED', status: 'SUCCESS', duration_ms: 28 },
      { step_order: 11, step_name: 'RULE_VALIDATED', status: 'SUCCESS', duration_ms: 1337 },
      { step_order: 12, step_name: 'RULE_READY', status: 'SUCCESS', duration_ms: 5 }
    ]
  };

  const mockRuleSuccess = {
    id: 'rule-test-uuid',
    logical_rule_id: 'LR-WIN-RUNDLL-001',
    generation_run_id: 'run-b-success-uuid',
    version: 1,
    title: 'Suspicious Rundll32 JavaScript Execution',
    status: 'ACTIVE',
    level: 'high',
    created_at: '2026-11-20T10:00:00Z',
    artifact_sha256: 'c304c63daad04a8ddbb0d366e9a9fabca45f32ed3ecf4d2f4cb74c173b2326fa',
    authoritative_case_id: 'CASE-01',
    sigma_yaml: `title: Suspicious Rundll32 Execution\nid: 6be9d525-1dae-5f7a-b395-10646f4974f3\ndetection:\n    sel_image:\n        Image|endswith: '\\rundll32.exe'\n    sel_cmd:\n        CommandLine|contains: 'javascript:'\n    condition: sel_image and sel_cmd`,
    manifest: {},
    artifact_path: 'rules/rundll32.yml',
    validations: [],
    translations: [
      {
        id: 'trans-01',
        rule_id: 'rule-test-uuid',
        target_backend: 'splunk',
        pipeline: 'sysmon',
        conversion_status: 'SUCCESS',
        query_text: 'index=windows (Image="*\\\\rundll32.exe" CommandLine="*javascript:*")',
        field_compatibility: null,
        pipeline_field_compatibility: null,
        error_message: null,
        translated_at: '2026-11-20T10:01:00Z'
      }
    ]
  };

  // Scenario 1: Missing confidence on successful Stage 9 (renders NOT_RECORDED, policy DERIVED: PERMITTED)
  it('Scenario 1: Missing confidence on successful Stage 9 renders NOT_RECORDED, policy DERIVED GATE: PERMITTED, never fabricated number', async () => {
    vi.mocked(phase4Service.getStage9Diagnostics).mockResolvedValueOnce({
      generation_run_id: 'run-missing-conf-succ',
      stage_status: 'SUCCESS',
      recorded_validated_confidence: null,
      recalculated_validated_confidence: null,
      compilation_gate_decision: null as any,
      validation_messages: [],
      canonical_constraint_catalog: [],
      criterion_telemetry_availability: 'NOT_RECORDED',
      derived_constraint_diagnostics: [],
      evidence_classification: 'HISTORICALLY_RECORDED',
      scientific_notice: 'Historical run lacking confidence field'
    });

    const wrapper = mount(Phase4Verification, {
      props: {
        run: {
          id: 'run-missing-conf-succ',
          status: 'COMPLETED',
          steps: [{ step_order: 9, step_name: 'SPEC_VERIFIED', status: 'SUCCESS', duration_ms: 10 }]
        } as any,
        rule: null,
        validations: [],
        translations: []
      }
    });

    await new Promise((r) => setTimeout(r, 20));
    await wrapper.vm.$nextTick();
    expect(wrapper.find('#stat-recorded-conf').text()).toBe('NOT_RECORDED');
    expect(wrapper.find('#stat-recalc-conf').text()).toBe('N/A');
    expect(wrapper.find('#confidence-branch-badge').text()).toBe('BRANCH NOT_RECORDED');
    expect(wrapper.find('#gate-decision-badge').text()).toContain('DERIVED GATE: PERMITTED');
  });

  // Scenario 2: Missing confidence on failed Stage 9 (renders NOT_RECORDED (FAILED) or NOT_RECORDED, never 0.0000)
  it('Scenario 2: Missing confidence on failed Stage 9 renders NOT_RECORDED (FAILED), never 0.0000', async () => {
    vi.mocked(phase4Service.getStage9Diagnostics).mockResolvedValueOnce({
      generation_run_id: 'run-missing-conf-fail',
      stage_status: 'FAILED',
      recorded_validated_confidence: null,
      recalculated_validated_confidence: null,
      compilation_gate_decision: null as any,
      validation_messages: [],
      canonical_constraint_catalog: [],
      criterion_telemetry_availability: 'NOT_RECORDED',
      derived_constraint_diagnostics: [],
      evidence_classification: 'HISTORICALLY_RECORDED',
      scientific_notice: 'Failed Stage 9 without recorded confidence'
    });

    const wrapper = mount(Phase4Verification, {
      props: {
        run: {
          id: 'run-missing-conf-fail',
          status: 'FAILED',
          steps: [{ step_order: 9, step_name: 'SPEC_VERIFIED', status: 'FAILED', duration_ms: 15 }]
        } as any,
        rule: null,
        validations: [],
        translations: []
      }
    });

    await new Promise((r) => setTimeout(r, 20));
    await wrapper.vm.$nextTick();
    expect(wrapper.find('#stat-recorded-conf').text()).toBe('NOT_RECORDED (FAILED)');
    expect(wrapper.find('#stat-recorded-conf').text()).not.toBe('0.0000');
    expect(wrapper.find('#gate-decision-badge').text()).toContain('BLOCKED');
  });

  // Scenario 3: Legitimate recorded zero confidence (preserved and rendered as 0.0000)
  it('Scenario 3: Legitimate recorded zero confidence preserved and rendered as 0.0000', async () => {
    vi.mocked(phase4Service.getStage9Diagnostics).mockResolvedValueOnce({
      generation_run_id: 'run-zero-conf',
      stage_status: 'FAILED',
      recorded_validated_confidence: 0.0,
      recalculated_validated_confidence: null,
      confidence_formula_branch: 'REJECTED',
      compilation_gate_decision: 'BLOCKED',
      validation_messages: [],
      canonical_constraint_catalog: [],
      criterion_telemetry_availability: 'NOT_RECORDED',
      derived_constraint_diagnostics: [],
      evidence_classification: 'HISTORICALLY_RECORDED',
      scientific_notice: 'Zero confidence recorded explicitly'
    });

    const wrapper = mount(Phase4Verification, {
      props: {
        run: {
          id: 'run-zero-conf',
          status: 'FAILED',
          steps: [{ step_order: 9, step_name: 'SPEC_VERIFIED', status: 'FAILED', duration_ms: 0 }]
        } as any,
        rule: null,
        validations: [],
        translations: []
      }
    });

    await new Promise((r) => setTimeout(r, 20));
    await wrapper.vm.$nextTick();
    expect(wrapper.find('#stat-recorded-conf').text()).toBe('0.0000');
    expect(wrapper.find('#confidence-branch-badge').text()).toBe('REJECTED BRANCH');
    expect(wrapper.find('#gate-decision-badge').text()).toContain('RECORDED GATE: BLOCKED');
  });

  // Scenario 4: Recorded low confidence with actual diagnostics (0.4000 displayed on D4/D5)
  it('Scenario 4: Recorded low confidence with actual diagnostics displays 0.4000 on D4/D5 without fallback', async () => {
    vi.mocked(phase4Service.getStage9Diagnostics).mockResolvedValueOnce({
      generation_run_id: 'e68641cb-f540-406e-b1ee-4acb631b3754',
      stage_status: 'FAILED',
      recorded_validated_confidence: 0.4000,
      recalculated_validated_confidence: null,
      confidence_formula_branch: 'NEEDS_REVISION',
      compilation_gate_decision: 'BLOCKED',
      validation_messages: ['C1_ANTI_LEAKAGE violation', 'Selection coverage insufficient'],
      canonical_constraint_catalog: [],
      criterion_telemetry_availability: 'NOT_RECORDED',
      derived_constraint_diagnostics: [
        {
          constraint_id: 'C1_ANTI_LEAKAGE',
          decision: 'VIOLATED',
          extracted_message: 'Unbounded wildcard detected in command line'
        } as any
      ],
      evidence_classification: 'HISTORICALLY_RECORDED',
      scientific_notice: 'Historical diagnostic D4 run'
    });

    const wrapper = mount(Phase4Verification, {
      props: {
        run: {
          id: 'e68641cb-f540-406e-b1ee-4acb631b3754',
          status: 'FAILED',
          steps: [{ step_order: 9, step_name: 'SPEC_VERIFIED', status: 'FAILED', duration_ms: 18 }]
        } as any,
        rule: null,
        validations: [],
        translations: []
      }
    });

    await new Promise((r) => setTimeout(r, 20));
    await wrapper.vm.$nextTick();
    expect(wrapper.find('#stat-recorded-conf').text()).toBe('0.4000');
    expect(wrapper.find('#confidence-branch-badge').text()).toBe('NEEDS_REVISION BRANCH');
    expect(wrapper.find('#gate-decision-badge').text()).toContain('RECORDED GATE: BLOCKED');
    expect(wrapper.text()).toContain('Unbounded wildcard detected in command line');
  });

  // Scenario 5: Missing and partial criterion telemetry rendered without synthesized default scores
  it('Scenario 5: Missing and partial criterion telemetry rendered without synthesized default scores', async () => {
    vi.mocked(phase4Service.getStage9Diagnostics).mockResolvedValueOnce({
      generation_run_id: 'run-partial-crit',
      stage_status: 'SUCCESS',
      recorded_validated_confidence: 0.85,
      compilation_gate_decision: 'PERMITTED',
      validation_messages: [],
      canonical_constraint_catalog: [],
      criterion_telemetry_availability: 'NOT_RECORDED',
      derived_constraint_diagnostics: [],
      evidence_classification: 'HISTORICALLY_RECORDED',
      scientific_notice: 'Partial criterion test'
    });

    const wrapper = mount(Phase4Verification, {
      props: {
        run: mockRunSuccess as any,
        rule: null,
        validations: [],
        translations: []
      }
    });

    await new Promise((r) => setTimeout(r, 20));
    await wrapper.vm.$nextTick();
    expect(wrapper.find('#formula-coeff-note').text()).toContain('unrecorded');
  });

  // Scenario 6: Exact stage and gate enum handling (canonical Stage 9-12 with alias resolution)
  it('Scenario 6: Exact stage and gate enum handling with canonical names and alias resolution', async () => {
    const runWithAliases = {
      id: 'run-aliases',
      status: 'COMPLETED',
      steps: [
        { step_order: 9, step_name: 'SPEC_VERIFIED', status: 'SUCCESS', duration_ms: 10 },
        { step_order: 10, step_name: 'SIGMA_RULE_GENERATED', status: 'SUCCESS', duration_ms: 20 },
        { step_order: 11, step_name: 'VALIDATED', status: 'SUCCESS', duration_ms: 30 },
        { step_order: 12, step_name: 'RULE_READY', status: 'SUCCESS', duration_ms: 5 }
      ]
    };

    const wrapper = mount(Phase4Verification, {
      props: {
        run: runWithAliases as any,
        rule: mockRuleSuccess as any,
        validations: [],
        translations: []
      }
    });

    await wrapper.vm.$nextTick();
    const stageNodes = wrapper.findAll('.stage-node');
    expect(stageNodes.length).toBe(4);
    expect(stageNodes[0].text()).toContain('SPEC_VERIFIED');
    expect(stageNodes[1].text()).toContain('RULE_COMPILED');
    expect(stageNodes[2].text()).toContain('RULE_VALIDATED');
    expect(stageNodes[3].text()).toContain('RULE_READY');
  });

  // Scenario 7: Stage 10 failure after successful Stage 9
  it('Scenario 7: Stage 10 failure after successful Stage 9 shows SUCCESS at St9, FAILED at St10, SKIPPED at St11/12', async () => {
    const runSt10Failed = {
      id: 'run-st10-failed',
      status: 'FAILED',
      steps: [
        { step_order: 9, step_name: 'SPEC_VERIFIED', status: 'SUCCESS', duration_ms: 15 },
        { step_order: 10, step_name: 'RULE_COMPILED', status: 'FAILED', duration_ms: 22, error_message: 'Syntax error in AST generator' }
      ]
    };

    const wrapper = mount(Phase4Verification, {
      props: {
        run: runSt10Failed as any,
        rule: null,
        validations: [],
        translations: []
      }
    });

    await wrapper.vm.$nextTick();
    const stages = wrapper.findAll('.stage-node');
    expect(stages[0].find('.stage-status-badge').text()).toBe('SUCCESS');
    expect(stages[1].find('.stage-status-badge').text()).toBe('FAILED');
    expect(stages[2].find('.stage-status-badge').text()).toBe('SKIPPED');
    expect(stages[3].find('.stage-status-badge').text()).toBe('SKIPPED');
  });

  // Scenario 8: Stage 11 failure and Stage 12 skipped
  it('Scenario 8: Stage 11 failure and Stage 12 skipped marks Stage 11 FAILED and Stage 12 SKIPPED/INELIGIBLE', async () => {
    const runSt11Failed = {
      id: 'run-st11-failed',
      status: 'FAILED',
      steps: [
        { step_order: 9, step_name: 'SPEC_VERIFIED', status: 'SUCCESS', duration_ms: 10 },
        { step_order: 10, step_name: 'RULE_COMPILED', status: 'SUCCESS', duration_ms: 15 },
        { step_order: 11, step_name: 'RULE_VALIDATED', status: 'FAILED', duration_ms: 120, error_message: 'pySigma validation failed' }
      ]
    };

    const wrapper = mount(Phase4Verification, {
      props: {
        run: runSt11Failed as any,
        rule: null,
        validations: [],
        translations: []
      }
    });

    await wrapper.vm.$nextTick();
    const stages = wrapper.findAll('.stage-node');
    expect(stages[2].find('.stage-status-badge').text()).toBe('FAILED');
    expect(stages[3].find('.stage-status-badge').text()).toBe('SKIPPED');
    expect(wrapper.find('#rule-ready-badge').text()).toBe('INELIGIBLE');
  });

  // Scenario 9: Missing or conflicting stage records handled gracefully
  it('Scenario 9: Missing or conflicting stage records handled gracefully without crashing', async () => {
    const runConflicting = {
      id: 'run-conflicting-stages',
      status: 'RUNNING',
      steps: [
        { step_order: 9, step_name: 'SPEC_VERIFIED', status: 'SUCCESS', duration_ms: 10 },
        { step_order: 9, step_name: 'SPEC_VERIFIED', status: 'FAILED', duration_ms: 10 }, // Duplicate St9
        { step_order: 10, step_name: 'UNKNOWN_STAGE_NAME', status: 'SUCCESS', duration_ms: 20 }
      ]
    };

    const wrapper = mount(Phase4Verification, {
      props: {
        run: runConflicting as any,
        rule: null,
        validations: [],
        translations: []
      }
    });

    await wrapper.vm.$nextTick();
    expect(wrapper.exists()).toBe(true);
    expect(wrapper.find('#pipeline-lifecycle-panel').exists()).toBe(true);
  });

  // Scenario 10: Arbitrary selections, filters, and nested conditions rendered in Zone 2
  it('Scenario 10: Arbitrary selections, filters, and nested conditions rendered in Zone 2', async () => {
    vi.mocked(phase4Service.getRunTransformationTrace).mockResolvedValueOnce({
      specification_id: 'spec-complex-01',
      specification_title: 'Complex Multi-Selector Detection',
      predicate_alignments: [
        { component_id: 'sel_parent', field: 'ParentImage', spec_operator: 'endswith', sigma_modifier: 'endswith', spec_value: 'cmd.exe', aligned_spl_token: 'ParentImage="*cmd.exe"', spl_alignment_status: 'RESOLVED' },
        { component_id: 'sel_target', field: 'TargetFilename', spec_operator: 'endswith', sigma_modifier: 'endswith', spec_value: '.ps1', aligned_spl_token: 'TargetFilename="*.ps1"', spl_alignment_status: 'RESOLVED' },
        { component_id: 'filter_system', field: 'User', spec_operator: 'equals', sigma_modifier: 'none', spec_value: 'SYSTEM', aligned_spl_token: 'User="SYSTEM"', spl_alignment_status: 'RESOLVED' }
      ],
      boolean_condition_comparison: {
        raw_specification_condition: '(sel_parent or sel_target) and not filter_system',
        sigma_rule_condition: '(sel_parent or sel_target) and not filter_system',
        condition_preserved: true
      },
      attack_tag_mapping: [
        { technique_id: 'T1059.001', tag: 'attack.t1059.001' }
      ]
    } as any);

    const wrapper = mount(Phase4Verification, {
      props: {
        run: mockRunSuccess as any,
        rule: mockRuleSuccess as any,
        validations: [],
        translations: []
      }
    });

    await new Promise((r) => setTimeout(r, 20));
    await wrapper.vm.$nextTick();
    const rows = wrapper.findAll('.predicate-row');
    expect(rows.length).toBe(3);
    expect(wrapper.find('#boolean-condition-display').text()).toContain('(sel_parent or sel_target) and not filter_system');
  });

  // Scenario 11: Empty or unavailable transformation trace displays explicit notice
  it('Scenario 11: Empty or unavailable transformation trace displays explicit empty notice', async () => {
    vi.mocked(phase4Service.getRunTransformationTrace).mockResolvedValueOnce({
      predicate_alignments: [],
      boolean_condition_comparison: {},
      specification_status: 'NOT_RECORDED',
      alignment_provenance: 'NOT_RECORDED'
    } as any);

    const wrapper = mount(Phase4Verification, {
      props: {
        run: { id: 'run-no-trace', status: 'COMPLETED', steps: [] } as any,
        rule: null,
        validations: [],
        translations: []
      }
    });

    await wrapper.vm.$nextTick();
    expect(wrapper.find('#empty-transformation-state').exists()).toBe(true);
    expect(wrapper.find('#empty-transformation-state').text()).toContain('No Transformation Trace Recorded');
  });

  // Scenario 12: Partial, missing, duplicated, and conflicting conformance dimensions handled accurately
  it('Scenario 12: Conformance dimensions partial/duplicated count accurately rather than claiming 5/5', async () => {
    vi.mocked(phase4Service.getRunConformanceEvidence).mockResolvedValueOnce({
      rule_id: 'rule-test-uuid',
      conformance_status: 'PASS',
      dimensions: [
        { dimension_number: 1, name: 'Strict YAML Syntax', status: 'PASS', validator_engine: 'PyYAML' },
        { dimension_number: 2, name: 'SigmaHQ JSON Schema', status: 'PASS', validator_engine: 'jsonschema' },
        { dimension_number: 2, name: 'Duplicate Dimension 2', status: 'PASS', validator_engine: 'jsonschema' } // Duplicate
      ],
      validation_issues: [],
      target_backend: 'splunk',
      pipeline: 'sysmon'
    } as any);

    const wrapper = mount(Phase4Verification, {
      props: {
        run: mockRunSuccess as any,
        rule: mockRuleSuccess as any,
        validations: [],
        translations: []
      }
    });

    await new Promise((r) => setTimeout(r, 20));
    await wrapper.vm.$nextTick();
    expect(wrapper.find('#conformance-overall-badge').text()).toContain('PARTIAL/DUPLICATE');
    expect(wrapper.find('#conformance-overall-badge').text()).not.toContain('5 / 5 DIMENSIONS VERIFIED');
  });

  // Scenario 13: Hash mismatch and contradictory hash_match flags detected and surfaced
  it('Scenario 13: Contradictory hash_match: true rejected when digests differ; surfaced as DIGEST MISMATCH', async () => {
    vi.mocked(phase4Service.getRunRuleIntegrity).mockResolvedValueOnce({
      rule_id: 'rule-test-uuid',
      stored_sha256: 'aaaa1111222233334444555566667777888899990000aaaabbbbccccddddeeee',
      inline_yaml_integrity: {
        present: true,
        recomputed_sha256: 'bbbb222233334444555566667777888899990000aaaabbbbccccddddeeeeffff',
        hash_match: true, // Contradictory flag!
        encoding: 'utf-8'
      },
      physical_artifact_integrity: {
        is_allowed_root: true,
        physical_file_exists: false
      },
      overall_integrity_status: 'VERIFIED' // Contradictory backend claim!
    } as any);

    const wrapper = mount(Phase4Verification, {
      props: {
        run: mockRunSuccess as any,
        rule: mockRuleSuccess as any,
        validations: [],
        translations: []
      }
    });

    await new Promise((r) => setTimeout(r, 20));
    await wrapper.vm.$nextTick();
    expect(wrapper.find('#integrity-overall-badge').text()).toBe('DIGEST MISMATCH');
    expect(wrapper.find('#inline-fidelity-badge').text()).toBe('DIGEST_MISMATCH');
  });

  // Scenario 14: Missing or malformed SHA-256 values surfaced as NOT_RECORDED or MALFORMED
  it('Scenario 14: Malformed SHA-256 values surfaced as MALFORMED / UNVERIFIED and prevent verified badge', async () => {
    vi.mocked(phase4Service.getRunRuleIntegrity).mockResolvedValueOnce({
      rule_id: 'rule-test-uuid',
      stored_sha256: 'short-invalid-hash-xyz',
      inline_yaml_integrity: {
        present: true,
        recomputed_sha256: 'short-invalid-hash-xyz',
        hash_match: true
      },
      physical_artifact_integrity: {
        physical_file_exists: false
      }
    } as any);

    const wrapper = mount(Phase4Verification, {
      props: {
        run: mockRunSuccess as any,
        rule: mockRuleSuccess as any,
        validations: [],
        translations: []
      }
    });

    await new Promise((r) => setTimeout(r, 20));
    await wrapper.vm.$nextTick();
    expect(wrapper.find('#integ-stored-sha256').text()).toBe('MALFORMED (NON-SHA256)');
    expect(wrapper.find('#integ-recomputed-sha256').text()).toBe('MALFORMED (NON-SHA256)');
    expect(wrapper.find('#integrity-overall-badge').text()).toBe('DIGEST UNVERIFIED');
  });

  // Scenario 15: Physical file absence and permitted-root violations handled correctly
  it('Scenario 15: Disallowed storage root detected as DISALLOWED_STORAGE_ROOT', async () => {
    vi.mocked(phase4Service.getRunRuleIntegrity).mockResolvedValueOnce({
      rule_id: 'rule-test-uuid',
      stored_sha256: 'c304c63daad04a8ddbb0d366e9a9fabca45f32ed3ecf4d2f4cb74c173b2326fa',
      inline_yaml_integrity: {
        present: true,
        recomputed_sha256: 'c304c63daad04a8ddbb0d366e9a9fabca45f32ed3ecf4d2f4cb74c173b2326fa',
        hash_match: true
      },
      physical_artifact_integrity: {
        path_configured: true,
        physical_file_exists: false,
        error: 'Disallowed path outside authorized repository roots'
      }
    } as any);

    const wrapper = mount(Phase4Verification, {
      props: {
        run: mockRunSuccess as any,
        rule: mockRuleSuccess as any,
        validations: [],
        translations: []
      }
    });

    await new Promise((r) => setTimeout(r, 20));
    await wrapper.vm.$nextTick();
    expect(wrapper.find('#physical-storage-badge').text()).toBe('DISALLOWED_STORAGE_ROOT');
  });

  // Scenario 16: Rapid investigation switching with delayed responses discards stale responses
  it('Scenario 16: Rapid switching between Run A and Run B discards delayed stale Run A response', async () => {
    let resolveStaleA: any = null;
    const stalePromiseA = new Promise((resolve) => {
      resolveStaleA = resolve;
    });

    vi.mocked(phase4Service.getStage9Diagnostics).mockImplementation((runId: string) => {
      if (runId === 'run-A') return stalePromiseA as any;
      return Promise.resolve({
        generation_run_id: 'run-B',
        stage_status: 'SUCCESS',
        recorded_validated_confidence: 0.92,
        compilation_gate_decision: 'PERMITTED',
        validation_messages: [],
        canonical_constraint_catalog: [],
        criterion_telemetry_availability: 'CRITERIA_VERIFIED',
        derived_constraint_diagnostics: [],
        evidence_classification: 'HISTORICALLY_RECORDED'
      } as any);
    });

    const wrapper = mount(Phase4Verification, {
      props: {
        run: { id: 'run-A', status: 'COMPLETED', steps: [] } as any,
        rule: null,
        validations: [],
        translations: []
      }
    });

    // Switch rapidly to Run B
    await wrapper.setProps({
      run: { id: 'run-B', status: 'COMPLETED', steps: [] } as any
    });
    await wrapper.vm.$nextTick();

    // Now resolve stale Run A with conflicting data
    resolveStaleA({
      generation_run_id: 'run-A',
      stage_status: 'FAILED',
      recorded_validated_confidence: 0.15,
      compilation_gate_decision: 'BLOCKED',
      validation_messages: [],
      canonical_constraint_catalog: [],
      criterion_telemetry_availability: 'NOT_RECORDED',
      derived_constraint_diagnostics: [],
      evidence_classification: 'HISTORICALLY_RECORDED',
      scientific_notice: 'Partial criterion test'
    });
    await new Promise((r) => setTimeout(r, 20));
    await wrapper.vm.$nextTick();

    expect(wrapper.find('#stat-recorded-conf').text()).toBe('0.9200');
    expect(wrapper.find('#gate-decision-badge').text()).toContain('RECORDED GATE: PERMITTED');
  });

  // Scenario 17: Run/rule ownership mismatch rejected and reported cleanly
  it('Scenario 17: Run/rule ownership mismatch triggers ownership mismatch alert', async () => {
    const mismatchedRule = {
      ...mockRuleSuccess,
      generation_run_id: 'different-run-uuid-9999'
    };

    const wrapper = mount(Phase4Verification, {
      props: {
        run: { id: 'run-b-success-uuid', status: 'COMPLETED', steps: [] } as any,
        rule: mismatchedRule as any,
        validations: [],
        translations: []
      }
    });

    await wrapper.vm.$nextTick();
    expect(wrapper.find('#ownership-mismatch-banner').exists()).toBe(true);
    expect(wrapper.text()).toContain('Artifact Ownership Mismatch');
  });

  // Scenario 18: Missing experiment evidence displayed without fabricated defaults
  it('Scenario 18: Missing experiment evidence displayed as NOT_RECORDED / UNRECORDED', async () => {
    const wrapper = mount(Phase4Verification, {
      props: {
        run: mockRunSuccess as any,
        rule: mockRuleSuccess as any,
        validations: [],
        translations: []
      }
    });

    await new Promise((r) => setTimeout(r, 20));
    await wrapper.vm.$nextTick();
    const expRows = wrapper.findAll('.exp-summary-row');
    expect(expRows.length).toBe(6); // EXP-01 through EXP-06
    expect(wrapper.text()).toContain('Preflight Constraint Verification & Failure-Closed Gating');
    expect(wrapper.text()).toContain('Deterministic Sigma Compiler Bitwise Reproducibility');
    expect(wrapper.text()).toContain('Specification-Derived Predicate & Boolean Evaluation');
  });

  // Scenario 19: Blocked evaluation execution with valid Phase 5 inspection navigation
  it('Scenario 19: Blocked evaluation execution allows read-only Phase 5 inspection navigation', async () => {
    const wrapper = mount(Phase4Verification, {
      props: {
        run: {
          id: 'run-failed-eval-gate',
          status: 'FAILED',
          steps: [{ step_order: 9, step_name: 'SPEC_VERIFIED', status: 'FAILED', duration_ms: 5 }]
        } as any,
        rule: null,
        validations: [],
        translations: []
      }
    });

    await wrapper.vm.$nextTick();
    // Open the eval gate modal
    await wrapper.find('#view-eval-btn').trigger('click');
    await wrapper.vm.$nextTick();

    // Confirm that inspect-phase5-readonly-btn is present
    const readOnlyBtn = wrapper.find('#inspect-phase5-readonly-btn');
    expect(readOnlyBtn.exists()).toBe(true);

    // Clicking read-only button emits navigate-phase with 5
    await readOnlyBtn.trigger('click');
    expect(wrapper.emitted('navigate-phase')).toBeTruthy();
    expect(wrapper.emitted('navigate-phase')![0]).toEqual([5]);
  });

  // Scenario 20: Ground-truth missing-data preservation (operational metrics strictly gated behind Phase 5)
  it('Scenario 20: Ground-truth isolation gate ensures operational metrics are strictly gated and never fabricated in Phase 4', async () => {
    const wrapper = mount(Phase4Verification, {
      props: {
        run: mockRunSuccess as any,
        rule: mockRuleSuccess as any,
        validations: [],
        translations: []
      }
    });

    await wrapper.vm.$nextTick();
    expect(wrapper.find('#ground-truth-isolation-notice').text()).toContain('Ground-Truth Isolation Gate');
    // Ensure no fabricated precision/recall/F1 metrics are rendered in Phase 4
    expect(wrapper.text()).not.toContain('Precision: 100%');
    expect(wrapper.text()).not.toContain('Recall: 100%');
    expect(wrapper.text()).not.toContain('F1: 100%');
  });

  // =========================================================================
  // Focused Telemetry Verification Tests (P1 Closure)
  // =========================================================================

  it('P1-Focus 1: Missing confidence telemetry renders NOT_RECORDED, derived N/A, BRANCH NOT_RECORDED', async () => {
    vi.mocked(phase4Service.getStage9Diagnostics).mockResolvedValueOnce({
      generation_run_id: 'run-missing-telemetry',
      stage_status: 'SUCCESS',
      recorded_validated_confidence: null,
      recalculated_validated_confidence: null,
      confidence_formula_branch: null as any,
      compilation_gate_decision: null as any,
      validation_messages: [],
      canonical_constraint_catalog: [],
      criterion_telemetry_availability: 'NOT_RECORDED',
      derived_constraint_diagnostics: [],
      evidence_classification: 'HISTORICALLY_RECORDED',
      scientific_notice: 'Telemetry completely absent'
    });

    const wrapper = mount(Phase4Verification, {
      props: {
        run: {
          id: 'run-missing-telemetry',
          status: 'COMPLETED',
          steps: [{ step_order: 9, step_name: 'SPEC_VERIFIED', status: 'SUCCESS', duration_ms: 12 }]
        } as any,
        rule: null,
        validations: [],
        translations: []
      }
    });

    await new Promise((r) => setTimeout(r, 20));
    await wrapper.vm.$nextTick();
    expect(wrapper.find('#stat-recorded-conf').text()).toBe('NOT_RECORDED');
    expect(wrapper.find('#stat-recalc-conf').text()).toBe('N/A');
    expect(wrapper.find('#confidence-branch-badge').text()).toBe('BRANCH NOT_RECORDED');
  });

  it('P1-Focus 2: Partial confidence telemetry renders derived N/A and unrecorded notice without factor synthesis', async () => {
    vi.mocked(phase4Service.getStage9Diagnostics).mockResolvedValueOnce({
      generation_run_id: 'run-partial-telemetry',
      stage_status: 'SUCCESS',
      recorded_validated_confidence: 0.9500,
      recalculated_validated_confidence: null,
      confidence_formula_branch: 'VERIFIED',
      confidence_factor_decomposition: {
        branch: 'VERIFIED',
        recalculated_confidence: null,
        recalculation_status: 'NOT_REPRODUCIBLE',
        missing_factors: ['technique_score', 'log_source_score']
      },
      compilation_gate_decision: 'PERMITTED',
      validation_messages: [],
      canonical_constraint_catalog: [],
      criterion_telemetry_availability: 'NOT_RECORDED',
      derived_constraint_diagnostics: [],
      evidence_classification: 'HISTORICALLY_RECORDED',
      scientific_notice: 'Partial trace without factor decomposition'
    });

    const wrapper = mount(Phase4Verification, {
      props: {
        run: {
          id: 'run-partial-telemetry',
          status: 'COMPLETED',
          steps: [{ step_order: 9, step_name: 'SPEC_VERIFIED', status: 'SUCCESS', duration_ms: 15 }]
        } as any,
        rule: null,
        validations: [],
        translations: []
      }
    });

    await new Promise((r) => setTimeout(r, 20));
    await wrapper.vm.$nextTick();
    expect(wrapper.find('#stat-recorded-conf').text()).toBe('0.9500');
    expect(wrapper.find('#stat-recalc-conf').text()).toBe('N/A');
    expect(wrapper.find('#confidence-branch-badge').text()).toBe('VERIFIED BRANCH');
    expect(wrapper.find('#formula-coeff-note').text()).toContain('unrecorded');
  });

  it('P1-Focus 3: Malformed confidence telemetry (NaN, negative, out-of-range) renders NOT_RECORDED', async () => {
    vi.mocked(phase4Service.getStage9Diagnostics).mockResolvedValueOnce({
      generation_run_id: 'run-malformed-conf',
      stage_status: 'SUCCESS',
      recorded_validated_confidence: -0.5 as any,
      recalculated_validated_confidence: NaN as any,
      confidence_formula_branch: 'UNKNOWN_BRANCH' as any,
      compilation_gate_decision: 'PERMITTED',
      validation_messages: [],
      canonical_constraint_catalog: [],
      criterion_telemetry_availability: 'NOT_RECORDED',
      derived_constraint_diagnostics: [],
      evidence_classification: 'HISTORICALLY_RECORDED',
      scientific_notice: 'Malformed confidence inputs'
    });

    const wrapper = mount(Phase4Verification, {
      props: {
        run: {
          id: 'run-malformed-conf',
          status: 'COMPLETED',
          steps: [{ step_order: 9, step_name: 'SPEC_VERIFIED', status: 'SUCCESS', duration_ms: 10 }]
        } as any,
        rule: null,
        validations: [],
        translations: []
      }
    });

    await new Promise((r) => setTimeout(r, 20));
    await wrapper.vm.$nextTick();
    expect(wrapper.find('#stat-recorded-conf').text()).toBe('NOT_RECORDED');
    expect(wrapper.find('#stat-recalc-conf').text()).toBe('N/A');
    expect(wrapper.find('#confidence-branch-badge').text()).toBe('BRANCH NOT_RECORDED');
  });

  it('P1-Focus 4: Contradictory confidence telemetry does not infer branch from numeric score', async () => {
    vi.mocked(phase4Service.getStage9Diagnostics).mockResolvedValueOnce({
      generation_run_id: 'run-contradictory-conf',
      stage_status: 'FAILED',
      recorded_validated_confidence: 0.9500, // High score contradicting failure status
      recalculated_validated_confidence: null,
      confidence_formula_branch: 'REJECTED', // Authoritative enum is REJECTED
      compilation_gate_decision: 'BLOCKED',
      validation_messages: ['Severe constraint violation'],
      canonical_constraint_catalog: [],
      criterion_telemetry_availability: 'NOT_RECORDED',
      derived_constraint_diagnostics: [],
      evidence_classification: 'HISTORICALLY_RECORDED',
      scientific_notice: 'Contradictory confidence test'
    });

    const wrapper = mount(Phase4Verification, {
      props: {
        run: {
          id: 'run-contradictory-conf',
          status: 'FAILED',
          steps: [{ step_order: 9, step_name: 'SPEC_VERIFIED', status: 'FAILED', duration_ms: 5 }]
        } as any,
        rule: null,
        validations: [],
        translations: []
      }
    });

    await new Promise((r) => setTimeout(r, 20));
    await wrapper.vm.$nextTick();
    // Confirms no false VERIFIED branch is inferred from score >= 0.70
    expect(wrapper.find('#confidence-branch-badge').text()).toBe('REJECTED BRANCH');
    expect(wrapper.find('#stat-recorded-conf').text()).toBe('0.9500');
    expect(wrapper.find('#gate-decision-badge').text()).toContain('RECORDED GATE: BLOCKED');
  });

  it('P1-Focus 5: Zero-valued confidence telemetry (0.0000) preserved without falling back to missing', async () => {
    vi.mocked(phase4Service.getStage9Diagnostics).mockResolvedValueOnce({
      generation_run_id: 'run-zero-conf-focus',
      stage_status: 'FAILED',
      recorded_validated_confidence: 0.0,
      recalculated_validated_confidence: 0.0,
      confidence_formula_branch: 'REJECTED',
      compilation_gate_decision: 'BLOCKED',
      validation_messages: [],
      canonical_constraint_catalog: [],
      criterion_telemetry_availability: 'NOT_RECORDED',
      derived_constraint_diagnostics: [],
      evidence_classification: 'HISTORICALLY_RECORDED',
      scientific_notice: 'Legitimate zero confidence'
    });

    const wrapper = mount(Phase4Verification, {
      props: {
        run: {
          id: 'run-zero-conf-focus',
          status: 'FAILED',
          steps: [{ step_order: 9, step_name: 'SPEC_VERIFIED', status: 'FAILED', duration_ms: 10 }]
        } as any,
        rule: null,
        validations: [],
        translations: []
      }
    });

    await new Promise((r) => setTimeout(r, 20));
    await wrapper.vm.$nextTick();
    expect(wrapper.find('#stat-recorded-conf').text()).toBe('0.0000');
    expect(wrapper.find('#stat-recalc-conf').text()).toBe('0.0000');
    expect(wrapper.find('#confidence-branch-badge').text()).toBe('REJECTED BRANCH');
  });

  // -------------------------------------------------------------------------
  // M2 Focused Tests: Clipboard Correctness & State Isolation
  // -------------------------------------------------------------------------
  it('M2-Focus 1: Successful clipboard writing activates feedback and clears after investigation switch', async () => {
    // Mock navigator.clipboard.writeText resolving successfully
    const writeTextMock = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: writeTextMock },
      configurable: true,
      writable: true
    });

    vi.mocked(phase4Service.getStage9Diagnostics).mockResolvedValue({
      generation_run_id: 'run-copy-1',
      stage_status: 'SUCCESS',
      recorded_validated_confidence: 0.95,
      compilation_gate_decision: 'PERMITTED',
      validation_messages: [],
      canonical_constraint_catalog: [],
      criterion_telemetry_availability: 'NOT_RECORDED',
      derived_constraint_diagnostics: [],
      evidence_classification: 'HISTORICALLY_RECORDED',
      scientific_notice: 'Clipboard test'
    });

    vi.mocked(phase4Service.getRunTransformationTrace).mockImplementation(async (id) => ({
      generation_run_id: id,
      specification_title: 'Test Copy Rule',
      sigma_yaml: 'title: Test Copy Rule\nlogsource:\n  category: process_creation',
      predicate_alignments: [
        {
          component_id: 'c1',
          predicate_id: 'p1',
          field: 'CommandLine',
          operator: 'contains',
          spec_value: 'test',
          sigma_field: 'CommandLine',
          sigma_modifier: 'contains',
          aligned_spl_token: 'CommandLine',
          spl_alignment_status: 'ALIGNED'
        }
      ]
    } as any));

    const wrapper = mount(Phase4Verification, {
      props: {
        run: {
          id: 'run-copy-1',
          status: 'SUCCESS',
          steps: [{ step_order: 9, step_name: 'SPEC_VERIFIED', status: 'SUCCESS' }]
        } as any,
        rule: {
          id: 'rule-copy-1',
          generation_run_id: 'run-copy-1',
          sigma_yaml: 'title: Test Copy Rule\nlogsource:\n  category: process_creation',
          rule_status: 'VALIDATED'
        } as any,
        validations: [],
        translations: []
      }
    });

    await new Promise((r) => setTimeout(r, 40));
    await wrapper.vm.$nextTick();

    const copyBtn = wrapper.find('#copy-yaml-btn');
    expect(copyBtn.exists()).toBe(true);
    expect(copyBtn.text()).toBe('Copy');

    // Trigger copy click
    await copyBtn.trigger('click');
    await new Promise((r) => setTimeout(r, 20));
    await wrapper.vm.$nextTick();

    expect(writeTextMock).toHaveBeenCalledWith('title: Test Copy Rule\nlogsource:\n  category: process_creation');
    expect(copyBtn.text()).toBe('✔ Copied');

    // Switch investigation run ID -> feedback must immediately clear
    await wrapper.setProps({
      run: {
        id: 'run-copy-2',
        status: 'SUCCESS',
        steps: [{ step_order: 9, step_name: 'SPEC_VERIFIED', status: 'SUCCESS' }]
      } as any,
      rule: {
        id: 'rule-copy-2',
        generation_run_id: 'run-copy-2',
        sigma_yaml: 'title: Rule 2',
        rule_status: 'VALIDATED'
      } as any
    });

    // Directly verify that copy state is immediately reset
    expect((wrapper.vm as any).copiedYaml).toBe(false);

    // Await evidence resolution and verify button renders with default 'Copy' text
    await new Promise((r) => setTimeout(r, 100));
    await wrapper.vm.$nextTick();

    expect(wrapper.find('#copy-yaml-btn').exists()).toBe(true);
    expect(wrapper.find('#copy-yaml-btn').text()).toBe('Copy');
  });

  it('M2-Focus 2: Explicit failure in clipboard copy does not display Copied feedback', async () => {
    // Mock navigator.clipboard.writeText rejecting and fallback execCommand returning false
    const writeTextMock = vi.fn().mockRejectedValue(new Error('Permission denied'));
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: writeTextMock },
      configurable: true,
      writable: true
    });
    document.execCommand = vi.fn().mockReturnValue(false);

    vi.mocked(phase4Service.getStage9Diagnostics).mockResolvedValue({
      generation_run_id: 'run-copy-fail',
      stage_status: 'SUCCESS',
      recorded_validated_confidence: 0.95,
      compilation_gate_decision: 'PERMITTED',
      validation_messages: [],
      canonical_constraint_catalog: [],
      criterion_telemetry_availability: 'NOT_RECORDED',
      derived_constraint_diagnostics: [],
      evidence_classification: 'HISTORICALLY_RECORDED',
      scientific_notice: 'Clipboard fail test'
    });

    vi.mocked(phase4Service.getRunTransformationTrace).mockResolvedValue({
      generation_run_id: 'run-copy-fail',
      specification_title: 'Fail Rule',
      sigma_yaml: 'title: Fail Rule',
      predicate_alignments: [
        {
          component_id: 'c1',
          predicate_id: 'p1',
          field: 'CommandLine',
          operator: 'contains',
          spec_value: 'fail',
          sigma_field: 'CommandLine',
          sigma_modifier: 'contains',
          aligned_spl_token: 'CommandLine',
          spl_alignment_status: 'ALIGNED'
        }
      ]
    } as any);

    const wrapper = mount(Phase4Verification, {
      props: {
        run: {
          id: 'run-copy-fail',
          status: 'SUCCESS',
          steps: [{ step_order: 9, step_name: 'SPEC_VERIFIED', status: 'SUCCESS' }]
        } as any,
        rule: {
          id: 'rule-copy-fail',
          generation_run_id: 'run-copy-fail',
          sigma_yaml: 'title: Fail Rule',
          rule_status: 'VALIDATED'
        } as any,
        validations: [],
        translations: []
      }
    });

    await new Promise((r) => setTimeout(r, 40));
    await wrapper.vm.$nextTick();

    const copyBtn = wrapper.find('#copy-yaml-btn');
    expect(copyBtn.exists()).toBe(true);
    expect(copyBtn.text()).toBe('Copy');

    await copyBtn.trigger('click');
    await new Promise((r) => setTimeout(r, 40));
    await wrapper.vm.$nextTick();

    // Verification: Because clipboard writing rejected AND execCommand returned false, button MUST remain 'Copy'
    expect(copyBtn.text()).toBe('Copy');
  });
});
