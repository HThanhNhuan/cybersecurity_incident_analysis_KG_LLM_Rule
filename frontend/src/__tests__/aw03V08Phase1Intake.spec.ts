import { describe, it, expect } from 'vitest';
import { mount } from '@vue/test-utils';
import Phase1Intake from '../components/workspace/Phase1Intake.vue';

describe('AW-03 V08 Explainable Incident Intake & Input Quality Studio Suite', () => {
  // Scenario 1: Full ST-1 Ticket with warnings (pass_with_warnings_payload)
  it('renders Full ST-1 ticket with all 4 component scores, gauge, and warnings', async () => {
    const fullSt1Ticket: any = {
      id: 'tkt-st1-001',
      ticket_id: 'TICKET-ST1-PERSIST-001',
      title: 'PowerShell Encoded Command with Low Observable Count',
      severity: 'HIGH',
      status: 'INGESTED',
      raw_content: 'powershell.exe -enc JABjAGwAaQBlAG4AdAAgAD0AIABOAGUAdwAtAE8AYgBqAGUAYwB0AA==',
      raw_hash: '3f2d1e0a4b5c6d7e8f90123456789abcdef0123456789abcdef0123456789abcdef',
      created_at: '2026-11-26T10:00:00Z',
      updated_at: '2026-11-26T10:00:01Z',
      quality_gate_result: {
        status: 'PASS_WITH_WARNINGS',
        passed: true,
        quality_score: 0.8125,
        score: 0.8125,
        completeness_score: 0.85,
        observable_validity_score: 0.7,
        content_signal_score: 0.8,
        provenance_completeness: 1.0,
        valid_observable_count: 2,
        invalid_observable_count: 1,
        duplicate_observable_count: 0,
        observable_candidates_truncated: 0,
        pre_extraction_truncation_count: 0,
        warnings: ['Low observable diversity: only process and command-line present'],
        errors: [],
        rejected_observables: [
          {
            claimed_type: 'ip_address',
            raw_value: '999.999.999.999',
            reason: 'IPv4 octet value out of range (999 > 255)',
          },
        ],
      },
      observables: [
        {
          type: 'process_name',
          normalized_value: 'powershell.exe',
          validation_status: 'VALID',
          role: 'EXECUTION_TARGET',
          canonical_entity_id: 'c-proc-1',
        },
        {
          type: 'command_line',
          normalized_value: '-enc JABj...',
          validation_status: 'VALID',
          role: 'PAYLOAD_CONTAINER',
          canonical_entity_id: null,
        },
      ],
    };

    const wrapper = mount(Phase1Intake, {
      props: {
        ticket: fullSt1Ticket,
        run: null,
        researchTrace: null,
      },
    });

    // Heading & Status Badge
    expect(wrapper.find('[data-testid="p1-status-badge"]').text()).toContain('PASS_WITH_WARNINGS');
    expect(wrapper.find('.chip-warn').exists()).toBe(true);

    // Summary Strip
    expect(wrapper.text()).toContain('HIGH');
    expect(wrapper.text()).toContain('PASS_WITH_WARNINGS');

    // Section B: Source Report
    expect(wrapper.find('[data-testid="p1-raw-content"]').text()).toContain('powershell.exe -enc');
    expect(wrapper.find('[data-testid="p1-raw-hash"]').text()).toContain('3f2d1e0a4b5c6d7e8f90123456789abcdef');
    expect(wrapper.text()).toContain('NOT_VERIFIED');

    // Section C: Gauge & 4 Component Breakdown
    expect(wrapper.text()).toContain('0.8125');
    expect(wrapper.text()).toContain('0.8500'); // Completeness
    expect(wrapper.text()).toContain('0.7000'); // Observable validity
    expect(wrapper.text()).toContain('0.8000'); // Content signal
    expect(wrapper.text()).toContain('1.0000'); // Provenance completeness
    expect(wrapper.text()).toContain('25% weight');
    expect(wrapper.text()).toContain('35% weight');
    expect(wrapper.text()).toContain('15% weight');

    // Provenance subtitle for ticket-only record
    expect(wrapper.text()).toContain('Recorded ticket-level assessment');

    // Scoring methodology text
    expect(wrapper.text()).toContain('Q = 0.25C + 0.35V + 0.25S + 0.15P');
    expect(wrapper.text()).toContain('Illustrative weighted sum');

    // Diagnostics: Warnings in amber, empty errors in neutral
    expect(wrapper.find('.warn-diagnostic').text()).toContain('Low observable diversity');
    expect(wrapper.find('.neutral-diagnostic').text()).toContain('Recorded empty list');

    // Section E: Observable Counts
    expect(wrapper.text()).toContain('Valid');
    expect(wrapper.text()).toContain('Invalid');

    // Sub-tabs: Recorded observables vs Rejected candidates
    const obsTab = wrapper.find('#obsTab');
    const rejTab = wrapper.find('#rejTab');
    expect(obsTab.text()).toContain('Recorded observables (2)');
    expect(rejTab.text()).toContain('Rejected candidates (1)');

    // In 'obs' tab by default
    expect(wrapper.text()).toContain('powershell.exe');

    // Switch to 'rej' tab
    await rejTab.trigger('click');
    expect(wrapper.text()).toContain('999.999.999.999');
    expect(wrapper.text()).toContain('IPv4 octet value out of range');

    // Inspect rejected candidate opens modal with claimed_type in title
    const rejViewBtn = wrapper.find('#rows button');
    await rejViewBtn.trigger('click');
    const modal = wrapper.find('#inspector');
    expect(modal.exists()).toBe(true);
    expect(modal.text()).toContain('Rejected Candidate — Claimed type: ip_address');
  });

  // Scenario 2: Benchmark Case (CASE-01 Frozen Demo)
  it('renders Frozen benchmark case with composite 1.0, NOT_RECORDED component scores, and Imported frozen assessment provenance', async () => {
    const frozenBenchmarkTicket: any = {
      id: 'tkt-case-01',
      ticket_id: 'TKT-LLM-001',
      title: 'Suspicious Encoded PowerShell Execution',
      severity: 'HIGH',
      status: 'COMPLETED',
      raw_content: 'powershell.exe -EncodedCommand IAA==',
      raw_hash: 'abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234',
      created_at: '2026-11-26T00:00:00Z',
      updated_at: '2026-11-26T00:00:00Z',
      quality_gate_result: {
        passed: true,
        quality_score: 1.0,
        score: 1.0,
      },
      observables: [
        {
          type: 'process_name',
          value: 'powershell.exe',
          validation_status: 'VALID',
          role: 'EXECUTION_TARGET',
        },
      ],
    };

    const frozenRun: any = {
      id: 'run-case-01',
      mode: 'FROZEN_DEMO',
      research_checkpoint: 'f38dd00',
      steps: [
        {
          step_order: 1,
          stage_name: 'CREATED',
          status: 'COMPLETED',
          duration_ms: null,
        },
        {
          step_order: 2,
          stage_name: 'TICKET_INGESTED',
          status: 'NOT_AVAILABLE',
          duration_ms: null,
          step_metadata: {
            source: 'AUTHORITATIVE_FROZEN_ARTIFACT',
            note: 'Historical stage artifact not persisted standalone in frozen checkpoint',
          },
        },
      ],
    };

    const wrapper = mount(Phase1Intake, {
      props: {
        ticket: frozenBenchmarkTicket,
        run: frozenRun,
        researchTrace: null,
      },
    });

    // Score is 1.0000
    expect(wrapper.text()).toContain('1.0000');

    // Component scores were not recorded in frozen snapshot -> NOT_RECORDED
    expect(wrapper.text()).toContain('NOT_RECORDED');
    expect(wrapper.text()).toContain('Missing components are not reconstructed.');

    // Provenance accurately labeled as Imported frozen assessment (not Run-time Stage 2)
    expect(wrapper.text()).toContain('Imported frozen assessment');

    // Provenance line
    expect(wrapper.find('.gatebody').text()).toContain('IMPORTED_FROZEN');

    // Inspecting unavailable Stage 2 evidence explains artifact is unavailable
    const inspectBtn = wrapper.find('[data-stage="1"]');
    expect(inspectBtn.exists()).toBe(true);
    await inspectBtn.trigger('click');
    expect(wrapper.find('#inspector').text()).toContain('Stage execution artifact is unavailable in persisted records for this run.');
  });

  // Scenario 3: Legacy Scored Ticket
  it('renders Legacy scored ticket with derived status PASSED · LEGACY FLAG', () => {
    const legacyTicket: any = {
      id: 'tkt-legacy-01',
      ticket_id: 'TKT-8841',
      title: 'Legacy Incident Ticket',
      severity: 'MEDIUM',
      status: 'COMPLETED',
      raw_content: 'Net user admin /add',
      raw_hash: 'fedcba0987654321fedcba0987654321fedcba0987654321fedcba0987654321',
      created_at: '2026-11-25T12:00:00Z',
      updated_at: '2026-11-25T12:00:00Z',
      quality_gate_result: {
        passed: true,
        quality_score: 0.82,
      },
      observables: [],
    };

    const wrapper = mount(Phase1Intake, {
      props: {
        ticket: legacyTicket,
        run: null,
        researchTrace: null,
      },
    });

    expect(wrapper.text()).toContain('PASSED · LEGACY FLAG');
    expect(wrapper.text()).toContain('0.8200');
    expect(wrapper.text()).toContain('Recorded ticket-level assessment');
  });

  // Scenario 4: Missing / Empty Quality Gate
  it('renders missing quality gate truthfully as NOT_RECORDED with Assessment provenance NOT_RECORDED', () => {
    const emptyQgTicket: any = {
      id: 'tkt-empty-01',
      ticket_id: 'TICKET-LIVE-E2E-001',
      title: 'Fresh Live Ingestion Ticket',
      severity: 'LOW',
      status: 'INGESTED',
      raw_content: 'ping 127.0.0.1',
      raw_hash: '1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff',
      quality_gate_result: {},
      observables: [],
    };

    const wrapper = mount(Phase1Intake, {
      props: {
        ticket: emptyQgTicket,
        run: null,
        researchTrace: null,
      },
    });

    expect(wrapper.find('[data-testid="p1-status-badge"]').text()).toContain('NOT_RECORDED');
    expect(wrapper.text()).toContain('Missing components are not reconstructed.');
    expect(wrapper.text()).toContain('Assessment provenance NOT_RECORDED');
  });

  // Scenario 5: Missing vs Explicit Empty vs Present Rejected Candidates
  it('distinguishes explicit empty array (0) from missing rejected candidates (—)', async () => {
    // Ticket with missing rejected_observables field
    const missingRejTicket: any = {
      id: 'tkt-missing-rej',
      ticket_id: 'TKT-001',
      quality_gate_result: {
        status: 'PASS',
        score: 0.9,
      },
      observables: [],
    };

    const wrapperMissing = mount(Phase1Intake, {
      props: { ticket: missingRejTicket, run: null },
    });
    expect(wrapperMissing.find('#rejTab').text()).toContain('Rejected candidates (—)');
    await wrapperMissing.find('#rejTab').trigger('click');
    expect(wrapperMissing.find('#rows').text()).toContain('NOT_RECORDED');

    // Ticket with explicit empty rejected_observables array
    const emptyRejTicket: any = {
      id: 'tkt-empty-rej',
      ticket_id: 'TKT-002',
      quality_gate_result: {
        status: 'PASS',
        score: 0.9,
        rejected_observables: [],
      },
      observables: [],
    };

    const wrapperEmpty = mount(Phase1Intake, {
      props: { ticket: emptyRejTicket, run: null },
    });
    expect(wrapperEmpty.find('#rejTab').text()).toContain('Rejected candidates (0)');
    await wrapperEmpty.find('#rejTab').trigger('click');
    expect(wrapperEmpty.find('#rows').text()).toContain('Recorded empty list');
  });

  // Scenario 6: Phase 1 Execution Trace with Canonical Stages & Zero Durations
  it('renders canonical stages with recorded zero duration preserved as 0 ms', () => {
    const mockRun: any = {
      id: 'run-trace-001',
      steps: [
        {
          step_order: 1,
          stage_name: 'CREATED',
          status: 'COMPLETED',
          execution_mode: 'AUTOMATED',
          duration_ms: 0, // Recorded zero duration
        },
        {
          step_order: 2,
          stage_name: 'TICKET_INGESTED',
          status: 'COMPLETED',
          execution_mode: 'DETERMINISTIC_GATE',
          duration_ms: 185,
          step_metadata: {
            quality_gate_result: {
              status: 'PASS',
              passed: true,
              quality_score: 0.92,
              completeness_score: 0.95,
              observable_validity_score: 0.9,
              content_signal_score: 0.9,
              provenance_completeness: 1.0,
            },
            observable_summaries: [
              {
                type: 'ip_address',
                value: '10.0.0.1',
                validation_status: 'VALID',
                role: 'SOURCE_IP',
              },
            ],
          },
        },
        {
          step_order: 3,
          stage_name: 'ENRICHMENT_COMPLETED',
          status: 'COMPLETED',
          execution_mode: 'GRAPH_LOOKUP',
          duration_ms: 340,
          step_metadata: {
            grounded_evidence_count: 4,
            grounded_entities_count: 2,
            grounded_attacks_count: 1,
          },
        },
      ],
    };

    const wrapper = mount(Phase1Intake, {
      props: {
        ticket: null,
        run: mockRun,
        researchTrace: null,
      },
    });

    expect(wrapper.text()).toContain('01 · CREATED');
    expect(wrapper.text()).toContain('02 · TICKET_INGESTED');
    expect(wrapper.text()).toContain('03 · ENRICHMENT_COMPLETED');
    expect(wrapper.text()).toContain('0 ms'); // Preserved 0 ms
    expect(wrapper.text()).toContain('185 ms');
    expect(wrapper.text()).toContain('340 ms');
    expect(wrapper.text()).toContain('Recorded Stage 2 assessment');
    expect(wrapper.text()).toContain('Grounded evidence: 4');
  });

  // Scenario 7: Investigation Switching Resets Modal and Ledger Tab
  it('resets inspector modal and ledger tab when switching investigations', async () => {
    const ticket1: any = {
      id: 'tkt-01',
      ticket_id: 'TKT-01',
      quality_gate_result: { status: 'PASS', score: 0.9, rejected_observables: [{ claimed_type: 'ip', raw_value: 'bad' }] },
      observables: [{ type: 'ip', value: '1.1.1.1' }],
    };

    const wrapper = mount(Phase1Intake, {
      props: { ticket: ticket1, run: null },
    });

    // Switch to rejected tab and open modal
    await wrapper.find('#rejTab').trigger('click');
    expect(wrapper.find('#rejTab').classes()).toContain('active');
    await wrapper.find('#rows button').trigger('click');
    expect((wrapper.vm as any).inspectorData).not.toBeNull();

    // Switch to ticket2
    const ticket2: any = {
      id: 'tkt-02',
      ticket_id: 'TKT-02',
      quality_gate_result: { status: 'PASS', score: 0.8 },
      observables: [],
    };
    await wrapper.setProps({ ticket: ticket2 });

    // Modal state must be cleared and active tab must be reset to 'obs'
    expect((wrapper.vm as any).inspectorData).toBeNull();
    expect(wrapper.find('#obsTab').classes()).toContain('active');
  });

  // Scenario 8: Navigation Event Emission
  it('emits next-phase when Proceed to Phase 2 is clicked', async () => {
    const wrapper = mount(Phase1Intake, {
      props: {
        ticket: null,
        run: null,
        researchTrace: null,
      },
    });

    const nextBtn = wrapper.find('.primary-nav-btn');
    expect(nextBtn.exists()).toBe(true);
    await nextBtn.trigger('click');
    expect(wrapper.emitted('next-phase')).toHaveLength(1);
  });
});
