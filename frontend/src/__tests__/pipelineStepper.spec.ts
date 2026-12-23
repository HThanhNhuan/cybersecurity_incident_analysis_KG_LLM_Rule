import { describe, it, expect } from 'vitest';
import { mount } from '@vue/test-utils';
import PipelineStepper, { type PipelineStage, CANONICAL_STAGES } from '@/components/pipeline/PipelineStepper.vue';

describe('PipelineStepper Component', () => {
  it('renders all 12 canonical stages in strict order', () => {
    const wrapper = mount(PipelineStepper, {
      props: { stages: [] },
    });

    const stepItems = wrapper.findAll('.stepper-step');
    expect(stepItems.length).toBe(12);

    CANONICAL_STAGES.forEach((canonical, idx) => {
      expect(stepItems[idx].text()).toContain(canonical.label);
      expect(stepItems[idx].text()).toContain(canonical.name);
    });
  });

  it('correctly maps provided stage statuses (SUCCESS, FAILED, RUNNING)', () => {
    const stages: PipelineStage[] = [
      { stageName: 'CREATED', status: 'SUCCESS', durationMs: 120 },
      { stageName: 'TICKET_INGESTED', status: 'SUCCESS', durationMs: 250 },
      { stageName: 'ENRICHMENT_COMPLETED', status: 'RUNNING', durationMs: 0 },
      { stageName: 'RETRIEVAL_COMPLETED', status: 'FAILED', durationMs: 900 },
    ];

    const wrapper = mount(PipelineStepper, {
      props: { stages },
    });

    const stepItems = wrapper.findAll('.stepper-step');
    expect(stepItems[0].classes()).toContain('status-success');
    expect(stepItems[1].classes()).toContain('status-success');
    expect(stepItems[2].classes()).toContain('status-running');
    expect(stepItems[3].classes()).toContain('status-failed');
  });

  it('respects Scientific Null Rule for duration: null is —, 0 is 0ms', () => {
    const stages: PipelineStage[] = [
      { stageName: 'CREATED', status: 'SUCCESS', durationMs: null },
      { stageName: 'TICKET_INGESTED', status: 'SUCCESS', durationMs: 0 },
      { stageName: 'ENRICHMENT_COMPLETED', status: 'SUCCESS', durationMs: 450 },
    ];

    const wrapper = mount(PipelineStepper, {
      props: { stages },
    });

    const stepItems = wrapper.findAll('.stepper-step');
    expect(stepItems[0].text()).toContain('—');
    expect(stepItems[1].text()).toContain('0ms');
    expect(stepItems[2].text()).toContain('450ms');
  });

  it('marks active stage when activeStageName is supplied', () => {
    const wrapper = mount(PipelineStepper, {
      props: { stages: [], activeStageName: 'ENRICHMENT_COMPLETED' },
    });

    const activeStep = wrapper.find('.stepper-step.is-active');
    expect(activeStep.exists()).toBe(true);
    expect(activeStep.text()).toContain('Ticket Enriched');
    expect(activeStep.text()).toContain('ENRICHMENT_COMPLETED');
  });

  it('still resolves legacy TICKET_ENRICHED input alias and never renders it as canonical name', () => {
    const stages: PipelineStage[] = [
      { stageName: 'TICKET_ENRICHED', status: 'SUCCESS', durationMs: 350 },
    ];

    const wrapper = mount(PipelineStepper, {
      props: { stages, activeStageName: 'TICKET_ENRICHED' },
    });

    const stepItems = wrapper.findAll('.stepper-step');
    const stage3 = stepItems[2];
    expect(stage3.classes()).toContain('status-success');
    expect(stage3.classes()).toContain('is-active');
    expect(stage3.text()).toContain('ENRICHMENT_COMPLETED');
    expect(stage3.find('.step-raw-name').text()).toBe('ENRICHMENT_COMPLETED');
    expect(stage3.find('.step-raw-name').text()).not.toBe('TICKET_ENRICHED');
  });

  it('emits select when stage is clicked and interactive is true', async () => {
    const stage: PipelineStage = { stageName: 'CREATED', status: 'SUCCESS', durationMs: 100 };
    const wrapper = mount(PipelineStepper, {
      props: { stages: [stage], interactive: true },
    });

    const firstStep = wrapper.findAll('.stepper-step')[0];
    await firstStep.trigger('click');
    expect(wrapper.emitted('select')).toBeTruthy();
    expect(wrapper.emitted('select')![0][0]).toEqual(stage);
  });

  it('maps stageName DRAFT_GENERATED to canonical stage 8 and does not render as pending', () => {
    const stages: PipelineStage[] = [
      { stageName: 'DRAFT_GENERATED', status: 'SUCCESS', durationMs: 450 },
    ];

    const wrapper = mount(PipelineStepper, {
      props: { stages },
    });

    const stepItems = wrapper.findAll('.stepper-step');
    const stage8 = stepItems[7]; // 0-indexed 7 is 8th stage
    expect(stage8.text()).toContain('Draft Generated');
    expect(stage8.text()).toContain('DRAFT_GENERATED');
    expect(stage8.classes()).toContain('status-success');
    expect(stage8.classes()).not.toContain('status-pending');
  });

  // E3-B3.1: Duplicate & Conflict Resolution Hardening
  describe('E3-B3.1: Duplicate & Conflict Resolution Hardening', () => {
    it('10. Canonical and alias duplicates with conflicting statuses produce a neutral conflict state', () => {
      const stages: PipelineStage[] = [
        { stageName: 'ENRICHMENT_COMPLETED', status: 'SUCCESS', durationMs: 300 },
        { stageName: 'TICKET_ENRICHED', status: 'FAILED', durationMs: 300 },
      ];

      const wrapper = mount(PipelineStepper, {
        props: { stages },
      });

      const stepItems = wrapper.findAll('.stepper-step');
      const stage3 = stepItems[2];
      expect(stage3.classes()).toContain('status-conflict');
      expect(stage3.classes()).not.toContain('status-success');
      expect(stage3.classes()).not.toContain('status-failed');
      expect(stage3.find('[data-testid="stepper-conflict-warning"]').exists()).toBe(true);
      expect(stage3.text()).toContain('CONFLICT');
      expect(stage3.text()).toContain('ENRICHMENT_COMPLETED');
      // Duration is nullified to prevent displaying contradictory timing as authoritative
      expect(stage3.find('.step-duration').text()).toBe('—');
    });

    it('11. Reversing duplicate input order produces the identical conflict result (order invariance)', () => {
      const orderA: PipelineStage[] = [
        { stageName: 'ENRICHMENT_COMPLETED', status: 'SUCCESS', durationMs: 300 },
        { stageName: 'TICKET_ENRICHED', status: 'FAILED', durationMs: 300 },
      ];
      const orderB: PipelineStage[] = [
        { stageName: 'TICKET_ENRICHED', status: 'FAILED', durationMs: 300 },
        { stageName: 'ENRICHMENT_COMPLETED', status: 'SUCCESS', durationMs: 300 },
      ];

      const wrapperA = mount(PipelineStepper, { props: { stages: orderA } });
      const wrapperB = mount(PipelineStepper, { props: { stages: orderB } });

      const stage3A = wrapperA.findAll('.stepper-step')[2];
      const stage3B = wrapperB.findAll('.stepper-step')[2];

      expect(stage3A.classes()).toEqual(stage3B.classes());
      expect(stage3A.classes()).toContain('status-conflict');
      expect(stage3B.classes()).toContain('status-conflict');
      expect(stage3A.find('[data-testid="stepper-conflict-warning"]').text()).toBe(
        stage3B.find('[data-testid="stepper-conflict-warning"]').text()
      );
    });

    it('12. Two canonical duplicates with conflicting statuses produce a neutral conflict state', () => {
      const stages: PipelineStage[] = [
        { stageName: 'DRAFT_GENERATED', status: 'SUCCESS', durationMs: 400 },
        { stageName: 'DRAFT_GENERATED', status: 'FAILED', durationMs: 400 },
      ];

      const wrapper = mount(PipelineStepper, { props: { stages } });
      const stage8 = wrapper.findAll('.stepper-step')[7];

      expect(stage8.classes()).toContain('status-conflict');
      expect(stage8.classes()).not.toContain('status-success');
      expect(stage8.classes()).not.toContain('status-failed');
      expect(stage8.find('[data-testid="stepper-conflict-warning"]').exists()).toBe(true);
    });

    it('13. Duplicate records with conflicting durations produce conflict state', () => {
      const stages: PipelineStage[] = [
        { stageName: 'CREATED', status: 'SUCCESS', durationMs: 100 },
        { stageName: 'CREATED', status: 'SUCCESS', durationMs: 500 },
      ];

      const wrapper = mount(PipelineStepper, { props: { stages } });
      const stage1 = wrapper.findAll('.stepper-step')[0];

      expect(stage1.classes()).toContain('status-conflict');
      expect(stage1.find('.step-duration').text()).toBe('—');
      expect(stage1.find('[data-testid="stepper-conflict-warning"]').exists()).toBe(true);
    });

    it('14. Identical duplicate records resolve deterministically without conflict', () => {
      const stages: PipelineStage[] = [
        { stageName: 'ENRICHMENT_COMPLETED', status: 'SUCCESS', durationMs: 250 },
        { stageName: 'TICKET_ENRICHED', status: 'SUCCESS', durationMs: 250 },
      ];

      const wrapper = mount(PipelineStepper, { props: { stages } });
      const stage3 = wrapper.findAll('.stepper-step')[2];

      expect(stage3.classes()).toContain('status-success');
      expect(stage3.classes()).not.toContain('status-conflict');
      expect(stage3.find('[data-testid="stepper-conflict-warning"]').exists()).toBe(false);
      expect(stage3.find('.step-duration').text()).toBe('250ms');
    });

    it('15. Duplicate conflicts do not change canonical stage count or sequence', () => {
      const stages: PipelineStage[] = [
        { stageName: 'ENRICHMENT_COMPLETED', status: 'SUCCESS' },
        { stageName: 'TICKET_ENRICHED', status: 'FAILED' },
        { stageName: 'DRAFT_GENERATED', status: 'SUCCESS' },
        { stageName: 'DRAFT_GENERATED', status: 'FAILED' },
      ];

      const wrapper = mount(PipelineStepper, { props: { stages } });
      const stepItems = wrapper.findAll('.stepper-step');

      expect(stepItems).toHaveLength(12);
      expect(stepItems[2].text()).toContain('ENRICHMENT_COMPLETED');
      expect(stepItems[7].text()).toContain('DRAFT_GENERATED');
    });

    it('16. Mismatched stageName/stepOrder does not populate unrelated stage as SUCCESS', () => {
      const stages: PipelineStage[] = [
        { stageName: 'RULE_READY', stepOrder: 3, status: 'SUCCESS' },
      ];

      const wrapper = mount(PipelineStepper, { props: { stages } });
      const stepItems = wrapper.findAll('.stepper-step');
      const stage3 = stepItems[2];
      const stage12 = stepItems[11];

      // Stage 3 must NOT be marked as SUCCESS
      expect(stage3.classes()).toContain('status-conflict');
      expect(stage3.classes()).not.toContain('status-success');

      // Stage 12 must NOT be marked as SUCCESS because order contradicted it
      expect(stage12.classes()).toContain('status-conflict');
      expect(stage12.classes()).not.toContain('status-success');
    });
  });

  // E3-B3.2: Deterministic Duplicate Evidence & Warning Order Invariance
  describe('E3-B3.2: Deterministic Duplicate Evidence & Warning Order Invariance', () => {
    it('17. SUCCESS/FAILED and FAILED/SUCCESS produce identical title warning text (alphabetically sorted)', () => {
      const orderA: PipelineStage[] = [
        { stageName: 'ENRICHMENT_COMPLETED', status: 'SUCCESS', durationMs: 200 },
        { stageName: 'TICKET_ENRICHED', status: 'FAILED', durationMs: 200 },
      ];
      const orderB: PipelineStage[] = [
        { stageName: 'TICKET_ENRICHED', status: 'FAILED', durationMs: 200 },
        { stageName: 'ENRICHMENT_COMPLETED', status: 'SUCCESS', durationMs: 200 },
      ];

      const wrapperA = mount(PipelineStepper, { props: { stages: orderA } });
      const wrapperB = mount(PipelineStepper, { props: { stages: orderB } });

      const badgeA = wrapperA.findAll('.stepper-step')[2].find('[data-testid="stepper-conflict-warning"]');
      const badgeB = wrapperB.findAll('.stepper-step')[2].find('[data-testid="stepper-conflict-warning"]');

      expect(badgeA.attributes('title')).toBe('Conflicting duplicate statuses detected: FAILED, SUCCESS');
      expect(badgeB.attributes('title')).toBe('Conflicting duplicate statuses detected: FAILED, SUCCESS');
      expect(badgeA.attributes('title')).toBe(badgeB.attributes('title'));
    });

    it('18. Duplicate records with identical status and duration but differing metadata produce CONFLICT', () => {
      const stages: PipelineStage[] = [
        { stageName: 'SPEC_VERIFIED', stepOrder: 9, status: 'SUCCESS', durationMs: 150, metadata: { source: 'branch_a' } },
        { stageName: 'SPEC_VERIFIED', stepOrder: 9, status: 'SUCCESS', durationMs: 150, metadata: { source: 'branch_b' } },
      ];

      const wrapper = mount(PipelineStepper, { props: { stages } });
      const stage9 = wrapper.findAll('.stepper-step')[8];

      expect(stage9.classes()).toContain('status-conflict');
      expect(stage9.classes()).not.toContain('status-success');
      const warningBadge = stage9.find('[data-testid="stepper-conflict-warning"]');
      expect(warningBadge.exists()).toBe(true);
      expect(warningBadge.attributes('title')).toBe('Conflicting metadata detected across duplicate records');
      expect(stage9.find('.step-duration').text()).toBe('—');
    });

    it('19. Equivalent metadata objects with differing key insertion order resolve without conflict', () => {
      const stages: PipelineStage[] = [
        { stageName: 'SPEC_VERIFIED', stepOrder: 9, status: 'SUCCESS', durationMs: 150, metadata: { alpha: 1, beta: 'verified', tags: ['a', 'b'] } },
        { stageName: 'SPEC_VERIFIED', stepOrder: 9, status: 'SUCCESS', durationMs: 150, metadata: { beta: 'verified', tags: ['a', 'b'], alpha: 1 } },
      ];

      const wrapper = mount(PipelineStepper, { props: { stages } });
      const stage9 = wrapper.findAll('.stepper-step')[8];

      expect(stage9.classes()).toContain('status-success');
      expect(stage9.classes()).not.toContain('status-conflict');
      expect(stage9.find('[data-testid="stepper-conflict-warning"]').exists()).toBe(false);
      expect(stage9.find('.step-duration').text()).toBe('150ms');
    });

    it('20. Duplicate records with differing step orders produce CONFLICT', () => {
      const stages: PipelineStage[] = [
        { stageName: 'RULE_COMPILED', stepOrder: 10, status: 'SUCCESS', durationMs: 200 },
        { stageName: 'RULE_COMPILED', stepOrder: 11, status: 'SUCCESS', durationMs: 200 },
      ];

      const wrapper = mount(PipelineStepper, { props: { stages } });
      const stage10 = wrapper.findAll('.stepper-step')[9];

      expect(stage10.classes()).toContain('status-conflict');
      expect(stage10.find('[data-testid="stepper-conflict-warning"]').exists()).toBe(true);
    });

    it('21. Duplicate records with duration null vs numeric produce CONFLICT', () => {
      const stages: PipelineStage[] = [
        { stageName: 'RULE_VALIDATED', stepOrder: 11, status: 'SUCCESS', durationMs: null },
        { stageName: 'RULE_VALIDATED', stepOrder: 11, status: 'SUCCESS', durationMs: 300 },
      ];

      const wrapper = mount(PipelineStepper, { props: { stages } });
      const stage11 = wrapper.findAll('.stepper-step')[10];

      expect(stage11.classes()).toContain('status-conflict');
      expect(stage11.find('[data-testid="stepper-conflict-warning"]').attributes('title')).toBe(
        'Conflicting durations detected across duplicate records'
      );
    });

    it('22. Preserves recorded 0ms duration without conflict when duplicates both record 0ms', () => {
      const stages: PipelineStage[] = [
        { stageName: 'CREATED', stepOrder: 1, status: 'SUCCESS', durationMs: 0 },
        { stageName: 'CREATED', stepOrder: 1, status: 'SUCCESS', durationMs: 0 },
      ];

      const wrapper = mount(PipelineStepper, { props: { stages } });
      const stage1 = wrapper.findAll('.stepper-step')[0];

      expect(stage1.classes()).toContain('status-success');
      expect(stage1.classes()).not.toContain('status-conflict');
      expect(stage1.find('.step-duration').text()).toBe('0ms');
    });

    it('23. Input order reversal of metadata conflict produces identical warning and state', () => {
      const orderA: PipelineStage[] = [
        { stageName: 'RULE_READY', stepOrder: 12, status: 'SUCCESS', durationMs: 100, metadata: { mode: 'A' } },
        { stageName: 'RULE_READY', stepOrder: 12, status: 'SUCCESS', durationMs: 100, metadata: { mode: 'B' } },
      ];
      const orderB: PipelineStage[] = [
        { stageName: 'RULE_READY', stepOrder: 12, status: 'SUCCESS', durationMs: 100, metadata: { mode: 'B' } },
        { stageName: 'RULE_READY', stepOrder: 12, status: 'SUCCESS', durationMs: 100, metadata: { mode: 'A' } },
      ];

      const wrapperA = mount(PipelineStepper, { props: { stages: orderA } });
      const wrapperB = mount(PipelineStepper, { props: { stages: orderB } });

      const badgeA = wrapperA.findAll('.stepper-step')[11].find('[data-testid="stepper-conflict-warning"]');
      const badgeB = wrapperB.findAll('.stepper-step')[11].find('[data-testid="stepper-conflict-warning"]');

      expect(badgeA.attributes('title')).toBe(badgeB.attributes('title'));
      expect(badgeA.attributes('title')).toBe('Conflicting metadata detected across duplicate records');
    });
  });

  // E3-B3.3: Canonical Event Selection Invariance (Task B)
  describe('E3-B3.3: Canonical Event Selection Invariance (Task B)', () => {
    it('24. Canonical/alias duplicate order A/B vs B/A emits identical canonical stage selection', async () => {
      const orderA: PipelineStage[] = [
        { stageName: 'ENRICHMENT_COMPLETED', status: 'SUCCESS', durationMs: 250 },
        { stageName: 'TICKET_ENRICHED', status: 'SUCCESS', durationMs: 250 },
      ];
      const orderB: PipelineStage[] = [
        { stageName: 'TICKET_ENRICHED', status: 'SUCCESS', durationMs: 250 },
        { stageName: 'ENRICHMENT_COMPLETED', status: 'SUCCESS', durationMs: 250 },
      ];

      const wrapperA = mount(PipelineStepper, { props: { stages: orderA, interactive: true } });
      const wrapperB = mount(PipelineStepper, { props: { stages: orderB, interactive: true } });

      const stepA = wrapperA.findAll('.stepper-step')[2];
      const stepB = wrapperB.findAll('.stepper-step')[2];

      await stepA.trigger('click');
      await stepB.trigger('click');

      const emittedA = wrapperA.emitted('select')![0][0] as PipelineStage;
      const emittedB = wrapperB.emitted('select')![0][0] as PipelineStage;

      // Both must emit canonical stageName 'ENRICHMENT_COMPLETED', never alias 'TICKET_ENRICHED'
      expect(emittedA.stageName).toBe('ENRICHMENT_COMPLETED');
      expect(emittedB.stageName).toBe('ENRICHMENT_COMPLETED');
      expect(emittedA).toEqual(emittedB);
      expect(emittedA.status).toBe('SUCCESS');
      expect(emittedA.durationMs).toBe(250);
    });

    it('25. Single alias record emits canonical stageName upon selection', async () => {
      const stages: PipelineStage[] = [
        { stageName: 'TICKET_ENRICHED', status: 'SUCCESS', durationMs: 250 },
      ];

      const wrapper = mount(PipelineStepper, { props: { stages, interactive: true } });
      const step3 = wrapper.findAll('.stepper-step')[2];
      await step3.trigger('click');

      const emitted = wrapper.emitted('select')![0][0] as PipelineStage;
      expect(emitted.stageName).toBe('ENRICHMENT_COMPLETED');
      expect(emitted.status).toBe('SUCCESS');
      expect(emitted.durationMs).toBe(250);
    });

    it('26. Stage 8 DETECTION_DRAFT_GENERATED emits canonical DRAFT_GENERATED upon selection', async () => {
      const stages: PipelineStage[] = [
        { stageName: 'DETECTION_DRAFT_GENERATED', status: 'SUCCESS', durationMs: 400 },
      ];

      const wrapper = mount(PipelineStepper, { props: { stages, interactive: true } });
      const step8 = wrapper.findAll('.stepper-step')[7];
      await step8.trigger('click');

      const emitted = wrapper.emitted('select')![0][0] as PipelineStage;
      expect(emitted.stageName).toBe('DRAFT_GENERATED');
      expect(emitted.status).toBe('SUCCESS');
      expect(emitted.durationMs).toBe(400);
    });

    it('27. Conflicting duplicates do not emit authoritative success or failure', async () => {
      const stages: PipelineStage[] = [
        { stageName: 'ENRICHMENT_COMPLETED', status: 'SUCCESS', durationMs: 100 },
        { stageName: 'ENRICHMENT_COMPLETED', status: 'FAILED', durationMs: 100 },
      ];

      const wrapper = mount(PipelineStepper, { props: { stages, interactive: true } });
      const step3 = wrapper.findAll('.stepper-step')[2];
      await step3.trigger('click');

      const emitted = wrapper.emitted('select')![0][0] as PipelineStage;
      expect(emitted.stageName).toBe('ENRICHMENT_COMPLETED');
      expect(emitted.status).toBe('CONFLICT');
      expect(emitted.durationMs).toBeNull();
      expect(emitted.hasConflict).toBe(true);
      expect(emitted.conflictWarning).toContain('Conflicting duplicate statuses detected');
    });

    it('28. Selecting Stage 3 cannot emit Stage 12 or unrelated alias', async () => {
      const stages: PipelineStage[] = [
        { stageName: 'RULE_READY', stepOrder: 3, status: 'SUCCESS' },
      ];

      const wrapper = mount(PipelineStepper, { props: { stages, interactive: true } });
      const step3 = wrapper.findAll('.stepper-step')[2];
      await step3.trigger('click');

      const emitted = wrapper.emitted('select')![0][0] as PipelineStage;
      expect(emitted.stageName).toBe('ENRICHMENT_COMPLETED');
      expect(emitted.stageName).not.toBe('RULE_READY');
      expect(emitted.status).toBe('CONFLICT');
    });
  });
});
