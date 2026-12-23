import { describe, it, expect, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import {
  getRunStatusPresentation,
  isSuccessfulRunStatus,
  getExecutionOriginPresentation,
  resolveRuleOriginKey,
} from '@/utils/executionPresentation';
import { normalizeEventOutcomeRecord } from '@/utils/eventOutcomeAdapter';
import RunDetailTabsPanel from '@/components/generation/RunDetailTabsPanel.vue';
import E2MechanismWalkthroughCard from '@/components/workspace/E2MechanismWalkthroughCard.vue';
import Phase5Evaluation from '@/components/workspace/Phase5Evaluation.vue';
import EvaluationView from '@/views/EvaluationView.vue';
import { ruleService } from '@/services/ruleService';
import { evaluationService } from '@/services/evaluationService';

vi.mock('vue-router', () => ({
  useRoute: () => ({ query: {} }),
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  RouterLink: { template: '<a><slot /></a>' },
}));

describe('FINAL06E-R1/R2 Shared Status & Origin Presentation', () => {
  it('treats both COMPLETED and SUCCEEDED as successful without misclassifying ABSTAINED or FAILED', () => {
    expect(isSuccessfulRunStatus('COMPLETED')).toBe(true);
    expect(isSuccessfulRunStatus('SUCCEEDED')).toBe(true);
    expect(isSuccessfulRunStatus('ABSTAINED')).toBe(false);
    expect(isSuccessfulRunStatus('FAILED')).toBe(false);

    expect(getRunStatusPresentation('SUCCEEDED').tone).toBe('green');
    expect(getRunStatusPresentation('COMPLETED').tone).toBe('green');
    expect(getRunStatusPresentation('ABSTAINED').tone).toBe('amber');
    expect(getRunStatusPresentation('FAILED').tone).toBe('red');
    expect(getRunStatusPresentation('WEIRD_STATE').tone).toBe('slate');
  });

  it('distinguishes LIVE_GENERATION, FROZEN_E2_RESEARCH_REPLAY, FROZEN_DEMO, and UNKNOWN origins', () => {
    expect(getExecutionOriginPresentation('LIVE_GENERATION').isOperationalLive).toBe(true);
    expect(getExecutionOriginPresentation('FROZEN_E2_RESEARCH_REPLAY').isFrozenResearch).toBe(true);
    expect(getExecutionOriginPresentation('FROZEN_DEMO').isFrozenDemo).toBe(true);
    expect(getExecutionOriginPresentation(null).key).toBe('UNKNOWN');

    expect(
      resolveRuleOriginKey({ execution_origin: null, generation_run_id: 'r1' }, [
        { id: 'r1', mode: 'FROZEN_E2_RESEARCH_REPLAY' },
      ])
    ).toBe('FROZEN_E2_RESEARCH_REPLAY');
  });
});

describe('FINAL06E-R2 Event Outcome Adapter (E4/E6)', () => {
  it('normalizes historical Schtasks 3-event ledger rows and flags contradictions without boolean fallback', () => {
    const matchRow = normalizeEventOutcomeRecord({
      event_uid: 'PUB05_EVAL_01',
      final_label: 'ATTACK',
      replay_status: 'MATCH',
      ledger_category: 'EVALUATED',
      reconciled_outcome: 'TP',
    });
    expect(matchRow.eventId).toBe('PUB05_EVAL_01');
    expect(matchRow.outcomeStatus).toBe('MATCH');
    expect(matchRow.isMatchedAlert).toBe(true);
    expect(matchRow.isInconsistent).toBe(false);

    const noMatchRow = normalizeEventOutcomeRecord({
      event_uid: 'PUB05_EVAL_02',
      final_label: 'BENIGN',
      replay_status: 'NO_MATCH',
      ledger_category: 'EVALUATED',
      reconciled_outcome: 'TN',
    });
    expect(noMatchRow.outcomeStatus).toBe('NO_MATCH');
    expect(noMatchRow.isMatchedAlert).toBe(false);

    const nullableRow = normalizeEventOutcomeRecord({
      event_id: 'EV-08',
      ground_truth_label: 'UNKNOWN',
      predicted_positive: null,
    });
    expect(nullableRow.outcomeStatus).toBe('UNKNOWN');

    const contradictory = normalizeEventOutcomeRecord({
      event_uid: 'EV-BAD',
      replay_status: 'NO_MATCH',
      reconciled_outcome: 'TP',
    });
    expect(contradictory.isInconsistent).toBe(true);

    // R3 extended contradiction edge cases
    const replayVsEngine = normalizeEventOutcomeRecord({
      event_uid: 'EV-R3-1',
      replay_status: 'MATCH',
      engine_status: 'NO_MATCH',
    });
    expect(replayVsEngine.isInconsistent).toBe(true);
    expect(replayVsEngine.isMatchedAlert).toBe(false);

    const matchedVsPred = normalizeEventOutcomeRecord({
      event_uid: 'EV-R3-2',
      matched: true,
      predicted_positive: false,
    });
    expect(matchedVsPred.isInconsistent).toBe(true);

    const skippedVsMatch = normalizeEventOutcomeRecord({
      event_uid: 'EV-R3-3',
      ledger_category: 'SKIPPED',
      replay_status: 'MATCH',
    });
    expect(skippedVsMatch.isInconsistent).toBe(true);
    expect(skippedVsMatch.isMatchedAlert).toBe(false);

    const gtVsClass = normalizeEventOutcomeRecord({
      event_uid: 'EV-R3-4',
      final_label: 'BENIGN',
      reconciled_outcome: 'TP',
    });
    expect(gtVsClass.isInconsistent).toBe(true);

    const errVsSuccess = normalizeEventOutcomeRecord({
      event_uid: 'EV-R3-5',
      execution_error: 'Timeout',
      replay_status: 'MATCH',
      reconciled_outcome: 'TP',
    });
    expect(errVsSuccess.isInconsistent).toBe(true);
    expect(errVsSuccess.isMatchedAlert).toBe(false);

    const missingId = normalizeEventOutcomeRecord({
      replay_status: 'NO_MATCH',
    });
    expect(missingId.eventId).toBeNull();
    expect(missingId.reconciledOutcome).toBeNull();
  });
});

describe('FINAL06E-R2 RunDetailTabsPanel Stage Grouping', () => {
  it('uses accepted 4-phase generation grouping (01-03, 04-07, 08, 09-12) and marks missing steps NOT_RECORDED', () => {
    const run: any = {
      id: '79907452-a8be-428e-96c4-888bf68c2159',
      ticket_id: '6f511dc5-dede-5522-94d5-976ff93250a8',
      mode: 'LIVE_GENERATION',
      status: 'ABSTAINED',
      current_stage: 'DRAFT_GENERATED',
      steps: [
        { stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 1 },
        { stage_name: 'TICKET_INGESTED', step_order: 2, status: 'SUCCESS', duration_ms: 1 },
        { stage_name: 'ENRICHMENT_COMPLETED', step_order: 3, status: 'SUCCESS', duration_ms: 840 },
        { stage_name: 'RETRIEVAL_COMPLETED', step_order: 4, status: 'SUCCESS', duration_ms: 21 },
        { stage_name: 'KG_COMPLETED', step_order: 5, status: 'SUCCESS', duration_ms: 10 },
        { stage_name: 'FUSION_COMPLETED', step_order: 6, status: 'SUCCESS', duration_ms: 5 },
        { stage_name: 'CONTEXT_BUILT', step_order: 7, status: 'SUCCESS', duration_ms: 3 },
        { stage_name: 'DRAFT_GENERATED', step_order: 8, status: 'SKIPPED', duration_ms: null },
        { stage_name: 'SPEC_VERIFIED', step_order: 9, status: 'SKIPPED', duration_ms: null },
        { stage_name: 'RULE_COMPILED', step_order: 10, status: 'SKIPPED', duration_ms: null },
        { stage_name: 'RULE_VALIDATED', step_order: 11, status: 'SKIPPED', duration_ms: null },
      ],
    };

    const overviewWrapper = mount(RunDetailTabsPanel, {
      props: { run, activeTab: 'overview' },
    });
    expect(overviewWrapper.text()).toContain('Executed Success: 7/12');
    expect(overviewWrapper.text()).toContain('Skipped: 4/12');
    expect(overviewWrapper.text()).toContain('07 · CONTEXT_BUILT');
    expect(overviewWrapper.text()).toContain('NO_RULE_GENERATED');

    const stagesWrapper = mount(RunDetailTabsPanel, {
      props: { run, activeTab: 'stages' },
    });
    expect(stagesWrapper.text()).toContain('Stages 01–03 · Intake & Enrichment');
    expect(stagesWrapper.text()).toContain('Stages 04–07 · Evidence & Context');
    expect(stagesWrapper.text()).toContain('Stages 08 · Detection Proposal');
    expect(stagesWrapper.text()).toContain('Stages 09–12 · Verification & Compilation');
    expect(stagesWrapper.text()).toContain('NOT_RECORDED');
  });
});

describe('FINAL06E-R2 E2MechanismWalkthroughCard & Phase5Evaluation', () => {
  it('renders NOT_RECORDED when telemetry and abstention-origin evidence are absent', () => {
    const wrapper = mount(E2MechanismWalkthroughCard, {
      props: {
        run: { id: 'r1', status: 'ABSTAINED' } as any,
        e2Investigation: {
          run_status: 'ABSTAINED',
          observed_facts: null,
          behavioral_requirements: null,
          canonical_candidates: null,
          provider_telemetry: null,
        },
      },
    });
    expect(wrapper.text()).toContain('NOT_RECORDED');
    expect(wrapper.text()).toContain('Execution state is NOT_RECORDED');
  });

  it('renders confirmed preflight abstention only when explicit preflight evidence exists', () => {
    const wrapper = mount(E2MechanismWalkthroughCard, {
      props: {
        run: { id: '79907452-a8be-428e-96c4-888bf68c2159', status: 'ABSTAINED' } as any,
        e2Investigation: {
          run_status: 'ABSTAINED',
          observed_facts: [{ observation_id: 'OBS-1' }],
          behavioral_requirements: [{ req_id: 'REQ-1' }],
          canonical_candidates: [],
          feasibility: { feasibility_status: 'INSUFFICIENT_EVIDENCE', deterministic_feasible: false },
          provider_telemetry: { provider_executed: false, abstention_origin: 'PREFLIGHT_FEASIBILITY' },
        },
      },
    });
    expect(wrapper.text()).toContain('Confirmed preflight abstention');
    expect(wrapper.text()).toContain('INSUFFICIENT_EVIDENCE');
  });

  it('does not infer COMPILATION_FAILURE without explicit Stage 10 or compiler evidence and flags contradictions', () => {
    const failedWithoutCompilerEvidence = mount(E2MechanismWalkthroughCard, {
      props: {
        run: { id: 'r-fail', status: 'FAILED' } as any,
        e2Investigation: {
          run_status: 'FAILED',
          structured_selection_response: { selected_candidate_ids: ['C01'] },
          rule_id: null,
        },
      },
    });
    expect(failedWithoutCompilerEvidence.text()).not.toContain('Compilation Failure');

    const explicitStage10Failure = mount(E2MechanismWalkthroughCard, {
      props: {
        run: {
          id: 'r-comp-fail',
          status: 'FAILED',
          steps: [{ stage_name: 'RULE_COMPILED', status: 'FAILED' }],
        } as any,
        e2Investigation: {
          run_status: 'FAILED',
          structured_selection_response: { selected_candidate_ids: ['C01'] },
        },
      },
    });
    expect(explicitStage10Failure.text()).toContain('Compilation Failure');

    const contradictoryProvider = mount(E2MechanismWalkthroughCard, {
      props: {
        run: { id: 'r-contra', status: 'FAILED' } as any,
        e2Investigation: {
          run_status: 'FAILED',
          provider_telemetry: { provider_executed: false, dispatch_count: 1 },
        },
      },
    });
    expect(contradictoryProvider.text()).toContain('Contradictory execution telemetry detected');

    // FINAL06E-R4: Compilation blocked/ineligible vs skipped vs explicit Stage 10 failure vs contradiction over rule_id
    const blockedIneligible = mount(E2MechanismWalkthroughCard, {
      props: {
        run: { id: 'r-inelig', status: 'FAILED' } as any,
        e2Investigation: {
          run_status: 'FAILED',
          compilation_eligibility: { eligible: false },
        },
      },
    });
    expect(blockedIneligible.text()).toContain('Compilation Ineligible');
    expect(blockedIneligible.text()).toContain('Verification status: NOT_RECORDED');
    expect(blockedIneligible.text()).not.toContain('Compilation Failure');

    const compSkipped = mount(E2MechanismWalkthroughCard, {
      props: {
        run: {
          id: 'r-skip',
          status: 'ABSTAINED',
          steps: [{ stage_name: 'RULE_COMPILED', status: 'SKIPPED' }],
        } as any,
        e2Investigation: { run_status: 'ABSTAINED' },
      },
    });
    expect(compSkipped.text()).toContain('Compilation Skipped');

    const ruleContradictsFailedStage10 = mount(E2MechanismWalkthroughCard, {
      props: {
        run: {
          id: 'r-rule-contra',
          status: 'FAILED',
          steps: [{ stage_name: 'RULE_COMPILED', status: 'FAILED' }],
        } as any,
        e2Investigation: {
          run_status: 'FAILED',
          rule_id: 'rule-123',
        },
      },
    });
    expect(ruleContradictsFailedStage10.text()).toContain('Contradictory Evidence');
  });

  it('renders REASON_NOT_RECORDED and generic ABSTAINED in Phase 5 when preflight evidence is missing', () => {
    const wrapper = mount(Phase5Evaluation, {
      props: {
        run: { id: 'r1', status: 'ABSTAINED' },
        rule: null,
        evaluations: [],
        evaluationsState: 'NO_ACTIVE_RULE',
        replaysState: 'NO_ACTIVE_RULE',
      },
    });
    expect(wrapper.text()).toContain('ABSTAINED');
    expect(wrapper.text()).toContain('REASON_NOT_RECORDED');
    expect(wrapper.text()).not.toContain('PREFLIGHT_ABSTAINED');
  });
});

describe('FINAL06E-R2 EvaluationView Unified Selector & Compact Event Table', () => {
  it('uses execution_origin instead of authoritative_case_id heuristic and renders compact replay table', async () => {
    setActivePinia(createPinia());
    vi.spyOn(ruleService, 'list').mockResolvedValue({
      items: [
        {
          id: '5d9219d5-b8cc-5908-87b8-61db5d881c3b',
          logical_rule_id: 'LR-E2-M3-PUB_05_SPLUNK_SCHTASKS',
          title: 'Schtasks Persistence Creation Variants',
          version: 1,
          execution_origin: 'FROZEN_E2_RESEARCH_REPLAY',
          authoritative_case_id: null,
          status: 'ACTIVE',
        } as any,
      ],
      total: 1,
    } as any);
    vi.spyOn(evaluationService, 'listDatasets').mockResolvedValue({ datasets: [] } as any);

    const wrapper = mount(EvaluationView);
    await flushPromises();
    const searchInput = wrapper.find('#rule-catalog-search');
    expect(searchInput.exists()).toBe(true);
    await searchInput.trigger('focus');
    await flushPromises();

    expect(wrapper.text()).toContain('FROZEN_E2_RESEARCH_REPLAY');
    expect(wrapper.text()).not.toContain('LIVE_E2');
  });
});
