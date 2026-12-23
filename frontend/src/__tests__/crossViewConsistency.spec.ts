import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createMemoryHistory } from 'vue-router';

import RulesCatalogView from '@/views/RulesCatalogView.vue';
import GenerationRunDetailView from '@/views/GenerationRunDetailView.vue';
import EvaluationView from '@/views/EvaluationView.vue';
import Phase4Verification from '@/components/workspace/Phase4Verification.vue';
import Phase5Evaluation from '@/components/workspace/Phase5Evaluation.vue';
import ConfusionMatrix from '@/components/evaluation/ConfusionMatrix.vue';

import { ruleService } from '@/services/ruleService';
import { generationService } from '@/services/generationService';
import { evaluationService } from '@/services/evaluationService';
import { replayService } from '@/services/replayService';
import { useRulesStore } from '@/stores/rules';

import type { RuleDetailResponse, RuleListResponse, ValidationRunResponse } from '@/types/rules';
import type { GenerationRunResponse } from '@/types/generation';
import type { EvaluationRunResponse } from '@/types/evaluation';

describe('SIGMAGEN — APP-4.4E / E3-B2.3 Scoped Scientific Consistency Correction', () => {
  let router: ReturnType<typeof createRouter>;

  beforeEach(() => {
    setActivePinia(createPinia());
    router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/', component: { template: '<div>Home</div>' } },
        { path: '/rules', component: RulesCatalogView },
        { path: '/generation-runs/:runId', component: GenerationRunDetailView },
        { path: '/evaluation', component: EvaluationView },
      ],
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  // =========================================================================
  // TASK A: Phase 4 Stage 9 Provenance & Compilation Policy (E3-B2.3.2)
  // =========================================================================
  describe('Task A: Phase 4 Stage 9 Provenance & Compilation Policy (E3-B2.3.2)', () => {
    const baseTestRule = {
      id: 'rule-test-001',
      logical_rule_id: 'LR-TEST-001',
      version: 1,
      title: 'Test Rule',
      level: 'high',
      status: 'ACTIVE',
      artifact_sha256: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
      authoritative_case_id: 'case_01',
      created_at: '2026-11-05T12:00:00Z',
      sigma_yaml: 'title: Test Rule\nlogsource:\n  category: process_creation\ndetection:\n  condition: selection',
      manifest: { ticket_id: null },
      generation_run_id: null,
      detection_specification_id: null,
      artifact_path: 'outputs/rules/rule.yaml',
      validations: [],
      translations: [],
    };

    it('P1: Trace-only ACCEPTED yields NOT_RECORDED official spec, COMPILATION_STATUS_NOT_RECORDED, and contextual trace only', () => {
      const runP1 = {
        id: 'run-trace-only-001',
        steps: [],
      };
      const ruleP1 = {
        id: 'rule-trace-only-001',
        manifest: {},
      };
      const traceP1 = {
        validation: {
          validation_status: 'ACCEPTED',
          sigma_compilation_blocked: false,
        },
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: runP1 as any,
          rule: ruleP1 as any,
          validations: [],
          translations: [],
          researchTrace: traceP1 as any,
        },
      });

      const specChip = wrapper.find('[data-testid="spec-verification-chip"]');
      expect(specChip.exists()).toBe(true);
      expect(specChip.text()).toContain('NOT_RECORDED');
      expect(specChip.text()).not.toContain('ACCEPTED');

      const gateOutcome = wrapper.find('[data-testid="compilation-gate-outcome"]');
      expect(gateOutcome.exists()).toBe(true);
      expect(gateOutcome.text()).toBe('COMPILATION_STATUS_NOT_RECORDED');
      expect(gateOutcome.text()).not.toContain('COMPILATION_PERMITTED');

      expect(wrapper.text()).toContain('Contextual Research Trace: ACCEPTED');
      const contextualPanel = wrapper.find('[data-testid="contextual-research-trace-panel"]');
      expect(contextualPanel.exists()).toBe(true);
      expect(contextualPanel.text()).toContain('Diagnostic evidence from run-level research context only');
    });

    it('P2: Trace-only REJECTED yields NOT_RECORDED official spec and COMPILATION_STATUS_NOT_RECORDED', () => {
      const runP2 = {
        id: 'run-trace-only-002',
        steps: [],
      };
      const ruleP2 = {
        id: 'rule-trace-only-002',
        manifest: {},
      };
      const traceP2 = {
        validation: {
          validation_status: 'REJECTED',
          sigma_compilation_blocked: true,
        },
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: runP2 as any,
          rule: ruleP2 as any,
          validations: [],
          translations: [],
          researchTrace: traceP2 as any,
        },
      });

      const specChip = wrapper.find('[data-testid="spec-verification-chip"]');
      expect(specChip.exists()).toBe(true);
      expect(specChip.text()).toContain('NOT_RECORDED');
      expect(specChip.text()).not.toContain('REJECTED');

      const gateOutcome = wrapper.find('[data-testid="compilation-gate-outcome"]');
      expect(gateOutcome.exists()).toBe(true);
      expect(gateOutcome.text()).toBe('COMPILATION_STATUS_NOT_RECORDED');

      expect(wrapper.text()).toContain('Contextual Research Trace: REJECTED');
    });

    it('P3: Stage 9 ACCEPTED, block=false yields official ACCEPTED and explicit COMPILATION_PERMITTED', () => {
      const runP3 = {
        id: 'run-p3',
        status: 'SUCCESS',
        steps: [
          {
            id: 'step-09',
            generation_run_id: 'run-p3',
            stage_name: 'SPEC_VERIFIED',
            step_order: 9,
            status: 'SUCCESS',
            step_metadata: {
              validation_status: 'ACCEPTED',
              sigma_compilation_blocked: false,
            },
          },
        ],
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: runP3 as any,
          rule: baseTestRule as any,
          validations: [],
          translations: [],
          researchTrace: null,
        },
      });

      const specChip = wrapper.find('[data-testid="spec-verification-chip"]');
      expect(specChip.text()).toContain('ACCEPTED');

      const gateOutcome = wrapper.find('[data-testid="compilation-gate-outcome"]');
      expect(gateOutcome.text()).toBe('COMPILATION_PERMITTED');
      expect(wrapper.find('[data-testid="compilation-policy-derived-note"]').exists()).toBe(false);
      expect(wrapper.find('[data-testid="stage9-metadata-contradiction-notice"]').exists()).toBe(false);
    });

    it('P4: Stage 9 ACCEPTED, block missing yields official ACCEPTED, COMPILATION_PERMITTED_POLICY_DERIVED, and explanatory note', () => {
      const runP4 = {
        id: 'run-p4',
        status: 'SUCCESS',
        steps: [
          {
            id: 'step-09',
            generation_run_id: 'run-p4',
            stage_name: 'SPEC_VERIFIED',
            step_order: 9,
            status: 'SUCCESS',
            step_metadata: {
              validation_status: 'ACCEPTED',
            },
          },
        ],
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: runP4 as any,
          rule: baseTestRule as any,
          validations: [],
          translations: [],
          researchTrace: null,
        },
      });

      const specChip = wrapper.find('[data-testid="spec-verification-chip"]');
      expect(specChip.text()).toContain('ACCEPTED');

      const gateOutcome = wrapper.find('[data-testid="compilation-gate-outcome"]');
      expect(gateOutcome.text()).toBe('COMPILATION_PERMITTED_POLICY_DERIVED');

      const note = wrapper.find('[data-testid="compilation-policy-derived-note"]');
      expect(note.exists()).toBe(true);
      expect(note.text()).toContain('inferred from the persisted accepted specification under UI policy');
      expect(note.text()).toContain('no explicit sigma_compilation_blocked=false field was recorded');
    });

    it('P5: Stage 9 ACCEPTED, block=null yields COMPILATION_PERMITTED_POLICY_DERIVED and explanatory note', () => {
      const runP5 = {
        id: 'run-p5',
        status: 'SUCCESS',
        steps: [
          {
            id: 'step-09',
            generation_run_id: 'run-p5',
            stage_name: 'SPEC_VERIFIED',
            step_order: 9,
            status: 'SUCCESS',
            step_metadata: {
              validation_status: 'ACCEPTED',
              sigma_compilation_blocked: null,
            },
          },
        ],
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: runP5 as any,
          rule: baseTestRule as any,
          validations: [],
          translations: [],
          researchTrace: null,
        },
      });

      expect(wrapper.find('[data-testid="spec-verification-chip"]').text()).toContain('ACCEPTED');
      expect(wrapper.find('[data-testid="compilation-gate-outcome"]').text()).toBe('COMPILATION_PERMITTED_POLICY_DERIVED');
      expect(wrapper.find('[data-testid="compilation-policy-derived-note"]').exists()).toBe(true);
    });

    it('P6: Stage 9 ACCEPTED, block=true yields official ACCEPTED, blocked compilation, and contradiction notice', () => {
      const runP6 = {
        id: 'run-p6',
        status: 'SUCCESS',
        steps: [
          {
            id: 'step-09',
            generation_run_id: 'run-p6',
            stage_name: 'SPEC_VERIFIED',
            step_order: 9,
            status: 'SUCCESS',
            step_metadata: {
              validation_status: 'ACCEPTED',
              sigma_compilation_blocked: true,
            },
          },
        ],
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: runP6 as any,
          rule: baseTestRule as any,
          validations: [],
          translations: [],
          researchTrace: null,
        },
      });

      expect(wrapper.find('[data-testid="spec-verification-chip"]').text()).toContain('ACCEPTED');
      expect(wrapper.find('[data-testid="compilation-gate-outcome"]').text()).toBe('SIGMA_COMPILATION_BLOCKED_BY_STAGE_9');

      const notice = wrapper.find('[data-testid="stage9-metadata-contradiction-notice"]');
      expect(notice.exists()).toBe(true);
      expect(notice.text()).toContain('STAGE 9 METADATA CONTRADICTION');
      expect(notice.text()).toContain('ACCEPTED');
      expect(notice.text()).toContain('sigma_compilation_blocked: true');
    });

    it('P7: Stage 9 REJECTED, block=false yields official REJECTED, blocked compilation, and contradiction notice', () => {
      const runP7 = {
        id: 'run-p7',
        status: 'FAILED',
        steps: [
          {
            id: 'step-09',
            generation_run_id: 'run-p7',
            stage_name: 'SPEC_VERIFIED',
            step_order: 9,
            status: 'FAILED',
            step_metadata: {
              validation_status: 'REJECTED',
              sigma_compilation_blocked: false,
              failure_category: 'SCHEMA_VIOLATION',
            },
          },
        ],
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: runP7 as any,
          rule: baseTestRule as any,
          validations: [],
          translations: [],
          researchTrace: null,
        },
      });

      expect(wrapper.find('[data-testid="spec-verification-chip"]').text()).toContain('REJECTED');
      expect(wrapper.find('[data-testid="compilation-gate-outcome"]').text()).toBe('SIGMA_COMPILATION_BLOCKED_BY_STAGE_9');

      const notice = wrapper.find('[data-testid="stage9-metadata-contradiction-notice"]');
      expect(notice.exists()).toBe(true);
      expect(notice.text()).toContain('STAGE 9 METADATA CONTRADICTION');
      expect(notice.text()).toContain('REJECTED');
      expect(notice.text()).toContain('sigma_compilation_blocked: false');
    });

    it('P8: Stage 9 NEEDS_REVISION, block=false yields official NEEDS_REVISION and blocked compilation', () => {
      const runP8 = {
        id: 'run-p8',
        status: 'FAILED',
        steps: [
          {
            id: 'step-09',
            generation_run_id: 'run-p8',
            stage_name: 'SPEC_VERIFIED',
            step_order: 9,
            status: 'FAILED',
            step_metadata: {
              validation_status: 'NEEDS_REVISION',
              sigma_compilation_blocked: false,
            },
          },
        ],
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: runP8 as any,
          rule: baseTestRule as any,
          validations: [],
          translations: [],
          researchTrace: null,
        },
      });

      expect(wrapper.find('[data-testid="spec-verification-chip"]').text()).toContain('NEEDS_REVISION');
      expect(wrapper.find('[data-testid="compilation-gate-outcome"]').text()).toBe('SIGMA_COMPILATION_BLOCKED_BY_STAGE_9');
    });

    it('P9: Stage 9 FAILED, block=false yields contract-correct negative status and blocked compilation', () => {
      const runP9 = {
        id: 'run-p9',
        status: 'FAILED',
        steps: [
          {
            id: 'step-09',
            generation_run_id: 'run-p9',
            stage_name: 'SPEC_VERIFIED',
            step_order: 9,
            status: 'FAILED',
            step_metadata: {
              validation_status: 'FAILED',
              sigma_compilation_blocked: false,
            },
          },
        ],
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: runP9 as any,
          rule: baseTestRule as any,
          validations: [],
          translations: [],
          researchTrace: null,
        },
      });

      expect(wrapper.find('[data-testid="spec-verification-chip"]').text()).toContain('NOT_RECORDED');
      expect(wrapper.find('[data-testid="compilation-gate-outcome"]').text()).toBe('SIGMA_COMPILATION_BLOCKED_BY_STAGE_9');
    });

    it('P10: Stage 9 ACCEPTED, trace REJECTED preserves Stage 9 authority and policy-derived permission', () => {
      const runP10 = {
        id: 'run-p10',
        status: 'SUCCESS',
        steps: [
          {
            id: 'step-09',
            generation_run_id: 'run-p10',
            stage_name: 'SPEC_VERIFIED',
            step_order: 9,
            status: 'SUCCESS',
            step_metadata: {
              validation_status: 'ACCEPTED',
            },
          },
        ],
      };
      const traceP10 = {
        validation: {
          validation_status: 'REJECTED',
          sigma_compilation_blocked: true,
        },
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: runP10 as any,
          rule: baseTestRule as any,
          validations: [],
          translations: [],
          researchTrace: traceP10 as any,
        },
      });

      expect(wrapper.find('[data-testid="spec-verification-chip"]').text()).toContain('ACCEPTED');
      expect(wrapper.find('[data-testid="compilation-gate-outcome"]').text()).toBe('COMPILATION_PERMITTED_POLICY_DERIVED');
      expect(wrapper.find('[data-testid="trace-disagreement-notice"]').exists()).toBe(true);
    });

    it('P11: Stage 9 REJECTED, trace ACCEPTED retains authoritative REJECTED and blocks compilation', () => {
      const runP11 = {
        id: 'run-p11',
        status: 'FAILED',
        steps: [
          {
            id: 'step-09',
            generation_run_id: 'run-p11',
            stage_name: 'SPEC_VERIFIED',
            step_order: 9,
            status: 'FAILED',
            step_metadata: {
              validation_status: 'REJECTED',
            },
          },
        ],
      };
      const traceP11 = {
        trace_id: 'trace-p11',
        validation: {
          validation_status: 'ACCEPTED',
          sigma_compilation_blocked: false,
        },
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: runP11 as any,
          rule: baseTestRule as any,
          validations: [],
          translations: [],
          researchTrace: traceP11 as any,
        },
      });

      expect(wrapper.find('[data-testid="spec-verification-chip"]').text()).toContain('REJECTED');
      expect(wrapper.find('[data-testid="compilation-gate-outcome"]').text()).toBe('SIGMA_COMPILATION_BLOCKED_BY_STAGE_9');
      expect(wrapper.find('[data-testid="trace-disagreement-notice"]').exists()).toBe(true);
    });

    it('P12: Persisted specification ACCEPTED, Stage 9 absent yields official ACCEPTED and COMPILATION_PERMITTED_POLICY_DERIVED', () => {
      const runP12 = {
        id: 'run-p12',
        status: 'SUCCESS',
        detection_specification: {
          id: 'spec-p12',
          validation_status: 'ACCEPTED',
        },
        steps: [],
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: runP12 as any,
          rule: baseTestRule as any,
          validations: [],
          translations: [],
          researchTrace: null,
        },
      });

      expect(wrapper.find('[data-testid="spec-verification-chip"]').text()).toContain('ACCEPTED');
      expect(wrapper.find('[data-testid="compilation-gate-outcome"]').text()).toBe('COMPILATION_PERMITTED_POLICY_DERIVED');
    });

    it('P13: Manifest ACCEPTED, Stage 9 absent yields official ACCEPTED with policy-derived permission', () => {
      const ruleP13 = {
        ...baseTestRule,
        manifest: { spec_verification_status: 'ACCEPTED' },
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: null,
          rule: ruleP13 as any,
          validations: [],
          translations: [],
          researchTrace: null,
        },
      });

      expect(wrapper.find('[data-testid="spec-verification-chip"]').text()).toContain('ACCEPTED');
      expect(wrapper.find('[data-testid="compilation-gate-outcome"]').text()).toBe('COMPILATION_PERMITTED_POLICY_DERIVED');
    });

    it('P14: Mismatched Stage 9 run ID is ignored and yields NOT_RECORDED and COMPILATION_STATUS_NOT_RECORDED', () => {
      const runP14 = {
        id: 'run-current-p14',
        status: 'SUCCESS',
        steps: [
          {
            id: 'step-09',
            generation_run_id: 'run-OTHER-999',
            stage_name: 'SPEC_VERIFIED',
            step_order: 9,
            status: 'FAILED',
            step_metadata: {
              validation_status: 'ACCEPTED',
              sigma_compilation_blocked: false,
            },
          },
        ],
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: runP14 as any,
          rule: baseTestRule as any,
          validations: [],
          translations: [],
          researchTrace: null,
        },
      });

      expect(wrapper.find('[data-testid="spec-verification-chip"]').text()).toContain('NOT_RECORDED');
      expect(wrapper.find('[data-testid="compilation-gate-outcome"]').text()).toBe('COMPILATION_STATUS_NOT_RECORDED');
    });

    it('P15: No source available yields NOT_RECORDED and COMPILATION_STATUS_NOT_RECORDED', () => {
      const wrapper = mount(Phase4Verification, {
        props: {
          run: null,
          rule: baseTestRule as any,
          validations: [],
          translations: [],
          researchTrace: null,
        },
      });

      expect(wrapper.find('[data-testid="spec-verification-chip"]').text()).toContain('NOT_RECORDED');
      expect(wrapper.find('[data-testid="compilation-gate-outcome"]').text()).toBe('COMPILATION_STATUS_NOT_RECORDED');
    });

    it('C1: Existing canonical Stage 9 accepted workflow operates without regression', () => {
      const canonicalAcceptedRun = {
        id: 'run-c1',
        status: 'SUCCESS',
        steps: [
          {
            id: 'step-09',
            generation_run_id: 'run-c1',
            stage_name: 'SPEC_VERIFIED',
            step_order: 9,
            status: 'SUCCESS',
            step_metadata: {
              validation_status: 'ACCEPTED',
              sigma_compilation_blocked: false,
              allowed_schema: { required_log_sources: ['process_creation'], platforms: ['windows'] },
            },
          },
        ],
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: canonicalAcceptedRun as any,
          rule: baseTestRule as any,
          validations: [],
          translations: [],
          researchTrace: null,
        },
      });

      expect(wrapper.find('[data-testid="spec-verification-chip"]').text()).toContain('ACCEPTED');
      expect(wrapper.find('[data-testid="compilation-gate-outcome"]').text()).toBe('COMPILATION_PERMITTED');
      expect(wrapper.find('[data-testid="stage9-metadata-contradiction-notice"]').exists()).toBe(false);
    });

    it('C2: Existing canonical Stage 9 rejected workflow operates without regression', () => {
      const canonicalRejectedRun = {
        id: 'run-c2',
        status: 'FAILED',
        steps: [
          {
            id: 'step-09',
            generation_run_id: 'run-c2',
            stage_name: 'SPEC_VERIFIED',
            step_order: 9,
            status: 'FAILED',
            step_metadata: {
              validation_status: 'REJECTED',
              sigma_compilation_blocked: true,
              failure_category: 'FIELD_WHITELIST_VIOLATION',
            },
          },
        ],
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: canonicalRejectedRun as any,
          rule: baseTestRule as any,
          validations: [],
          translations: [],
          researchTrace: null,
        },
      });

      expect(wrapper.find('[data-testid="spec-verification-chip"]').text()).toContain('REJECTED');
      expect(wrapper.find('[data-testid="compilation-gate-outcome"]').text()).toBe('SIGMA_COMPILATION_BLOCKED_BY_STAGE_9');
      expect(wrapper.find('[data-testid="validator-failure-category"]').text()).toContain('FIELD_WHITELIST_VIOLATION');
      expect(wrapper.find('[data-testid="stage9-metadata-contradiction-notice"]').exists()).toBe(false);
    });
  });

  // =========================================================================
  // TASK A (E3-B2.3.3): Verified Specification Provenance & Contextual Trace Inspector
  // =========================================================================
  describe('Task A: Verified Specification Provenance (E3-B2.3.3)', () => {
    const baseTestRule = {
      id: 'rule-test-001',
      logical_rule_id: 'LR-TEST-001',
      version: 1,
      title: 'Test Rule',
      level: 'high',
      status: 'ACTIVE',
      artifact_sha256: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
      authoritative_case_id: 'case_01',
      created_at: '2026-11-05T12:00:00Z',
      sigma_yaml: 'title: Test Rule\nlogsource:\n  category: process_creation\ndetection:\n  condition: selection',
      manifest: { ticket_id: null },
      generation_run_id: null,
      detection_specification_id: null,
      artifact_path: 'outputs/rules/rule.yaml',
      validations: [],
      translations: [],
    };

    it('1. Trace-only verified_specification with trace ACCEPTED -> no Verified inspector artifact; contextual trace visible', () => {
      const run = {
        id: 'run-trace-only-001',
        steps: [],
      };
      const trace = {
        validation: {
          validation_status: 'ACCEPTED',
          verified_specification: {
            title: 'Trace-Only Detection Draft',
            id: 'trace-spec-001',
            condition: 'selection',
            spec_hash: 'trace-hash-001',
          },
        },
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: run as any,
          rule: baseTestRule as any,
          validations: [],
          translations: [],
          researchTrace: trace as any,
        },
      });

      expect(wrapper.find('[data-testid="spec-verification-chip"]').text()).toContain('NOT_RECORDED');
      expect(wrapper.find('[data-testid="verified-spec-inspector"]').exists()).toBe(false);
      expect(wrapper.find('[data-testid="verified-spec-unrecorded"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="verified-spec-unrecorded"]').text()).toContain('VERIFIED_SPECIFICATION_NOT_RECORDED');

      const traceSpecPanel = wrapper.find('[data-testid="contextual-trace-specification"]');
      expect(traceSpecPanel.exists()).toBe(true);
      expect(traceSpecPanel.text()).toContain('Contextual Research Trace Specification — not officially verified');
      expect(traceSpecPanel.text()).toContain('Trace-Only Detection Draft');
      expect(traceSpecPanel.text()).not.toContain('ACCEPTED');
    });

    it('2. Trace-only verified_specification with trace REJECTED -> no Verified inspector artifact', () => {
      const run = {
        id: 'run-trace-rej-002',
        steps: [],
      };
      const trace = {
        validation: {
          validation_status: 'REJECTED',
          verified_specification: {
            title: 'Trace Rejected Spec',
            id: 'trace-spec-002',
          },
        },
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: run as any,
          rule: baseTestRule as any,
          validations: [],
          translations: [],
          researchTrace: trace as any,
        },
      });

      expect(wrapper.find('[data-testid="verified-spec-inspector"]').exists()).toBe(false);
      expect(wrapper.find('[data-testid="verified-spec-unrecorded"]').text()).toContain('VERIFIED_SPECIFICATION_NOT_RECORDED');
      expect(wrapper.find('[data-testid="contextual-trace-specification"]').exists()).toBe(true);
    });

    it('3. Persisted run specification with Stage 9 REJECTED -> no Verified artifact', () => {
      const run = {
        id: 'run-rejected-001',
        detection_specification: {
          title: 'Rejected Persisted Draft',
          id: 'spec-rejected-001',
          validation_status: 'REJECTED',
        },
        steps: [
          {
            generation_run_id: 'run-rejected-001',
            stage_name: 'SPEC_VERIFIED',
            step_metadata: {
              validation_status: 'REJECTED',
              sigma_compilation_blocked: true,
            },
          },
        ],
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: run as any,
          rule: baseTestRule as any,
          validations: [],
          translations: [],
          researchTrace: null,
        },
      });

      expect(wrapper.find('[data-testid="spec-verification-chip"]').text()).toContain('REJECTED');
      expect(wrapper.find('[data-testid="verified-spec-inspector"]').exists()).toBe(false);
      expect(wrapper.find('[data-testid="verified-spec-unrecorded"]').text()).toContain('VERIFIED_SPECIFICATION_NOT_RECORDED');
      expect(wrapper.find('[data-testid="compilation-gate-outcome"]').text()).toBe('SIGMA_COMPILATION_BLOCKED_BY_STAGE_9');
    });

    it('4. Persisted run specification with Stage 9 NEEDS_REVISION -> no Verified artifact', () => {
      const run = {
        id: 'run-rev-001',
        detection_specification: {
          title: 'Needs Revision Spec',
          id: 'spec-rev-001',
        },
        steps: [
          {
            generation_run_id: 'run-rev-001',
            stage_name: 'SPEC_VERIFIED',
            step_metadata: {
              validation_status: 'NEEDS_REVISION',
              sigma_compilation_blocked: false,
            },
          },
        ],
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: run as any,
          rule: baseTestRule as any,
          validations: [],
          translations: [],
          researchTrace: null,
        },
      });

      expect(wrapper.find('[data-testid="spec-verification-chip"]').text()).toContain('NEEDS_REVISION');
      expect(wrapper.find('[data-testid="verified-spec-inspector"]').exists()).toBe(false);
      expect(wrapper.find('[data-testid="verified-spec-unrecorded"]').text()).toContain('VERIFIED_SPECIFICATION_NOT_RECORDED');
    });

    it('5. Persisted run specification with Stage 9 FAILED -> no Verified artifact', () => {
      const run = {
        id: 'run-fail-001',
        detection_specification: {
          title: 'Failed Spec',
          id: 'spec-fail-001',
        },
        steps: [
          {
            generation_run_id: 'run-fail-001',
            stage_name: 'SPEC_VERIFIED',
            step_metadata: {
              validation_status: 'FAILED',
              sigma_compilation_blocked: false,
            },
          },
        ],
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: run as any,
          rule: baseTestRule as any,
          validations: [],
          translations: [],
          researchTrace: null,
        },
      });

      expect(wrapper.find('[data-testid="verified-spec-inspector"]').exists()).toBe(false);
      expect(wrapper.find('[data-testid="verified-spec-unrecorded"]').text()).toContain('VERIFIED_SPECIFICATION_NOT_RECORDED');
    });

    it('6. Stage 9 ACCEPTED + persisted verified_specification -> Verified artifact displayed', () => {
      const run = {
        id: 'run-acc-001',
        steps: [
          {
            generation_run_id: 'run-acc-001',
            stage_name: 'SPEC_VERIFIED',
            step_metadata: {
              validation_status: 'ACCEPTED',
              sigma_compilation_blocked: false,
              verified_specification: {
                id: 'spec-s9-001',
                title: 'Stage 9 Verified Specification',
                condition: 'selection_proc',
                spec_hash: 'hash-s9-001',
                validated_confidence: 0.95,
              },
            },
          },
        ],
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: run as any,
          rule: baseTestRule as any,
          validations: [],
          translations: [],
          researchTrace: null,
        },
      });

      expect(wrapper.find('[data-testid="spec-verification-chip"]').text()).toContain('ACCEPTED');
      const inspector = wrapper.find('[data-testid="verified-spec-inspector"]');
      expect(inspector.exists()).toBe(true);
      expect(inspector.text()).toContain('Verified DetectionSpecification Output (spec-s9-001)');
      expect(inspector.text()).toContain('Stage 9 Verified Specification');
      expect(inspector.text()).toContain('hash-s9-001');
      expect(wrapper.find('[data-testid="verified-spec-unrecorded"]').exists()).toBe(false);
    });

    it('7. Stage 9 ACCEPTED + persisted run.detection_specification -> Verified artifact displayed', () => {
      const run = {
        id: 'run-accepted-001',
        detection_specification: {
          id: 'spec-run-001',
          generation_run_id: 'run-accepted-001',
          title: 'Accepted Persisted Specification',
          condition: 'selection_all',
          spec_hash: 'hash-run-001',
          validated_confidence: 0.92,
        },
        steps: [
          {
            generation_run_id: 'run-accepted-001',
            stage_name: 'SPEC_VERIFIED',
            step_metadata: {
              validation_status: 'ACCEPTED',
              sigma_compilation_blocked: false,
            },
          },
        ],
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: run as any,
          rule: baseTestRule as any,
          validations: [],
          translations: [],
          researchTrace: null,
        },
      });

      expect(wrapper.find('[data-testid="spec-verification-chip"]').text()).toContain('ACCEPTED');
      const inspector = wrapper.find('[data-testid="verified-spec-inspector"]');
      expect(inspector.exists()).toBe(true);
      expect(inspector.text()).toContain('Accepted Persisted Specification');
      expect(inspector.text()).toContain('hash-run-001');
    });

    it('8. Stage 9 ACCEPTED + only trace specification -> no Verified artifact; contextual panel visible', () => {
      const run = {
        id: 'run-accepted-trace-only',
        steps: [
          {
            generation_run_id: 'run-accepted-trace-only',
            stage_name: 'SPEC_VERIFIED',
            step_metadata: {
              validation_status: 'ACCEPTED',
              sigma_compilation_blocked: false,
            },
          },
        ],
      };
      const trace = {
        validation: {
          validation_status: 'ACCEPTED',
          verified_specification: {
            title: 'Trace Spec Only',
            id: 'trace-only-id',
          },
        },
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: run as any,
          rule: baseTestRule as any,
          validations: [],
          translations: [],
          researchTrace: trace as any,
        },
      });

      expect(wrapper.find('[data-testid="spec-verification-chip"]').text()).toContain('ACCEPTED');
      expect(wrapper.find('[data-testid="verified-spec-inspector"]').exists()).toBe(false);
      expect(wrapper.find('[data-testid="verified-spec-unrecorded"]').text()).toContain('VERIFIED_SPECIFICATION_NOT_RECORDED');
      expect(wrapper.find('[data-testid="contextual-trace-specification"]').text()).toContain('Trace Spec Only');
    });

    it('9. Stage 9 ACCEPTED + persisted and trace specifications -> verified panel shows only persisted artifact', () => {
      const run = {
        id: 'run-dual-001',
        detection_specification: {
          id: 'spec-official-dual',
          generation_run_id: 'run-dual-001',
          title: 'Official Persisted Spec',
          spec_hash: 'official-hash-dual',
        },
        steps: [
          {
            generation_run_id: 'run-dual-001',
            stage_name: 'SPEC_VERIFIED',
            step_metadata: {
              validation_status: 'ACCEPTED',
              sigma_compilation_blocked: false,
            },
          },
        ],
      };
      const trace = {
        validation: {
          validation_status: 'ACCEPTED',
          verified_specification: {
            title: 'Diagnostic Trace Spec',
            id: 'trace-dual-id',
            spec_hash: 'trace-dual-hash',
          },
        },
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: run as any,
          rule: baseTestRule as any,
          validations: [],
          translations: [],
          researchTrace: trace as any,
        },
      });

      const verifiedInspector = wrapper.find('[data-testid="verified-spec-inspector"]');
      expect(verifiedInspector.exists()).toBe(true);
      expect(verifiedInspector.text()).toContain('Official Persisted Spec');
      expect(verifiedInspector.text()).not.toContain('Diagnostic Trace Spec');

      const traceInspector = wrapper.find('[data-testid="contextual-trace-specification"]');
      expect(traceInspector.exists()).toBe(true);
      expect(traceInspector.text()).toContain('Diagnostic Trace Spec');
      expect(traceInspector.text()).not.toContain('Official Persisted Spec');
    });

    it('10. Stage 9 ACCEPTED without any specification artifact -> neutral missing-evidence message', () => {
      const run = {
        id: 'run-no-spec-001',
        steps: [
          {
            generation_run_id: 'run-no-spec-001',
            stage_name: 'SPEC_VERIFIED',
            step_metadata: {
              validation_status: 'ACCEPTED',
              sigma_compilation_blocked: false,
            },
          },
        ],
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: run as any,
          rule: baseTestRule as any,
          validations: [],
          translations: [],
          researchTrace: null,
        },
      });

      expect(wrapper.find('[data-testid="spec-verification-chip"]').text()).toContain('ACCEPTED');
      expect(wrapper.find('[data-testid="verified-spec-inspector"]').exists()).toBe(false);
      expect(wrapper.find('[data-testid="verified-spec-unrecorded"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="verified-spec-unrecorded"]').text()).toContain('VERIFIED_SPECIFICATION_NOT_RECORDED');
    });

    it('11. No Stage 9 but persisted specification with non-ACCEPTED status -> no Verified artifact', () => {
      const run = {
        id: 'run-draft-only-001',
        detection_specification: {
          id: 'spec-draft-001',
          generation_run_id: 'run-draft-only-001',
          title: 'Draft Unverified Spec',
          validation_status: 'DRAFT',
        },
        steps: [],
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: run as any,
          rule: baseTestRule as any,
          validations: [],
          translations: [],
          researchTrace: null,
        },
      });

      expect(wrapper.find('[data-testid="spec-verification-chip"]').text()).toContain('NOT_RECORDED');
      expect(wrapper.find('[data-testid="verified-spec-inspector"]').exists()).toBe(false);
      expect(wrapper.find('[data-testid="verified-spec-unrecorded"]').text()).toContain('VERIFIED_SPECIFICATION_NOT_RECORDED');
    });

    it('12. Mismatched Stage 9 generation_run_id -> no ungrounded verified artifact', () => {
      const run = {
        id: 'run-owner-001',
        detection_specification: {
          id: 'spec-mismatch-001',
          generation_run_id: 'run-OTHER-999',
          title: 'Mismatched Spec',
        },
        steps: [
          {
            generation_run_id: 'run-OTHER-999',
            stage_name: 'SPEC_VERIFIED',
            step_metadata: {
              validation_status: 'ACCEPTED',
              sigma_compilation_blocked: false,
              verified_specification: {
                id: 'spec-s9-mismatch',
                generation_run_id: 'run-OTHER-999',
                title: 'Mismatched S9 Spec',
              },
            },
          },
        ],
      };

      const wrapper = mount(Phase4Verification, {
        props: {
          run: run as any,
          rule: baseTestRule as any,
          validations: [],
          translations: [],
          researchTrace: null,
        },
      });

      expect(wrapper.find('[data-testid="spec-verification-chip"]').text()).toContain('NOT_RECORDED');
      expect(wrapper.find('[data-testid="verified-spec-inspector"]').exists()).toBe(false);
      expect(wrapper.find('[data-testid="verified-spec-unrecorded"]').text()).toContain('VERIFIED_SPECIFICATION_NOT_RECORDED');
    });
  });

  // =========================================================================
  // TASK B: RulesCatalogView.vue Identifier Integrity
  // =========================================================================
  describe('Task B: RulesCatalogView Identifier Integrity', () => {
    const mockRuleBase: RuleDetailResponse = {
      id: 'rule-uuid-target-b',
      logical_rule_id: 'LR-TEST-002',
      version: 1,
      title: 'Target Test Rule B',
      level: 'high',
      status: 'ACTIVE',
      artifact_sha256: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
      authoritative_case_id: 'case_01',
      created_at: '2026-11-05T12:00:00Z',
      sigma_yaml: 'title: Target Test Rule B\nlogsource:\n  category: process_creation\ndetection:\n  condition: selection',
      manifest: { ticket_id: null },
      generation_run_id: null,
      detection_specification_id: null,
      artifact_path: 'outputs/rules/rule.yaml',
      validations: [],
      translations: [],
    };

    const mockRuleList: RuleListResponse = {
      items: [
        {
          id: mockRuleBase.id,
          logical_rule_id: mockRuleBase.logical_rule_id,
          version: mockRuleBase.version,
          title: mockRuleBase.title,
          level: mockRuleBase.level,
          status: mockRuleBase.status,
          artifact_sha256: mockRuleBase.artifact_sha256,
          authoritative_case_id: mockRuleBase.authoritative_case_id,
          created_at: mockRuleBase.created_at,
        },
      ],
      total: 1,
      limit: 10,
      offset: 0,
    };

    async function mountCatalogWithRule(rule: RuleDetailResponse) {
      setActivePinia(createPinia());
      const store = useRulesStore();
      store.selectedRule = rule;
      store.selectedRuleId = rule.id;

      vi.spyOn(ruleService, 'list').mockResolvedValue(mockRuleList);
      vi.spyOn(ruleService, 'get').mockResolvedValue(rule);
      vi.spyOn(ruleService, 'getValidations').mockResolvedValue([]);
      vi.spyOn(ruleService, 'getTranslations').mockResolvedValue([]);

      await router.push('/rules');
      await router.isReady();

      const wrapper = mount(RulesCatalogView, {
        global: {
          plugins: [router],
          stubs: {
            RouterLink: {
              template: '<a><slot /></a>',
            },
          },
        },
      });
      await flushPromises();

      // Trigger workspace load explicitly to populate drawer
      await store.loadRuleWorkspace(rule.id);
      await flushPromises();

      return wrapper;
    }

    it('B1: missing / null generation_run_id displays NOT_RECORDED, never RUN-342', async () => {
      const ruleNullRun = { ...mockRuleBase, generation_run_id: null };
      const wrapper = await mountCatalogWithRule(ruleNullRun);
      const text = wrapper.text();
      expect(text).not.toContain('RUN-342');
      expect(text).toContain('NOT_RECORDED');
    });

    it('B2: empty string generation_run_id displays NOT_RECORDED, never RUN-342', async () => {
      const ruleEmptyRun = { ...mockRuleBase, generation_run_id: '   ' };
      const wrapper = await mountCatalogWithRule(ruleEmptyRun);
      const text = wrapper.text();
      expect(text).not.toContain('RUN-342');
      expect(text).toContain('NOT_RECORDED');
    });

    it('B3: persisted UUID is displayed without fabricating a RUN- prefix', async () => {
      const persistedUuid = '6ba7b810-9dad-11d1-80b4-00c04fd430c8';
      const ruleWithUuid = { ...mockRuleBase, generation_run_id: persistedUuid };
      const wrapper = await mountCatalogWithRule(ruleWithUuid);
      const text = wrapper.text();

      // Does not fabricate RUN-6BA7 or RUN-342
      expect(text).not.toContain('RUN-6BA7');
      expect(text).not.toContain('RUN-342');
      // Preserves shortened UUID format
      expect(text).toContain('6ba7b810...');
    });

    it('B4: authoritative business ID starting with RUN- is preserved as-is', async () => {
      const businessId = 'RUN-PROD-2026-A1';
      const ruleWithBusinessId = { ...mockRuleBase, generation_run_id: businessId };
      const wrapper = await mountCatalogWithRule(ruleWithBusinessId);
      expect(wrapper.text()).toContain('RUN-PROD-2026-A1');
    });
  });

  // =========================================================================
  // TASK C: EvaluationView.vue Scientific Governance & Cross-View Parity
  // =========================================================================
  describe('Task C: EvaluationView Scientific Governance & Parity', () => {
    const baseEval: EvaluationRunResponse = {
      id: 'eval-uuid-001',
      rule_id: 'rule-uuid-target-a',
      evaluation_status: 'EVALUATED',
      ground_truth_status: 'AVAILABLE',
      benchmark_type: 'CONTROLLED_BENCHMARK',
      leakage_status: 'CLEAN',
      tp: 10,
      fp: 2,
      tn: 50,
      fn: 3,
      precision: 0.8333,
      recall: 0.7692,
      f1_score: 0.8,
      false_positive_rate: 0.0385,
      evidence_card_json: { test: true },
      evaluated_at: '2026-11-05T12:00:00Z',
    };

    async function mountEvaluation(evals: EvaluationRunResponse[]) {
      setActivePinia(createPinia());
      vi.spyOn(replayService, 'listForRule').mockResolvedValue([]);
      vi.spyOn(evaluationService, 'listForRule').mockResolvedValue(evals);

      await router.push('/evaluation?rule_id=rule-uuid-target-a&tab=evaluation');
      await router.isReady();

      const wrapper = mount(EvaluationView, {
        global: { plugins: [router], stubs: { RouterLink: true } },
      });
      await flushPromises();
      return wrapper;
    }

    it('C1: evaluation_status = FAILED with complete counts yields EVALUATION_FAILED badge and withholds metrics', async () => {
      const evalFailedWithCounts: EvaluationRunResponse = {
        ...baseEval,
        evaluation_status: 'FAILED',
        tp: 10,
        fp: 2,
        tn: 50,
        fn: 3,
      };

      const wrapper = await mountEvaluation([evalFailedWithCounts]);
      expect(wrapper.text()).toContain('EVALUATION_FAILED');
      expect(wrapper.text()).not.toContain('EVALUATION_COMPLETED');
      expect(wrapper.text()).toContain('METRIC PRESENTATION WITHHELD');
      expect(wrapper.find('.metrics-quad-grid').exists()).toBe(false);
    });

    it('C2: evaluation_status = PARTIALLY_EVALUATED with complete counts yields EVALUATION_INCOMPLETE badge and withholds metrics', async () => {
      const evalPartialWithCounts: EvaluationRunResponse = {
        ...baseEval,
        evaluation_status: 'PARTIALLY_EVALUATED',
        tp: 10,
        fp: 2,
        tn: 50,
        fn: 3,
      };

      const wrapper = await mountEvaluation([evalPartialWithCounts]);
      expect(wrapper.text()).toContain('EVALUATION_INCOMPLETE');
      expect(wrapper.text()).not.toContain('EVALUATION_COMPLETED');
      expect(wrapper.text()).toContain('METRIC PRESENTATION WITHHELD');
      expect(wrapper.find('.metrics-quad-grid').exists()).toBe(false);
    });

    it('C3: negative, fractional, NaN, or Infinity counts fail eligibility and yield INCOMPLETE_EVALUATION_COUNTS', async () => {
      // 1. Negative count
      const evalNeg = { ...baseEval, tp: -5 };
      const wrapperNeg = await mountEvaluation([evalNeg]);
      expect(wrapperNeg.text()).toContain('INCOMPLETE_EVALUATION_COUNTS');
      expect(wrapperNeg.find('.metrics-quad-grid').exists()).toBe(false);

      // 2. Fractional count
      const evalFrac = { ...baseEval, tp: 2.5 };
      const wrapperFrac = await mountEvaluation([evalFrac]);
      expect(wrapperFrac.text()).toContain('INCOMPLETE_EVALUATION_COUNTS');
      expect(wrapperFrac.find('.metrics-quad-grid').exists()).toBe(false);

      // 3. NaN count
      const evalNan = { ...baseEval, tp: NaN };
      const wrapperNan = await mountEvaluation([evalNan]);
      expect(wrapperNan.text()).toContain('INCOMPLETE_EVALUATION_COUNTS');
      expect(wrapperNan.find('.metrics-quad-grid').exists()).toBe(false);

      // 4. Infinity count
      const evalInf = { ...baseEval, tp: Infinity };
      const wrapperInf = await mountEvaluation([evalInf]);
      expect(wrapperInf.text()).toContain('INCOMPLETE_EVALUATION_COUNTS');
      expect(wrapperInf.find('.metrics-quad-grid').exists()).toBe(false);
    });

    it('C4: dataset_name present but benchmark_type missing yields DATASET_METADATA_INCOMPLETE', async () => {
      const evalMissingBenchmarkWithDatasetName: any = {
        ...baseEval,
        benchmark_type: '',
        dataset_name: 'test_dataset_v1',
      };

      const wrapper = await mountEvaluation([evalMissingBenchmarkWithDatasetName]);
      expect(wrapper.text()).toContain('DATASET_METADATA_INCOMPLETE');
      expect(wrapper.text()).not.toContain('DATASET_NOT_RECORDED');
    });

    it('C5: dataset_name and benchmark_type both missing yields DATASET_NOT_RECORDED', async () => {
      const evalMissingBoth: any = {
        ...baseEval,
        benchmark_type: '',
        dataset_name: undefined,
      };

      const wrapper = await mountEvaluation([evalMissingBoth]);
      expect(wrapper.text()).toContain('DATASET_NOT_RECORDED');
      expect(wrapper.text()).not.toContain('DATASET_METADATA_INCOMPLETE');
    });

    it('C6: Cross-view parity between EvaluationView and Phase5Evaluation on identical fixture', async () => {
      // Mount EvaluationView
      const wrapperEvalView = await mountEvaluation([baseEval]);

      // Mount Phase5Evaluation with equivalent props
      const wrapperPhase5 = mount(Phase5Evaluation, {
        props: {
          run: { id: 'run-001', steps: [] } as any,
          rule: { id: 'rule-uuid-target-a' } as any,
          evaluations: [baseEval] as any,
        },
        global: {
          stubs: { RouterLink: true },
        },
      });
      await flushPromises();

      // Both views must report ground truth as AVAILABLE
      expect(wrapperEvalView.text()).not.toContain('GROUND TRUTH UNAVAILABLE');
      expect(wrapperPhase5.text()).not.toContain('GROUND TRUTH UNAVAILABLE');

      // Both views must render ConfusionMatrix
      expect(wrapperEvalView.findComponent(ConfusionMatrix).exists()).toBe(true);
      expect(wrapperPhase5.findComponent(ConfusionMatrix).exists()).toBe(true);

      // Both views compute precision (EvaluationView in 4-decimal format, Phase5 in percentage)
      expect(wrapperEvalView.text()).toContain('0.8333');
      expect(wrapperPhase5.text()).toContain('83.3%');
    });
  });

  // =========================================================================
  // TASK D: GenerationRunDetailView.vue Stage 11 Parser Evidence
  // =========================================================================
  describe('Task D: GenerationRunDetailView Stage 11 Parser Evidence', () => {
    const baseRun: GenerationRunResponse = {
      id: 'gen-run-uuid-001',
      ticket_id: 'TC-001',
      mode: 'LIVE_GENERATION',
      status: 'COMPLETED',
      current_stage: 'RULE_VALIDATED',
      research_checkpoint: 'CHECKPOINT_COMPLETED',
      authoritative_case_id: 'case_01',
      generation_architecture: 'TWO_PHASE_HYBRID',
      error_code: null,
      safe_error_message: null,
      started_at: '2026-11-05T12:00:00Z',
      completed_at: '2026-11-05T12:00:10Z',
      steps: [],
      evidence_snapshot: null,
      detection_specification: null,
    };

    async function mountRunDetail(steps: any[]) {
      setActivePinia(createPinia());
      const run: GenerationRunResponse = {
        ...baseRun,
        steps,
      };
      vi.spyOn(generationService, 'get').mockResolvedValue(run);
      vi.spyOn(generationService, 'listRuns').mockResolvedValue({
        items: [run],
        total: 1,
        limit: 10,
        offset: 0,
      });

      await router.push('/generation-runs/gen-run-uuid-001');
      await router.isReady();

      const wrapper = mount(GenerationRunDetailView, {
        global: { plugins: [router], stubs: { RouterLink: true } },
      });
      await flushPromises();

      // Activate Validation Summary tab
      const valTabBtn = wrapper.findAll('button[role="tab"]').find((w) => w.text().includes('Validation Summary'));
      if (valTabBtn) {
        await valTabBtn.trigger('click');
        await flushPromises();
      }

      return wrapper;
    }

    it('D1: Stage 11 exists, parser_status absent displays "Parser status not recorded" and does not claim AST Parser Verified', async () => {
      const step11WithoutParser = {
        id: 'step-11',
        generation_run_id: baseRun.id,
        stage_name: 'RULE_VALIDATED',
        step_order: 11,
        status: 'SUCCESS',
        execution_mode: 'EXECUTED',
        duration_ms: 100,
        source_artifact_path: 'validation.json',
        source_artifact_sha256: 'sha-val',
        step_metadata: {
          conformance_status: 'CONFORMANCE_VERIFIED',
          // parser_status and pysigma_valid omitted!
        },
        created_at: '2026-11-05T12:00:05Z',
      };

      const wrapper = await mountRunDetail([step11WithoutParser]);
      expect(wrapper.text()).toContain('Parser status not recorded');
      expect(wrapper.text()).not.toContain('AST Parser Verified');
      expect(wrapper.find('[data-testid="tab-overall-conformance"]').text()).toBe('CONFORMANCE_VERIFIED');
    });

    it('D2: Stage 11 explicit parser_status: PASS displays "Parser: PASS"', async () => {
      const step11WithParserPass = {
        id: 'step-11',
        generation_run_id: baseRun.id,
        stage_name: 'RULE_VALIDATED',
        step_order: 11,
        status: 'SUCCESS',
        execution_mode: 'EXECUTED',
        duration_ms: 100,
        source_artifact_path: 'validation.json',
        source_artifact_sha256: 'sha-val',
        step_metadata: {
          conformance_status: 'CONFORMANCE_VERIFIED',
          parser_status: 'PASS',
          pysigma_valid: true,
        },
        created_at: '2026-11-05T12:00:05Z',
      };

      const wrapper = await mountRunDetail([step11WithParserPass]);
      expect(wrapper.text()).toContain('Parser: PASS');
      expect(wrapper.text()).not.toContain('AST Parser Verified');
    });

    it('D3: Stage 11 failed with parser_status missing displays "Parser status not recorded"', async () => {
      const step11Failed = {
        id: 'step-11',
        generation_run_id: baseRun.id,
        stage_name: 'RULE_VALIDATED',
        step_order: 11,
        status: 'FAILED',
        execution_mode: 'EXECUTED',
        duration_ms: 100,
        source_artifact_path: 'validation.json',
        source_artifact_sha256: 'sha-val',
        step_metadata: {
          conformance_status: 'CONFORMANCE_FAILED',
        },
        created_at: '2026-11-05T12:00:05Z',
      };

      const wrapper = await mountRunDetail([step11Failed]);
      expect(wrapper.text()).toContain('Parser status not recorded');
      expect(wrapper.text()).not.toContain('AST Parser Verified');
    });

    it('D4: Stage 11 missing entirely displays "Stage not evaluated"', async () => {
      const wrapper = await mountRunDetail([]);
      expect(wrapper.text()).toContain('Stage not evaluated');
      expect(wrapper.text()).not.toContain('AST Parser Verified');
    });
  });
});
