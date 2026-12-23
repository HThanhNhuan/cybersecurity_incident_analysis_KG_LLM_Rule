import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createMemoryHistory } from 'vue-router';
import Phase4Verification from '@/components/workspace/Phase4Verification.vue';
import RuleDetailView from '@/views/RuleDetailView.vue';
import { ruleService } from '@/services/ruleService';
import type {
  RuleDetailResponse,
  ValidationRunResponse,
  TranslationRunResponse,
} from '@/types/rules';

const sampleRule: RuleDetailResponse = {
  id: 'rule-test-001',
  logical_rule_id: 'LR-TEST-001',
  version: 1,
  title: 'Test Detection Rule',
  level: 'high',
  status: 'ACTIVE',
  artifact_sha256: 'abc1234567890def',
  artifact_path: 'rules/windows/test.yml',
  generation_run_id: 'gen-001',
  sigma_yaml: 'title: Test Rule\nstatus: test\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  sel:\n    Image: test.exe\n  condition: sel',
  created_at: '2026-11-15T10:00:00Z',
  detection_specification_id: 'spec-001',
  authoritative_case_id: 'case_01',
  manifest: {
    tags: ['attack.execution', 'attack.t1059.001'],
    spec_verification_status: 'ACCEPTED',
  },
  validations: [],
  translations: [],
};

const deploymentExplanationText =
  'Deployment readiness has not been established. Specification verification and pySigma validation do not constitute production deployment approval or demonstrated detection effectiveness.';

describe('SIGMAGEN — APP-4.4E / E3-B2.1: Acceptance Hardening (verificationLevels.spec.ts)', () => {
  let router: ReturnType<typeof createRouter>;

  beforeEach(() => {
    setActivePinia(createPinia());
    vi.restoreAllMocks();

    router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/', component: { template: '<div>Home</div>' } },
        { path: '/rules/:ruleId', component: RuleDetailView },
      ],
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  // 1. Exact persisted rule UUID match
  it('Scenario 1: Exact persisted rule UUID match produces pySigma PASS', () => {
    const wrapper = mount(Phase4Verification, {
      props: {
        run: null,
        rule: sampleRule, // id: 'rule-test-001'
        validations: [
          {
            id: 'val-exact',
            rule_id: 'rule-test-001',
            conformance_status: 'PASS',
            pysigma_valid: true,
            schema_valid: true,
            issues: [],
          } as any,
        ],
        translations: [],
        researchTrace: null,
      },
    });

    expect(wrapper.text()).toContain('SIGMA VALIDATION: PASS');
  });

  // 2. Validation with missing rule_id
  it('Scenario 2: Validation with missing rule_id yields NOT_EVALUATED', () => {
    const wrapper = mount(Phase4Verification, {
      props: {
        run: null,
        rule: sampleRule,
        validations: [
          {
            id: 'val-missing-rule-id',
            // rule_id missing
            conformance_status: 'PASS',
            pysigma_valid: true,
            schema_valid: true,
          } as any,
        ],
        translations: [],
        researchTrace: null,
      },
    });

    expect(wrapper.text()).toContain('SIGMA VALIDATION: NOT_EVALUATED');
    expect(wrapper.text()).not.toContain('SIGMA VALIDATION: PASS');
  });

  // 3. Validation with null rule_id
  it('Scenario 3: Validation with null rule_id yields NOT_EVALUATED', () => {
    const wrapper = mount(Phase4Verification, {
      props: {
        run: null,
        rule: sampleRule,
        validations: [
          {
            id: 'val-null-rule-id',
            rule_id: null,
            conformance_status: 'PASS',
            pysigma_valid: true,
            schema_valid: true,
          } as any,
        ],
        translations: [],
        researchTrace: null,
      },
    });

    expect(wrapper.text()).toContain('SIGMA VALIDATION: NOT_EVALUATED');
    expect(wrapper.text()).not.toContain('SIGMA VALIDATION: PASS');
  });

  // 4. Validation with empty rule_id
  it('Scenario 4: Validation with empty rule_id yields NOT_EVALUATED', () => {
    const wrapper = mount(Phase4Verification, {
      props: {
        run: null,
        rule: sampleRule,
        validations: [
          {
            id: 'val-empty-rule-id',
            rule_id: '   ',
            conformance_status: 'PASS',
            pysigma_valid: true,
            schema_valid: true,
          } as any,
        ],
        translations: [],
        researchTrace: null,
      },
    });

    expect(wrapper.text()).toContain('SIGMA VALIDATION: NOT_EVALUATED');
    expect(wrapper.text()).not.toContain('SIGMA VALIDATION: PASS');
  });

  // 5. Mismatched rule UUID
  it('Scenario 5: Mismatched rule UUID yields NOT_EVALUATED', () => {
    const wrapper = mount(Phase4Verification, {
      props: {
        run: null,
        rule: sampleRule, // id: 'rule-test-001'
        validations: [
          {
            id: 'val-diff-uuid',
            rule_id: 'rule-other-999',
            conformance_status: 'PASS',
            pysigma_valid: true,
            schema_valid: true,
          } as any,
        ],
        translations: [],
        researchTrace: null,
      },
    });

    expect(wrapper.text()).toContain('SIGMA VALIDATION: NOT_EVALUATED');
    expect(wrapper.text()).not.toContain('SIGMA VALIDATION: PASS');
  });

  // 6. Logical rule ID matches but persisted UUID does not
  it('Scenario 6: Matching logical rule ID but differing persisted UUID yields NOT_EVALUATED', () => {
    const wrapper = mount(Phase4Verification, {
      props: {
        run: null,
        rule: sampleRule, // logical_rule_id: 'LR-TEST-001', id: 'rule-test-001'
        validations: [
          {
            id: 'val-logical-match-only',
            rule_id: 'LR-TEST-001', // uses logical ID rather than persisted UUID
            conformance_status: 'PASS',
            pysigma_valid: true,
            schema_valid: true,
          } as any,
        ],
        translations: [],
        researchTrace: null,
      },
    });

    expect(wrapper.text()).toContain('SIGMA VALIDATION: NOT_EVALUATED');
    expect(wrapper.text()).not.toContain('SIGMA VALIDATION: PASS');
  });

  // 7. No selected rule
  it('Scenario 7: No selected rule yields NOT_EVALUATED', () => {
    const wrapper = mount(Phase4Verification, {
      props: {
        run: null,
        rule: null,
        validations: [
          {
            id: 'val-orphan',
            rule_id: 'rule-test-001',
            conformance_status: 'PASS',
            pysigma_valid: true,
            schema_valid: true,
          } as any,
        ],
        translations: [],
        researchTrace: null,
      },
    });

    expect(wrapper.text()).toContain('SIGMA VALIDATION: NOT_EVALUATED');
  });

  // 8. Mixed matching and nonmatching validation records
  it('Scenario 8: Only records matching persisted rule UUID contribute to verification', () => {
    const wrapper = mount(Phase4Verification, {
      props: {
        run: null,
        rule: sampleRule, // id: 'rule-test-001'
        validations: [
          {
            id: 'val-mismatch',
            rule_id: 'rule-other-999',
            conformance_status: 'FAIL',
            pysigma_valid: false,
            schema_valid: false,
          } as any,
          {
            id: 'val-matching',
            rule_id: 'rule-test-001',
            conformance_status: 'PASS',
            pysigma_valid: true,
            schema_valid: true,
          } as any,
        ],
        translations: [],
        researchTrace: null,
      },
    });

    expect(wrapper.text()).toContain('SIGMA VALIDATION: PASS');
    expect(wrapper.text()).not.toContain('SIGMA VALIDATION: FAIL');
  });

  // 9. pysigma_valid = true, schema_valid = false
  it('Scenario 9: pysigma_valid = true and schema_valid = false preserves pySigma PASS independently', () => {
    const wrapper = mount(Phase4Verification, {
      props: {
        run: null,
        rule: sampleRule,
        validations: [
          {
            id: 'val-pysigma-pass-schema-fail',
            rule_id: 'rule-test-001',
            conformance_status: 'FAIL',
            pysigma_valid: true,
            schema_valid: false,
          } as any,
        ],
        translations: [],
        researchTrace: null,
      },
    });

    expect(wrapper.text()).toContain('SIGMA VALIDATION: PASS');
    expect(wrapper.text()).toContain('1. SCHEMA:FAIL');
    expect(wrapper.text()).toContain('4. pySigma AST:PASS');
  });

  // 10. pysigma_valid = false, schema_valid = true
  it('Scenario 10: pysigma_valid = false and schema_valid = true preserves pySigma FAIL independently', () => {
    const wrapper = mount(Phase4Verification, {
      props: {
        run: null,
        rule: sampleRule,
        validations: [
          {
            id: 'val-pysigma-fail-schema-pass',
            rule_id: 'rule-test-001',
            conformance_status: 'CONFORMANCE_FAILED',
            pysigma_valid: false,
            schema_valid: true,
          } as any,
        ],
        translations: [],
        researchTrace: null,
      },
    });

    expect(wrapper.text()).toContain('SIGMA VALIDATION: FAIL');
    expect(wrapper.text()).toContain('1. SCHEMA:PASS');
    expect(wrapper.text()).toContain('4. pySigma AST:FAIL');
  });

  // 11. pysigma_valid = null, schema_valid = true, conformance_status = PASS
  it('Scenario 11: pysigma_valid = null with schema_valid = true and conformance_status = PASS yields pySigma NOT_EVALUATED', () => {
    const wrapper = mount(Phase4Verification, {
      props: {
        run: null,
        rule: sampleRule,
        validations: [
          {
            id: 'val-no-pysigma',
            rule_id: 'rule-test-001',
            conformance_status: 'PASS',
            pysigma_valid: null,
            schema_valid: true,
          } as any,
        ],
        translations: [],
        researchTrace: null,
      },
    });

    expect(wrapper.text()).toContain('SIGMA VALIDATION: NOT_EVALUATED');
    expect(wrapper.text()).not.toContain('SIGMA VALIDATION: PASS');
    expect(wrapper.text()).toContain('1. SCHEMA:PASS');
  });

  // 12. pysigma_valid absent
  it('Scenario 12: Absent pysigma_valid yields pySigma NOT_EVALUATED', () => {
    const wrapper = mount(Phase4Verification, {
      props: {
        run: null,
        rule: sampleRule,
        validations: [
          {
            id: 'val-absent-pysigma',
            rule_id: 'rule-test-001',
            conformance_status: 'PASS',
            schema_valid: true,
          } as any,
        ],
        translations: [],
        researchTrace: null,
      },
    });

    expect(wrapper.text()).toContain('SIGMA VALIDATION: NOT_EVALUATED');
    expect(wrapper.text()).not.toContain('SIGMA VALIDATION: PASS');
  });

  // 13. pysigma_valid = false, conformance_status = PASS contradiction
  it('Scenario 13: pysigma_valid = false with conformance_status = PASS displays pySigma FAIL and surfaces contradiction notice', () => {
    const wrapper = mount(Phase4Verification, {
      props: {
        run: null,
        rule: sampleRule,
        validations: [
          {
            id: 'val-contradiction',
            rule_id: 'rule-test-001',
            conformance_status: 'PASS',
            pysigma_valid: false,
            schema_valid: true,
          } as any,
        ],
        translations: [],
        researchTrace: null,
      },
    });

    expect(wrapper.text()).toContain('SIGMA VALIDATION: FAIL');
    expect(wrapper.find('[data-testid="p4-contradiction-notice"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="p4-contradiction-notice"]').text()).toContain('Contradiction Notice');
  });

  // 14. Two contradictory pySigma validation records for the same rule
  it('Scenario 14: Conflicting PASS and FAIL pySigma records for the same rule conservatively yield FAIL', () => {
    const wrapper = mount(Phase4Verification, {
      props: {
        run: null,
        rule: sampleRule,
        validations: [
          {
            id: 'val-1',
            rule_id: 'rule-test-001',
            conformance_status: 'PASS',
            pysigma_valid: true,
            schema_valid: true,
          } as any,
          {
            id: 'val-2',
            rule_id: 'rule-test-001',
            conformance_status: 'FAIL',
            pysigma_valid: false,
            schema_valid: true,
          } as any,
        ],
        translations: [],
        researchTrace: null,
      },
    });

    expect(wrapper.text()).toContain('SIGMA VALIDATION: FAIL');
    expect(wrapper.text()).not.toContain('SIGMA VALIDATION: PASS');
  });

  // 15. Trace-only pySigma PASS with missing authoritative rule lineage must remain NOT_EVALUATED
  it('Scenario 15: Trace-only pySigma PASS without matching authoritative rule lineage remains NOT_EVALUATED', () => {
    const wrapper = mount(Phase4Verification, {
      props: {
        run: null,
        rule: sampleRule,
        validations: [], // No authoritative validation record for this rule
        translations: [],
        researchTrace: {
          trace_id: 'trace-generic-001',
          validation: {
            pysigma_valid: true,
            conformance_status: 'PASS',
          },
        },
      },
    });

    expect(wrapper.text()).toContain('SIGMA VALIDATION: NOT_EVALUATED');
    expect(wrapper.text()).not.toContain('SIGMA VALIDATION: PASS');
  });

  // 16. Generic trace validation success must not become pySigma PASS
  it('Scenario 16: Generic trace validation success (valid: true) does not become pySigma PASS', () => {
    const wrapper = mount(Phase4Verification, {
      props: {
        run: {
          steps: [{ stage_name: 'RULE_VALIDATED', status: 'COMPLETED' }],
        } as any,
        rule: sampleRule,
        validations: [],
        translations: [],
        researchTrace: {
          validation: {
            valid: true,
            status: 'SUCCESS',
          },
        },
      },
    });

    expect(wrapper.text()).toContain('SIGMA VALIDATION: NOT_EVALUATED');
    expect(wrapper.text()).not.toContain('SIGMA VALIDATION: PASS');
  });

  // 17. Rule Detail validation list renders null and missing results as NOT_EVALUATED
  it('Scenario 17: Rule Detail validation list renders null and missing pySigma results as NOT_EVALUATED', async () => {
    vi.spyOn(ruleService, 'get').mockResolvedValue(sampleRule);
    vi.spyOn(ruleService, 'getValidations').mockResolvedValue([
      {
        id: 'val-tristate-1',
        rule_id: 'rule-test-001',
        conformance_status: 'RECORDED',
        pysigma_valid: null as any,
        schema_valid: undefined as any,
        issues: [],
        evaluated_at: '2026-11-15T12:00:00Z',
      },
    ]);
    vi.spyOn(ruleService, 'getTranslations').mockResolvedValue([]);

    await router.push('/rules/rule-test-001');
    await router.isReady();

    const detailWrapper = mount(RuleDetailView, {
      global: {
        plugins: [router],
        stubs: { RouterLink: true },
      },
    });
    await flushPromises();

    const pysigmaPill = detailWrapper.find('[data-testid="pysigma-check-pill"]');
    expect(pysigmaPill.exists()).toBe(true);
    expect(pysigmaPill.text()).toContain('NOT_EVALUATED');
    expect(pysigmaPill.classes()).toContain('check-unrecorded');
    expect(pysigmaPill.classes()).not.toContain('check-fail');
    expect(pysigmaPill.classes()).not.toContain('check-pass');

    const schemaPill = detailWrapper.find('[data-testid="schema-check-pill"]');
    expect(schemaPill.exists()).toBe(true);
    expect(schemaPill.text()).toContain('NOT_EVALUATED');
    expect(schemaPill.classes()).toContain('check-unrecorded');
  });

  // 18. Phase 4 and Rule Detail produce consistent statuses from the same records
  it('Scenario 18: Phase 4 and Rule Detail produce identical verification levels from identical records', async () => {
    const matchingVal: ValidationRunResponse = {
      id: 'val-sync-01',
      rule_id: 'rule-test-001',
      conformance_status: 'CONFORMANCE_VERIFIED',
      pysigma_valid: true,
      schema_valid: true,
      issues: [],
      evaluated_at: '2026-11-15T12:00:00Z',
    };

    vi.spyOn(ruleService, 'get').mockResolvedValue({
      ...sampleRule,
      manifest: { spec_verification_status: 'ACCEPTED' },
    });
    vi.spyOn(ruleService, 'getValidations').mockResolvedValue([matchingVal]);
    vi.spyOn(ruleService, 'getTranslations').mockResolvedValue([]);

    await router.push('/rules/rule-test-001');
    await router.isReady();

    const detailWrapper = mount(RuleDetailView, {
      global: {
        plugins: [router],
        stubs: { RouterLink: true },
      },
    });
    await flushPromises();

    const phase4Wrapper = mount(Phase4Verification, {
      props: {
        run: null,
        rule: {
          ...sampleRule,
          manifest: { spec_verification_status: 'ACCEPTED' },
        },
        validations: [matchingVal],
        translations: [],
        researchTrace: null,
      },
    });

    expect(detailWrapper.find('[data-testid="rule-detail-spec-badge"]').text()).toContain('ACCEPTED');
    expect(phase4Wrapper.find('[data-testid="spec-verification-chip"]').text()).toContain('ACCEPTED');

    expect(detailWrapper.find('[data-testid="rule-detail-sigma-badge"]').text()).toContain('PASS');
    expect(phase4Wrapper.find('[data-testid="sigma-validation-chip"]').text()).toContain('PASS');

    expect(detailWrapper.find('[data-testid="rule-detail-deploy-badge"]').text()).toContain('NOT_DEPLOYMENT_READY');
    expect(phase4Wrapper.find('[data-testid="deployment-readiness-chip"]').text()).toContain('NOT_DEPLOYMENT_READY');
  });

  // 19. No regression in Sigma YAML display and SIEM translation tabs
  it('Scenario 19: Transpilation tabs (Splunk, Elastic) and YAML viewer remain functional', async () => {
    const wrapper = mount(Phase4Verification, {
      props: {
        run: null,
        rule: sampleRule,
        validations: [
          {
            id: 'val-001',
            rule_id: 'rule-test-001',
            conformance_status: 'PASS',
            pysigma_valid: true,
            schema_valid: true,
          } as any,
        ],
        translations: [
          {
            target: 'splunk',
            query: 'index=windows EventCode=1 Image="*test.exe"',
            field_compatibility: { Image: 'Image' },
          } as any,
          {
            target: 'elastic',
            query: 'process.name: "test.exe"',
            pipeline_field_compatibility: { 'process.name': 'Image' },
          } as any,
        ],
        researchTrace: null,
      },
    });

    expect(wrapper.text()).toContain('EventCode=1');
    const tabBtns = wrapper.findAll('.tab-btn');
    expect(tabBtns.length).toBeGreaterThanOrEqual(2);
    await tabBtns[1].trigger('click');
    expect(wrapper.text()).toContain('process.name: "test.exe"');
  });

  // 20. Deployment readiness remains NOT_DEPLOYMENT_READY regardless of other gate results
  it('Scenario 20: Deployment readiness remains NOT_DEPLOYMENT_READY regardless of other gate results', () => {
    const wrapper = mount(Phase4Verification, {
      props: {
        run: {
          steps: [{ stage_name: 'REPLAY_COMPLETED', status: 'SUCCESS' }],
        } as any,
        rule: { ...sampleRule, status: 'ACTIVE' },
        validations: [
          {
            id: 'val-001',
            rule_id: 'rule-test-001',
            conformance_status: 'CONFORMANCE_VERIFIED',
            pysigma_valid: true,
            schema_valid: true,
          } as any,
        ],
        translations: [
          {
            target: 'splunk',
            query: 'index=windows EventCode=1',
          } as any,
        ],
        researchTrace: null,
      },
    });

    expect(wrapper.text()).toContain('DEPLOYMENT READINESS: NOT_DEPLOYMENT_READY');
    expect(wrapper.text()).toContain(deploymentExplanationText);
    expect(wrapper.text()).not.toContain('DEPLOYMENT READINESS: READY');
  });
});
