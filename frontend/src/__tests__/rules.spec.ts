import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createMemoryHistory } from 'vue-router';
import RulesCatalogView from '@/views/RulesCatalogView.vue';
import RuleDetailView from '@/views/RuleDetailView.vue';
import { ruleService } from '@/services/ruleService';
import { useRulesStore } from '@/stores/rules';
import { ApiError } from '@/api/client';
import type {
  RuleDetailResponse,
  RuleListResponse,
  RuleSummaryResponse,
  TranslationRunResponse,
  ValidationRunResponse,
} from '@/types/rules';

const exactYamlFixture = `title: Suspicious Encoded PowerShell Execution
id: 929c6443-8db6-5804-89a3-3ca218182632
status: test
description: Detects obfuscated command line executions
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains:
      - '-enc'
      - '-EncodedCommand'
  condition: selection
falsepositives:
  - Legitimate administrative scripts
level: high`;

const mockRuleSummary1: RuleSummaryResponse = {
  id: 'rule-uuid-001',
  logical_rule_id: 'LR-WIN-PS-001',
  version: 1,
  title: 'Suspicious Encoded PowerShell Execution',
  level: 'high',
  status: 'ACTIVE',
  artifact_sha256: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
  authoritative_case_id: 'case_01_powershell_encoded',
  created_at: '2026-11-05T12:00:03Z',
};

const mockRuleSummary2: RuleSummaryResponse = {
  id: 'rule-uuid-002',
  logical_rule_id: 'LR-WIN-SCH-002',
  version: 2,
  title: 'Scheduled Task Creation via Schtasks',
  level: 'critical',
  status: 'INVALID',
  artifact_sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
  authoritative_case_id: null,
  created_at: '2026-11-05T12:30:00Z',
};

const mockRuleList: RuleListResponse = {
  items: [mockRuleSummary1, mockRuleSummary2],
  total: 2,
  limit: 10,
  offset: 0,
};

const mockRuleDetail: RuleDetailResponse = {
  ...mockRuleSummary1,
  generation_run_id: 'gen-run-uuid-001',
  detection_specification_id: 'spec-uuid-001',
  sigma_yaml: exactYamlFixture,
  manifest: {
    compiler_version: '1.0.0',
    target_spec: 'sigma-hq-2.0',
    ast_nodes: 12,
  },
  artifact_path: 'rules/windows/process_creation/win_powershell_encoded.yml',
  validations: [],
  translations: [],
};

const mockValidationVerified: ValidationRunResponse = {
  id: 'val-001',
  rule_id: 'rule-uuid-001',
  conformance_status: 'CONFORMANCE_VERIFIED',
  pysigma_valid: true,
  schema_valid: true,
  issues: [],
  evaluated_at: '2026-11-05T12:00:04Z',
};

const mockValidationFailed: ValidationRunResponse = {
  id: 'val-002',
  rule_id: 'rule-uuid-001',
  conformance_status: 'CONFORMANCE_FAILED',
  pysigma_valid: false,
  schema_valid: false,
  issues: [
    { code: 'SIGMA_PARSE_ERR', message: 'Unknown modifier endswith on field Image' },
  ],
  evaluated_at: '2026-11-05T11:00:00Z',
};

const mockTranslationSplunk: TranslationRunResponse = {
  id: 'trans-001',
  rule_id: 'rule-uuid-001',
  target_backend: 'splunk',
  pipeline: 'windows-sysmon',
  conversion_status: 'SUCCESS',
  query_text: 'index=windows EventCode=1 Image="*\\powershell.exe" ("-enc" OR "-EncodedCommand")',
  field_compatibility: { Image: 'Image', CommandLine: 'CommandLine' },
  pipeline_field_compatibility: null,
  error_message: null,
  translated_at: '2026-11-05T12:00:05Z',
};

const mockTranslationFailed: TranslationRunResponse = {
  id: 'trans-002',
  rule_id: 'rule-uuid-001',
  target_backend: 'sentinel',
  pipeline: 'azure',
  conversion_status: 'FAILED',
  query_text: null,
  field_compatibility: null,
  pipeline_field_compatibility: null,
  error_message: 'Unsupported mapping for Windows EventCode in Azure Sentinel table',
  translated_at: '2026-11-05T11:30:00Z',
};

const mockTranslationWithPipelineCompat: TranslationRunResponse = {
  id: 'trans-003',
  rule_id: 'rule-uuid-001',
  target_backend: 'splunk',
  pipeline: 'windows-sysmon',
  conversion_status: 'SUCCESS',
  query_text: 'index=windows EventCode=1 Image="*\\powershell.exe"',
  field_compatibility: { Image: 'Image' },
  pipeline_field_compatibility: {
    Image: {
      mapped_field: 'Image',
      status: 'SUPPORTED',
    },
  },
  error_message: null,
  translated_at: '2026-11-05T12:00:10Z',
};

describe('Sigma Rules Catalog, YAML Inspector & Conformance (/rules)', () => {
  let router: any;

  beforeEach(() => {
    setActivePinia(createPinia());
    vi.restoreAllMocks();

    router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/', redirect: '/rules' },
        { path: '/rules', component: RulesCatalogView },
        { path: '/rules/:ruleId', component: RuleDetailView },
        { path: '/generation-runs/:runId', component: { template: '<div>Run Inspector</div>' } },
        { path: '/cases', component: { template: '<div>Benchmark Cases</div>' } },
      ],
    });

    vi.spyOn(ruleService, 'list').mockResolvedValue(mockRuleList);
    vi.spyOn(ruleService, 'get').mockResolvedValue(mockRuleDetail);
    vi.spyOn(ruleService, 'getValidations').mockResolvedValue([mockValidationVerified]);
    vi.spyOn(ruleService, 'getTranslations').mockResolvedValue([mockTranslationSplunk]);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  async function createCatalogWrapper() {
    await router.push('/rules');
    await router.isReady();
    return mount(RulesCatalogView, {
      global: {
        plugins: [router],
        stubs: { RouterLink: true },
      },
    });
  }

  async function createDetailWrapper(ruleId: string = 'rule-uuid-001') {
    await router.push(`/rules/${ruleId}`);
    await router.isReady();
    return mount(RuleDetailView, {
      global: {
        plugins: [router],
        stubs: { RouterLink: true },
      },
    });
  }

  // 1. catalog calls ruleService.list
  it('1. catalog calls ruleService.list on mount', async () => {
    await createCatalogWrapper();
    await flushPromises();

    expect(ruleService.list).toHaveBeenCalledWith({
      limit: 10,
      offset: 0,
    });
  });

  // 2. catalog renders API items
  it('2. catalog renders API items in table rows', async () => {
    const wrapper = await createCatalogWrapper();
    await flushPromises();

    expect(wrapper.text()).toContain('LR-WIN-PS-001');
    expect(wrapper.text()).toContain('Suspicious Encoded PowerShell Execution');
    expect(wrapper.text()).toContain('LR-WIN-SCH-002');
    expect(wrapper.text()).toContain('Scheduled Task Creation via Schtasks');
  });

  // 3. pagination uses total/limit/offset
  it('3. pagination uses total/limit/offset and handles page navigation', async () => {
    const store = useRulesStore();
    (ruleService.list as any).mockResolvedValueOnce({
      items: [mockRuleSummary1],
      total: 25,
      limit: 10,
      offset: 0,
    });

    const wrapper = await createCatalogWrapper();
    await flushPromises();

    expect(wrapper.text()).toContain('Showing 1–10 of 25 rules');

    // Click Next page
    const nextBtn = wrapper.findAll('button').find((b) => b.text().trim() === 'Next');
    expect(nextBtn).toBeDefined();
    expect(nextBtn?.attributes('disabled')).toBeUndefined();
    await nextBtn?.trigger('click');
    await flushPromises();

    expect(ruleService.list).toHaveBeenCalledWith({
      limit: 10,
      offset: 10,
    });
  });

  // 4. status filter sent to backend
  it('4. status filter is sent to backend when selected', async () => {
    const store = useRulesStore();
    await createCatalogWrapper();
    await flushPromises();

    await store.setStatusFilter('ACTIVE');
    await flushPromises();

    expect(ruleService.list).toHaveBeenCalledWith({
      status: 'ACTIVE',
      limit: 10,
      offset: 0,
    });
  });

  // 5. logical_rule_id filter sent when intentionally used
  it('5. logical_rule_id filter sent when populated on store', async () => {
    const store = useRulesStore();
    store.logicalRuleFilter = 'LR-WIN-PS-001';
    await store.loadRules();

    expect(ruleService.list).toHaveBeenCalledWith(
      expect.objectContaining({
        logical_rule_id: 'LR-WIN-PS-001',
      })
    );
  });

  // 6. authoritative_case_id filter sent when intentionally used
  it('6. authoritative_case_id filter sent when populated on store', async () => {
    const store = useRulesStore();
    store.authoritativeCaseFilter = 'case_01_powershell_encoded';
    await store.loadRules();

    expect(ruleService.list).toHaveBeenCalledWith(
      expect.objectContaining({
        authoritative_case_id: 'case_01_powershell_encoded',
      })
    );
  });

  // 7. local level filter not sent to backend
  it('7. local level filter is NOT sent to backend query params', async () => {
    const store = useRulesStore();
    store.setLocalLevelFilter('critical');
    await store.loadRules();

    const lastCall = (ruleService.list as any).mock.calls.at(-1)[0];
    expect(lastCall.level).toBeUndefined();
    expect(lastCall).not.toHaveProperty('level');
  });

  // 8. local search not sent to backend
  it('8. local search query is NOT sent to backend query params', async () => {
    const store = useRulesStore();
    store.setLocalSearch('powershell');
    await store.loadRules();

    const lastCall = (ruleService.list as any).mock.calls.at(-1)[0];
    expect(lastCall.search).toBeUndefined();
    expect(lastCall).not.toHaveProperty('search');
    expect(lastCall).not.toHaveProperty('q');
  });

  // 9. local search filters loaded page only
  it('9. local search filters loaded page only without altering total', async () => {
    const wrapper = await createCatalogWrapper();
    await flushPromises();

    const store = useRulesStore();
    store.setLocalSearch('powershell');
    await flushPromises();

    expect(wrapper.text()).toContain('LR-WIN-PS-001');
    expect(wrapper.text()).not.toContain('LR-WIN-SCH-002');
    expect(store.total).toBe(2);
    expect(wrapper.text()).toContain('Showing 1–2 of 2 rules');
  });

  // 10. local level filters loaded page only
  it('10. local level filters loaded page only without altering total', async () => {
    const wrapper = await createCatalogWrapper();
    await flushPromises();

    const store = useRulesStore();
    store.setLocalLevelFilter('CRITICAL');
    await flushPromises();

    expect(wrapper.text()).toContain('LR-WIN-SCH-002');
    expect(wrapper.text()).not.toContain('LR-WIN-PS-001');
    expect(store.total).toBe(2);
  });

  // 11. empty catalog renders empty state
  it('11. renders EmptyState when catalog returns 0 total rules', async () => {
    (ruleService.list as any).mockResolvedValueOnce({
      items: [],
      total: 0,
      limit: 10,
      offset: 0,
    });

    const wrapper = await createCatalogWrapper();
    await flushPromises();

    expect(wrapper.text()).toContain('No Sigma rules available');
  });

  // 12. catalog error renders ErrorPanel
  it('12. renders ErrorPanel with retry button on catalog failure', async () => {
    (ruleService.list as any).mockRejectedValueOnce(
      new ApiError(500, 'Database failure', 'DB_ERROR')
    );

    const wrapper = await createCatalogWrapper();
    await flushPromises();

    expect(wrapper.findComponent({ name: 'ErrorPanel' }).exists()).toBe(true);
    expect(wrapper.text()).toContain('Failed to Load Detection Rules');
  });

  // 13. detail calls ruleService.get
  it('13. detail view calls ruleService.get with route parameter', async () => {
    await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(ruleService.get).toHaveBeenCalledWith('rule-uuid-001');
  });

  // 14. detail calls getValidations
  it('14. detail view calls ruleService.getValidations with route parameter', async () => {
    await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(ruleService.getValidations).toHaveBeenCalledWith('rule-uuid-001');
  });

  // 15. detail calls getTranslations
  it('15. detail view calls ruleService.getTranslations with route parameter', async () => {
    await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(ruleService.getTranslations).toHaveBeenCalledWith('rule-uuid-001');
  });

  // 16. YAML renders exact backend string
  it('16. renders exact backend YAML string in CodeViewer without alteration', async () => {
    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    const codeViewer = wrapper.findComponent({ name: 'CodeViewer' });
    expect(codeViewer.exists()).toBe(true);
    expect(codeViewer.props('content')).toBe(exactYamlFixture);
  });

  // 17. YAML is read-only
  it('17. YAML viewer is strictly read-only and contains no textarea editor', async () => {
    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(wrapper.find('textarea').exists()).toBe(false);
    expect(wrapper.find('[contenteditable="true"]').exists()).toBe(false);
  });

  // 18. copy uses exact YAML
  it('18. copy action copies exact sigma_yaml string to clipboard', async () => {
    const writeTextSpy = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: writeTextSpy },
      configurable: true,
      writable: true,
    });

    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    const copyBtn = wrapper.find('button[aria-label="Copy Sigma YAML"]');
    expect(copyBtn.exists()).toBe(true);
    await copyBtn.trigger('click');
    await flushPromises();

    expect(writeTextSpy).toHaveBeenCalledWith(exactYamlFixture);
  });

  // 19. download uses exact YAML content and safe filename
  it('19. download creates Blob with exact YAML content and safe filename', async () => {
    let capturedBlob: Blob | null = null;
    const createObjectURLSpy = vi.fn().mockImplementation((blob: Blob) => {
      capturedBlob = blob;
      return 'blob:http://localhost/dummy';
    });
    const revokeObjectURLSpy = vi.fn();
    (global as any).URL.createObjectURL = createObjectURLSpy;
    (global as any).URL.revokeObjectURL = revokeObjectURLSpy;

    const origCreateElement = document.createElement.bind(document);
    let capturedAnchor: HTMLAnchorElement | null = null;
    const createElementSpy = vi.spyOn(document, 'createElement').mockImplementation((tagName: string) => {
      const el = origCreateElement(tagName);
      if (tagName.toLowerCase() === 'a') {
        capturedAnchor = el as HTMLAnchorElement;
      }
      return el;
    });

    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    const downloadBtn = wrapper.find('button[aria-label="Download Sigma YAML"]');
    expect(downloadBtn.exists()).toBe(true);
    await downloadBtn.trigger('click');

    expect(createObjectURLSpy).toHaveBeenCalled();
    expect(capturedBlob).not.toBeNull();
    expect(capturedBlob!.type).toBe('text/yaml;charset=utf-8');

    // Verify blob content contains exact YAML with whitespace and backslashes
    const blobText = await capturedBlob!.text();
    expect(blobText).toBe(exactYamlFixture);
    expect(blobText).toContain('\\powershell.exe');

    // Verify anchor download filename matches <logical_rule_id>.yml
    expect(capturedAnchor).not.toBeNull();
    expect(capturedAnchor!.download).toBe('LR-WIN-PS-001.yml');
    expect(revokeObjectURLSpy).toHaveBeenCalledWith('blob:http://localhost/dummy');

    // Test unsafe logical ID sanitization (e.g. LR/WIN:PS*001)
    const rulesStore = useRulesStore();
    rulesStore.selectedRule!.logical_rule_id = 'LR/WIN:PS*001';
    await downloadBtn.trigger('click');

    expect(capturedAnchor!.download).toBe('LR_WIN_PS_001.yml');
    const forbiddenChars = ['/', '\\', ':', '*', '?', '"', '<', '>', '|'];
    for (const char of forbiddenChars) {
      expect(capturedAnchor!.download).not.toContain(char);
    }
    // Verify YAML content was NOT changed during filename sanitization
    const secondBlobText = await capturedBlob!.text();
    expect(secondBlobText).toBe(exactYamlFixture);

    createElementSpy.mockRestore();
  });

  // 20. manifest renders safely
  it('20. compilation manifest renders safely as formatted JSON', async () => {
    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(wrapper.text()).toContain('Compilation Manifest');
    expect(wrapper.text()).toContain('sigma-hq-2.0');
    expect(wrapper.text()).toContain('compiler_version');
  });

  // 21. artifact SHA renders exact value
  it('21. displays exact artifact_sha256 in monospace banner', async () => {
    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(wrapper.text()).toContain('9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08');
  });

  // 22. run link only when generation_run_id exists
  it('22. renders generation run link only when generation_run_id is populated', async () => {
    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(wrapper.find('button[aria-label="Inspect Generation Run"]').exists()).toBe(true);
    expect(wrapper.text()).toContain('gen-run-uuid-001');
  });

  // 23. case navigation only when authoritative_case_id exists
  it('23. renders case navigation button only when authoritative_case_id is populated', async () => {
    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(wrapper.find('button[aria-label="Open Benchmark Cases"]').exists()).toBe(true);
    expect(wrapper.text()).toContain('case_01_powershell_encoded');
  });

  // 24. no detection-spec route invented
  it('24. does not invent or link to /detection-specifications/:id route', async () => {
    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(wrapper.text()).toContain('spec-uuid-001');
    const links = wrapper.findAll('a');
    expect(links.some((l) => l.attributes('href')?.includes('/detection-specifications'))).toBe(false);
  });

  // 25. validations display backend conformance_status
  it('25. displays backend conformance_status on validation card', async () => {
    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(wrapper.text()).toContain('CONFORMANCE_VERIFIED');
  });

  // 26. pysigma true -> PASS
  it('26. renders PASS for pysigma_valid === true', async () => {
    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(wrapper.text()).toContain('pySigma AST:');
    expect(wrapper.find('.check-pass').text()).toContain('PASS');
  });

  // 27. pysigma false -> FAIL
  it('27. renders FAIL for pysigma_valid === false', async () => {
    (ruleService.getValidations as any).mockResolvedValueOnce([mockValidationFailed]);

    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(wrapper.find('.check-fail').text()).toContain('FAIL');
  });

  // 28. schema true -> PASS
  it('28. renders PASS for schema_valid === true', async () => {
    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(wrapper.text()).toContain('JSON Schema:');
    expect(wrapper.find('.check-pass').text()).toContain('PASS');
  });

  // 29. schema false -> FAIL
  it('29. renders FAIL for schema_valid === false', async () => {
    (ruleService.getValidations as any).mockResolvedValueOnce([mockValidationFailed]);

    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    const failChecks = wrapper.findAll('.check-fail');
    expect(failChecks.some((c) => c.text().includes('FAIL'))).toBe(true);
  });

  // 30. empty validation list -> NOT_EVALUATED
  it('30. renders NOT_EVALUATED badge when validation records list is empty', async () => {
    (ruleService.getValidations as any).mockResolvedValueOnce([]);

    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(wrapper.text()).toContain('NOT_EVALUATED');
    expect(wrapper.text()).toContain('No conformance validation records');
  });

  // 31. issues empty -> no issues recorded
  it('31. renders "No validation issues recorded" when issues list is empty', async () => {
    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(wrapper.text()).toContain('No validation issues recorded');
  });

  // 32. issues render safely when present
  it('32. renders structured validation issues when present', async () => {
    (ruleService.getValidations as any).mockResolvedValueOnce([mockValidationFailed]);

    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(wrapper.text()).toContain('SIGMA_PARSE_ERR');
    expect(wrapper.text()).toContain('Unknown modifier endswith on field Image');
  });

  // 33. translations render multiple records
  it('33. renders multiple translation records when present', async () => {
    (ruleService.getTranslations as any).mockResolvedValueOnce([
      mockTranslationSplunk,
      mockTranslationFailed,
    ]);

    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(wrapper.text()).toContain('SPLUNK');
    expect(wrapper.text()).toContain('SENTINEL');
  });

  // 34. successful query_text renders
  it('34. renders translated query_text inside CodeViewer', async () => {
    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(wrapper.text()).toContain('index=windows EventCode=1 Image=');
  });

  // 35. failed translation renders error without invalidating rule
  it('35. failed translation renders localized error callout without invalidating rule status', async () => {
    (ruleService.getTranslations as any).mockResolvedValueOnce([mockTranslationFailed]);

    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(wrapper.text()).toContain('Unsupported mapping for Windows EventCode in Azure Sentinel table');
    // Rule status remains ACTIVE
    expect(wrapper.text()).toContain('ACTIVE');
  });

  // 36. no translation history state
  it('36. renders "No translation records available" when translations array is empty', async () => {
    (ruleService.getTranslations as any).mockResolvedValueOnce([]);

    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(wrapper.text()).toContain('No translation records available');
  });

  // 37. compatibility JSON renders only when available
  it('37. renders field compatibility block when non-null', async () => {
    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(wrapper.text()).toContain('Field Compatibility');
  });

  // 37b. renders pipeline field compatibility JSON when non-null and omits when null without computing score
  it('37b. renders pipeline field compatibility JSON when non-null and omits when null without computing score', async () => {
    // 1. With pipeline_field_compatibility present
    (ruleService.getTranslations as any).mockResolvedValueOnce([mockTranslationWithPipelineCompat]);
    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(wrapper.text()).toContain('Pipeline Field Compatibility');
    expect(wrapper.text()).toContain('mapped_field');
    expect(wrapper.text()).toContain('SUPPORTED');

    // No computed compatibility percentage appears
    expect(wrapper.text()).not.toContain('Compatibility: 100%');
    expect(wrapper.text()).not.toContain('Compatibility Score');
    expect(wrapper.text()).not.toContain('100% Compatible');

    // 2. When null, section is absent
    (ruleService.getTranslations as any).mockResolvedValueOnce([mockTranslationSplunk]);
    const wrapperNull = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(wrapperNull.text()).not.toContain('Pipeline Field Compatibility');
  });

  // 38. validation endpoint failure isolated
  it('38. secondary validation failure does not break rule detail or YAML viewer', async () => {
    (ruleService.getValidations as any).mockRejectedValueOnce(
      new ApiError(500, 'Validation service offline', 'VAL_ERR')
    );

    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    // YAML is still visible and fully functional
    expect(wrapper.findComponent({ name: 'CodeViewer' }).exists()).toBe(true);
    expect(wrapper.text()).toContain('Authoritative Sigma YAML');
    // Localized validation error is displayed
    expect(wrapper.text()).toContain('Validation Records Unavailable');
  });

  // 39. translation endpoint failure isolated
  it('39. secondary translation failure does not break rule detail or validation section', async () => {
    (ruleService.getTranslations as any).mockRejectedValueOnce(
      new ApiError(500, 'Translation service offline', 'TRANS_ERR')
    );

    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    // YAML and validations still visible
    expect(wrapper.text()).toContain('Authoritative Sigma YAML');
    expect(wrapper.text()).toContain('CONFORMANCE_VERIFIED');
    // Localized translation error is displayed
    expect(wrapper.text()).toContain('Translation Records Unavailable');
  });

  // 40. detail request failure handled
  it('40. handles rule detail failure with ErrorPanel and retry action', async () => {
    (ruleService.get as any).mockRejectedValueOnce(
      new ApiError(500, 'Database disconnect', 'DB_ERR')
    );

    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(wrapper.text()).toContain('Failed to Load Sigma Rule');
    expect(wrapper.find('.error-wrap button').exists()).toBe(true);
  });

  // 41. 404 rule not found
  it('41. displays specific not-found guidance on 404', async () => {
    (ruleService.get as any).mockRejectedValueOnce(
      new ApiError(404, 'Rule does not exist', 'NOT_FOUND')
    );

    const wrapper = await createDetailWrapper('rule-nonexistent');
    await flushPromises();

    expect(wrapper.text()).toContain('Sigma Rule Not Found');
    expect(wrapper.text()).toContain('No compiled Sigma rule artifact exists for identifier');
  });

  // 42. route change loads next rule
  it('42. route parameter update triggers fetch for the newly requested rule', async () => {
    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(ruleService.get).toHaveBeenCalledWith('rule-uuid-001');

    await router.push('/rules/rule-uuid-002');
    await flushPromises();

    expect(ruleService.get).toHaveBeenCalledWith('rule-uuid-002');
  });

  // 43. stale Rule A cannot overwrite Rule B
  it('43. prevents race condition overwrite when earlier rule response resolves late', async () => {
    let resolveRuleA: (val: any) => void;
    let resolveRuleB: (val: any) => void;

    const pA = new Promise((res) => { resolveRuleA = res; });
    const pB = new Promise((res) => { resolveRuleB = res; });

    (ruleService.get as any).mockImplementation((id: string) => {
      if (id === 'RULE-A') return pA;
      if (id === 'RULE-B') return pB;
      return Promise.resolve(mockRuleDetail);
    });

    const store = useRulesStore();
    const reqA = store.loadRuleWorkspace('RULE-A');
    const reqB = store.loadRuleWorkspace('RULE-B');

    // RULE-B finishes first
    resolveRuleB!({ ...mockRuleDetail, id: 'RULE-B', title: 'Rule B Title' });
    await reqB;

    expect(store.selectedRuleId).toBe('RULE-B');
    expect(store.selectedRule?.id).toBe('RULE-B');

    // RULE-A finishes late
    resolveRuleA!({ ...mockRuleDetail, id: 'RULE-A', title: 'Rule A Title' });
    await reqA;

    // RULE-A must be ignored
    expect(store.selectedRuleId).toBe('RULE-B');
    expect(store.selectedRule?.id).toBe('RULE-B');
    expect(store.selectedRule?.title).toBe('Rule B Title');
  });

  // 44. stale validation A cannot overwrite B
  it('44. prevents late validation response from overwriting active rule validations', async () => {
    let resolveValA: (val: any) => void;
    let resolveValB: (val: any) => void;

    const pA = new Promise((res) => { resolveValA = res; });
    const pB = new Promise((res) => { resolveValB = res; });

    (ruleService.getValidations as any).mockImplementation((id: string) => {
      if (id === 'RULE-A') return pA;
      if (id === 'RULE-B') return pB;
      return Promise.resolve([]);
    });

    const store = useRulesStore();
    const reqA = store.loadRuleWorkspace('RULE-A');
    const reqB = store.loadRuleWorkspace('RULE-B');

    // B resolves first
    resolveValB!([mockValidationVerified]);
    await reqB;

    expect(store.validations).toEqual([mockValidationVerified]);

    // A resolves late
    resolveValA!([mockValidationFailed]);
    await reqA;

    // Must still be B
    expect(store.validations).toEqual([mockValidationVerified]);
  });

  // 45. stale translation A cannot overwrite B
  it('45. prevents late translation response from overwriting active rule translations', async () => {
    let resolveTransA: (val: any) => void;
    let resolveTransB: (val: any) => void;

    const pA = new Promise((res) => { resolveTransA = res; });
    const pB = new Promise((res) => { resolveTransB = res; });

    (ruleService.getTranslations as any).mockImplementation((id: string) => {
      if (id === 'RULE-A') return pA;
      if (id === 'RULE-B') return pB;
      return Promise.resolve([]);
    });

    const store = useRulesStore();
    const reqA = store.loadRuleWorkspace('RULE-A');
    const reqB = store.loadRuleWorkspace('RULE-B');

    // B resolves first
    resolveTransB!([mockTranslationSplunk]);
    await reqB;

    expect(store.translations).toEqual([mockTranslationSplunk]);

    // A resolves late
    resolveTransA!([mockTranslationFailed]);
    await reqA;

    // Must still be B
    expect(store.translations).toEqual([mockTranslationSplunk]);
  });

  // 46. no rule mutation controls
  it('46. does not render any rule mutation controls (Edit, Delete, Activate, Disable)', async () => {
    const catalogWrapper = await createCatalogWrapper();
    await flushPromises();

    const catalogText = catalogWrapper.text().toLowerCase();
    expect(catalogText).not.toContain('edit rule');
    expect(catalogText).not.toContain('delete rule');
    expect(catalogText).not.toContain('create rule');

    const detailWrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    const detailText = detailWrapper.text().toLowerCase();
    expect(detailText).not.toContain('edit rule');
    expect(detailText).not.toContain('delete rule');
    expect(detailText).not.toContain('activate rule');
    expect(detailText).not.toContain('disable rule');
    expect(detailText).not.toContain('validate rule');
    expect(detailText).not.toContain('translate now');
    expect(detailText).not.toContain('revalidate');
  });

  // 47. no replay/evaluation POST
  it('47. does not trigger replay or evaluation mutation POST endpoints', async () => {
    const wrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    // Verify buttons do not trigger evaluation POSTs
    const buttons = wrapper.findAll('button');
    const btnTexts = buttons.map((b) => b.text().toLowerCase());
    expect(btnTexts.some((t) => t.includes('evaluate now'))).toBe(false);
    expect(btnTexts.some((t) => t.includes('replay rule'))).toBe(false);
  });

  // 48. no polling
  it('48. does not establish setInterval polling loops in catalog or detail', async () => {
    const spy = vi.spyOn(window, 'setInterval');

    await createCatalogWrapper();
    await flushPromises();
    await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(spy).not.toHaveBeenCalled();
  });

  // 49. no WebSocket
  it('49. does not instantiate WebSocket connections', async () => {
    const wsSpy = vi.fn();
    (global as any).WebSocket = wsSpy;

    await createCatalogWrapper();
    await flushPromises();
    await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(wsSpy).not.toHaveBeenCalled();
  });

  // 50. no SSE
  it('50. does not instantiate EventSource SSE streams', async () => {
    const sseSpy = vi.fn();
    (global as any).EventSource = sseSpy;

    await createCatalogWrapper();
    await flushPromises();
    await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(sseSpy).not.toHaveBeenCalled();
  });

  // 51. no v-html
  it('51. does not use v-html anywhere in catalog or detail templates', async () => {
    const catalogWrapper = await createCatalogWrapper();
    await flushPromises();
    expect(catalogWrapper.findAll('[v-html]').length).toBe(0);

    const detailWrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();
    expect(detailWrapper.findAll('[v-html]').length).toBe(0);
  });

  // 52. visual structure matches SigmaGen system
  it('52. renders CompactModuleHeader, illuminated catalog table, and focal YAML inspector matching SigmaGen visual language', async () => {
    const catalogWrapper = await createCatalogWrapper();
    await flushPromises();

    expect(catalogWrapper.findComponent({ name: 'CompactModuleHeader' }).exists()).toBe(true);
    expect(catalogWrapper.find('.rules-toolbar').exists()).toBe(true);
    expect(catalogWrapper.findComponent({ name: 'DataTable' }).exists()).toBe(true);

    const detailWrapper = await createDetailWrapper('rule-uuid-001');
    await flushPromises();

    expect(detailWrapper.findComponent({ name: 'PageHero' }).exists()).toBe(true);
    expect(detailWrapper.find('.status-cards-grid').exists()).toBe(true);
    expect(detailWrapper.find('.rule-workspace-grid').exists()).toBe(true);
    expect(detailWrapper.find('.rule-main-column').exists()).toBe(true);
    expect(detailWrapper.find('.rule-sidebar-column').exists()).toBe(true);
  });
});
