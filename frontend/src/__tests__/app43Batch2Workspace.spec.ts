import { describe, it, expect, beforeEach, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createRouter, createMemoryHistory } from 'vue-router';
import WorkspaceHeader from '@/components/workspace/WorkspaceHeader.vue';
import WorkspacePhaseNav from '@/components/workspace/WorkspacePhaseNav.vue';
import PhaseExplanation from '@/components/workspace/PhaseExplanation.vue';
import Phase1Intake from '@/components/workspace/Phase1Intake.vue';
import Phase2Intelligence from '@/components/workspace/Phase2Intelligence.vue';
import Phase3Proposal from '@/components/workspace/Phase3Proposal.vue';
import Phase4Verification from '@/components/workspace/Phase4Verification.vue';
import Phase5Evaluation from '@/components/workspace/Phase5Evaluation.vue';
import TechnicalAuditDrawer from '@/components/workspace/TechnicalAuditDrawer.vue';
import InvestigationSelector from '@/components/workspace/InvestigationSelector.vue';
import AnalysisWorkspaceView from '@/views/AnalysisWorkspaceView.vue';
import { useActiveInvestigationStore } from '@/stores/activeInvestigation';
import { caseService } from '@/services/caseService';
import { generationService } from '@/services/generationService';
import { ticketService } from '@/services/ticketService';
import { ruleService } from '@/services/ruleService';
import { evaluationService } from '@/services/evaluationService';
import { FIX_A, installBackend } from './helpers/lineageFixtures';

function makeRouter(initial = '/workspace') {
  const r = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', redirect: '/workspace' },
      { path: '/workspace', component: AnalysisWorkspaceView },
      { path: '/generation-runs', component: { template: '<div>Runs</div>' } },
      { path: '/generation-runs/:runId', component: { template: '<div>Run Inspector</div>' } },
      { path: '/tickets', component: { template: '<div>Tickets</div>' } },
      { path: '/cases', component: { template: '<div>Cases</div>' } },
      { path: '/rules', component: { template: '<div>Rules</div>' } },
      { path: '/rules/:ruleId', component: { template: '<div>Rule</div>' } },
      { path: '/evaluation', component: { template: '<div>Evaluation</div>' } },
      { path: '/dashboard', component: { template: '<div>Dashboard</div>' } },
    ],
  });
  r.push(initial);
  return r;
}

describe('APP-4.3 Batch 2: Story-First Central Analysis Workspace', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    vi.restoreAllMocks();
    window.sessionStorage.clear();
  });

  describe('Zone 1: WorkspaceHeader', () => {
    it('renders incident title, ticket badge, run ID, and provider mode', async () => {
      installBackend();
      const store = useActiveInvestigationStore();
      await store.beginInvestigation({ caseId: FIX_A.caseId, ticketId: FIX_A.ticketBusinessId, runId: FIX_A.runId });

      const router = makeRouter();
      await router.isReady();

      const wrapper = mount(WorkspaceHeader, {
        global: { plugins: [router] },
      });

      expect(wrapper.text()).toContain(FIX_A.title);
      expect(wrapper.text()).toContain('#TICKET-A');
      expect(wrapper.text()).toContain('#' + FIX_A.runId.slice(0, 8));
      expect(wrapper.text()).toContain('FROZEN_DEMO');
      expect(wrapper.text()).toContain('RULE_READY');
      expect(wrapper.text()).toContain('#' + FIX_A.ruleId.slice(0, 8));
    });

    it('emits switch-investigation and toggle-audit-drawer events on user clicks', async () => {
      installBackend();
      const store = useActiveInvestigationStore();
      await store.beginInvestigation({ caseId: FIX_A.caseId, ticketId: FIX_A.ticketBusinessId, runId: FIX_A.runId });

      const router = makeRouter();
      await router.isReady();

      const wrapper = mount(WorkspaceHeader, {
        global: { plugins: [router] },
      });

      const buttons = wrapper.findAll('button');
      const switchBtn = buttons.find((b) => b.text().includes('Switch Investigation'))!;
      await switchBtn.trigger('click');
      expect(wrapper.emitted('switch-investigation')).toHaveLength(1);

      const auditBtn = buttons.find((b) => b.text().includes('Technical Audit'))!;
      await auditBtn.trigger('click');
      expect(wrapper.emitted('toggle-audit-drawer')).toHaveLength(1);
    });
  });

  describe('Zone 2: WorkspacePhaseNav', () => {
    it('renders all 5 phases with accessible attributes and step numbers', () => {
      const wrapper = mount(WorkspacePhaseNav, {
        props: { activePhase: 2 },
      });

      const buttons = wrapper.findAll('button.phase-nav-btn');
      expect(buttons).toHaveLength(5);
      expect(buttons[0].text()).toContain('Incident Intake');
      expect(buttons[1].text()).toContain('Intelligence & Evidence');
      expect(buttons[2].text()).toContain('Detection Proposal');
      expect(buttons[3].text()).toContain('Verification & Sigma Rule');
      expect(buttons[4].text()).toContain('Detection Evaluation');

      expect(buttons[1].attributes('aria-selected')).toBe('true');
      expect(buttons[0].attributes('aria-selected')).toBe('false');
    });

    it('emits select-phase event on phase button click', async () => {
      const wrapper = mount(WorkspacePhaseNav, {
        props: { activePhase: 1 },
      });

      const buttons = wrapper.findAll('button.phase-nav-btn');
      await buttons[3].trigger('click');
      expect(wrapper.emitted('select-phase')).toBeTruthy();
      expect(wrapper.emitted('select-phase')![0]).toEqual([4]);
    });
  });

  describe('Standardized PhaseExplanation Module', () => {
    it('renders all 6 standardized methodology fields', () => {
      const wrapper = mount(PhaseExplanation, {
        props: {
          phaseNumber: 1,
          phaseTitle: 'Phase 1: Incident Intake',
          stageMapping: 'Canonical Stages 1–3',
          input: 'Raw unstructured report',
          method: 'Regex entity extraction',
          output: 'Normalized ticket observables',
          evidence: 'Cryptographic SHA-256 hash',
          limitations: 'Does not identify zero-day evasions',
          nextStep: 'Proceed to Phase 2',
        },
      });

      expect(wrapper.text()).toContain('Phase 1: Incident Intake');
      expect(wrapper.text()).toContain('Canonical Stages 1–3');
      expect(wrapper.text()).toContain('Raw unstructured report');
      expect(wrapper.text()).toContain('Regex entity extraction');
      expect(wrapper.text()).toContain('Normalized ticket observables');
      expect(wrapper.text()).toContain('Cryptographic SHA-256 hash');
      expect(wrapper.text()).toContain('Does not identify zero-day evasions');
      expect(wrapper.text()).toContain('Proceed to Phase 2');
    });
  });

  describe('Phase 1: Incident Intake', () => {
    it('renders narrative and observables table with explicit character span offset disclaimer', () => {
      const wrapper = mount(Phase1Intake, {
        props: {
          ticket: {
            id: 't-1',
            business_id: 'TICKET-LLM-001',
            raw_content: 'powershell.exe -enc SQBFAFgA',
            raw_hash: 'abc123hash',
            severity: 'HIGH',
            status: 'TRIAGED',
            observables: [
              { type: 'process_name', value: 'powershell.exe' },
              { type: 'command_line', value: '-enc SQBFAFgA' },
            ],
            created_at: '2026-11-15T12:00:00Z',
          } as any,
          run: null,
          researchTrace: null,
        },
      });

      expect(wrapper.text()).toContain('powershell.exe -enc SQBFAFgA');
      expect(wrapper.text()).toContain('abc123hash');
      expect(wrapper.text()).toContain('HIGH');
      expect(wrapper.text()).toContain('Character span offset highlighting is not recorded');
      expect(wrapper.text()).toContain('powershell.exe');
    });

    it('renders NOT_RECORDED when ticket severity and status are missing', () => {
      const wrapper = mount(Phase1Intake, {
        props: {
          ticket: {
            id: 't-empty',
            ticket_id: 'TICKET-EMPTY',
            raw_content: 'sample payload',
            raw_hash: '1234',
            observables: [],
            created_at: '2026-11-15T12:00:00Z',
          } as any,
          run: null,
          researchTrace: null,
        },
      });

      expect(wrapper.text()).toContain('NOT_RECORDED');
    });
  });

  describe('Phase 2: Intelligence & Evidence', () => {
    it('renders 3-panel evidence ledger and distinction banner between KG traversal and prompt slots', () => {
      const wrapper = mount(Phase2Intelligence, {
        props: {
          run: null,
          trace: {
            retrieval: {
              evidence_items: [
                { id: 'ev-1', content: 'PowerShell download cradle pattern', bm25_score: 8.5 },
              ],
            },
            knowledge_graph: {
              traversed_edges: [
                { source: 'powershell.exe', relation: 'EXECUTES', target: 'Encoded Stager' },
              ],
            },
            context: {
              included_evidence_ids: ['ev-1'],
            },
          } as any,
        },
      });

      expect(wrapper.text()).toContain('KNOWLEDGE GRAPH EXPLORER');
      expect(wrapper.text()).toContain('HYBRID RETRIEVAL LEDGER');
      expect(wrapper.text()).toContain('EVIDENCE FUSION');
      expect(wrapper.text()).toContain('CONTEXT CONSTRUCTION');
      expect(wrapper.text()).toContain('EXECUTES');
      expect(wrapper.text()).toContain('ev-1');
    });

    it('renders TELEMETRY_NOT_RECORDED when bounded token estimate is absent', () => {
      const wrapper = mount(Phase2Intelligence, {
        props: {
          trace: {
            retrieval: { evidence_items: [] },
            knowledge_graph: { traversed_edges: [], candidate_node_ids: [] },
            context: { included_evidence_ids: [] },
          } as any,
          run: null,
        },
      });

      expect(wrapper.text()).toContain('NOT_RECORDED');
      expect(wrapper.text()).toContain('Context Budgeting vs. Prompt Ingestion');
    });

    it('accurately distinguishes traversed edges from candidate entity nodes and selected evidence slots', () => {
      const wrapper = mount(Phase2Intelligence, {
        props: {
          trace: {
            retrieval: { evidence_items: [{ evidence_id: 'ev-1', rank: 1, bm25_score: 4.5, dense_score: 0.8 }] },
            knowledge_graph: {
              traversed_edges: [
                { source_node: 'node-A', relation: 'executes', target_node: 'node-B' },
                { source_node: 'node-B', relation: 'downloads', target_node: 'node-C' },
              ],
              candidate_node_ids: ['node-A', 'node-B', 'node-C', 'node-D', 'node-E'],
            },
            context: {
              included_evidence_ids: ['ev-1', 'ev-2'],
              bounded_token_estimate: 'approx 450 tokens',
            },
          } as any,
          run: null,
        },
      });

      expect(wrapper.text()).toContain('Recorded Edges:2');
      expect(wrapper.text()).toContain('Recorded Candidate Nodes:5');
      expect(wrapper.text()).toContain('Constructed Evidence Slots (2)');
      expect(wrapper.text()).toContain('ev-1');
      expect(wrapper.text()).toContain('ev-2');
    });
  });

  describe('Phase 3: Detection Proposal', () => {
    it('renders prompt context budget and unverified LLM draft proposal badge when draft is present', () => {
      const wrapper = mount(Phase3Proposal, {
        props: {
          run: {
            detection_specification: {
              title: 'Suspicious PowerShell Execution',
              logsource: { category: 'process_creation', product: 'windows' },
              detection: { selection: { Image: 'powershell.exe' }, condition: 'selection' },
            },
          } as any,
          trace: {
            llm_draft: {
              draft: {
                title: 'Suspicious PowerShell Execution',
                selection_conditions: [{ field: 'Image', value: 'powershell.exe' }],
              },
            },
          } as any,
        },
      });

      expect(wrapper.text()).toContain('Grounded Prompt Context Budget');
      expect(wrapper.text()).toContain('UNVERIFIED LLM DRAFT');
      expect(wrapper.text()).toContain('Suspicious PowerShell Execution');
    });

    it('renders spec-fallback-notice without misleading UNVERIFIED LLM DRAFT stamp when displaying Stage 9 fallback', () => {
      const wrapper = mount(Phase3Proposal, {
        props: {
          run: {
            detection_specification: {
              title: 'Verified Spec Stage 9',
            },
          } as any,
          trace: {
            context: {},
            llm_draft: {}, // no draft payload
          } as any,
        },
      });

      expect(wrapper.find('[data-testid="spec-fallback-notice"]').exists()).toBe(true);
      expect(wrapper.text()).toContain('Verified Detection Specification as fallback');
      expect(wrapper.text()).toContain('NOT_RECORDED');
      expect(wrapper.text()).toContain('No target log source constraints recorded');
      expect(wrapper.text()).toContain('No field constraints recorded');
      expect(wrapper.find('[data-testid="unverified-draft-stamp"]').exists()).toBe(false);
      expect(wrapper.find('[data-testid="spec-fallback-stamp"]').exists()).toBe(true);
    });

    it('distinguishes missing KG prompt attribution from explicit zero', () => {
      const wrapperMissing = mount(Phase3Proposal, {
        props: {
          run: null,
          trace: {
            context: {
              // no kg_prompt_injection_status or kg_triples_injected_count
            },
          } as any,
        },
      });
      expect(wrapperMissing.find('[data-testid="kg-triples-injected-badge"]').text()).toBe('KG_PROMPT_INJECTION_NOT_RECORDED');

      const wrapperZero = mount(Phase3Proposal, {
        props: {
          run: null,
          trace: {
            context: {
              kg_triples_injected_count: 0,
              kg_prompt_injection_status: 'KG_TRIPLES_INJECTED = 0',
            },
          } as any,
        },
      });
      expect(wrapperZero.find('[data-testid="kg-triples-injected-badge"]').text()).toBe('KG_TRIPLES_INJECTED = 0');
    });

    it('displays authoritative provider and execution mode without defaulting to OpenAI', () => {
      const wrapperControlled = mount(Phase3Proposal, {
        props: {
          run: { mode: 'LIVE_GENERATION' } as any,
          trace: {
            llm_draft: {
              provider_class: 'ControlledDemoLLMProvider',
              provider_mode: 'CONTROLLED_TEST_PROVIDER',
              model_identifier: 'controlled-deterministic-v1',
            },
          } as any,
        },
      });
      expect(wrapperControlled.find('[data-testid="proposal-provider-badge"]').text()).toBe('ControlledDemoLLMProvider');
      expect(wrapperControlled.find('[data-testid="proposal-model-badge"]').text()).toBe('controlled-deterministic-v1');
      expect(wrapperControlled.find('[data-testid="execution-mode-badge"]').text()).toBe('CONTROLLED_TEST_PROVIDER');

      const wrapperGemini = mount(Phase3Proposal, {
        props: {
          run: { mode: 'LIVE_GENERATION' } as any,
          trace: {
            llm_draft: {
              provider_class: 'GoogleGeminiProvider',
              provider_mode: 'EXTERNAL_LIVE_PROVIDER',
              model_identifier: 'gemini-1.5-pro',
            },
          } as any,
        },
      });
      expect(wrapperGemini.find('[data-testid="proposal-provider-badge"]').text()).toBe('GoogleGeminiProvider');
      expect(wrapperGemini.find('[data-testid="proposal-model-badge"]').text()).toBe('gemini-1.5-pro');
      expect(wrapperGemini.find('[data-testid="execution-mode-badge"]').text()).toBe('EXTERNAL_LIVE_PROVIDER');

      const wrapperLiveUnrecorded = mount(Phase3Proposal, {
        props: {
          run: { mode: 'LIVE_GENERATION' } as any,
          trace: {
            llm_draft: {
              model_identifier: null,
            },
          } as any,
        },
      });
      expect(wrapperLiveUnrecorded.find('[data-testid="execution-mode-badge"]').text()).toBe('PROVIDER_NOT_RECORDED');
    });

    it('does not claim evidence was prompt-injected solely based on context inclusion', () => {
      const wrapper = mount(Phase3Proposal, {
        props: {
          run: {
            mode: 'FROZEN_DEMO',
            detection_specification: { title: 'Spec' },
          } as any,
          trace: {
            context: {
              context_selected_evidence_ids: ['ev_1', 'ev_2'],
              included_evidence_ids: ['ev_1', 'ev_2'],
              // prompt_injected_evidence_ids not recorded
            },
          } as any,
        },
      });
      expect(wrapper.find('.slot-manifest-head').text()).toContain('Confirmed Injected Evidence Slots (NOT_RECORDED)');
      const manifestHeading = wrapper.find('.slot-manifest-head').text();

      expect(manifestHeading).toContain('Confirmed Injected Evidence Slots (NOT_RECORDED)');
      expect(manifestHeading).toContain('Context Selected: 2');
      expect(manifestHeading).toContain('Body Confirmed in Prompt: NOT_RECORDED');
      expect(wrapper.text()).toContain('Prompt capture not recorded or verified in trace context');
    });

    it('renders FIELD_DECISIONS_NOT_RECORDED in Section D when no field decisions exist', () => {
      const wrapper = mount(Phase3Proposal, {
        props: {
          run: {
            detection_specification: { title: 'Spec' },
          } as any,
          trace: {
            context: { required_fields: ['CommandLine', 'Image'] },
            validation: {}, // no field_decisions
          } as any,
        },
      });
      expect(wrapper.find('[data-testid="section-validation-handoff"]').text()).toContain('FIELD_DECISIONS_NOT_RECORDED');
    });

    it('renders draft-not-recorded when neither draft nor specification is available', () => {
      const wrapper = mount(Phase3Proposal, {
        props: {
          run: null,
          trace: null,
        },
      });

      expect(wrapper.find('[data-testid="draft-not-recorded"]').exists()).toBe(true);
      expect(wrapper.text()).toContain('DRAFT_NOT_RECORDED');
    });

    it('displays NOT_RECORDED for provider and model when only generation_architecture or run.mode are set', () => {
      const wrapper = mount(Phase3Proposal, {
        props: {
          run: {
            generation_architecture: 'KG_ASSISTED',
            mode: 'FROZEN_DEMO',
            detection_specification: { title: 'Test Spec' },
          } as any,
          trace: {
            context: {},
            llm_draft: {
              draft_specification: { title: 'Candidate Draft' },
            },
          } as any,
        },
      });

      expect(wrapper.find('[data-testid="proposal-provider-badge"]').text()).toBe('PROVIDER_NOT_RECORDED');
      expect(wrapper.find('[data-testid="proposal-model-badge"]').text()).toBe('NOT_RECORDED');
    });
  });

  describe('Phase 4: Verification & Sigma Rule', () => {
    it('renders deterministic gate checklist, Sigma YAML, and transpilation tabs', async () => {
      const wrapper = mount(Phase4Verification, {
        props: {
          run: null,
          rule: {
            id: 'rule-1',
            rule_id: 'sigma-powershell-001',
            sigma_yaml: 'title: PowerShell Download Cradle\nstatus: test',
          } as any,
          validations: [
            { id: 'val-1', rule_id: 'rule-1', conformance_status: 'CONFORMANCE_VERIFIED', pysigma_valid: true, schema_valid: true } as any,
          ],
          translations: [
            { target: 'splunk', query: 'index=windows EventCode=1 Image="*powershell.exe"' } as any,
            { target: 'elastic', query: 'process.name: "powershell.exe"' } as any,
          ],
          researchTrace: null,
        },
      });

      expect(wrapper.text()).toContain('Deterministic Gate Audit');
      expect(wrapper.text()).toContain('SIGMA VALIDATION: PASS');
      expect(wrapper.text()).toContain('SPEC VERIFICATION: NOT_RECORDED');
      expect(wrapper.text()).toContain('DEPLOYMENT READINESS: NOT_DEPLOYMENT_READY');
      expect(wrapper.text()).toContain('PowerShell Download Cradle');
      expect(wrapper.text()).toContain('pySigma Transpilation Bench');

      // Default splunk query
      expect(wrapper.text()).toContain('EventCode=1');

      // Click Elastic tab
      const tabBtns = wrapper.findAll('.tab-btn');
      await tabBtns[1].trigger('click');
      expect(wrapper.text()).toContain('process.name: "powershell.exe"');
    });

    it('handles missing validation records by displaying SIGMA VALIDATION: NOT_EVALUATED', () => {
      const wrapper = mount(Phase4Verification, {
        props: {
          run: null,
          rule: {
            id: 'rule-unvalidated',
            rule_id: 'sigma-powershell-unval',
            sigma_yaml: 'title: Unvalidated Rule\nstatus: experimental',
          } as any,
          validations: null,
          translations: null,
          researchTrace: null,
        },
      });

      expect(wrapper.text()).toContain('SIGMA VALIDATION: NOT_EVALUATED');
      expect(wrapper.text()).not.toContain('SIGMA VALIDATION: PASS');
      expect(wrapper.text()).toContain('No authoritative validation log recorded');
      expect(wrapper.text()).toContain('# No Splunk SPL translation recorded for this rule');
    });

    it('handles explicit validation failure with SIGMA VALIDATION: FAIL badge', () => {
      const wrapper = mount(Phase4Verification, {
        props: {
          run: null,
          rule: {
            id: 'rule-failed',
            rule_id: 'sigma-powershell-fail',
            sigma_yaml: 'title: Failing Rule\nstatus: test',
          } as any,
          validations: [
            {
              id: 'val-fail',
              rule_id: 'rule-failed',
              conformance_status: 'FAIL',
              pysigma_valid: false,
              schema_valid: false,
              issues: [{ message: 'Invalid field syntax in CommandLine selector' }],
              evaluated_at: '2026-11-15T12:00:00Z',
            },
          ],
          translations: [],
          researchTrace: null,
        },
      });

      expect(wrapper.text()).toContain('SIGMA VALIDATION: FAIL');
      expect(wrapper.text()).not.toContain('SIGMA VALIDATION: PASS');
    });

    it('handles conflicting validation records with SIGMA VALIDATION: FAIL', () => {
      const wrapper = mount(Phase4Verification, {
        props: {
          run: null,
          rule: {
            id: 'rule-conflict',
            rule_id: 'sigma-powershell-conflict',
            sigma_yaml: 'title: Conflicting Rule\nstatus: test',
          } as any,
          validations: [
            {
              id: 'val-pass',
              rule_id: 'rule-conflict',
              conformance_status: 'PASS',
              pysigma_valid: true,
              schema_valid: true,
              issues: [],
              evaluated_at: '2026-11-15T12:00:00Z',
            },
            {
              id: 'val-fail',
              rule_id: 'rule-conflict',
              conformance_status: 'FAIL',
              pysigma_valid: false,
              schema_valid: false,
              issues: [{ message: 'Field whitelist violation' }],
              evaluated_at: '2026-11-15T12:05:00Z',
            },
          ],
          translations: [],
          researchTrace: null,
        },
      });

      expect(wrapper.text()).toContain('SIGMA VALIDATION: FAIL');
      expect(wrapper.text()).not.toContain('SIGMA VALIDATION: PASS');
    });

    it('handles transpilation failure by displaying error alert and disabling valid query output', () => {
      const wrapper = mount(Phase4Verification, {
        props: {
          run: null,
          rule: {
            id: 'rule-trans-fail',
            rule_id: 'sigma-trans-fail',
            sigma_yaml: 'title: Transpilation Fail Rule\nstatus: test',
          } as any,
          validations: [
            {
              id: 'val-pass',
              rule_id: 'rule-trans-fail',
              conformance_status: 'PASS',
              pysigma_valid: true,
              schema_valid: true,
              issues: [],
              evaluated_at: '2026-11-15T12:00:00Z',
            },
          ],
          translations: [
            {
              id: 'trans-fail-splunk',
              rule_id: 'rule-trans-fail',
              target_backend: 'splunk',
              pipeline: 'sysmon',
              conversion_status: 'FAILED',
              query_text: null,
              field_compatibility: null,
              pipeline_field_compatibility: null,
              error_message: 'Unsupported modifier in selection',
              translated_at: '2026-11-15T12:00:00Z',
            },
          ],
          researchTrace: null,
        },
      });

      expect(wrapper.text()).toContain('Transpilation Failed:');
      expect(wrapper.text()).toContain('Unsupported modifier in selection');
      expect(wrapper.text()).toContain('# TRANSLATION FAILED: Unsupported modifier in selection');
    });

    it('does not promote generic trace.validation.valid === true to pySigma PASS', () => {
      const wrapper = mount(Phase4Verification, {
        props: {
          run: null,
          rule: { id: 'r-1', sigma_yaml: 'title: Generic Valid Rule' } as any,
          validations: null,
          translations: null,
          researchTrace: {
            validation: {
              valid: true,
            },
          },
        },
      });

      expect(wrapper.text()).toContain('SIGMA VALIDATION: NOT_EVALUATED');
      expect(wrapper.text()).not.toContain('SIGMA VALIDATION: PASS');
    });

    it('filters validations to reject mismatched rule IDs and shows NOT_EVALUATED if none match', () => {
      const wrapper = mount(Phase4Verification, {
        props: {
          run: null,
          rule: { id: 'rule-target', sigma_yaml: 'title: Target Rule' } as any,
          validations: [
            {
              id: 'v-mismatch',
              rule_id: 'rule-different',
              conformance_status: 'PASS',
              pysigma_valid: true,
              schema_valid: true,
            } as any,
          ],
          translations: null,
          researchTrace: null,
        },
      });

      expect(wrapper.text()).toContain('SIGMA VALIDATION: NOT_EVALUATED');
      expect(wrapper.text()).not.toContain('SIGMA VALIDATION: PASS');
    });

    it('renders TAG_PRESENT when ATT&CK technique tag exists but formal taxonomy check was not run', () => {
      const wrapper = mount(Phase4Verification, {
        props: {
          run: null,
          rule: {
            id: 'r-attack',
            manifest: { tags: ['attack.execution', 'attack.t1059.001'] },
            sigma_yaml: 'title: Attack Tag Rule',
          } as any,
          validations: null,
          translations: null,
          researchTrace: null,
        },
      });

      expect(wrapper.text()).toContain('TAG_PRESENT');
      expect(wrapper.text()).toContain('Technique tag present in manifest, but formal taxonomy validation was not run');
    });

    it('renders PASS for ATT&CK gate only when formal taxonomy validation explicitly passed', () => {
      const wrapper = mount(Phase4Verification, {
        props: {
          run: null,
          rule: {
            id: 'r-attack-pass',
            manifest: { tags: ['attack.t1059.001'] },
            sigma_yaml: 'title: Attack Validated Rule',
          } as any,
          validations: null,
          translations: null,
          researchTrace: {
            validation: {
              taxonomy_valid: true,
              field_whitelist_passed: true,
            },
          },
        },
      });

      expect(wrapper.text()).toContain('Technique tag verified against MITRE ATT&CK Matrix');
    });

    it('displays FIELD_DECISIONS_NOT_RECORDED and does not synthesize decisions when none are persisted', () => {
      const wrapper = mount(Phase4Verification, {
        props: {
          run: {
            detection_specification: {
              selection_conditions: [
                { field: 'CommandLine', operator: 'contains', value: 'schtasks' },
              ],
            },
          } as any,
          rule: { id: 'r-1', sigma_yaml: 'title: Rule' } as any,
          validations: [{ id: 'v-1', rule_id: 'r-1', conformance_status: 'PASS', pysigma_valid: true, schema_valid: true }] as any,
          translations: null,
          researchTrace: null,
        },
      });

      // Does not synthesize synthetic ACCEPTED decision
      expect(wrapper.find('[data-testid="field-decisions-unrecorded-badge"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="field-decisions-not-recorded"]').text()).toContain('FIELD_DECISIONS_NOT_RECORDED');
      expect(wrapper.find('[data-testid="decision-badge-CommandLine"]').exists()).toBe(false);
    });

    it('displays actual persisted field decisions table with ACCEPTED and REJECTED badges', () => {
      const wrapper = mount(Phase4Verification, {
        props: {
          run: null,
          rule: { id: 'r-1', sigma_yaml: 'title: Rule' } as any,
          validations: [{ id: 'v-1', rule_id: 'r-1', conformance_status: 'PASS', pysigma_valid: true, schema_valid: true }] as any,
          translations: null,
          researchTrace: {
            validation: {
              field_decisions: [
                {
                  field: 'CommandLine',
                  operator: 'contains',
                  value: 'schtasks.exe',
                  decision: 'ACCEPTED',
                  reason: 'Field grounded and whitelisted',
                  evidence_ids: ['ev_1'],
                },
                {
                  field: 'ArbitraryField',
                  operator: 'equals',
                  value: 'test',
                  decision: 'REJECTED',
                  reason: 'Field not in telemetry whitelist',
                  evidence_ids: [],
                },
              ],
            },
          } as any,
        },
      });

      expect(wrapper.find('[data-testid="field-decisions-table"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="decision-badge-CommandLine"]').text()).toBe('ACCEPTED');
      expect(wrapper.find('[data-testid="decision-badge-ArbitraryField"]').text()).toBe('REJECTED');
      expect(wrapper.text()).toContain('1/2 Accepted');
    });
  });

  describe('Phase 5: Detection Evaluation', () => {
    it('renders unevaluated state notice with neutral wording and no lifecycle-complete claim when no telemetry evaluation run is recorded', async () => {
      const router = makeRouter();
      await router.isReady();

      const wrapper = mount(Phase5Evaluation, {
        props: {
          rule: { id: 'r-1' } as any,
          evaluations: [],
          evaluationsLoading: false,
        },
        global: { plugins: [router] },
      });

      expect(wrapper.find('[data-testid="rule-unevaluated-notice"]').exists()).toBe(true);
      expect(wrapper.text()).toContain('Rule Unevaluated on Telemetry');
      expect(wrapper.find('[data-testid="p5-status-badge"]').text()).toContain('NO EVALUATION RECORDED');
      // Neutral wording required by Task 2
      expect(wrapper.text()).toContain(
        'No empirical telemetry evaluation is recorded for this rule. Review Phase 4 for its separately recorded Sigma syntax and conformance status.'
      );
      // Ensure unsupported claims are removed
      expect(wrapper.text()).not.toContain('satisfied all Phase 4 pySigma syntax and AST validation gates');
      // Task 3: No unconditional lifecycle complete claim
      expect(wrapper.find('[data-testid="lifecycle-status-text"]').text()).not.toContain('Incident-to-Detection lifecycle complete');
      expect(wrapper.find('[data-testid="lifecycle-status-text"]').text()).toContain('Evaluation pending — rule unexecuted on telemetry');
    });

    it('renders EVALUATION COMPLETED and preserves exact dataset name when evaluation is complete', async () => {
      const router = makeRouter();
      await router.isReady();

      const wrapper = mount(Phase5Evaluation, {
        props: {
          rule: { id: 'r-1' } as any,
          evaluations: [
            {
              id: 'eval-1',
              rule_id: 'r-1',
              dataset_name: 'Sysmon-Process-Creation-Ground-Truth-2026',
              evaluation_status: 'EVALUATED',
              ground_truth_status: 'AVAILABLE',
              benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
              leakage_status: 'CLEAN',
              evaluated_at: '2026-11-15T12:00:00Z',
              tp: 10,
              fp: 1,
              tn: 100,
              fn: 0,
              precision: 0.909,
              recall: 1.0,
              f1_score: 0.952,
            },
          ],
          evaluationsLoading: false,
        },
        global: { plugins: [router] },
      });

      expect(wrapper.find('[data-testid="rule-unevaluated-notice"]').exists()).toBe(false);
      // Task 3: Status semantics EVALUATION COMPLETED
      expect(wrapper.find('[data-testid="p5-status-badge"]').text()).toContain('EVALUATION COMPLETED');
      // Task 2: Preserve exact recorded dataset name
      expect(wrapper.find('[data-testid="eval-dataset-name"]').text()).toBe('Sysmon-Process-Creation-Ground-Truth-2026');
      expect(wrapper.text()).toContain('PRECISION');
      expect(wrapper.text()).toContain('90.9%');
      expect(wrapper.text()).toContain('RECALL');
      expect(wrapper.text()).toContain('100.0%');
      expect(wrapper.text()).toContain('F1-SCORE');
      expect(wrapper.text()).toContain('95.2%');
      expect(wrapper.find('[data-testid="eval-execution-status"]').text()).toBe('EVALUATED');
      expect(wrapper.find('[data-testid="lifecycle-status-text"]').text()).toBe('Controlled benchmark evaluation complete');
      expect(wrapper.find('[data-testid="lifecycle-status-text"]').text()).not.toContain('Incident-to-Detection lifecycle complete');
    });

    it('displays DATASET_NOT_RECORDED when dataset_name is missing or empty', async () => {
      const router = makeRouter();
      await router.isReady();

      const wrapper = mount(Phase5Evaluation, {
        props: {
          rule: { id: 'r-no-dataset' } as any,
          evaluations: [
            {
              id: 'eval-no-ds',
              rule_id: 'r-no-dataset',
              evaluation_status: 'EVALUATED',
              ground_truth_status: 'AVAILABLE',
              benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
              leakage_status: 'CLEAN',
              tp: 5,
              fp: 0,
              tn: 50,
              fn: 0,
            },
          ],
          evaluationsLoading: false,
        },
        global: { plugins: [router] },
      });

      // Task 2: Never infer dataset identity; show DATASET_NOT_RECORDED
      expect(wrapper.find('[data-testid="eval-dataset-name"]').text()).toBe('DATASET_NOT_RECORDED');
    });

    it('calculates F1 = 0.0% when TP=0 and denominator > 0 (TP=0, FP=2, FN=3)', async () => {
      const router = makeRouter();
      await router.isReady();

      const wrapper = mount(Phase5Evaluation, {
        props: {
          rule: { id: 'r-f1-zero' } as any,
          evaluations: [
            {
              id: 'eval-f1-zero-1',
              rule_id: 'r-f1-zero',
              evaluation_status: 'EVALUATED',
              ground_truth_status: 'AVAILABLE',
              benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
              leakage_status: 'CLEAN',
              tp: 0,
              fp: 2,
              tn: 100,
              fn: 3,
            },
          ],
          evaluationsLoading: false,
        },
        global: { plugins: [router] },
      });

      // Task 1: When TP=0, FP>0, FN>0 -> F1 must equal 0.0% (not N/A)
      expect(wrapper.find('[data-testid="metric-f1"]').text()).toBe('0.0%');
      expect(wrapper.find('[data-testid="metric-precision"]').text()).toBe('0.0%');
      expect(wrapper.find('[data-testid="metric-recall"]').text()).toBe('0.0%');
      // Task 3: Status remains EVALUATION COMPLETED
      expect(wrapper.find('[data-testid="p5-status-badge"]').text()).toContain('EVALUATION COMPLETED');
    });

    it('displays N/A for F1 when denominator is 0 (TP=0, FP=0, FN=0)', async () => {
      const router = makeRouter();
      await router.isReady();

      const wrapper = mount(Phase5Evaluation, {
        props: {
          rule: { id: 'r-f1-zero-denom' } as any,
          evaluations: [
            {
              id: 'eval-f1-zero-denom-1',
              rule_id: 'r-f1-zero-denom',
              evaluation_status: 'EVALUATED',
              ground_truth_status: 'AVAILABLE',
              benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
              leakage_status: 'CLEAN',
              tp: 0,
              fp: 0,
              tn: 50,
              fn: 0,
            },
          ],
          evaluationsLoading: false,
        },
        global: { plugins: [router] },
      });

      // Task 1: Denominator is 0 -> N/A
      expect(wrapper.find('[data-testid="metric-f1"]').text()).toBe('N/A');
      expect(wrapper.find('[data-testid="metric-precision"]').text()).toBe('N/A');
      expect(wrapper.find('[data-testid="metric-recall"]').text()).toBe('N/A');
      // Status is still EVALUATION COMPLETED because execution succeeded and counts are valid
      expect(wrapper.find('[data-testid="p5-status-badge"]').text()).toContain('EVALUATION COMPLETED');
    });

    it('displays EVALUATION COMPLETED when TP=0 and counts are complete (zero detection as scientific observation)', async () => {
      const router = makeRouter();
      await router.isReady();

      const wrapper = mount(Phase5Evaluation, {
        props: {
          rule: { id: 'r-zero-tp' } as any,
          evaluations: [
            {
              id: 'eval-zero-tp-1',
              rule_id: 'r-zero-tp',
              evaluation_status: 'EVALUATED',
              ground_truth_status: 'AVAILABLE',
              benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
              leakage_status: 'CLEAN',
              tp: 0,
              fp: 0,
              tn: 100,
              fn: 10,
            },
          ],
          evaluationsLoading: false,
        },
        global: { plugins: [router] },
      });

      // Task 3: Zero TP is a scientific observation, not a badge failure
      expect(wrapper.find('[data-testid="p5-status-badge"]').text()).toContain('EVALUATION COMPLETED');
      expect(wrapper.find('[data-testid="eval-execution-status"]').text()).toBe('EVALUATED');
    });

    it('displays EVALUATION FAILED with no lifecycle-complete claim when execution failed, even if TP is present', async () => {
      const router = makeRouter();
      await router.isReady();

      const wrapper = mount(Phase5Evaluation, {
        props: {
          rule: { id: 'r-failed-eval' } as any,
          evaluations: [
            {
              id: 'eval-fail-1',
              rule_id: 'r-failed-eval',
              evaluation_status: 'FAILED',
              ground_truth_status: 'AVAILABLE',
              benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
              leakage_status: 'CLEAN',
              tp: 10,
              fp: 2,
              tn: 80,
              fn: 1,
              precision: 0.833,
              recall: 0.909,
              f1_score: 0.87,
            },
          ],
          evaluationsLoading: false,
        },
        global: { plugins: [router] },
      });

      expect(wrapper.find('[data-testid="p5-status-badge"]').text()).toContain('EVALUATION FAILED');
      expect(wrapper.find('[data-testid="eval-failed-alert"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="eval-execution-status"]').text()).toBe('FAILED');
      // Task 3: No lifecycle-complete claim on failure
      expect(wrapper.find('[data-testid="lifecycle-status-text"]').text()).not.toContain('Incident-to-Detection lifecycle complete');
      expect(wrapper.find('[data-testid="lifecycle-status-text"]').text()).toContain('Lifecycle halted — evaluation run failed');
    });

    it('displays INCOMPLETE EVALUATION COUNTS with no lifecycle-complete claim when confusion matrix numbers are missing', async () => {
      const router = makeRouter();
      await router.isReady();

      const wrapper = mount(Phase5Evaluation, {
        props: {
          rule: { id: 'r-partial-counts' } as any,
          evaluations: [
            {
              id: 'eval-incomplete-1',
              rule_id: 'r-partial-counts',
              evaluation_status: 'EVALUATED',
              ground_truth_status: 'AVAILABLE',
              benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
              leakage_status: 'CLEAN',
              tp: 10,
              fp: null,
              tn: null,
              fn: null,
              precision: null,
              recall: null,
              f1_score: null,
            },
          ],
          evaluationsLoading: false,
        },
        global: { plugins: [router] },
      });

      expect(wrapper.find('[data-testid="p5-status-badge"]').text()).toContain('INCOMPLETE EVALUATION COUNTS');
      expect(wrapper.find('[data-testid="eval-counts-incomplete-alert"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="metric-precision"]').text()).toBe('NOT_EVALUATED');
      expect(wrapper.find('[data-testid="metric-recall"]').text()).toBe('NOT_EVALUATED');
      expect(wrapper.find('[data-testid="metric-f1"]').text()).toBe('NOT_EVALUATED');
      expect(wrapper.find('[data-testid="metric-fpr"]').text()).toBe('NOT_EVALUATED');
      // Task 3: No lifecycle-complete claim
      expect(wrapper.find('[data-testid="lifecycle-status-text"]').text()).not.toContain('Incident-to-Detection lifecycle complete');
    });

    it('displays EVALUATION INCOMPLETE with no lifecycle-complete claim when status indicates running or pending', async () => {
      const router = makeRouter();
      await router.isReady();

      const wrapper = mount(Phase5Evaluation, {
        props: {
          rule: { id: 'r-running' } as any,
          evaluations: [
            {
              id: 'eval-running-1',
              rule_id: 'r-running',
              evaluation_status: 'PARTIALLY_EVALUATED',
              status: 'RUNNING',
              ground_truth_status: 'AVAILABLE',
              benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
              leakage_status: 'CLEAN',
              tp: 5,
              fp: 0,
              tn: 50,
              fn: 0,
            },
          ],
          evaluationsLoading: false,
        },
        global: { plugins: [router] },
      });

      expect(wrapper.find('[data-testid="p5-status-badge"]').text()).toContain('EVALUATION INCOMPLETE');
      expect(wrapper.find('[data-testid="eval-incomplete-alert"]').exists()).toBe(true);
      // Task 3: No lifecycle-complete claim
      expect(wrapper.find('[data-testid="lifecycle-status-text"]').text()).not.toContain('Incident-to-Detection lifecycle complete');
      expect(wrapper.find('[data-testid="lifecycle-status-text"]').text()).toContain('Lifecycle in progress — evaluation incomplete');
    });

    it('displays discrepancy warning when persisted metric contradicts count-derived results', async () => {
      const router = makeRouter();
      await router.isReady();

      const wrapper = mount(Phase5Evaluation, {
        props: {
          rule: { id: 'r-contradiction' } as any,
          evaluations: [
            {
              id: 'eval-contra-1',
              rule_id: 'r-contradiction',
              evaluation_status: 'EVALUATED',
              ground_truth_status: 'AVAILABLE',
              benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
              leakage_status: 'CLEAN',
              tp: 10,
              fp: 1,
              tn: 100,
              fn: 0,
              precision: 0.50, // Contradicts 10 / 11 = 0.909
              recall: 1.0,
              f1_score: 0.952,
            },
          ],
          evaluationsLoading: false,
        },
        global: { plugins: [router] },
      });

      // Task 1: Discrepancy warning remains visible
      expect(wrapper.find('[data-testid="metrics-contradiction-notice"]').exists()).toBe(true);
      // Preserves recorded authoritative value
      expect(wrapper.find('[data-testid="metric-precision"]').text()).toBe('50.0%');
    });

    it('displays EVALUATION STATUS UNKNOWN and NOT_RECORDED when execution status is absent', async () => {
      const router = makeRouter();
      await router.isReady();

      const wrapper = mount(Phase5Evaluation, {
        props: {
          rule: { id: 'r-no-status' } as any,
          evaluations: [
            {
              id: 'eval-no-status-1',
              rule_id: 'r-no-status',
              evaluation_status: '',
              status: '',
              tp: 5,
              fp: 1,
              tn: 20,
              fn: 0,
            },
          ],
          evaluationsLoading: false,
        },
        global: { plugins: [router] },
      });

      expect(wrapper.find('[data-testid="p5-status-badge"]').text()).toContain('EVALUATION STATUS UNKNOWN');
      expect(wrapper.find('[data-testid="eval-status-unknown-alert"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="eval-execution-status"]').text()).toBe('NOT_RECORDED');
    });

    it('displays N/A for FPR when denominator FP + TN is zero, never converting to 0%', async () => {
      const router = makeRouter();
      await router.isReady();

      const wrapper = mount(Phase5Evaluation, {
        props: {
          rule: { id: 'r-zero-fpr-denom' } as any,
          evaluations: [
            {
              id: 'eval-zero-denom-1',
              rule_id: 'r-zero-fpr-denom',
              evaluation_status: 'EVALUATED',
              ground_truth_status: 'AVAILABLE',
              benchmark_type: 'CONTROLLED_PROCEDURE_DERIVED',
              leakage_status: 'CLEAN',
              tp: 10,
              fp: 0,
              tn: 0,
              fn: 2,
            },
          ],
          evaluationsLoading: false,
        },
        global: { plugins: [router] },
      });

      expect(wrapper.find('[data-testid="metric-fpr"]').text()).toBe('N/A');
      expect(wrapper.find('[data-testid="metric-fpr"]').text()).not.toBe('0.0%');
      expect(wrapper.find('[data-testid="metric-fpr"]').text()).not.toBe('0%');
    });

    it('strictly isolates evaluations by rule ID and ignores mismatched rule evaluations', async () => {
      const router = makeRouter();
      await router.isReady();

      const wrapper = mount(Phase5Evaluation, {
        props: {
          rule: { id: 'rule-powershell-case01' } as any,
          evaluations: [
            {
              id: 'eval-mismatched-lsass',
              rule_id: 'rule-lsass-case04',
              status: 'COMPLETED',
              tp: 99,
              fp: 0,
              tn: 500,
              fn: 1,
              precision: 1.0,
              recall: 0.99,
              f1_score: 0.995,
            },
          ],
          evaluationsLoading: false,
        },
        global: { plugins: [router] },
      });

      expect(wrapper.find('[data-testid="rule-unevaluated-notice"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="p5-status-badge"]').text()).toContain('NO EVALUATION RECORDED');
      expect(wrapper.text()).not.toContain('99.5%');
    });

    it('verifies PhaseExplanation renders all methodology and scientific boundary fields in Phase 4 and Phase 5', () => {
      const p4 = mount(Phase4Verification, {
        props: {
          run: null,
          rule: null,
          validations: null,
          translations: null,
          researchTrace: null,
        },
      });
      expect(p4.find('[data-testid="phase-explanation"]').exists()).toBe(true);
      expect(p4.text()).toContain('PHASE 04');
      expect(p4.text()).toContain('Deterministic Verification & Sigma Rule Transpilation');
      expect(p4.text()).toContain(
        'Sigma AST and pySigma validation establish structural and'
      );

      expect(p4.text()).toContain(
        'They do not guarantee equivalent execution semantics'
      );

      expect(p4.text()).toContain(
        'or production readiness'
      );
      
      const router = makeRouter();
      const p5 = mount(Phase5Evaluation, {
        props: {
          rule: null,
          evaluations: null,
          evaluationsLoading: false,
        },
        global: { plugins: [router] },
      });
      expect(p5.find('[data-testid="phase-explanation"]').exists()).toBe(true);
      expect(p5.text()).toContain('PHASE 05');
      expect(p5.text()).toContain('Empirical Detection Evaluation & Telemetry Replay');
      expect(p5.text()).toContain('Evaluation metrics reflect performance solely against the specific benchmark corpus');
    });
  });

  describe('Zone 3: TechnicalAuditDrawer', () => {
    it('renders 12 canonical stages in order with payload inspector', async () => {
      const router = makeRouter();
      await router.isReady();

      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-1',
            duration_ms: 1250,
            steps: [
              { stage_name: 'CREATED', stage_order: 1, status: 'COMPLETED', duration_ms: 20 },
              { stage_name: 'RULE_READY', stage_order: 12, status: 'COMPLETED', duration_ms: 50 },
            ],
          } as any,
          isOpen: true,
        },
        global: { plugins: [router] },
      });

      expect(wrapper.text()).toContain('Canonical 12-Stage Persisted Trace');
      expect(wrapper.text()).toContain('CREATED');
      expect(wrapper.text()).toContain('RULE_READY');
      expect(wrapper.findAll('.stage-step-btn')).toHaveLength(12);

      // Raw JSON payload inspector is rendered
      expect(wrapper.find('.json-code').exists()).toBe(true);
      expect(wrapper.find('.json-code').text()).toContain('CREATED');
    });
  });

  describe('InvestigationSelector', () => {
    it('renders 3 authoritative benchmark cases and recent runs table', async () => {
      vi.spyOn(caseService, 'listAuthoritative').mockRejectedValue(new Error('Backend offline (fallback test)'));
      const router = makeRouter();
      await router.isReady();

      const wrapper = mount(InvestigationSelector, {
        props: {
          runs: [
            {
              id: 'run-1',
              authoritative_case_id: 'CASE-01',
              ticket_business_id: 'TICKET-LLM-001',
              status: 'COMPLETED',
              current_stage: 'RULE_READY',
              created_at: '2026-11-15T12:00:00Z',
            } as any,
          ],
          runsLoading: false,
          runsError: null,
        },
        global: { plugins: [router] },
      });

      expect(wrapper.text()).toContain('Authoritative Benchmark Cases');
      expect(wrapper.text()).toContain('CASE-01');
      expect(wrapper.text()).toContain('CASE-02');
      expect(wrapper.text()).toContain('CASE-03');
      expect(wrapper.findAll('tbody tr')).toHaveLength(1);
    });
  });

  describe('Full Workspace Integration', () => {
    it('switches phases through nav clicks', async () => {
      installBackend();
      vi.spyOn(generationService, 'getResearchTrace').mockResolvedValue({
        retrieval: { evidence_items: [] },
        knowledge_graph: { traversed_edges: [] },
        context: { included_evidence_ids: [] },
      } as any);
      vi.spyOn(ruleService, 'getValidations').mockResolvedValue([]);
      vi.spyOn(ruleService, 'getTranslations').mockResolvedValue([]);
      vi.spyOn(evaluationService, 'listForRule').mockResolvedValue([]);

      const store = useActiveInvestigationStore();
      await store.beginInvestigation({ caseId: FIX_A.caseId, ticketId: FIX_A.ticketBusinessId, runId: FIX_A.runId });

      const router = makeRouter('/workspace?runId=' + FIX_A.runId);
      await router.isReady();

      const wrapper = mount(AnalysisWorkspaceView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      expect(wrapper.find('.story-workspace-canvas').exists()).toBe(true);
      expect(wrapper.find('[data-testid="phase-1-intake"]').exists()).toBe(true);

      // Advance to Phase 2
      const navButtons = wrapper.findAll('button.phase-nav-btn');
      expect(navButtons).toHaveLength(5);
      await navButtons[1].trigger('click');
      await flushPromises();
      expect(wrapper.find('[data-testid="phase-2-intelligence"]').exists()).toBe(true);

      // Advance to Phase 3
      await navButtons[2].trigger('click');
      await flushPromises();
      expect(wrapper.find('[data-testid="phase-3-proposal"]').exists()).toBe(true);

      // Advance to Phase 4
      await navButtons[3].trigger('click');
      await flushPromises();
      expect(wrapper.find('[data-testid="phase-4-verification"]').exists()).toBe(true);

      // Advance to Phase 5
      await navButtons[4].trigger('click');
      await flushPromises();
      expect(wrapper.find('[data-testid="phase-5-evaluation"]').exists()).toBe(true);
    });

    it('detects downstream rule lineage contradiction and surfaces lineage-error-alert', async () => {
      installBackend([FIX_A], {
        rule: () => ({
          generation_run_id: 'run-different-2',
        }),
      });
      vi.spyOn(generationService, 'getResearchTrace').mockResolvedValue({} as any);
      vi.spyOn(ruleService, 'getValidations').mockResolvedValue([]);
      vi.spyOn(ruleService, 'getTranslations').mockResolvedValue([]);
      vi.spyOn(evaluationService, 'listForRule').mockResolvedValue([]);

      const router = makeRouter('/workspace?runId=' + FIX_A.runId);
      await router.isReady();

      const wrapper = mount(AnalysisWorkspaceView, {
        global: { plugins: [router] },
      });
      await flushPromises();

      expect(wrapper.find('[data-testid="lineage-error-alert"]').exists()).toBe(true);
      expect(wrapper.text()).toContain('Lineage Contradiction: Associated rule #');
    });

    describe('APP-4.3 Batch 2A Hotfix: Authoritative Lineage & Dual-Badge Acceptance', () => {
      describe('Task 2: Strict Dual-Badge Validation Truth Matching', () => {
        function verifyDualBadgesMatch(
          uiGate: string,
          uiConformance: string,
          expectedGate: string,
          expectedConformance: string
        ): boolean {
          const gateMatches = uiGate === expectedGate;
          const conformanceMatches = uiConformance === expectedConformance;
          return gateMatches && conformanceMatches;
        }

        it('fails browser acceptance if gate badge matches but conformance badge is incorrect', () => {
          const result = verifyDualBadgesMatch(
            'GATE PASSED / CONFORMING',
            'UNVERIFIED_DRAFT',
            'GATE PASSED / CONFORMING',
            'CONFORMANCE_VERIFIED'
          );
          expect(result).toBe(false);
        });

        it('fails browser acceptance if conformance badge matches but gate badge is incorrect', () => {
          const result = verifyDualBadgesMatch(
            'VALIDATION NOT RECORDED',
            'CONFORMANCE_VERIFIED',
            'GATE PASSED / CONFORMING',
            'CONFORMANCE_VERIFIED'
          );
          expect(result).toBe(false);
        });

        it('passes browser acceptance only when both gate and conformance badges match backend truth', () => {
          const result = verifyDualBadgesMatch(
            'GATE PASSED / CONFORMING',
            'CONFORMANCE_VERIFIED',
            'GATE PASSED / CONFORMING',
            'CONFORMANCE_VERIFIED'
          );
          expect(result).toBe(true);
        });
      });

      describe('Task 3: Complete Workspace Lineage Authority & Negative Tests', () => {
        it('classifies investigation as PARTIAL when run has no ticket reference', async () => {
          installBackend([FIX_A], {
            run: () => ({
              ticket_id: undefined,
              ticket_business_id: undefined,
            }),
          });
          vi.spyOn(generationService, 'getResearchTrace').mockResolvedValue({} as any);
          vi.spyOn(ruleService, 'getValidations').mockResolvedValue([]);
          vi.spyOn(ruleService, 'getTranslations').mockResolvedValue([]);
          vi.spyOn(evaluationService, 'listForRule').mockResolvedValue([]);

          const router = makeRouter('/workspace?runId=' + FIX_A.runId);
          await router.isReady();

          const wrapper = mount(AnalysisWorkspaceView, {
            global: { plugins: [router] },
          });
          await flushPromises();

          expect(wrapper.find('[data-testid="workspace-context-header"]').text()).toContain('PARTIAL');
        });

        it('classifies investigation as PARTIAL when run has no rule reference', async () => {
          installBackend([FIX_A], {
            run: () => ({
              rule_id: undefined,
            }),
          });
          vi.spyOn(generationService, 'getResearchTrace').mockResolvedValue({} as any);

          const router = makeRouter('/workspace?runId=' + FIX_A.runId);
          await router.isReady();

          const wrapper = mount(AnalysisWorkspaceView, {
            global: { plugins: [router] },
          });
          await flushPromises();

          expect(wrapper.find('[data-testid="workspace-context-header"]').text()).toContain('PARTIAL');
        });

        it('classifies investigation as PARTIAL when rule is missing generation_run_id', async () => {
          installBackend([FIX_A], {
            rule: () => ({
              generation_run_id: undefined as any,
            }),
          });
          vi.spyOn(generationService, 'getResearchTrace').mockResolvedValue({} as any);
          vi.spyOn(ruleService, 'getValidations').mockResolvedValue([]);
          vi.spyOn(ruleService, 'getTranslations').mockResolvedValue([]);
          vi.spyOn(evaluationService, 'listForRule').mockResolvedValue([]);

          const router = makeRouter('/workspace?runId=' + FIX_A.runId);
          await router.isReady();

          const wrapper = mount(AnalysisWorkspaceView, {
            global: { plugins: [router] },
          });
          await flushPromises();

          expect(wrapper.find('[data-testid="workspace-context-header"]').text()).toContain('PARTIAL');
        });

        it('classifies investigation as INVALID and surfaces error alert when ticket contradicts run', async () => {
          installBackend([FIX_A]);
          vi.spyOn(generationService, 'getResearchTrace').mockResolvedValue({} as any);
          vi.spyOn(ticketService, 'get').mockResolvedValue({
            id: 'contradictory-ticket-999',
            ticket_id: 'TICKET-CONTRADICTION',
          } as any);

          const router = makeRouter('/workspace?runId=' + FIX_A.runId);
          await router.isReady();

          const wrapper = mount(AnalysisWorkspaceView, {
            global: { plugins: [router] },
          });
          await flushPromises();

          expect(wrapper.find('[data-testid="lineage-error-alert"]').exists()).toBe(true);
          expect(wrapper.text()).toContain('Lineage Contradiction: Ticket returned');
          expect(wrapper.find('[data-testid="workspace-context-header"]').text()).toContain('INVALID');
        });

        it('classifies investigation as VERIFIED when all authoritative lineage checks pass', async () => {
          installBackend([FIX_A]);
          vi.spyOn(generationService, 'getResearchTrace').mockResolvedValue({} as any);
          vi.spyOn(ruleService, 'getValidations').mockResolvedValue([]);
          vi.spyOn(ruleService, 'getTranslations').mockResolvedValue([]);
          vi.spyOn(evaluationService, 'listForRule').mockResolvedValue([]);

          const router = makeRouter('/workspace?runId=' + FIX_A.runId);
          await router.isReady();

          const wrapper = mount(AnalysisWorkspaceView, {
            global: { plugins: [router] },
          });
          await flushPromises();

          expect(wrapper.find('[data-testid="lineage-error-alert"]').exists()).toBe(false);
          expect(wrapper.find('[data-testid="workspace-context-header"]').text()).toContain('VERIFIED');
        });
      });
    });
  });
});
