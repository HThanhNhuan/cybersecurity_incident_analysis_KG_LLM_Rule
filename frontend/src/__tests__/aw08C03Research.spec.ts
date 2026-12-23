import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils';
import { createMemoryHistory, createRouter } from 'vue-router';
import ResearchExperiment from '@/views/ResearchExperiment.vue';
import ResearchChartPanel from '@/components/research/aw08/ResearchChartPanel.vue';
import { appRouter } from './helpers/routerHelper';
import { caseService } from '@/services/caseService';
import { researchEvidenceService } from '@/services/researchEvidenceService';
import { evaluateGroundTruthGate } from '@/utils/evaluationGate';
import {
  AW08_TABS,
  badgeClass,
  fmtInt,
  fmtNum,
  fmtPct,
  inspectNumericState,
  safeRatio,
} from '@/utils/aw08Formatting';
import { aw08ResearchEvidence } from '@/data/aw08ResearchEvidence.generated';

describe('AW-08 C03-UI-FIX Native Production Research Integration', () => {
  const mountedWrappers: VueWrapper[] = [];

  beforeEach(() => {
    vi.spyOn(caseService, 'getE2ResearchSummary').mockRejectedValue(new Error('Mock offline E2 API'));
    vi.spyOn(researchEvidenceService, 'probeLiveRuntimeStatus').mockResolvedValue({
      checked: true,
      reachable: false,
      healthStatus: null,
      databaseStatus: null,
      researchCheckpoint: null,
      capabilitiesStatus: null,
      errorNote: 'Mock offline test mode',
    });
  });

  afterEach(async () => {
    while (mountedWrappers.length > 0) {
      mountedWrappers.pop()?.unmount();
    }
    document.body.style.overflow = '';
    vi.restoreAllMocks();
    await flushPromises();
  });

  describe('1. Scientific Data Integrity (All 22 Experiments & All 269 Observations)', () => {
    it('verifies complete registry ownership, 269 observation bindings, 57 artifacts, and 15 detail records', () => {
      const bundle = aw08ResearchEvidence;
      expect(bundle.experiments).toHaveLength(22);
      expect(bundle.observations).toHaveLength(269);
      expect(bundle.evidence_detail.artifacts).toHaveLength(57);
      expect(bundle.detail_records).toHaveLength(15);

      const validTabs = new Set(AW08_TABS.map((t) => t.id));
      const expIds = new Set(bundle.experiments.map((e) => e.qualified_id));

      for (const exp of bundle.experiments) {
        expect(validTabs.has(exp.home_tab)).toBe(true);
        expect(exp.observation_ids.length).toBe(exp.observation_count);
        for (const oid of exp.observation_ids) {
          expect(researchEvidenceService.getObservation(oid)).toBeDefined();
        }
      }

      for (const obs of bundle.observations) {
        expect(expIds.has(obs.qualified_id)).toBe(true);
        expect(validTabs.has(obs.home_tab)).toBe(true);
        expect(obs.source_artifact_path.length).toBeGreaterThan(0);
      }

      expect(researchEvidenceService.getExperiment('EXP-RET-01')?.home_tab).toBe('tab04');
      expect(bundle.meta.extraction_summary.computed_verification_counts).toEqual({
        RECALCULATION_CONFIRMED: 117,
        RECORDED_ONLY: 91,
        DERIVED_FROM_SOURCE_COUNTS: 48,
        NOT_RECORDED: 12,
        RECALCULATION_DISCREPANT: 1,
      });
      expect(bundle.meta.artifact_manifest_summary.computed_status_counts).toEqual({
        VERIFIED_MATCH: 20,
        FINGERPRINT_COMPUTED: 37,
      });
    });

    it('preserves separated A2 EXP-RET-01 macro and micro metrics with exact source hash', () => {
      const ret = aw08ResearchEvidence.ret_ablation_detail;
      expect(ret.holdout_source_sha256).toBe(
        'e3d57f051b75c15d8cf17cd46fd37e27d3408a8e02c826e23d0fafa81f014dc6',
      );
      const bm25 = ret.ret_ablations.find((r) => r.key === 'Ablation_A_BM25');
      const dense = ret.ret_ablations.find((r) => r.key === 'Ablation_B_Dense');
      expect(bm25?.mean_mrr).toBe(0.7422);
      expect(bm25?.mean_ndcg_at_10).toBe(0.7197);
      expect(bm25?.mean_r_at_10).toBe(0.75);
      expect(bm25?.micro_hits_top_10).toBe(20);
      expect(bm25?.micro_ground_truth_total).toBe(35);
      expect(bm25?.micro_r_at_10).toBe(0.5714);
      expect(dense?.mean_r_at_10).toBe(0.6167);
      expect(dense?.micro_hits_top_10).toBe(19);
      expect(dense?.micro_r_at_10).toBe(0.5429);
    });
  });

  describe('2. Strict Formatting, Light Chart Semantics & Canonical AW-07 Gate Reuse', () => {
    it('rejects null/blank/bool/NaN/out-of-range and preserves genuine zero & zero-denom guards', () => {
      for (const bad of [null, undefined, '', '   ', true, false, NaN, Infinity]) {
        expect(inspectNumericState(bad).ok).toBe(false);
        expect(fmtNum(bad)).not.toBe('0.0000');
      }
      expect(fmtNum(0)).toBe('0.0000');
      expect(fmtPct(0, 1)).toBe('0.0%');
      expect(fmtInt(0)).toBe('0');
      expect(fmtPct(1.25, 1)).toContain('OUT_OF_RANGE');
      expect(safeRatio(5, 0)).toMatchObject({ ok: false, display: 'N/A (0 denom)' });

      expect(badgeClass('AVAILABLE')).toBe('ok');
      expect(badgeClass('VERIFIED_AGAINST_MANUSCRIPT')).toBe('ok');
      expect(badgeClass('PRIMARY_EVIDENCE')).toBe('ok');
      expect(badgeClass('SUPPORTING_EVIDENCE')).toBe('info');
      expect(badgeClass('DEFERRED_EXPERIMENT')).toBe('warn');
      expect(badgeClass('UNAVAILABLE')).toBe('danger');
      expect(badgeClass('GROUND_TRUTH_UNAVAILABLE')).toBe('danger');
      expect(badgeClass('PENDING_THESIS_CONFIRMATION')).toBe('warn');
    });

    it('renders zero-width bar with data-zero-bar and light-surface SVG ink', () => {
      const wrapper = mount(ResearchChartPanel, {
        props: {
          mode: 'horizontal',
          ariaLabel: 'Test chart',
          maxVal: 1.0,
          maxAllowed: 1.0,
          bars: [
            { id: 'z', label: 'Genuine Zero', value: 0, displayValue: '0.0%' },
            { id: 'm', label: 'Missing', value: null, displayValue: 'MISSING' },
          ],
        },
      });
      mountedWrappers.push(wrapper);
      const zeroRect = wrapper.find('[data-zero-bar="true"]');
      expect(zeroRect.exists()).toBe(true);
      expect(zeroRect.attributes('width')).toBe('0');
      expect(wrapper.find('rect[stroke-dasharray="4 3"]').exists()).toBe(true);
      // Light-theme readable ink (#334155 category label, #0b1d43 numeric label)
      expect(wrapper.html()).toContain('fill="#334155"');
      expect(wrapper.html()).toContain('fill="#0b1d43"');
    });

    it('reuses canonical AW-07 evaluationGate and withholds official RULE-5 metrics', () => {
      const gate = evaluateGroundTruthGate(aw08ResearchEvidence.rule_engineering_detail.rule5.canonical_gate_input);
      expect(gate.isEligible).toBe(false);
      expect(gate.ineligibilityReason).toBeTruthy();
    });
  });

  describe('3. Native V05 Shell, Horizontal Navigation & Teleported Inspector', () => {
    async function mountAt(path = '/research') {
      const router = createRouter({
        history: createMemoryHistory(),
        routes: [
          { path: '/research', name: 'research', component: ResearchExperiment },
          { path: '/research/trace/:runId', name: 'research-trace-detail', component: { template: '<div>Trace</div>' } },
        ],
      });
      await router.push(path);
      await router.isReady();
      const wrapper = mount(ResearchExperiment, {
        attachTo: document.body,
        global: { plugins: [router] },
      });
      mountedWrappers.push(wrapper);
      await flushPromises();
      return { wrapper, router };
    }

    it('eliminates duplicate sidebar/header/branding and renders horizontal T01–T06 tabs in exact order', async () => {
      const { wrapper, router } = await mountAt('/research');
      // Zero nested research sidebars, headers, mobile research menu, or standalone app shell
      expect(wrapper.find('.aw08-sidebar').exists()).toBe(false);
      expect(wrapper.find('.aw08-top-header').exists()).toBe(false);
      expect(wrapper.find('.aw08-app-shell').exists()).toBe(false);
      expect(wrapper.find('#aw08-mobile-menu-btn').exists()).toBe(false);
      expect(wrapper.findAll('h1')).toHaveLength(1);
      expect(wrapper.find('h1').text()).toBe('Research Experiment');

      // Horizontal tablist with 6 exact labels in exact order
      const tablist = wrapper.find('[role="tablist"]');
      expect(tablist.exists()).toBe(true);
      expect(tablist.attributes('aria-orientation')).toBe('horizontal');
      const tabs = wrapper.findAll('[role="tab"]');
      expect(tabs.map((t) => t.find('.aw08-tab-label').text())).toEqual([
        'Experiment Registry',
        'Knowledge Graph',
        'LLM & Grounding',
        'Baselines & Ablation',
        'Rule Engineering',
        'Evidence & Reproducibility',
      ]);

      // Horizontal keyboard navigation (ArrowRight -> T02, Home -> T01, End -> T06)
      await tabs[0].trigger('keydown', { key: 'ArrowRight' });
      await flushPromises();
      expect(wrapper.find('#aw08-panel-tab02').exists()).toBe(true);
      await wrapper.find('#aw08-nav-btn-tab02').trigger('keydown', { key: 'End' });
      await flushPromises();
      expect(wrapper.find('#aw08-panel-tab06').exists()).toBe(true);

      // Ordinary re-entry to /research (no ?tab=) resets immediately to T01 Experiment Registry
      await router.push('/research');
      await flushPromises();
      expect(wrapper.find('#aw08-panel-tab01').exists()).toBe(true);
      expect(wrapper.text()).toContain('Experiment Registry & CTI Grounding');
    });

    it('renders T01 by default with VERIFIED_AGAINST_MANUSCRIPT, verbatim CRQ & RQ1–RQ6, role chips, occurrence/unique switch, and search', async () => {
      const { wrapper } = await mountAt('/research');
      expect(wrapper.find('#aw08-panel-tab01').exists()).toBe(true);
      expect(wrapper.findAll('[role="tabpanel"]')).toHaveLength(1);
      expect(wrapper.text()).toContain('VERIFIED_AGAINST_MANUSCRIPT');
      expect(wrapper.text()).toContain('THESIS-CRQ');
      expect(wrapper.text()).toContain('How can Large Language Models and Knowledge Graphs be integrated into a controlled methodology for transforming Security Tickets into detection rules');
      expect(wrapper.text()).toContain('THESIS-RQ1');
      expect(wrapper.text()).toContain('THESIS-RQ6');
      expect(wrapper.text()).toContain('18 / 22');
      // Role separation invariants checked via bundle metadata
      const ns = aw08ResearchEvidence.research_question_namespaces;
      const rq2 = ns.thesis_candidate_rqs.find((r) => r.rq_id === 'THESIS-RQ2');
      const rq3 = ns.thesis_candidate_rqs.find((r) => r.rq_id === 'THESIS-RQ3');
      const rq6 = ns.thesis_candidate_rqs.find((r) => r.rq_id === 'THESIS-RQ6');
      expect(rq2?.evidence_roles?.primary_experiment_ids).toEqual(['EXP-KG-4A', 'EXP-KG-4B']);
      expect(rq2?.evidence_roles?.supporting_experiment_ids).toEqual(['EXP-RET-01', 'EXP-KG-CONSTRUCT']);
      expect(rq3?.experiment_ids).not.toContain('EXP-PROSP-PREFLIGHT');
      expect(rq6?.evidence_roles?.deferred_experiment_ids).toEqual(['EXP-PROSP-PREFLIGHT']);
      expect(ns.historical_repo_rqs.map((r) => r.rq_id)).toEqual(['REPO-RQ1', 'REPO-RQ2', 'REPO-RQ3', 'REPO-RQ4']);
      expect(ns.historical_rule5.map((r) => r.rq_id)).toEqual(['RULE5-RQ-HIST']);

      const uniqBtn = wrapper.findAll('button').find((b) => b.text() === 'Unique-Entity Corpus');
      await uniqBtn?.trigger('click');
      expect(wrapper.text()).toContain('0.7219');
      expect(wrapper.text()).toContain('CTI-UNQ-PRECISION');
      expect(wrapper.text()).toContain('Fixed Occurrence-Level Scope');

      const searchInput = wrapper.find('input[type="search"]');
      await searchInput.setValue('EXP-ROB-01');
      expect(wrapper.text()).toContain('Showing 1 of 1');
      expect(wrapper.find('canvas').exists()).toBe(false);
    });

    it('renders T02 with canonical T1059.001 preferred label and preserved T1086 historical alias', async () => {
      const { wrapper } = await mountAt('/research?tab=tab02');
      expect(wrapper.find('#aw08-panel-tab02').exists()).toBe(true);
      expect(wrapper.text()).toContain('T1059.001 - PowerShell');
      expect(wrapper.text()).toContain('T1086');
      expect(wrapper.text()).toContain('HISTORICAL_ALIAS_REVOKED');
      expect(wrapper.text()).toContain('0 / 10 queries');

      const zoomInBtn = wrapper.find('button[title="Zoom In"]');
      await zoomInBtn.trigger('click');
      expect(wrapper.text()).toContain('zoom 1.25×');
    });

    it('renders T03 pilot funnel, full heatmap labels, and APP-4.4C-SUP 18/21/21 denominators', async () => {
      const { wrapper } = await mountAt('/research?tab=tab03');
      expect(wrapper.find('#aw08-panel-tab03').exists()).toBe(true);
      expect(wrapper.text()).toContain('9 / 15 (60.0%)');
      expect(wrapper.text()).toContain('1 / 9 (11.1%)');
      expect(wrapper.text()).toContain('1 / 15 (6.7%)');
      expect(wrapper.text()).toContain('LOG_SOURCE_GROUNDING');
      expect(wrapper.text()).toContain('6/18 (33.33%)');
      expect(wrapper.text()).toContain('5/21 (23.81%)');
    });

    it('renders T04 with ARCH-01..03, EXP-APP44B, EXP-RET-01, separate cohorts, and KG-4A A-D chart', async () => {
      const { wrapper } = await mountAt('/research?tab=tab04');
      expect(wrapper.find('#aw08-panel-tab04').exists()).toBe(true);
      expect(wrapper.text()).toContain('THESIS_ERRATA_STAGED');
      expect(wrapper.text()).toContain('Separate Cohort Observations');
      expect(wrapper.text()).toContain('7 / 7 identical');
      expect(wrapper.text()).toContain('20 paired / 74 total');
      expect(wrapper.text()).toContain('20/35 = 0.5714');
      expect(wrapper.text()).toContain('19/35 = 0.5429');
      expect(wrapper.text()).toContain('KG-4A Methods A–D Recall@10');
      expect(wrapper.text()).toContain('0.7833');
      expect(wrapper.text()).toContain('1 (Q05)');
    });

    it('renders T05 with canonical WITHHELD RULE-5 gate, literal legend, and 6 verification rows', async () => {
      const { wrapper } = await mountAt('/research?tab=tab05');
      expect(wrapper.find('#aw08-panel-tab05').exists()).toBe(true);
      expect(wrapper.text()).toContain('WITHHELD');
      expect(wrapper.text()).toContain('NOT_ELIGIBLE');
      expect(wrapper.text()).toContain('SigmaGen Recall (Image + -enc)');
      expect(wrapper.text()).toContain('Minimal Literal FPR (1/10)');
      expect(wrapper.text()).toContain('six engineering verification dimensions');
      expect(wrapper.text()).toContain('29/30 (96.67%)');
    });

    it('renders T06 with 269 counts, 13 unresolved items, 57 collapsed artifacts, and DB hash', async () => {
      const { wrapper } = await mountAt('/research?tab=tab06');
      expect(wrapper.find('#aw08-panel-tab06').exists()).toBe(true);
      expect(wrapper.text()).toContain('117 / 269');
      expect(wrapper.text()).toContain('12 Not Rec · 1 Discrep');
      expect(wrapper.text()).toContain('20 Match · 37 Fingerprinted');
      expect(wrapper.text()).toContain('12 / 12');
      expect(wrapper.text()).toContain('a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5');
    });

    it('opens shared Teleported TechnicalDrawer Inspector, preserves focus restore, jumps cross-tab, and closes on Escape', async () => {
      const { wrapper } = await mountAt('/research?tab=tab01');
      // Only one primary page-level Evidence Inspector launcher
      const primaryLauncher = wrapper.find('#aw08-primary-inspector-btn');
      expect(primaryLauncher.exists()).toBe(true);
      (primaryLauncher.element as HTMLElement).focus();
      await primaryLauncher.trigger('click');
      await flushPromises();

      // Teleported outside .research-experiment-root into body via TechnicalDrawer
      const portalPanel = document.body.querySelector('.technical-drawer-panel');
      expect(portalPanel).not.toBeNull();
      expect(document.body.style.overflow).toBe('hidden');

      // Jump cross-tab via quick-jump chip
      const jumpChip = Array.from(document.body.querySelectorAll('.aw08-insp-chip-btn')).find((b) =>
        b.textContent?.includes('APP44B-CLAIMED-RUNS'),
      ) as HTMLElement | undefined;
      expect(jumpChip).toBeDefined();
      jumpChip?.click();
      await flushPromises();
      expect(wrapper.find('#aw08-panel-tab04').exists()).toBe(true);
      expect(document.body.querySelector('.technical-drawer-panel')?.textContent).toContain('APP44B-CLAIMED-RUNS');

      // Switch to T05 and open RULE-5 experiment inspector + expand all 72 observations
      await wrapper.find('#aw08-nav-btn-tab05').trigger('click');
      await flushPromises();
      await wrapper.find('.aw08-kpi-card').trigger('click');
      await flushPromises();
      const tab5Home = Array.from(document.body.querySelectorAll('.aw08-insp-chip-btn')).find((b) =>
        b.textContent?.includes('Go to T05'),
      ) as HTMLElement | undefined;
      tab5Home?.click();
      await flushPromises();
      const expand72 = document.body.querySelector('#aw08-insp-expand-all-obs') as HTMLElement | null;
      expect(expand72).not.toBeNull();
      expect(expand72?.textContent).toContain('72 observations');
      expand72?.click();
      await flushPromises();
      expect(document.body.querySelector('#aw08-insp-expand-all-obs')).toBeNull();
      expect(document.body.querySelectorAll('.aw08-kv-row').length).toBeGreaterThan(3);

      // Escape closes Teleported TechnicalDrawer and restores scroll + focus
      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
      await flushPromises();
      expect(document.body.querySelector('.technical-drawer-panel')).toBeNull();
      expect(document.body.style.overflow).toBe('');
      expect(document.activeElement).toBe(primaryLauncher.element);
    });

    it('integrates cleanly with real production router on /research', async () => {
      const r = appRouter();
      await r.push('/research');
      await r.isReady();
      expect(r.currentRoute.value.name).toBe('research');
      expect(r.currentRoute.value.meta.title).toBe('Research Experiment');
    });
  });
});
