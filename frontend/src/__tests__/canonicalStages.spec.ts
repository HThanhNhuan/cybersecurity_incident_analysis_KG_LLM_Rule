import { describe, it, expect } from 'vitest';
import { mount } from '@vue/test-utils';
import {
  CANONICAL_STAGES,
  normalizeStageName,
  isStageMatch,
} from '@/utils/canonicalStages';
import PipelineStepper, { type PipelineStage } from '@/components/pipeline/PipelineStepper.vue';
import TechnicalAuditDrawer from '@/components/workspace/TechnicalAuditDrawer.vue';
import GenerationRunsView from '@/views/GenerationRunsView.vue';
import { createRouter, createMemoryHistory } from 'vue-router';
import { createPinia, setActivePinia } from 'pinia';
import type { GenerationStepResponse } from '@/types/generation';

// Authoritative fixture matching backend/application/services/generation_workflow_service.py:1799-1812
const BACKEND_CANONICAL_STAGES_FIXTURE = [
  { order: 1, name: 'CREATED' },
  { order: 2, name: 'TICKET_INGESTED' },
  { order: 3, name: 'ENRICHMENT_COMPLETED' },
  { order: 4, name: 'RETRIEVAL_COMPLETED' },
  { order: 5, name: 'KG_COMPLETED' },
  { order: 6, name: 'FUSION_COMPLETED' },
  { order: 7, name: 'CONTEXT_BUILT' },
  { order: 8, name: 'DRAFT_GENERATED' },
  { order: 9, name: 'SPEC_VERIFIED' },
  { order: 10, name: 'RULE_COMPILED' },
  { order: 11, name: 'RULE_VALIDATED' },
  { order: 12, name: 'RULE_READY' },
] as const;

function makeRouter() {
  return createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', component: { template: '<div>Home</div>' } },
      { path: '/generation-runs', component: { template: '<div>Runs</div>' } },
      { path: '/generation-runs/:runId', component: { template: '<div>RunDetail</div>' } },
      { path: '/tickets', component: { template: '<div>Tickets</div>' } },
      { path: '/cases', component: { template: '<div>Cases</div>' } },
    ],
  });
}

describe('APP-4.4E / E3-B3.1: Canonical Stage Identity & Duplicate Resolution Hardening', () => {
  describe('1. Constant Parity & Immutability', () => {
    it('CANONICAL_STAGES matches exactly the 12 names and sequence in generation_workflow_service.py', () => {
      expect(CANONICAL_STAGES).toHaveLength(12);

      BACKEND_CANONICAL_STAGES_FIXTURE.forEach((expected, index) => {
        const actual = CANONICAL_STAGES[index];
        expect(actual.order).toBe(expected.order);
        expect(actual.name).toBe(expected.name);
      });
    });

    it('stage 3 is canonically ENRICHMENT_COMPLETED with label "Ticket Enriched"', () => {
      const stage3 = CANONICAL_STAGES[2];
      expect(stage3.order).toBe(3);
      expect(stage3.name).toBe('ENRICHMENT_COMPLETED');
      expect(stage3.label).toBe('Ticket Enriched');
    });

    it('stage 8 is canonically DRAFT_GENERATED', () => {
      const stage8 = CANONICAL_STAGES[7];
      expect(stage8.order).toBe(8);
      expect(stage8.name).toBe('DRAFT_GENERATED');
    });
  });

  describe('2. normalizeStageName() Helper', () => {
    it('normalizes legacy TICKET_ENRICHED alias to ENRICHMENT_COMPLETED on input', () => {
      expect(normalizeStageName('TICKET_ENRICHED')).toBe('ENRICHMENT_COMPLETED');
      expect(normalizeStageName('ticket_enriched')).toBe('ENRICHMENT_COMPLETED');
      expect(normalizeStageName('  ticket_enriched  ')).toBe('ENRICHMENT_COMPLETED');
    });

    it('normalizes legacy DETECTION_DRAFT_GENERATED alias to DRAFT_GENERATED on input', () => {
      expect(normalizeStageName('DETECTION_DRAFT_GENERATED')).toBe('DRAFT_GENERATED');
      expect(normalizeStageName('detection_draft_generated')).toBe('DRAFT_GENERATED');
    });

    it('passes through canonical stage names unchanged (uppercased & trimmed)', () => {
      expect(normalizeStageName('CREATED')).toBe('CREATED');
      expect(normalizeStageName('  enrichment_completed  ')).toBe('ENRICHMENT_COMPLETED');
      expect(normalizeStageName('rule_ready')).toBe('RULE_READY');
    });

    it('handles null, undefined and empty inputs without throwing (fail-closed)', () => {
      expect(normalizeStageName(null)).toBe('');
      expect(normalizeStageName(undefined)).toBe('');
      expect(normalizeStageName('')).toBe('');
      expect(normalizeStageName('   ')).toBe('');
    });

    it('evaluates isStageMatch correctly for canonical and legacy names', () => {
      expect(isStageMatch('ENRICHMENT_COMPLETED', 'ENRICHMENT_COMPLETED')).toBe(true);
      expect(isStageMatch('TICKET_ENRICHED', 'ENRICHMENT_COMPLETED')).toBe(true);
      expect(isStageMatch('ticket_enriched', 'ENRICHMENT_COMPLETED')).toBe(true);
      expect(isStageMatch('CREATED', 'ENRICHMENT_COMPLETED')).toBe(false);
      expect(isStageMatch(null, 'ENRICHMENT_COMPLETED')).toBe(false);
    });
  });

  describe('3. TechnicalAuditDrawer: Stage Identity Hardening', () => {
    it('1. Canonical stage name and correct order resolve successfully', () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-01',
            steps: [
              { stage_name: 'ENRICHMENT_COMPLETED', step_order: 3, status: 'SUCCESS', duration_ms: 150 },
            ] as GenerationStepResponse[],
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const stage3Btn = wrapper.findAll('.stage-step-btn')[2];
      expect(stage3Btn.classes()).toContain('completed');
      expect(stage3Btn.classes()).not.toContain('conflict');
      expect(stage3Btn.text()).toContain('ENRICHMENT_COMPLETED');
      expect(stage3Btn.text()).toContain('150ms');
    });

    it('2. Legacy alias and correct canonical order resolve successfully', () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-02',
            steps: [
              { stage_name: 'TICKET_ENRICHED', step_order: 3, status: 'SUCCESS', duration_ms: 220 },
            ] as GenerationStepResponse[],
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const stage3Btn = wrapper.findAll('.stage-step-btn')[2];
      expect(stage3Btn.classes()).toContain('completed');
      expect(stage3Btn.classes()).not.toContain('conflict');
      expect(stage3Btn.text()).toContain('ENRICHMENT_COMPLETED');
      expect(stage3Btn.text()).toContain('220ms');
    });

    it('3 & 4. Canonical name/order mismatch (RULE_READY with step_order=3) does NOT mark Stage 3 as SUCCESS', async () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-03',
            steps: [
              { stage_name: 'RULE_READY', step_order: 3, status: 'SUCCESS', duration_ms: 50 },
            ] as GenerationStepResponse[],
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const buttons = wrapper.findAll('.stage-step-btn');
      const stage3Btn = buttons[2];
      const stage12Btn = buttons[11];

      // Stage 3 MUST NOT be marked as successful
      expect(stage3Btn.classes()).toContain('conflict');
      expect(stage3Btn.classes()).not.toContain('completed');

      // Stage 12 MUST NOT be marked as successful
      expect(stage12Btn.classes()).toContain('conflict');
      expect(stage12Btn.classes()).not.toContain('completed');

      // Clicking Stage 3 reveals contradiction warning
      await stage3Btn.trigger('click');
      expect(wrapper.find('[data-testid="stage-status-chip"]').text()).toBe('CONFLICT');
      expect(wrapper.find('[data-testid="stage-conflict-warning"]').exists()).toBe(true);
      expect(wrapper.find('.json-code').text()).toContain('"status": "CONFLICT"');
    });

    it('5. Missing name with a numeric order does not automatically establish success', () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-05',
            steps: [
              { stage_name: '', step_order: 3, status: 'SUCCESS' },
            ] as any,
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const stage3Btn = wrapper.findAll('.stage-step-btn')[2];
      expect(stage3Btn.classes()).not.toContain('completed');
      expect(stage3Btn.classes()).toContain('conflict');
    });

    it('6. Missing order with a name does not automatically establish success in audit drawer', () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-06',
            steps: [
              { stage_name: 'ENRICHMENT_COMPLETED', step_order: undefined, status: 'SUCCESS' },
            ] as any,
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const stage3Btn = wrapper.findAll('.stage-step-btn')[2];
      expect(stage3Btn.classes()).not.toContain('completed');
      expect(stage3Btn.classes()).toContain('conflict');
    });

    it('7. Invalid/unknown name does not populate any canonical stage', () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-07',
            steps: [
              { stage_name: 'UNKNOWN_EXTERNAL_STAGE', step_order: 99, status: 'SUCCESS' },
            ] as any,
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const buttons = wrapper.findAll('.stage-step-btn');
      buttons.forEach((btn) => {
        expect(btn.classes()).not.toContain('completed');
      });
    });

    it('8. A contradictory persisted record displays an explicit contradiction warning', async () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-08',
            steps: [
              { stage_name: 'SPEC_VERIFIED', step_order: 4, status: 'SUCCESS' },
            ] as any,
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const stage4Btn = wrapper.findAll('.stage-step-btn')[3];
      await stage4Btn.trigger('click');

      expect(wrapper.find('[data-testid="stage-conflict-warning"]').exists()).toBe(true);
      expect(wrapper.find('[data-testid="stage-conflict-warning"]').text()).toContain('CONTRADICTION');
    });
  });

  describe('4. TechnicalAuditDrawer: Duplicate Resolution Hardening', () => {
    it('10 & 12. Conflicting duplicate statuses produce a neutral CONFLICT state', async () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-dup-01',
            steps: [
              { stage_name: 'ENRICHMENT_COMPLETED', step_order: 3, status: 'SUCCESS', duration_ms: 100 },
              { stage_name: 'TICKET_ENRICHED', step_order: 3, status: 'FAILED', duration_ms: 100 },
            ] as any,
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const stage3Btn = wrapper.findAll('.stage-step-btn')[2];
      expect(stage3Btn.classes()).toContain('conflict');
      expect(stage3Btn.classes()).not.toContain('completed');
      expect(stage3Btn.classes()).not.toContain('failed');

      await stage3Btn.trigger('click');
      expect(wrapper.find('[data-testid="stage-status-chip"]').text()).toBe('CONFLICT');
      expect(wrapper.find('[data-testid="stage-conflict-warning"]').text()).toContain('Conflicting duplicate statuses detected');
    });

    it('11. Reversing duplicate input order produces the identical conflict result in drawer', () => {
      const orderA = [
        { stage_name: 'ENRICHMENT_COMPLETED', step_order: 3, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'TICKET_ENRICHED', step_order: 3, status: 'FAILED', duration_ms: 100 },
      ];
      const orderB = [
        { stage_name: 'TICKET_ENRICHED', step_order: 3, status: 'FAILED', duration_ms: 100 },
        { stage_name: 'ENRICHMENT_COMPLETED', step_order: 3, status: 'SUCCESS', duration_ms: 100 },
      ];

      const wrapperA = mount(TechnicalAuditDrawer, {
        props: { run: { id: 'run-a', steps: orderA } as any, isOpen: true },
        global: { stubs: { RouterLink: true } },
      });
      const wrapperB = mount(TechnicalAuditDrawer, {
        props: { run: { id: 'run-b', steps: orderB } as any, isOpen: true },
        global: { stubs: { RouterLink: true } },
      });

      const btnA = wrapperA.findAll('.stage-step-btn')[2];
      const btnB = wrapperB.findAll('.stage-step-btn')[2];

      expect(btnA.classes()).toEqual(btnB.classes());
      expect(btnA.classes()).toContain('conflict');
      expect(btnB.classes()).toContain('conflict');
    });

    it('13. Duplicate records with conflicting durations produce conflict state in drawer', async () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-dur',
            steps: [
              { stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 100 },
              { stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 500 },
            ] as any,
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const stage1Btn = wrapper.findAll('.stage-step-btn')[0];
      expect(stage1Btn.classes()).toContain('conflict');
      expect(stage1Btn.text()).toContain('—');

      await stage1Btn.trigger('click');
      expect(wrapper.find('[data-testid="stage-conflict-warning"]').text()).toContain('Conflicting durations');
    });

    it('14. Identical duplicate records resolve deterministically without conflict', () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-dup-ident',
            steps: [
              { stage_name: 'ENRICHMENT_COMPLETED', step_order: 3, status: 'SUCCESS', duration_ms: 250 },
              { stage_name: 'TICKET_ENRICHED', step_order: 3, status: 'SUCCESS', duration_ms: 250 },
            ] as any,
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const stage3Btn = wrapper.findAll('.stage-step-btn')[2];
      expect(stage3Btn.classes()).toContain('completed');
      expect(stage3Btn.classes()).not.toContain('conflict');
      expect(stage3Btn.text()).toContain('250ms');
    });

    it('15. Canonical stage count and sequence (1..12) remain preserved regardless of conflicts', () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-all',
            steps: [
              { stage_name: 'ENRICHMENT_COMPLETED', step_order: 3, status: 'SUCCESS' },
              { stage_name: 'TICKET_ENRICHED', step_order: 3, status: 'FAILED' },
            ] as any,
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const stageButtons = wrapper.findAll('.stage-step-btn');
      expect(stageButtons).toHaveLength(12);
      expect(stageButtons[2].text()).toContain('3');
      expect(stageButtons[2].text()).toContain('ENRICHMENT_COMPLETED');
    });

    it('16. Missing stage data renders as PENDING without fabricated success', () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-empty',
            steps: [] as any,
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const buttons = wrapper.findAll('.stage-step-btn');
      buttons.forEach((btn) => {
        expect(btn.classes()).not.toContain('completed');
        expect(btn.classes()).not.toContain('failed');
      });
    });
  });

  describe('5. Cross-View Parity & Preservation', () => {
    it('GenerationRunsView displays 12 canonical stages with ENRICHMENT_COMPLETED at step 03', async () => {
      setActivePinia(createPinia());
      const router = makeRouter();
      await router.push('/generation-runs');
      await router.isReady();

      const wrapper = mount(GenerationRunsView, {
        global: {
          plugins: [router],
          stubs: { RouterLink: true },
        },
      });

      const tiles = wrapper.findAll('.stage-tile');
      expect(tiles).toHaveLength(12);

      const tile3 = tiles[2];
      expect(tile3.find('.stage-tile-step').text()).toBe('03');
      expect(tile3.find('.stage-tile-name').text()).toBe('ENRICHMENT_COMPLETED');
      expect(tile3.find('.stage-tile-label').text()).toBe('Ticket Enriched');
    });
  });

  describe('6. E3-B3.2: TechnicalAuditDrawer Duplicate Evidence & Duration Integrity', () => {
    it('17. SUCCESS/FAILED and FAILED/SUCCESS order reversal produces identical conflict warning text', async () => {
      const orderA = [
        { stage_name: 'ENRICHMENT_COMPLETED', step_order: 3, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'TICKET_ENRICHED', step_order: 3, status: 'FAILED', duration_ms: 100 },
      ];
      const orderB = [
        { stage_name: 'TICKET_ENRICHED', step_order: 3, status: 'FAILED', duration_ms: 100 },
        { stage_name: 'ENRICHMENT_COMPLETED', step_order: 3, status: 'SUCCESS', duration_ms: 100 },
      ];

      const wrapperA = mount(TechnicalAuditDrawer, {
        props: { run: { id: 'run-a', steps: orderA } as any, isOpen: true },
        global: { stubs: { RouterLink: true } },
      });
      const wrapperB = mount(TechnicalAuditDrawer, {
        props: { run: { id: 'run-b', steps: orderB } as any, isOpen: true },
        global: { stubs: { RouterLink: true } },
      });

      const btnA = wrapperA.findAll('.stage-step-btn')[2];
      const btnB = wrapperB.findAll('.stage-step-btn')[2];
      await btnA.trigger('click');
      const warnA = wrapperA.find('[data-testid="stage-conflict-warning"]').text();

      await btnB.trigger('click');
      const warnB = wrapperB.find('[data-testid="stage-conflict-warning"]').text();

      expect(warnA).toBe('CONTRADICTION: Conflicting duplicate statuses detected: FAILED, SUCCESS');
      expect(warnB).toBe('CONTRADICTION: Conflicting duplicate statuses detected: FAILED, SUCCESS');
      expect(warnA).toBe(warnB);
    });

    it('18. Duplicate records with identical status and duration but differing metadata produce CONFLICT', async () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-meta-diff',
            steps: [
              { stage_name: 'SPEC_VERIFIED', step_order: 9, status: 'SUCCESS', duration_ms: 150, step_metadata: { verdict: 'PASS' } },
              { stage_name: 'SPEC_VERIFIED', step_order: 9, status: 'SUCCESS', duration_ms: 150, step_metadata: { verdict: 'FLAGGED' } },
            ] as any,
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const stage9Btn = wrapper.findAll('.stage-step-btn')[8];
      expect(stage9Btn.classes()).toContain('conflict');
      expect(stage9Btn.classes()).not.toContain('completed');

      await stage9Btn.trigger('click');
      expect(wrapper.find('[data-testid="stage-conflict-warning"]').text()).toContain('Conflicting metadata detected across duplicate records');
      expect(wrapper.find('.json-code').text()).toContain('"status": "CONFLICT"');
    });

    it('19. Equivalent metadata objects with different key insertion order resolve without conflict', async () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-meta-eq',
            steps: [
              { stage_name: 'SPEC_VERIFIED', step_order: 9, status: 'SUCCESS', duration_ms: 150, step_metadata: { z: 10, a: 'ok', tags: [1, 2] } },
              { stage_name: 'SPEC_VERIFIED', step_order: 9, status: 'SUCCESS', duration_ms: 150, step_metadata: { a: 'ok', tags: [1, 2], z: 10 } },
            ] as any,
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const stage9Btn = wrapper.findAll('.stage-step-btn')[8];
      expect(stage9Btn.classes()).toContain('completed');
      expect(stage9Btn.classes()).not.toContain('conflict');
      expect(stage9Btn.text()).toContain('150ms');

      await stage9Btn.trigger('click');
      expect(wrapper.find('[data-testid="stage-conflict-warning"]').exists()).toBe(false);
      expect(wrapper.find('[data-testid="stage-status-chip"]').text()).toBe('SUCCESS');
    });

    it('20. Duplicate records with differing persisted IDs produce CONFLICT', async () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-id-diff',
            steps: [
              { id: 'step-01', stage_name: 'RULE_COMPILED', step_order: 10, status: 'SUCCESS', duration_ms: 80 },
              { id: 'step-02', stage_name: 'RULE_COMPILED', step_order: 10, status: 'SUCCESS', duration_ms: 80 },
            ] as any,
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const stage10Btn = wrapper.findAll('.stage-step-btn')[9];
      expect(stage10Btn.classes()).toContain('conflict');

      await stage10Btn.trigger('click');
      expect(wrapper.find('[data-testid="stage-conflict-warning"]').text()).toContain(
        'Conflicting execution provenance detected across duplicate records'
      );
    });

    it('21. Duplicate records with differing artifact hashes produce CONFLICT', async () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-hash-diff',
            steps: [
              { stage_name: 'RULE_READY', step_order: 12, status: 'SUCCESS', duration_ms: 50, source_artifact_sha256: 'sha-aaa' },
              { stage_name: 'RULE_READY', step_order: 12, status: 'SUCCESS', duration_ms: 50, source_artifact_sha256: 'sha-bbb' },
            ] as any,
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const stage12Btn = wrapper.findAll('.stage-step-btn')[11];
      expect(stage12Btn.classes()).toContain('conflict');

      await stage12Btn.trigger('click');
      expect(wrapper.find('[data-testid="stage-conflict-warning"]').text()).toContain(
        'Conflicting artifact provenance detected across duplicate records'
      );
    });

    it('22. Duplicate records with differing artifact paths produce CONFLICT', async () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-path-diff',
            steps: [
              { stage_name: 'RULE_READY', step_order: 12, status: 'SUCCESS', duration_ms: 50, source_artifact_path: '/rules/alpha.yml' },
              { stage_name: 'RULE_READY', step_order: 12, status: 'SUCCESS', duration_ms: 50, source_artifact_path: '/rules/beta.yml' },
            ] as any,
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const stage12Btn = wrapper.findAll('.stage-step-btn')[11];
      expect(stage12Btn.classes()).toContain('conflict');

      await stage12Btn.trigger('click');
      expect(wrapper.find('[data-testid="stage-conflict-warning"]').text()).toContain(
        'Conflicting artifact provenance detected across duplicate records'
      );
    });

    it('23. Contradictory duplicates do not expose one record as authoritative in payload inspector', async () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-inspect-conflict',
            steps: [
              { stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 100, source_artifact_path: '/a.json' },
              { stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 100, source_artifact_path: '/b.json' },
            ] as any,
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const stage1Btn = wrapper.findAll('.stage-step-btn')[0];
      await stage1Btn.trigger('click');

      const json = JSON.parse(wrapper.find('.json-code').text());
      expect(json.status).toBe('CONFLICT');
      expect(json.conflicting_records).toHaveLength(2);
      expect(json).not.toHaveProperty('source_artifact_path');
    });

    it('24. Duration integrity: duplicate equivalent records are counted at most once in duration', () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-dur-dedup',
            steps: [
              { stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 250 },
              { stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 250 },
            ] as any,
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const durationEl = wrapper.find('[data-testid="run-duration-display"]');
      expect(durationEl.text()).toBe('PARTIAL RECORDED DURATION: 250 ms');
      expect(durationEl.text()).not.toContain('500');
    });

    it('25. Duration integrity: duplicate duration conflicts suppress authoritative total', () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-dur-conflict',
            steps: [
              { stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 250 },
              { stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 450 },
            ] as any,
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const durationEl = wrapper.find('[data-testid="run-duration-display"]');
      expect(durationEl.text()).toBe('Total: N/A (Conflicts detected)');
      expect(durationEl.text()).not.toContain('700');
    });

    it('26. Duration integrity: missing/null duration suppresses authoritative total', () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-dur-null',
            steps: [
              { stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: null },
            ] as any,
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const durationEl = wrapper.find('[data-testid="run-duration-display"]');
      expect(durationEl.text()).toBe('Total: N/A (Missing stage durations)');
      expect(durationEl.text()).not.toContain('0 ms');
    });

    it('27. Duration integrity: recorded zero duration remains valid zero', () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-dur-zero',
            steps: [
              { stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 0 },
            ] as any,
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const durationEl = wrapper.find('[data-testid="run-duration-display"]');
      expect(durationEl.text()).toBe('PARTIAL RECORDED DURATION: 0 ms');
    });

    it('28. Duration integrity: entirely missing duration data displays Total: N/A', () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-dur-empty',
            steps: [] as any,
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const durationEl = wrapper.find('[data-testid="run-duration-display"]');
      expect(durationEl.text()).toBe('Total: N/A');
    });

    it('29. Duration integrity: full 12-stage completion with valid durations displays authoritative total', () => {
      const all12Steps = [
        { stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'TICKET_INGESTED', step_order: 2, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'ENRICHMENT_COMPLETED', step_order: 3, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RETRIEVAL_COMPLETED', step_order: 4, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'KG_COMPLETED', step_order: 5, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'FUSION_COMPLETED', step_order: 6, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'CONTEXT_BUILT', step_order: 7, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'DRAFT_GENERATED', step_order: 8, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'SPEC_VERIFIED', step_order: 9, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RULE_COMPILED', step_order: 10, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RULE_VALIDATED', step_order: 11, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RULE_READY', step_order: 12, status: 'SUCCESS', duration_ms: 100 },
      ];

      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-all-12',
            status: 'COMPLETED',
            steps: all12Steps as any,
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const statusEl = wrapper.find('[data-testid="pipeline-status-display"]');
      expect(statusEl.text()).toBe('PIPELINE STATUS: COMPLETED');

      const durationEl = wrapper.find('[data-testid="run-duration-display"]');
      expect(durationEl.text()).toBe('RECORDED STAGE DURATION SUM: 1200 ms');
    });

    it('30. Input order reversal does not change aggregate duration state', () => {
      const stepsA = [
        { stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 120 },
        { stage_name: 'TICKET_INGESTED', step_order: 2, status: 'SUCCESS', duration_ms: 180 },
      ];
      const stepsB = [
        { stage_name: 'TICKET_INGESTED', step_order: 2, status: 'SUCCESS', duration_ms: 180 },
        { stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 120 },
      ];

      const wrapperA = mount(TechnicalAuditDrawer, {
        props: { run: { id: 'run-ord-a', steps: stepsA } as any, isOpen: true },
        global: { stubs: { RouterLink: true } },
      });
      const wrapperB = mount(TechnicalAuditDrawer, {
        props: { run: { id: 'run-ord-b', steps: stepsB } as any, isOpen: true },
        global: { stubs: { RouterLink: true } },
      });

      expect(wrapperA.find('[data-testid="run-duration-display"]').text()).toBe(
        wrapperB.find('[data-testid="run-duration-display"]').text()
      );
      expect(wrapperA.find('[data-testid="run-duration-display"]').text()).toBe(
        'PARTIAL RECORDED DURATION: 300 ms'
      );
    });
  });

  describe('7. E3-B3.3: Task A — Deterministic Evidence Ordering in TechnicalAuditDrawer', () => {
    it('31. Same status/duration/ID but different metadata: [A, B] and [B, A] produce identical ordered conflicting_records', async () => {
      const recA = {
        id: 'step-same-id',
        stage_name: 'SPEC_VERIFIED',
        step_order: 9,
        status: 'SUCCESS',
        duration_ms: 150,
        step_metadata: { verdict: 'FLAGGED' },
      };
      const recB = {
        id: 'step-same-id',
        stage_name: 'SPEC_VERIFIED',
        step_order: 9,
        status: 'SUCCESS',
        duration_ms: 150,
        step_metadata: { verdict: 'PASS' },
      };

      const wrapper1 = mount(TechnicalAuditDrawer, {
        props: { run: { id: 'run-order-1', steps: [recA, recB] } as any, isOpen: true },
        global: { stubs: { RouterLink: true } },
      });
      const wrapper2 = mount(TechnicalAuditDrawer, {
        props: { run: { id: 'run-order-2', steps: [recB, recA] } as any, isOpen: true },
        global: { stubs: { RouterLink: true } },
      });

      const btn1 = wrapper1.findAll('.stage-step-btn')[8];
      const btn2 = wrapper2.findAll('.stage-step-btn')[8];
      await btn1.trigger('click');
      await btn2.trigger('click');

      const json1 = JSON.parse(wrapper1.find('.json-code').text());
      const json2 = JSON.parse(wrapper2.find('.json-code').text());

      expect(json1.conflicting_records).toEqual(json2.conflicting_records);
      expect(json1.conflicting_records).toHaveLength(2);
      expect(json1.conflicting_records[0].step_metadata.verdict).toBe('FLAGGED');
      expect(json1.conflicting_records[1].step_metadata.verdict).toBe('PASS');
    });

    it('32. Same metadata but different artifact hash produces deterministic order across permutations', async () => {
      const recA = {
        id: 'step-id-x',
        stage_name: 'RULE_READY',
        step_order: 12,
        status: 'SUCCESS',
        duration_ms: 50,
        source_artifact_sha256: 'sha-zzz',
      };
      const recB = {
        id: 'step-id-x',
        stage_name: 'RULE_READY',
        step_order: 12,
        status: 'SUCCESS',
        duration_ms: 50,
        source_artifact_sha256: 'sha-aaa',
      };

      const wrapper1 = mount(TechnicalAuditDrawer, {
        props: { run: { id: 'run-hash-1', steps: [recA, recB] } as any, isOpen: true },
        global: { stubs: { RouterLink: true } },
      });
      const wrapper2 = mount(TechnicalAuditDrawer, {
        props: { run: { id: 'run-hash-2', steps: [recB, recA] } as any, isOpen: true },
        global: { stubs: { RouterLink: true } },
      });

      const btn1 = wrapper1.findAll('.stage-step-btn')[11];
      const btn2 = wrapper2.findAll('.stage-step-btn')[11];
      await btn1.trigger('click');
      await btn2.trigger('click');

      const json1 = JSON.parse(wrapper1.find('.json-code').text());
      const json2 = JSON.parse(wrapper2.find('.json-code').text());

      expect(json1.conflicting_records).toEqual(json2.conflicting_records);
      expect(json1.conflicting_records[0].source_artifact_sha256).toBe('sha-aaa');
      expect(json1.conflicting_records[1].source_artifact_sha256).toBe('sha-zzz');
    });

    it('33. Same metadata but different artifact path produces deterministic order across permutations', async () => {
      const recA = {
        id: 'step-id-y',
        stage_name: 'RULE_READY',
        step_order: 12,
        status: 'SUCCESS',
        duration_ms: 50,
        source_artifact_path: '/path/z.yml',
      };
      const recB = {
        id: 'step-id-y',
        stage_name: 'RULE_READY',
        step_order: 12,
        status: 'SUCCESS',
        duration_ms: 50,
        source_artifact_path: '/path/a.yml',
      };

      const wrapper1 = mount(TechnicalAuditDrawer, {
        props: { run: { id: 'run-path-1', steps: [recA, recB] } as any, isOpen: true },
        global: { stubs: { RouterLink: true } },
      });
      const wrapper2 = mount(TechnicalAuditDrawer, {
        props: { run: { id: 'run-path-2', steps: [recB, recA] } as any, isOpen: true },
        global: { stubs: { RouterLink: true } },
      });

      const btn1 = wrapper1.findAll('.stage-step-btn')[11];
      const btn2 = wrapper2.findAll('.stage-step-btn')[11];
      await btn1.trigger('click');
      await btn2.trigger('click');

      const json1 = JSON.parse(wrapper1.find('.json-code').text());
      const json2 = JSON.parse(wrapper2.find('.json-code').text());

      expect(json1.conflicting_records).toEqual(json2.conflicting_records);
      expect(json1.conflicting_records[0].source_artifact_path).toBe('/path/a.yml');
      expect(json1.conflicting_records[1].source_artifact_path).toBe('/path/z.yml');
    });

    it('34. Three conflicting records with reversed and shuffled permutations yield identical sequence', async () => {
      const recA = { stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 10, id: 'a' };
      const recB = { stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 20, id: 'b' };
      const recC = { stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 30, id: 'c' };

      const wrapper1 = mount(TechnicalAuditDrawer, {
        props: { run: { id: 'run-3a', steps: [recC, recA, recB] } as any, isOpen: true },
        global: { stubs: { RouterLink: true } },
      });
      const wrapper2 = mount(TechnicalAuditDrawer, {
        props: { run: { id: 'run-3b', steps: [recB, recC, recA] } as any, isOpen: true },
        global: { stubs: { RouterLink: true } },
      });
      const wrapper3 = mount(TechnicalAuditDrawer, {
        props: { run: { id: 'run-3c', steps: [recA, recB, recC] } as any, isOpen: true },
        global: { stubs: { RouterLink: true } },
      });

      const stage1 = wrapper1.findAll('.stage-step-btn')[0];
      const stage2 = wrapper2.findAll('.stage-step-btn')[0];
      const stage3 = wrapper3.findAll('.stage-step-btn')[0];
      await stage1.trigger('click');
      await stage2.trigger('click');
      await stage3.trigger('click');

      const json1 = JSON.parse(wrapper1.find('.json-code').text());
      const json2 = JSON.parse(wrapper2.find('.json-code').text());
      const json3 = JSON.parse(wrapper3.find('.json-code').text());

      expect(json1.conflicting_records).toEqual(json2.conflicting_records);
      expect(json2.conflicting_records).toEqual(json3.conflicting_records);
      expect(json1.conflicting_records.map((r: any) => r.id)).toEqual(['a', 'b', 'c']);
    });

    it('35. Source record contents are preserved without mutation after sorting', async () => {
      const originalRec = {
        id: 'orig-id',
        stage_name: 'CREATED',
        step_order: 1,
        status: 'SUCCESS',
        duration_ms: 100,
        step_metadata: { nested: { count: 42, active: true } },
      };
      const copy = JSON.parse(JSON.stringify(originalRec));

      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-mut',
            steps: [originalRec, { ...originalRec, duration_ms: 200 }],
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const stage1 = wrapper.findAll('.stage-step-btn')[0];
      await stage1.trigger('click');

      // Assert original reference was not mutated
      expect(originalRec).toEqual(copy);
    });
  });

  describe('8. E3-B3.3: Task C — Scientific Duration Semantics & Pipeline Completion', () => {
    it('36. Twelve stage records including FAILED: displays PARTIAL RECORDED DURATION and PIPELINE STATUS: FAILED', () => {
      const stepsWithFailed = [
        { stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'TICKET_INGESTED', step_order: 2, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'ENRICHMENT_COMPLETED', step_order: 3, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RETRIEVAL_COMPLETED', step_order: 4, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'KG_COMPLETED', step_order: 5, status: 'FAILED', duration_ms: 100 },
        { stage_name: 'FUSION_COMPLETED', step_order: 6, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'CONTEXT_BUILT', step_order: 7, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'DRAFT_GENERATED', step_order: 8, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'SPEC_VERIFIED', step_order: 9, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RULE_COMPILED', step_order: 10, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RULE_VALIDATED', step_order: 11, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RULE_READY', step_order: 12, status: 'SUCCESS', duration_ms: 100 },
      ];

      const wrapper = mount(TechnicalAuditDrawer, {
        props: { run: { id: 'run-fail', status: 'FAILED', steps: stepsWithFailed } as any, isOpen: true },
        global: { stubs: { RouterLink: true } },
      });

      const durationEl = wrapper.find('[data-testid="run-duration-display"]');
      const statusEl = wrapper.find('[data-testid="pipeline-status-display"]');

      expect(durationEl.text()).toBe('PARTIAL RECORDED DURATION: 1200 ms');
      expect(durationEl.text()).not.toContain('RECORDED STAGE DURATION SUM');
      expect(statusEl.text()).toBe('PIPELINE STATUS: FAILED');
    });

    it('37. Twelve stage records including SKIPPED: displays PARTIAL RECORDED DURATION and PIPELINE STATUS: PARTIAL', () => {
      const stepsWithSkipped = [
        { stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'TICKET_INGESTED', step_order: 2, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'ENRICHMENT_COMPLETED', step_order: 3, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RETRIEVAL_COMPLETED', step_order: 4, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'KG_COMPLETED', step_order: 5, status: 'SKIPPED', duration_ms: 0 },
        { stage_name: 'FUSION_COMPLETED', step_order: 6, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'CONTEXT_BUILT', step_order: 7, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'DRAFT_GENERATED', step_order: 8, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'SPEC_VERIFIED', step_order: 9, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RULE_COMPILED', step_order: 10, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RULE_VALIDATED', step_order: 11, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RULE_READY', step_order: 12, status: 'SUCCESS', duration_ms: 100 },
      ];

      const wrapper = mount(TechnicalAuditDrawer, {
        props: { run: { id: 'run-skip', status: 'COMPLETED', steps: stepsWithSkipped } as any, isOpen: true },
        global: { stubs: { RouterLink: true } },
      });

      const durationEl = wrapper.find('[data-testid="run-duration-display"]');
      const statusEl = wrapper.find('[data-testid="pipeline-status-display"]');

      expect(durationEl.text()).toBe('PARTIAL RECORDED DURATION: 1100 ms');
      expect(statusEl.text()).toBe('PIPELINE STATUS: PARTIAL');
    });

    it('38. Twelve stage records including RUNNING: displays PARTIAL RECORDED DURATION and PIPELINE STATUS: RUNNING', () => {
      const stepsWithRunning = [
        { stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'TICKET_INGESTED', step_order: 2, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'ENRICHMENT_COMPLETED', step_order: 3, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RETRIEVAL_COMPLETED', step_order: 4, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'KG_COMPLETED', step_order: 5, status: 'RUNNING', duration_ms: 50 },
        { stage_name: 'FUSION_COMPLETED', step_order: 6, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'CONTEXT_BUILT', step_order: 7, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'DRAFT_GENERATED', step_order: 8, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'SPEC_VERIFIED', step_order: 9, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RULE_COMPILED', step_order: 10, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RULE_VALIDATED', step_order: 11, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RULE_READY', step_order: 12, status: 'SUCCESS', duration_ms: 100 },
      ];

      const wrapper = mount(TechnicalAuditDrawer, {
        props: { run: { id: 'run-run', status: 'RUNNING', steps: stepsWithRunning } as any, isOpen: true },
        global: { stubs: { RouterLink: true } },
      });

      const durationEl = wrapper.find('[data-testid="run-duration-display"]');
      const statusEl = wrapper.find('[data-testid="pipeline-status-display"]');

      expect(durationEl.text()).toBe('PARTIAL RECORDED DURATION: 1150 ms');
      expect(statusEl.text()).toBe('PIPELINE STATUS: RUNNING');
    });

    it('39. Twelve valid durations but run status FAILED: displays PARTIAL RECORDED DURATION', () => {
      const all12Steps = [
        { stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'TICKET_INGESTED', step_order: 2, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'ENRICHMENT_COMPLETED', step_order: 3, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RETRIEVAL_COMPLETED', step_order: 4, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'KG_COMPLETED', step_order: 5, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'FUSION_COMPLETED', step_order: 6, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'CONTEXT_BUILT', step_order: 7, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'DRAFT_GENERATED', step_order: 8, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'SPEC_VERIFIED', step_order: 9, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RULE_COMPILED', step_order: 10, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RULE_VALIDATED', step_order: 11, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RULE_READY', step_order: 12, status: 'SUCCESS', duration_ms: 100 },
      ];

      const wrapper = mount(TechnicalAuditDrawer, {
        props: { run: { id: 'run-stat-fail', status: 'FAILED', steps: all12Steps } as any, isOpen: true },
        global: { stubs: { RouterLink: true } },
      });

      const durationEl = wrapper.find('[data-testid="run-duration-display"]');
      const statusEl = wrapper.find('[data-testid="pipeline-status-display"]');

      expect(durationEl.text()).toBe('PARTIAL RECORDED DURATION: 1200 ms');
      expect(statusEl.text()).toBe('PIPELINE STATUS: FAILED');
    });

    it('40. Valid wall-clock timestamps compute elapsed ms independently of stage sum', () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-wc-valid',
            started_at: '2026-01-01T10:00:00.000Z',
            completed_at: '2026-01-01T10:00:01.500Z',
            steps: [{ stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 100 }],
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const wcEl = wrapper.find('[data-testid="wall-clock-duration-display"]');
      const stageEl = wrapper.find('[data-testid="run-duration-display"]');

      expect(wcEl.text()).toBe('RUN WALL-CLOCK DURATION: 1500 ms');
      expect(stageEl.text()).toBe('PARTIAL RECORDED DURATION: 100 ms');
    });

    it('41. Missing completed_at timestamp displays RUN WALL-CLOCK DURATION: N/A', () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-wc-miss',
            started_at: '2026-01-01T10:00:00.000Z',
            completed_at: null,
            steps: [{ stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 100 }],
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const wcEl = wrapper.find('[data-testid="wall-clock-duration-display"]');
      expect(wcEl.text()).toBe('RUN WALL-CLOCK DURATION: N/A');
    });

    it('42. Reversed timestamps display RUN WALL-CLOCK DURATION: N/A without negative or manufactured time', () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-wc-rev',
            started_at: '2026-01-01T10:00:05.000Z',
            completed_at: '2026-01-01T10:00:01.000Z',
            steps: [{ stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 100 }],
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const wcEl = wrapper.find('[data-testid="wall-clock-duration-display"]');
      expect(wcEl.text()).toBe('RUN WALL-CLOCK DURATION: N/A');
    });

    it('43. Stage-duration sum never masquerades as wall-clock duration fallback', () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-no-fallback',
            started_at: 'invalid-date',
            completed_at: 'invalid-date',
            steps: [{ stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 350 }],
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const wcEl = wrapper.find('[data-testid="wall-clock-duration-display"]');
      const stageEl = wrapper.find('[data-testid="run-duration-display"]');

      expect(wcEl.text()).toBe('RUN WALL-CLOCK DURATION: N/A');
      expect(stageEl.text()).toBe('PARTIAL RECORDED DURATION: 350 ms');
      expect(wcEl.text()).not.toContain('350');
    });

    it('44. Stage 12 RULE_READY does not fabricate production SOC readiness', () => {
      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-rule-ready',
            status: 'COMPLETED',
            steps: [
              { stage_name: 'RULE_READY', step_order: 12, status: 'SUCCESS', duration_ms: 50 },
            ],
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      // Pipeline is PARTIAL because stages 1..11 are not completed
      const statusEl = wrapper.find('[data-testid="pipeline-status-display"]');
      expect(statusEl.text()).toBe('PIPELINE STATUS: IN_PROGRESS');
      expect(wrapper.text()).not.toContain('SOC_DEPLOYED');
      expect(wrapper.text()).not.toContain('PRODUCTION_DEPLOYED');
    });

    it('45. All 12 stages SUCCESS with null run status -> PIPELINE STATUS: INCOMPLETE & partial duration', () => {
      const all12Steps = [
        { stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'TICKET_INGESTED', step_order: 2, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'ENRICHMENT_COMPLETED', step_order: 3, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RETRIEVAL_COMPLETED', step_order: 4, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'KG_COMPLETED', step_order: 5, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'FUSION_COMPLETED', step_order: 6, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'CONTEXT_BUILT', step_order: 7, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'DRAFT_GENERATED', step_order: 8, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'SPEC_VERIFIED', step_order: 9, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RULE_COMPILED', step_order: 10, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RULE_VALIDATED', step_order: 11, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RULE_READY', step_order: 12, status: 'SUCCESS', duration_ms: 100 },
      ];

      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-all-12-null-status',
            status: null,
            steps: all12Steps as any,
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const statusEl = wrapper.find('[data-testid="pipeline-status-display"]');
      expect(statusEl.text()).toBe('PIPELINE STATUS: INCOMPLETE');
      expect(statusEl.text()).not.toContain('COMPLETED');

      const durationEl = wrapper.find('[data-testid="run-duration-display"]');
      expect(durationEl.text()).toBe('PARTIAL RECORDED DURATION: 1200 ms');
      expect(durationEl.text()).not.toContain('RECORDED STAGE DURATION SUM');
    });

    it('46. All 12 stages SUCCESS with undefined run status -> PIPELINE STATUS: INCOMPLETE & partial duration', () => {
      const all12Steps = [
        { stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'TICKET_INGESTED', step_order: 2, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'ENRICHMENT_COMPLETED', step_order: 3, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RETRIEVAL_COMPLETED', step_order: 4, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'KG_COMPLETED', step_order: 5, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'FUSION_COMPLETED', step_order: 6, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'CONTEXT_BUILT', step_order: 7, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'DRAFT_GENERATED', step_order: 8, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'SPEC_VERIFIED', step_order: 9, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RULE_COMPILED', step_order: 10, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RULE_VALIDATED', step_order: 11, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RULE_READY', step_order: 12, status: 'SUCCESS', duration_ms: 100 },
      ];

      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-all-12-undefined-status',
            steps: all12Steps as any,
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const statusEl = wrapper.find('[data-testid="pipeline-status-display"]');
      expect(statusEl.text()).toBe('PIPELINE STATUS: INCOMPLETE');
      expect(statusEl.text()).not.toContain('COMPLETED');

      const durationEl = wrapper.find('[data-testid="run-duration-display"]');
      expect(durationEl.text()).toBe('PARTIAL RECORDED DURATION: 1200 ms');
      expect(durationEl.text()).not.toContain('RECORDED STAGE DURATION SUM');
    });

    it('47. All 12 stages SUCCESS with FAILED run status -> PIPELINE STATUS: FAILED & partial duration', () => {
      const all12Steps = [
        { stage_name: 'CREATED', step_order: 1, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'TICKET_INGESTED', step_order: 2, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'ENRICHMENT_COMPLETED', step_order: 3, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RETRIEVAL_COMPLETED', step_order: 4, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'KG_COMPLETED', step_order: 5, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'FUSION_COMPLETED', step_order: 6, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'CONTEXT_BUILT', step_order: 7, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'DRAFT_GENERATED', step_order: 8, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'SPEC_VERIFIED', step_order: 9, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RULE_COMPILED', step_order: 10, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RULE_VALIDATED', step_order: 11, status: 'SUCCESS', duration_ms: 100 },
        { stage_name: 'RULE_READY', step_order: 12, status: 'SUCCESS', duration_ms: 100 },
      ];

      const wrapper = mount(TechnicalAuditDrawer, {
        props: {
          run: {
            id: 'run-all-12-failed-status',
            status: 'FAILED',
            steps: all12Steps as any,
          } as any,
          isOpen: true,
        },
        global: { stubs: { RouterLink: true } },
      });

      const statusEl = wrapper.find('[data-testid="pipeline-status-display"]');
      expect(statusEl.text()).toBe('PIPELINE STATUS: FAILED');
      expect(statusEl.text()).not.toContain('COMPLETED');

      const durationEl = wrapper.find('[data-testid="run-duration-display"]');
      expect(durationEl.text()).toBe('PARTIAL RECORDED DURATION: 1200 ms');
      expect(durationEl.text()).not.toContain('RECORDED STAGE DURATION SUM');
    });
  });
});
