import { describe, it, expect, beforeEach, vi } from 'vitest';
import { createPinia, setActivePinia } from 'pinia';
import storeSource from '@/stores/activeInvestigation.ts?raw';
import * as storeModule from '@/stores/activeInvestigation';
import { useActiveInvestigationStore, sanitizeHints, extractActualProviderModel } from '@/stores/activeInvestigation';
import { ApiError } from '@/api/client';
import { generationService } from '@/services/generationService';
import { ticketService } from '@/services/ticketService';
import { caseService } from '@/services/caseService';
import {
  FIX_A,
  FIX_B,
  RUN_A,
  RUN_B,
  RULE_B,
  installBackend,
  notFound,
  runRecord,
} from './helpers/lineageFixtures';

const STORAGE_KEY = 'sigmagen:active_investigation:v2';

function freshStore() {
  setActivePinia(createPinia());
  return useActiveInvestigationStore();
}

describe('APP-4.3 Batch 1A: Active investigation lineage authority', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    window.sessionStorage.clear();
  });

  it('starts empty and never claims verification without hints', async () => {
    const store = freshStore();
    expect(store.hasHints).toBe(false);
    expect(store.isVerified).toBe(false);
    expect(store.resolution).toBe('UNRESOLVED');
    expect(store.displayTitle).toBe('Unverified investigation context');
    expect(await store.verify()).toBe('UNRESOLVED');
  });

  it('reaches VERIFIED only after case, ticket, run and rule are confirmed by the backend', async () => {
    const be = installBackend();
    const store = freshStore();
    const state = await store.beginInvestigation({
      caseId: FIX_A.caseId,
      ticketId: FIX_A.ticketBusinessId,
      runId: FIX_A.runId,
    });
    expect(state).toBe('VERIFIED');
    expect(be.getCase).toHaveBeenCalledWith(FIX_A.caseId);
    expect(be.getTicket).toHaveBeenCalled();
    expect(be.getRun).toHaveBeenCalledWith(FIX_A.runId);
    expect(be.getRule).toHaveBeenCalledWith(FIX_A.ruleId);
    expect(store.facts.caseTitle).toBe(FIX_A.title);
    expect(store.facts.generationArchitecture).toBe('FROZEN_DEMO');
    expect(store.facts.executionMode).toBe('FROZEN_DEMO');
    expect(store.providerDisplay).toBe('NOT_RECORDED');
    expect(store.facts.currentStage).toBe('RULE_READY');
    expect(store.facts.ruleId).toBe(FIX_A.ruleId);
    expect(store.verifiedRuleUrl).toBe(`/rules/${FIX_A.ruleId}`);
  });

  describe('TASK 1 — Lineage Completeness across navigation modes', () => {
    it('run-only deep link: resolves referenced ticket from backend to reach VERIFIED', async () => {
      const be = installBackend();
      const store = freshStore();
      // User opens run directly without case or ticket query params
      const state = await store.beginInvestigation({ runId: RUN_A });
      expect(state).toBe('VERIFIED');
      expect(be.getRun).toHaveBeenCalledWith(RUN_A);
      // Confirms ticket was resolved via ticketService
      expect(be.getTicket).toHaveBeenCalledWith(FIX_A.ticketBusinessId);
      expect(store.facts.ticketBusinessId).toBe(FIX_A.ticketBusinessId);
      expect(store.facts.ruleId).toBe(FIX_A.ruleId);
      expect(store.isVerified).toBe(true);
    });

    it('run-only deep link: if referenced ticket does not exist in backend -> INVALID', async () => {
      installBackend([FIX_A]);
      vi.spyOn(ticketService, 'get').mockRejectedValue(notFound('ticket'));
      const store = freshStore();
      const state = await store.beginInvestigation({ runId: RUN_A });
      expect(state).toBe('INVALID');
      expect(store.isVerified).toBe(false);
      expect(store.reasons.join(' ')).toContain('Referenced ticket');
    });

    it('run-only deep link: if run references no ticket at all -> PARTIAL, never VERIFIED', async () => {
      installBackend([FIX_A], { run: () => ({ ticket_id: '', ticket_business_id: null }) });
      const store = freshStore();
      const state = await store.beginInvestigation({ runId: RUN_A });
      expect(state).toBe('PARTIAL');
      expect(store.isVerified).toBe(false);
      expect(store.reasons.join(' ')).toContain('does not reference a persisted ticket');
    });

    it('ticket-only navigation: resolves ticket, marks run as missing -> PARTIAL, never VERIFIED', async () => {
      const be = installBackend();
      const store = freshStore();
      const state = await store.beginInvestigation({ ticketId: FIX_A.ticketBusinessId });
      expect(state).toBe('PARTIAL');
      expect(store.isVerified).toBe(false);
      expect(be.getTicket).toHaveBeenCalledWith(FIX_A.ticketBusinessId);
      expect(store.facts.ticketBusinessId).toBe(FIX_A.ticketBusinessId);
      expect(store.reasons.join(' ')).toContain('No generation run is selected');
    });

    it('case-only navigation with no persisted run -> PARTIAL, never silently assumes completed', async () => {
      installBackend([FIX_A], { detail: () => ({ generation_run_id: null, rule_id: null }) });
      const store = freshStore();
      const state = await store.beginInvestigation({ caseId: FIX_A.caseId });
      expect(state).toBe('PARTIAL');
      expect(store.isVerified).toBe(false);
      expect(store.facts.runId).toBeNull();
      expect(store.reasons.join(' ')).toContain('has no persisted generation run yet');
    });

    it('run with no associated rule -> PARTIAL, rule never linked', async () => {
      installBackend([FIX_A], { run: () => ({ rule_id: null, status: 'FAILED', current_stage: 'SPEC_VERIFIED' }) });
      const store = freshStore();
      const state = await store.beginInvestigation({ runId: RUN_A });
      expect(state).toBe('PARTIAL');
      expect(store.runConfirmed).toBe(true);
      expect(store.facts.ruleId).toBeNull();
      expect(store.verifiedRuleUrl).toBeNull();
      expect(store.reasons.join(' ')).toContain('no associated Sigma rule');
    });
  });

  describe('TASK 2 — Separate Provider Identity from Generation Architecture', () => {
    it('distinguishes generation architecture, execution mode and provider model', async () => {
      installBackend([FIX_A], {
        run: () => ({
          generation_architecture: 'KG_ASSISTED',
          mode: 'LIVE_GENERATION',
          steps: [],
        }),
      });
      const store = freshStore();
      await store.beginInvestigation({ runId: RUN_A });

      expect(store.architectureDisplay).toBe('KG_ASSISTED');
      expect(store.executionModeDisplay).toBe('LIVE_GENERATION');
      expect(store.providerDisplay).toBe('NOT_RECORDED');
      expect(store.facts.providerModel).toBeNull();
      // Does not infer Gemini execution or controlled provider from KG_ASSISTED
      expect(store.providerDisplay).not.toContain('gemini');
      expect(store.providerDisplay).not.toContain('FROZEN_DEMO');
    });

    it('extracts actual model from step_metadata when explicitly recorded', async () => {
      installBackend([FIX_A], {
        run: () => ({
          generation_architecture: 'KG_ASSISTED',
          mode: 'LIVE_GENERATION',
          steps: [
            {
              id: 'step-1',
              generation_run_id: RUN_A,
              stage_name: 'DRAFT_GENERATED',
              step_order: 8,
              status: 'SUCCESS',
              execution_mode: 'EXECUTED',
              duration_ms: 1200,
              source_artifact_path: null,
              source_artifact_sha256: null,
              step_metadata: { model: 'gemini-1.5-pro', provider: 'google' },
              created_at: '2026-11-05T12:00:00Z',
            },
          ],
        }),
      });
      const store = freshStore();
      await store.beginInvestigation({ runId: RUN_A });

      expect(store.facts.providerModel).toBe('gemini-1.5-pro');
      expect(store.providerDisplay).toBe('gemini-1.5-pro');
      expect(store.architectureDisplay).toBe('KG_ASSISTED');
    });

    it('validation step with mismatched generation_run_id results in INVALID', async () => {
      installBackend([FIX_A], {
        run: () => ({
          steps: [
            {
              id: 'val-mismatch',
              generation_run_id: '99999999-9999-4999-8999-999999999999',
              stage_name: 'RULE_VALIDATED',
              step_order: 11,
              status: 'SUCCESS',
              execution_mode: 'EXECUTED',
              duration_ms: 100,
              source_artifact_path: null,
              source_artifact_sha256: null,
              step_metadata: { conformance_status: 'CONFORMANCE_VERIFIED', parser_status: 'PASS' },
              created_at: '2026-11-05T12:00:00Z',
            },
          ],
        }),
      });
      const store = freshStore();
      const state = await store.beginInvestigation({ runId: RUN_A });
      expect(state).toBe('INVALID');
      expect(store.reasons.join(' ')).toContain('Validation step belongs to a different generation run');
    });

    it('validation step with missing generation_run_id results in PARTIAL, never VERIFIED', async () => {
      installBackend([FIX_A], {
        run: () => ({
          steps: [
            {
              id: 'val-no-runid',
              generation_run_id: '',
              stage_name: 'RULE_VALIDATED',
              step_order: 11,
              status: 'SUCCESS',
              execution_mode: 'EXECUTED',
              duration_ms: 100,
              source_artifact_path: null,
              source_artifact_sha256: null,
              step_metadata: { conformance_status: 'CONFORMANCE_VERIFIED', parser_status: 'PASS' },
              created_at: '2026-11-05T12:00:00Z',
            },
          ],
        }),
      });
      const store = freshStore();
      const state = await store.beginInvestigation({ runId: RUN_A });
      expect(state).toBe('PARTIAL');
      expect(store.reasons.join(' ')).toContain('Validation step is missing generation_run_id lineage');
    });
  });

  it('Case A selected while the cached run belongs to Case B -> INVALID, no verified rule', async () => {
    installBackend();
    const store = freshStore();
    const state = await store.beginInvestigation({
      caseId: FIX_A.caseId,
      ticketId: FIX_A.ticketBusinessId,
      runId: FIX_B.runId,
    });
    expect(state).toBe('INVALID');
    expect(store.isVerified).toBe(false);
    expect(store.facts.ruleId).toBeNull();
    expect(store.verifiedRuleUrl).toBeNull();
    expect(store.reasons.join(' ')).toMatch(/belongs to ticket|not the persisted run|recorded under case/);
  });

  it('selected case and ticket from different cases -> INVALID', async () => {
    installBackend();
    const store = freshStore();
    const state = await store.beginInvestigation({
      caseId: FIX_A.caseId,
      ticketId: FIX_B.ticketBusinessId,
    });
    expect(state).toBe('INVALID');
    expect(store.reasons[0]).toContain('does not belong to case');
  });

  it('rule that belongs to a different run -> INVALID and not linked', async () => {
    installBackend([FIX_A], { rule: () => ({ generation_run_id: RUN_B }) });
    const store = freshStore();
    const state = await store.beginInvestigation({ runId: RUN_A });
    expect(state).toBe('INVALID');
    expect(store.facts.ruleId).toBeNull();
    expect(store.reasons.join(' ')).toContain('different generation run');
  });

  it('stale sessionStorage hint with a valid-looking but nonexistent run -> UNRESOLVED on load, INVALID after verification', async () => {
    window.sessionStorage.setItem(
      STORAGE_KEY,
      JSON.stringify({ caseId: null, ticketId: null, runId: '99999999-9999-4999-8999-999999999999' })
    );
    installBackend();
    const store = freshStore();
    expect(store.hasHints).toBe(true);
    expect(store.resolution).toBe('UNRESOLVED');
    expect(store.isVerified).toBe(false);
    expect(await store.verify()).toBe('INVALID');
    expect(store.reasons[0]).toContain('does not exist');
  });

  it('never trusts persisted facts: legacy v1 registry state is discarded and only hints are stored', async () => {
    window.sessionStorage.setItem(
      'sigmagen:active_investigation',
      JSON.stringify({ activeCaseId: 'case_01_powershell_encoded', activeRunId: RUN_A, providerMode: 'FROZEN_DEMO' })
    );
    const store = freshStore();
    expect(window.sessionStorage.getItem('sigmagen:active_investigation')).toBeNull();
    expect(store.hasHints).toBe(false);

    installBackend();
    await store.beginInvestigation({ caseId: FIX_A.caseId, ticketId: FIX_A.ticketBusinessId, runId: FIX_A.runId });
    const saved = JSON.parse(window.sessionStorage.getItem(STORAGE_KEY) as string);
    expect(Object.keys(saved).sort()).toEqual(['caseId', 'runId', 'ticketId']);
  });

  it('drops malformed or hostile persisted values', () => {
    expect(sanitizeHints(null)).toEqual({ caseId: null, ticketId: null, runId: null });
    expect(sanitizeHints({ caseId: '<script>', ticketId: 'a b c', runId: 42 })).toEqual({
      caseId: null,
      ticketId: null,
      runId: null,
    });
    window.sessionStorage.setItem(STORAGE_KEY, '{not json');
    expect(freshStore().hasHints).toBe(false);
  });

  it('invalid run UUID -> INVALID without any API call', async () => {
    const be = installBackend();
    const store = freshStore();
    const state = await store.beginInvestigation({ runId: 'not-a-uuid' });
    expect(state).toBe('INVALID');
    expect(store.reasons[0]).toContain('not a valid UUID');
    expect(be.getRun).not.toHaveBeenCalled();
    expect(be.getCase).not.toHaveBeenCalled();
  });

  it('failed lineage API response (5xx) -> ERROR', async () => {
    installBackend();
    vi.spyOn(generationService, 'get').mockRejectedValue(new ApiError(503, 'unavailable', 'DB_DOWN'));
    const store = freshStore();
    const state = await store.beginInvestigation({ runId: RUN_A });
    expect(state).toBe('ERROR');
    expect(store.isVerified).toBe(false);
    expect(store.reasons[0]).toContain('could not complete');
  });

  it('verification timeout / network failure -> ERROR', async () => {
    installBackend();
    vi.spyOn(generationService, 'get').mockRejectedValue(new ApiError(0, 'timed out', 'REQUEST_TIMEOUT'));
    const store = freshStore();
    expect(await store.beginInvestigation({ runId: RUN_A })).toBe('ERROR');
  });

  it('unknown case ID -> INVALID', async () => {
    installBackend();
    vi.spyOn(caseService, 'getAuthoritative').mockRejectedValue(notFound('case'));
    const store = freshStore();
    const state = await store.beginInvestigation({ caseId: 'case_99_unknown' });
    expect(state).toBe('INVALID');
    expect(store.reasons[0]).toContain('does not exist in the authoritative case registry');
  });

  it('VERIFIED -> INVALID when a different ticket is selected; no stale rule survives', async () => {
    installBackend();
    const store = freshStore();
    await store.beginInvestigation({ caseId: FIX_A.caseId, ticketId: FIX_A.ticketBusinessId, runId: FIX_A.runId });
    expect(store.resolution).toBe('VERIFIED');
    expect(store.facts.ruleId).toBe(FIX_A.ruleId);

    const changed = store.setHints({ caseId: FIX_A.caseId, ticketId: FIX_B.ticketBusinessId, runId: FIX_A.runId });
    expect(changed).toBe(true);
    expect(store.resolution).toBe('UNRESOLVED');
    expect(store.facts.ruleId).toBeNull();
    expect(store.verifiedRuleUrl).toBeNull();

    expect(await store.verify()).toBe('INVALID');
    expect(store.facts.ruleId).toBeNull();
  });

  it('switching to run B does not inherit run A rule or ticket', async () => {
    installBackend();
    const store = freshStore();
    await store.beginInvestigation({ runId: RUN_A });
    expect(store.facts.ruleId).toBe(FIX_A.ruleId);
    await store.beginInvestigation({ runId: RUN_B });
    expect(store.facts.runId).toBe(RUN_B);
    expect(store.facts.ruleId).toBe(RULE_B);
    expect(store.facts.ticketBusinessId).toBe(FIX_B.ticketBusinessId);
  });

  it('ignores a superseded verification result (race safety)', async () => {
    installBackend();
    let release: (v: unknown) => void = () => {};
    vi.spyOn(generationService, 'get').mockImplementationOnce(
      () =>
        new Promise((res) => {
          release = res as (v: unknown) => void;
        }) as never
    );
    const store = freshStore();
    const slow = store.beginInvestigation({ runId: RUN_A });
    await Promise.resolve();
    store.clearActive();
    release(runRecord(FIX_A));
    await slow;
    expect(store.hasHints).toBe(false);
    expect(store.resolution).toBe('UNRESOLVED');
  });

  describe('route synchronization (refresh, back/forward, conflicting query)', () => {
    it('conflicting query vs route param replaces hints wholesale (no merge) and is then judged by the backend', async () => {
      installBackend();
      const store = freshStore();
      await store.beginInvestigation({ caseId: FIX_A.caseId, ticketId: FIX_A.ticketBusinessId, runId: FIX_A.runId });

      const changed = store.syncFromRoute(
        { caseId: FIX_A.caseId },
        { runId: FIX_B.runId },
        `/generation-runs/${FIX_B.runId}`
      );
      expect(changed).toBe(true);
      expect(store.hints).toEqual({ caseId: FIX_A.caseId, ticketId: null, runId: FIX_B.runId });
      expect(await store.verify()).toBe('INVALID');
    });

    it('back navigation to a previously valid URL re-verifies and returns to VERIFIED', async () => {
      installBackend();
      const store = freshStore();
      store.syncFromRoute({ caseId: FIX_A.caseId, ticketId: FIX_A.ticketBusinessId }, { runId: RUN_A }, `/generation-runs/${RUN_A}`);
      expect(await store.verify()).toBe('VERIFIED');
      store.syncFromRoute({}, { runId: RUN_B }, `/generation-runs/${RUN_B}`);
      expect(store.resolution).toBe('UNRESOLVED');
      expect(await store.verify()).toBe('VERIFIED');
      expect(store.facts.runId).toBe(RUN_B);
      store.syncFromRoute({ caseId: FIX_A.caseId, ticketId: FIX_A.ticketBusinessId }, { runId: RUN_A }, `/generation-runs/${RUN_A}`);
      expect(await store.verify()).toBe('VERIFIED');
      expect(store.facts.runId).toBe(RUN_A);
    });

    it('routes that carry no investigation identifiers leave the context untouched', async () => {
      installBackend();
      const store = freshStore();
      await store.beginInvestigation({ runId: RUN_A });
      expect(store.syncFromRoute({}, { ruleId: 'whatever' }, '/rules/whatever')).toBe(false);
      expect(store.syncFromRoute({}, {}, '/tickets')).toBe(false);
      expect(store.resolution).toBe('VERIFIED');
    });

    it('malformed identifiers in the URL become an INVALID context, not a silent default', async () => {
      const be = installBackend();
      const store = freshStore();
      store.syncFromRoute({ caseId: '../../etc/passwd' }, {}, '/dashboard');
      expect(await store.verify()).toBe('INVALID');
      expect(be.getCase).not.toHaveBeenCalled();
    });
  });

  describe('data authority', () => {
    it('does not export a static case registry and contains no run/rule UUIDs, providers or statuses', () => {
      expect((storeModule as Record<string, unknown>).KNOWN_CASES).toBeUndefined();
      const uuidLiteral = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;
      const withoutValidator = storeSource.replace(/UUID_RE = [^\n]+\n/, '');
      expect(withoutValidator).not.toMatch(uuidLiteral);
      expect(storeSource).not.toContain('FROZEN_DEMO');
      expect(storeSource).not.toContain("'RULE_READY'");
      expect(storeSource).not.toMatch(/TICKET-[A-Z]+-\d+/);
    });

    it('the only static seed is a case identifier used for navigation', () => {
      expect(storeModule.GUIDED_START_CASE_SEED).toBe('case_01_powershell_encoded');
    });
  });
});
