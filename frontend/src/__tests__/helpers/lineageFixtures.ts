/**
 * Synthetic API fixtures for APP-4.3 Batch 1A lineage tests.
 * These are TEST DOUBLES for backend responses. They are never imported by
 * application code and must not be mistaken for experiment evidence.
 */
import { vi } from 'vitest';
import { ApiError } from '@/api/client';
import { caseService } from '@/services/caseService';
import { ticketService } from '@/services/ticketService';
import { generationService } from '@/services/generationService';
import { ruleService } from '@/services/ruleService';
import { evaluationService } from '@/services/evaluationService';
import type { AuthoritativeCaseDetail, AuthoritativeCaseSummary } from '@/types/cases';
import type { GenerationRunResponse } from '@/types/generation';
import type { RuleDetailResponse, TranslationRunResponse, ValidationRunResponse } from '@/types/rules';
import type { TicketResponse } from '@/types/tickets';
import type { EvaluationRunResponse } from '@/types/evaluation';
import type { ResearchIntegrationTrace } from '@/types/research';

export const RUN_A = '11111111-1111-4111-8111-111111111111';
export const RUN_B = '22222222-2222-4222-8222-222222222222';
export const RUN_C = '33333333-3333-4333-8333-333333333333';
export const RULE_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
export const RULE_B = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
export const RULE_C = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';

export const CASE_A_ID = 'case_01_powershell_encoded';
export const CASE_B_ID = 'case_02_scheduled_task';
export const CASE_C_ID = 'case_03_c2_network_connection';

export interface Fixture {
  caseId: string;
  ticketBusinessId: string;
  ticketInternalId: string;
  title: string;
  runId: string;
  ruleId: string;
}

export const FIX_A: Fixture = {
  caseId: CASE_A_ID,
  ticketBusinessId: 'TICKET-A',
  ticketInternalId: 'int-ticket-a',
  title: 'Fixture Incident A',
  runId: RUN_A,
  ruleId: RULE_A,
};
export const FIX_B: Fixture = {
  caseId: CASE_B_ID,
  ticketBusinessId: 'TICKET-B',
  ticketInternalId: 'int-ticket-b',
  title: 'Fixture Incident B',
  runId: RUN_B,
  ruleId: RULE_B,
};
export const FIX_C: Fixture = {
  caseId: CASE_C_ID,
  ticketBusinessId: 'TICKET-C',
  ticketInternalId: 'int-ticket-c',
  title: 'Fixture Incident C',
  runId: RUN_C,
  ruleId: RULE_C,
};

export const ALL_FIX = [FIX_A, FIX_B, FIX_C];

export function caseSummary(f: Fixture, over: Partial<AuthoritativeCaseSummary> = {}): AuthoritativeCaseSummary {
  return {
    case_id: f.caseId,
    ticket_id: f.ticketBusinessId,
    title: f.title,
    severity: 'HIGH',
    logical_rule_id: `LR-${f.caseId}`,
    research_checkpoint: 'f38dd00',
    generation_run_id: f.runId,
    rule_id: f.ruleId,
    generation_architecture: 'FROZEN_DEMO',
    replay_status: null,
    evaluation_status: null,
    cti_sources: null,
    ...over,
  };
}

export function caseDetail(f: Fixture, over: Partial<AuthoritativeCaseDetail> = {}): AuthoritativeCaseDetail {
  return {
    case_id: f.caseId,
    ticket_id: f.ticketBusinessId,
    logical_rule_id: `LR-${f.caseId}`,
    title: f.title,
    severity: 'HIGH',
    threat_behavior: 'fixture',
    cti_sources: [],
    research_checkpoint: 'f38dd00',
    generation_architecture: 'FROZEN_DEMO',
    generation_run_id: f.runId,
    rule_id: f.ruleId,
    replay_status: null,
    evaluation_status: null,
    known_scientific_limitations: [],
    ...over,
  };
}

export function ticketRecord(f: Fixture, over: Partial<TicketResponse> = {}): TicketResponse {
  return {
    id: f.ticketInternalId,
    ticket_id: f.ticketBusinessId,
    title: `${f.title} (ticket)`,
    severity: 'HIGH',
    status: 'COMPLETED',
    raw_content: 'x',
    raw_hash: 'h',
    observables: [],
    quality_gate_result: {},
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    ...over,
  };
}

export function runRecord(f: Fixture, over: Partial<GenerationRunResponse> = {}): GenerationRunResponse {
  return {
    id: f.runId,
    ticket_id: f.ticketInternalId,
    mode: 'FROZEN_DEMO',
    status: 'COMPLETED',
    current_stage: 'RULE_READY',
    research_checkpoint: 'f38dd00',
    authoritative_case_id: f.caseId,
    generation_architecture: 'FROZEN_DEMO',
    error_code: null,
    safe_error_message: null,
    started_at: '2026-01-01T00:00:00Z',
    completed_at: '2026-01-01T00:05:00Z',
    steps: [],
    evidence_snapshot: null,
    detection_specification: null,
    ticket_business_id: f.ticketBusinessId,
    ticket_title: f.title,
    rule_id: f.ruleId,
    logical_rule_id: `LR-${f.caseId}`,
    rule_yaml: null,
    ...over,
  };
}

export function ruleRecord(f: Fixture, over: Partial<RuleDetailResponse> = {}): RuleDetailResponse {
  return {
    id: f.ruleId,
    generation_run_id: f.runId,
    ...over,
  } as unknown as RuleDetailResponse;
}

export const notFound = (what = 'x') => new ApiError(404, `${what} not found`, 'NOT_FOUND');

/**
 * Install lookup-based spies emulating the authoritative backend for the given fixtures.
 * Per-call overrides let each test corrupt exactly one relationship.
 */
export function installBackend(
  fixtures: Fixture[] = ALL_FIX,
  over: {
    run?: (f: Fixture) => Partial<GenerationRunResponse>;
    rule?: (f: Fixture) => Partial<RuleDetailResponse>;
    summary?: (f: Fixture) => Partial<AuthoritativeCaseSummary>;
    detail?: (f: Fixture) => Partial<AuthoritativeCaseDetail>;
    researchTrace?: (f: Fixture | undefined, runId: string) => ResearchIntegrationTrace | null;
    validations?: (f: Fixture | undefined, ruleId: string) => ValidationRunResponse[];
    translations?: (f: Fixture | undefined, ruleId: string) => TranslationRunResponse[];
    evaluations?: (f: Fixture | undefined, ruleId: string) => EvaluationRunResponse[];
  } = {}
) {
  const byCase = new Map(fixtures.map((f) => [f.caseId, f]));
  const byTicket = new Map<string, Fixture>();
  fixtures.forEach((f) => {
    byTicket.set(f.ticketBusinessId, f);
    byTicket.set(f.ticketInternalId, f);
  });
  const byRun = new Map(fixtures.map((f) => [f.runId, f]));
  const byRule = new Map(fixtures.map((f) => [f.ruleId, f]));

  return {
    list: vi
      .spyOn(caseService, 'listAuthoritative')
      .mockImplementation(async () => fixtures.map((f) => caseSummary(f, over.summary?.(f)))),
    getCase: vi.spyOn(caseService, 'getAuthoritative').mockImplementation(async (id: string) => {
      const f = byCase.get(id);
      if (!f) throw notFound('case');
      return caseDetail(f, over.detail?.(f));
    }),
    getTicket: vi.spyOn(ticketService, 'get').mockImplementation(async (id: string) => {
      const f = byTicket.get(id);
      if (!f) throw notFound('ticket');
      return ticketRecord(f);
    }),
    getRun: vi.spyOn(generationService, 'get').mockImplementation(async (id: string) => {
      const f = byRun.get(id);
      if (!f) throw notFound('run');
      return runRecord(f, over.run?.(f));
    }),
    listRuns: vi.spyOn(generationService, 'listRuns').mockImplementation(async () => ({
      items: fixtures.map((f) => runRecord(f, over.run?.(f))),
      total: fixtures.length,
      limit: 5,
      offset: 0,
    })),
    getRule: vi.spyOn(ruleService, 'get').mockImplementation(async (id: string) => {
      const f = byRule.get(id);
      if (!f) throw notFound('rule');
      return ruleRecord(f, over.rule?.(f));
    }),
    getResearchTrace: vi
      .spyOn(generationService, 'getResearchTrace')
      .mockImplementation(async (runId: string) => {
        const f = byRun.get(runId);
        if (over.researchTrace) {
          const res = over.researchTrace(f, runId);
          if (res) return res;
        }
        throw notFound('research trace');
      }),
    getValidations: vi
      .spyOn(ruleService, 'getValidations')
      .mockImplementation(async (ruleId: string) => {
        const f = byRule.get(ruleId);
        if (over.validations) return over.validations(f, ruleId);
        return [];
      }),
    getTranslations: vi
      .spyOn(ruleService, 'getTranslations')
      .mockImplementation(async (ruleId: string) => {
        const f = byRule.get(ruleId);
        if (over.translations) return over.translations(f, ruleId);
        return [];
      }),
    listForRule: vi
      .spyOn(evaluationService, 'listForRule')
      .mockImplementation(async (ruleId: string) => {
        const f = byRule.get(ruleId);
        if (over.evaluations) return over.evaluations(f, ruleId);
        return [];
      }),
  };
}
