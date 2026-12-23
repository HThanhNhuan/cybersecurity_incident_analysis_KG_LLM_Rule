import { describe, it, expect, vi, beforeEach } from 'vitest';
import { api, ApiError } from '@/api/client';
import {
  systemService,
  dashboardService,
  ticketService,
  caseService,
  generationService,
  ruleService,
  replayService,
  evaluationService,
  provenanceService,
  webhookService,
} from '@/services';
import type {
  TicketCreateRequest,
  TicketResponse,
  WebhookDeliveryResponse,
  GenerationStepResponse,
} from '@/types';

describe('APP-4B.3 Domain Services & API Contract Layer', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  describe('Type Safety & Verified Enum Enforcement', () => {
    it('enforces verified TicketSeverity and TicketStatus unions', () => {
      const validReq: TicketCreateRequest = {
        ticket_id: 'TICKET-TEST',
        title: 'Test',
        severity: 'CRITICAL',
        raw_content: 'Content',
      };
      expect(validReq.severity).toBe('CRITICAL');

      const validRes: TicketResponse = {
        id: '1',
        ticket_id: 'TICKET-TEST',
        title: 'Test',
        severity: 'HIGH',
        status: 'INGESTED',
        raw_content: 'Content',
        raw_hash: 'hash',
        observables: [],
        quality_gate_result: {},
        created_at: '2026-11-05T00:00:00Z',
        updated_at: '2026-11-05T00:00:00Z',
      };
      expect(validRes.status).toBe('INGESTED');

      // @ts-expect-error Invalid severity should be rejected at compile time
      const _invalidSev: TicketCreateRequest = { severity: 'EXTREME' };
      // @ts-expect-error Invalid status should be rejected at compile time
      const _invalidStatus: TicketResponse = { status: 'UNKNOWN' };
    });

    it('enforces verified WebhookEventType and WebhookDeliveryStatus unions', () => {
      const validDelivery: WebhookDeliveryResponse = {
        id: 'deliv-1',
        event_id: 'event-1',
        event_type: 'rule.ready',
        resource_id: 'rule-1',
        target_url: 'https://example.com/webhook',
        attempt_count: 1,
        delivery_status: 'DELIVERED',
        last_http_status: 200,
        last_error: null,
        created_at: '2026-11-05T00:00:00Z',
        last_attempt_at: '2026-11-05T00:00:00Z',
        delivered_at: '2026-11-05T00:00:00Z',
      };
      expect(validDelivery.event_type).toBe('rule.ready');
      expect(validDelivery.delivery_status).toBe('DELIVERED');

      // @ts-expect-error Invalid event_type should be rejected at compile time
      const _invalidEvent: WebhookDeliveryResponse = { event_type: 'custom.event' };
      // @ts-expect-error Invalid delivery_status should be rejected at compile time
      const _invalidDeliveryStatus: WebhookDeliveryResponse = { delivery_status: 'IN_TRANSIT' };
    });

    it('enforces PipelineStageName for GenerationStepResponse.stage_name', () => {
      const validStep: GenerationStepResponse = {
        id: 'step-1',
        generation_run_id: 'run-1',
        stage_name: 'DRAFT_GENERATED',
        step_order: 8,
        status: 'SUCCESS',
        execution_mode: 'EXECUTED',
        duration_ms: 120,
        source_artifact_path: null,
        source_artifact_sha256: null,
        step_metadata: null,
        created_at: '2026-11-05T00:00:00Z',
      };
      expect(validStep.stage_name).toBe('DRAFT_GENERATED');

      // @ts-expect-error Invalid stage_name should be rejected at compile time
      const _invalidStage: GenerationStepResponse = { stage_name: 'INVALID_STAGE_NAME' };
    });
  });

  describe('System Service', () => {
    it('getHealth calls GET /health', async () => {
      const mock = { status: 'HEALTHY' };
      vi.spyOn(api, 'get').mockResolvedValueOnce(mock);

      const res = await systemService.getHealth();
      expect(api.get).toHaveBeenCalledWith('/health');
      expect(res).toEqual(mock);
    });

    it('getCapabilities calls GET /capabilities', async () => {
      const mock = { live_generation: { status: 'AVAILABLE' } };
      vi.spyOn(api, 'get').mockResolvedValueOnce(mock);

      const res = await systemService.getCapabilities();
      expect(api.get).toHaveBeenCalledWith('/capabilities');
      expect(res).toEqual(mock);
    });
  });

  describe('Dashboard Service', () => {
    it('getSummary calls GET /dashboard/summary', async () => {
      const mock = { application: { ticket_count: 3 } };
      vi.spyOn(api, 'get').mockResolvedValueOnce(mock);

      const res = await dashboardService.getSummary();
      expect(api.get).toHaveBeenCalledWith('/dashboard/summary');
      expect(res).toEqual(mock);
    });
  });

  describe('Ticket Service', () => {
    it('create calls POST /tickets with payload', async () => {
      const payload: TicketCreateRequest = {
        ticket_id: 'TICKET-001',
        title: 'Test Threat',
        severity: 'HIGH',
        raw_content: 'Evidence text',
      };
      const mock = { id: 'uuid-1', ...payload, status: 'INGESTED' as const };
      vi.spyOn(api, 'post').mockResolvedValueOnce(mock);

      const res = await ticketService.create(payload);
      expect(api.post).toHaveBeenCalledWith('/tickets', payload);
      expect(res).toEqual(mock);
    });

    it('list calls GET /tickets with query parameters', async () => {
      const query = { severity: 'HIGH' as const, limit: 25, offset: 0 };
      const mock = { items: [], total: 0, limit: 25, offset: 0 };
      vi.spyOn(api, 'get').mockResolvedValueOnce(mock);

      const res = await ticketService.list(query);
      expect(api.get).toHaveBeenCalledWith('/tickets', { params: query });
      expect(res).toEqual(mock);
    });

    it('get encodes dynamic ticket ID into route', async () => {
      const ticketId = 'TICKET/COMPLEX:001';
      const mock = { id: 'uuid-1', ticket_id: ticketId };
      vi.spyOn(api, 'get').mockResolvedValueOnce(mock);

      const res = await ticketService.get(ticketId);
      expect(api.get).toHaveBeenCalledWith(
        `/tickets/${encodeURIComponent(ticketId)}`
      );
      expect(res).toEqual(mock);
    });

    it('generate calls POST /tickets/{ticket_id}/generation-runs', async () => {
      const ticketId = 'TICKET-001';
      const payload = { logical_rule_id: 'LR-001' };
      const mock = { id: 'run-1', ticket_id: ticketId, status: 'COMPLETED' };
      vi.spyOn(api, 'post').mockResolvedValueOnce(mock);

      const res = await ticketService.generate(ticketId, payload);
      expect(api.post).toHaveBeenCalledWith(
        `/tickets/${encodeURIComponent(ticketId)}/generation-runs`,
        payload,
        { timeoutMs: 180000 }
      );
      expect(res).toEqual(mock);
    });

    it('runAblation calls POST /tickets/{ticket_id}/research-ablation with params', async () => {
      const ticketId = 'TICKET-001';
      const params = { experiment_id: 'exp-1' };
      const mock = { experiment_id: 'exp-1', ticket_id: ticketId };
      vi.spyOn(api, 'post').mockResolvedValueOnce(mock);

      const res = await ticketService.runAblation(ticketId, params);
      expect(api.post).toHaveBeenCalledWith(
        `/tickets/${encodeURIComponent(ticketId)}/research-ablation`,
        undefined,
        { params, timeoutMs: 180000 }
      );
      expect(res).toEqual(mock);
    });
  });

  describe('Authoritative Case Service', () => {
    it('listAuthoritative calls GET /cases/authoritative', async () => {
      const mock = [{ case_id: 'case_01_powershell_encoded' }];
      vi.spyOn(api, 'get').mockResolvedValueOnce(mock);

      const res = await caseService.listAuthoritative();
      expect(api.get).toHaveBeenCalledWith('/cases/authoritative');
      expect(res).toEqual(mock);
    });

    it('getAuthoritative encodes case ID', async () => {
      const caseId = 'case_01_powershell_encoded';
      const mock = { case_id: caseId, title: 'Case 01' };
      vi.spyOn(api, 'get').mockResolvedValueOnce(mock);

      const res = await caseService.getAuthoritative(caseId);
      expect(api.get).toHaveBeenCalledWith(
        `/cases/authoritative/${encodeURIComponent(caseId)}`
      );
      expect(res).toEqual(mock);
    });

    it('openAuthoritative calls POST /cases/authoritative/{case_id}/open', async () => {
      const caseId = 'case_02_scheduled_task';
      const mock = { case_id: caseId, generation_run: { id: 'run-2' } };
      vi.spyOn(api, 'post').mockResolvedValueOnce(mock);

      const res = await caseService.openAuthoritative(caseId);
      expect(api.post).toHaveBeenCalledWith(
        `/cases/authoritative/${encodeURIComponent(caseId)}/open`
      );
      expect(res).toEqual(mock);
    });
  });

  describe('Generation Service', () => {
    it('get calls GET /generation-runs/{run_id} with encoded ID', async () => {
      const runId = 'run-uuid-123';
      const mock = { id: runId, current_stage: 'RULE_READY' };
      vi.spyOn(api, 'get').mockResolvedValueOnce(mock);

      const res = await generationService.get(runId);
      expect(api.get).toHaveBeenCalledWith(
        `/generation-runs/${encodeURIComponent(runId)}`
      );
      expect(res).toEqual(mock);
    });

    it('getResearchTrace calls GET /generation-runs/{run_id}/research-trace', async () => {
      const runId = 'run-uuid-123';
      const mock = { generation_run_id: runId, trace_version: '1.0.0' };
      vi.spyOn(api, 'get').mockResolvedValueOnce(mock);

      const res = await generationService.getResearchTrace(runId);
      expect(api.get).toHaveBeenCalledWith(
        `/generation-runs/${encodeURIComponent(runId)}/research-trace`
      );
      expect(res).toEqual(mock);
    });
  });

  describe('Rule Service', () => {
    it('list calls GET /rules with query filters', async () => {
      const query = { status: 'ACTIVE', limit: 10, offset: 0 };
      const mock = { items: [], total: 0, limit: 10, offset: 0 };
      vi.spyOn(api, 'get').mockResolvedValueOnce(mock);

      const res = await ruleService.list(query);
      expect(api.get).toHaveBeenCalledWith('/rules', { params: query });
      expect(res).toEqual(mock);
    });

    it('get calls GET /rules/{rule_id} with encoded ID', async () => {
      const ruleId = 'rule-uuid-456';
      const mock = { id: ruleId, title: 'Sigma Rule' };
      vi.spyOn(api, 'get').mockResolvedValueOnce(mock);

      const res = await ruleService.get(ruleId);
      expect(api.get).toHaveBeenCalledWith(`/rules/${encodeURIComponent(ruleId)}`);
      expect(res).toEqual(mock);
    });

    it('getValidations calls GET /rules/{rule_id}/validations', async () => {
      const ruleId = 'rule-uuid-456';
      const mock = [{ id: 'val-1', rule_id: ruleId, conformance_status: 'CONFORMANCE_VERIFIED' }];
      vi.spyOn(api, 'get').mockResolvedValueOnce(mock);

      const res = await ruleService.getValidations(ruleId);
      expect(api.get).toHaveBeenCalledWith(
        `/rules/${encodeURIComponent(ruleId)}/validations`
      );
      expect(res).toEqual(mock);
    });

    it('getTranslations calls GET /rules/{rule_id}/translations', async () => {
      const ruleId = 'rule-uuid-456';
      const mock = [{ id: 'trans-1', rule_id: ruleId, conversion_status: 'SUCCESS' }];
      vi.spyOn(api, 'get').mockResolvedValueOnce(mock);

      const res = await ruleService.getTranslations(ruleId);
      expect(api.get).toHaveBeenCalledWith(
        `/rules/${encodeURIComponent(ruleId)}/translations`
      );
      expect(res).toEqual(mock);
    });
  });

  describe('Replay Service', () => {
    it('create calls POST /rules/{rule_id}/replay-runs', async () => {
      const ruleId = 'rule-1';
      const mock = { id: 'replay-1', rule_id: ruleId, replay_status: 'PASS' };
      vi.spyOn(api, 'post').mockResolvedValueOnce(mock);

      const res = await replayService.create(ruleId);
      expect(api.post).toHaveBeenCalledWith(
        `/rules/${encodeURIComponent(ruleId)}/replay-runs`,
        undefined,
        { timeoutMs: 180000 }
      );
      expect(res).toEqual(mock);
    });

    it('listForRule calls GET /rules/{rule_id}/replay-runs', async () => {
      const ruleId = 'rule-1';
      const mock = [{ id: 'replay-1', rule_id: ruleId }];
      vi.spyOn(api, 'get').mockResolvedValueOnce(mock);

      const res = await replayService.listForRule(ruleId);
      expect(api.get).toHaveBeenCalledWith(
        `/rules/${encodeURIComponent(ruleId)}/replay-runs`
      );
      expect(res).toEqual(mock);
    });

    it('get calls GET /replay-runs/{replay_run_id}', async () => {
      const runId = 'replay-123';
      const mock = { id: runId, match_count: 5 };
      vi.spyOn(api, 'get').mockResolvedValueOnce(mock);

      const res = await replayService.get(runId);
      expect(api.get).toHaveBeenCalledWith(
        `/replay-runs/${encodeURIComponent(runId)}`
      );
      expect(res).toEqual(mock);
    });
  });

  describe('Evaluation Service', () => {
    it('create calls POST /rules/{rule_id}/evaluation-runs with optional hint', async () => {
      const ruleId = 'rule-1';
      const payload = { case_id: 'case_01_powershell_encoded' };
      const mock = { id: 'eval-1', rule_id: ruleId, evaluation_status: 'EVALUATED' };
      vi.spyOn(api, 'post').mockResolvedValueOnce(mock);

      const res = await evaluationService.create(ruleId, payload);
      expect(api.post).toHaveBeenCalledWith(
        `/rules/${encodeURIComponent(ruleId)}/evaluation-runs`,
        payload,
        { timeoutMs: 180000 }
      );
      expect(res).toEqual(mock);
    });

    it('listForRule calls GET /rules/{rule_id}/evaluation-runs', async () => {
      const ruleId = 'rule-1';
      const mock = [{ id: 'eval-1', rule_id: ruleId }];
      vi.spyOn(api, 'get').mockResolvedValueOnce(mock);

      const res = await evaluationService.listForRule(ruleId);
      expect(api.get).toHaveBeenCalledWith(
        `/rules/${encodeURIComponent(ruleId)}/evaluation-runs`
      );
      expect(res).toEqual(mock);
    });

    it('get calls GET /evaluation-runs/{evaluation_run_id}', async () => {
      const runId = 'eval-123';
      const mock = { id: runId, precision: 0.8889, recall: 1.0 };
      vi.spyOn(api, 'get').mockResolvedValueOnce(mock);

      const res = await evaluationService.get(runId);
      expect(api.get).toHaveBeenCalledWith(
        `/evaluation-runs/${encodeURIComponent(runId)}`
      );
      expect(res).toEqual(mock);
    });
  });

  describe('Provenance Service', () => {
    it('getRuleProvenance calls GET /rules/{rule_id}/provenance', async () => {
      const ruleId = 'rule-prov-1';
      const mock = { rule: { id: ruleId }, lineage: {} };
      vi.spyOn(api, 'get').mockResolvedValueOnce(mock);

      const res = await provenanceService.getRuleProvenance(ruleId);
      expect(api.get).toHaveBeenCalledWith(
        `/rules/${encodeURIComponent(ruleId)}/provenance`
      );
      expect(res).toEqual(mock);
    });
  });

  describe('Webhook Service', () => {
    it('list calls GET /webhook-deliveries with query params', async () => {
      const query = { event_type: 'rule.ready' as const, delivery_status: 'DELIVERED' as const };
      const mock = { items: [], total: 0, limit: 50, offset: 0 };
      vi.spyOn(api, 'get').mockResolvedValueOnce(mock);

      const res = await webhookService.list(query);
      expect(api.get).toHaveBeenCalledWith('/webhook-deliveries', { params: query });
      expect(res).toEqual(mock);
    });

    it('get calls GET /webhook-deliveries/{delivery_id}', async () => {
      const deliveryId = 'deliv-123';
      const mock = { id: deliveryId, delivery_status: 'DELIVERED' as const };
      vi.spyOn(api, 'get').mockResolvedValueOnce(mock);

      const res = await webhookService.get(deliveryId);
      expect(api.get).toHaveBeenCalledWith(
        `/webhook-deliveries/${encodeURIComponent(deliveryId)}`
      );
      expect(res).toEqual(mock);
    });
  });

  describe('Error Propagation Contract', () => {
    it('propagates ApiError with code, message, stage, and generationRunId intact', async () => {
      const apiErr = new ApiError(
        422,
        'Detection spec verification failed',
        'DETECTION_SPEC_NOT_VERIFIED',
        'SPEC_VERIFIED',
        'run-failed-123'
      );
      vi.spyOn(api, 'post').mockRejectedValue(apiErr);

      await expect(
        ticketService.generate('TICKET-FAIL')
      ).rejects.toThrow(ApiError);

      try {
        await ticketService.generate('TICKET-FAIL');
      } catch (err: any) {
        expect(err).toBeInstanceOf(ApiError);
        expect(err.status).toBe(422);
        expect(err.errorCode).toBe('DETECTION_SPEC_NOT_VERIFIED');
        expect(err.stage).toBe('SPEC_VERIFIED');
        expect(err.generationRunId).toBe('run-failed-123');
      }
    });
  });

  describe('26-Operation Inventory Coverage Verification', () => {
    it('verifies exact 26 operational endpoints are covered by canonical single owners', () => {
      const operations = [
        // System (2)
        { method: 'GET', path: '/health', fn: systemService.getHealth },
        { method: 'GET', path: '/capabilities', fn: systemService.getCapabilities },
        // Dashboard (1)
        { method: 'GET', path: '/dashboard/summary', fn: dashboardService.getSummary },
        // Tickets (5)
        { method: 'POST', path: '/tickets', fn: ticketService.create },
        { method: 'GET', path: '/tickets', fn: ticketService.list },
        { method: 'GET', path: '/tickets/{ticket_id}', fn: ticketService.get },
        { method: 'POST', path: '/tickets/{ticket_id}/generation-runs', fn: ticketService.generate },
        { method: 'POST', path: '/tickets/{ticket_id}/research-ablation', fn: ticketService.runAblation },
        // Cases (3)
        { method: 'GET', path: '/cases/authoritative', fn: caseService.listAuthoritative },
        { method: 'GET', path: '/cases/authoritative/{case_id}', fn: caseService.getAuthoritative },
        { method: 'POST', path: '/cases/authoritative/{case_id}/open', fn: caseService.openAuthoritative },
        // Generation (2)
        { method: 'GET', path: '/generation-runs/{generation_run_id}', fn: generationService.get },
        { method: 'GET', path: '/generation-runs/{generation_run_id}/research-trace', fn: generationService.getResearchTrace },
        // Rules (4)
        { method: 'GET', path: '/rules', fn: ruleService.list },
        { method: 'GET', path: '/rules/{rule_id}', fn: ruleService.get },
        { method: 'GET', path: '/rules/{rule_id}/validations', fn: ruleService.getValidations },
        { method: 'GET', path: '/rules/{rule_id}/translations', fn: ruleService.getTranslations },
        // Replay (3)
        { method: 'POST', path: '/rules/{rule_id}/replay-runs', fn: replayService.create },
        { method: 'GET', path: '/rules/{rule_id}/replay-runs', fn: replayService.listForRule },
        { method: 'GET', path: '/replay-runs/{replay_run_id}', fn: replayService.get },
        // Evaluation (3)
        { method: 'POST', path: '/rules/{rule_id}/evaluation-runs', fn: evaluationService.create },
        { method: 'GET', path: '/rules/{rule_id}/evaluation-runs', fn: evaluationService.listForRule },
        { method: 'GET', path: '/evaluation-runs/{evaluation_run_id}', fn: evaluationService.get },
        // Provenance (1)
        { method: 'GET', path: '/rules/{rule_id}/provenance', fn: provenanceService.getRuleProvenance },
        // Webhooks (2)
        { method: 'GET', path: '/webhook-deliveries', fn: webhookService.list },
        { method: 'GET', path: '/webhook-deliveries/{delivery_id}', fn: webhookService.get },
      ];

      expect(operations.length).toBe(26);
      for (const op of operations) {
        expect(typeof op.fn).toBe('function');
      }
    });
  });

  describe('Single Service Ownership & Negative Safety Invariants', () => {
    it('asserts generationService has NO createForTicket (owned by ticketService.generate)', () => {
      expect((generationService as any).createForTicket).toBeUndefined();
    });

    it('asserts researchService is not exported (canonical owners: generationService & ticketService)', async () => {
      const allServices = await import('@/services');
      expect((allServices as any).researchService).toBeUndefined();
    });

    it('asserts generationService contains NO list/collection method', () => {
      expect((generationService as any).list).toBeUndefined();
    });

    it('asserts ruleService contains NO validation POST / mutation method', () => {
      expect((ruleService as any).validate).toBeUndefined();
      expect((ruleService as any).validateRule).toBeUndefined();
      expect((ruleService as any).runValidation).toBeUndefined();
    });

    it('asserts webhookService contains NO send, retry, or configure methods', () => {
      expect((webhookService as any).send).toBeUndefined();
      expect((webhookService as any).retry).toBeUndefined();
      expect((webhookService as any).configure).toBeUndefined();
    });
  });
});
