import { describe, it, expect } from 'vitest';
import {
  type CanonicalEvidenceClass,
  type RuleIdentifierTriple,
  type NormalizedRecordEnvelope,
  createNormalizedEnvelope,
  isCanonicalEvidenceClass,
  classifyEndpointEvidence,
} from '@/types/evidence';

describe('Evidence and Data Source Normalization Contract', () => {
  describe('Canonical Evidence Classes & Fail-Closed Classification', () => {
    it('identifies valid evidence classes via type guard', () => {
      expect(isCanonicalEvidenceClass('FROZEN_RESEARCH_EVIDENCE')).toBe(true);
      expect(isCanonicalEvidenceClass('RECORDED_RUNTIME_EVIDENCE')).toBe(true);
      expect(isCanonicalEvidenceClass('HOST_LIVE_OBSERVATION')).toBe(true);
      expect(isCanonicalEvidenceClass('UNKNOWN_CLASS')).toBe(false);
      expect(isCanonicalEvidenceClass(null)).toBe(false);
      expect(isCanonicalEvidenceClass(undefined)).toBe(false);
      expect(isCanonicalEvidenceClass(123)).toBe(false);
    });

    it('classifies exact known endpoints into their correct canonical evidence classes', () => {
      // Frozen research endpoints (with and without query params)
      expect(classifyEndpointEvidence('/api/v1/cases/authoritative')).toBe('FROZEN_RESEARCH_EVIDENCE');
      expect(classifyEndpointEvidence('/api/v1/cases/authoritative/case_01_powershell_encoded')).toBe('FROZEN_RESEARCH_EVIDENCE');
      expect(classifyEndpointEvidence('/api/v1/research/ablation-results')).toBe('FROZEN_RESEARCH_EVIDENCE');
      expect(classifyEndpointEvidence('/api/v1/generation-runs/929c6443-8db6-5804-89a3-3ca218182632/research-trace')).toBe('FROZEN_RESEARCH_EVIDENCE');

      // Host live observation endpoints
      expect(classifyEndpointEvidence('/api/v1/health')).toBe('HOST_LIVE_OBSERVATION');
      expect(classifyEndpointEvidence('/api/v1/capabilities')).toBe('HOST_LIVE_OBSERVATION');

      // Recorded runtime evidence endpoints (handles query strings cleanly)
      expect(classifyEndpointEvidence('/api/v1/tickets')).toBe('RECORDED_RUNTIME_EVIDENCE');
      expect(classifyEndpointEvidence('/api/v1/tickets?limit=50&offset=0')).toBe('RECORDED_RUNTIME_EVIDENCE');
      expect(classifyEndpointEvidence('/api/v1/tickets/TICKET-DEMO-FINAL-001')).toBe('RECORDED_RUNTIME_EVIDENCE');
      expect(classifyEndpointEvidence('/api/v1/generation-runs')).toBe('RECORDED_RUNTIME_EVIDENCE');
      expect(classifyEndpointEvidence('/api/v1/generation-runs/929c6443-8db6-5804-89a3-3ca218182632')).toBe('RECORDED_RUNTIME_EVIDENCE');
      expect(classifyEndpointEvidence('/api/v1/rules')).toBe('RECORDED_RUNTIME_EVIDENCE');
      expect(classifyEndpointEvidence('/api/v1/rules/10283ec1-d531-4840-ad7b-e257e6f2bec2')).toBe('RECORDED_RUNTIME_EVIDENCE');
      expect(classifyEndpointEvidence('/api/v1/rules/10283ec1-d531-4840-ad7b-e257e6f2bec2/validations')).toBe('RECORDED_RUNTIME_EVIDENCE');
      expect(classifyEndpointEvidence('/api/v1/rules/10283ec1-d531-4840-ad7b-e257e6f2bec2/translations')).toBe('RECORDED_RUNTIME_EVIDENCE');
      expect(classifyEndpointEvidence('/api/v1/rules/10283ec1-d531-4840-ad7b-e257e6f2bec2/provenance')).toBe('RECORDED_RUNTIME_EVIDENCE');
      expect(classifyEndpointEvidence('/api/v1/rules/10283ec1-d531-4840-ad7b-e257e6f2bec2/replay-runs')).toBe('RECORDED_RUNTIME_EVIDENCE');
      expect(classifyEndpointEvidence('/api/v1/rules/10283ec1-d531-4840-ad7b-e257e6f2bec2/evaluation-runs')).toBe('RECORDED_RUNTIME_EVIDENCE');
      expect(classifyEndpointEvidence('/api/v1/webhook-deliveries')).toBe('RECORDED_RUNTIME_EVIDENCE');
      expect(classifyEndpointEvidence('/api/v1/webhook-deliveries/008a602b-ae10-4ec5-90b7-bc9e89a9d78a')).toBe('RECORDED_RUNTIME_EVIDENCE');
      expect(classifyEndpointEvidence('/api/v1/dashboard/summary')).toBe('RECORDED_RUNTIME_EVIDENCE');
    });

    it('FAILS CLOSED for unknown or malicious endpoints by returning null', () => {
      // Must not match substring variants
      expect(classifyEndpointEvidence('/api/v1/unauthorized/health')).toBeNull();
      expect(classifyEndpointEvidence('/api/v1/fake-tickets/cases/authoritative')).toBeNull();
      expect(classifyEndpointEvidence('/api/v1/random-route')).toBeNull();
      expect(classifyEndpointEvidence('/api/v1/tickets/123/sub-path/unsupported')).toBeNull();
      expect(classifyEndpointEvidence('/health')).toBeNull(); // Missing /api/v1 prefix
      expect(classifyEndpointEvidence('')).toBeNull();
      expect(classifyEndpointEvidence(null as unknown as string)).toBeNull();
      expect(classifyEndpointEvidence(undefined as unknown as string)).toBeNull();
    });
  });

  describe('Three Rule Identifier Namespaces', () => {
    it('maintains distinct namespaces without field cross-contamination', () => {
      const ruleIdentity: RuleIdentifierTriple = {
        logical_rule_id: 'LR-WIN-PS-001',
        database_rule_record_id: '10283ec1-0118-5a41-bd7d-080c10c14b30',
        sigma_document_id: '929c6443-8db6-5804-89a3-3ca218182632',
      };

      expect(ruleIdentity.logical_rule_id).toBe('LR-WIN-PS-001');
      expect(ruleIdentity.database_rule_record_id).toBe('10283ec1-0118-5a41-bd7d-080c10c14b30');
      expect(ruleIdentity.sigma_document_id).toBe('929c6443-8db6-5804-89a3-3ca218182632');

      expect(ruleIdentity.logical_rule_id.startsWith('LR-')).toBe(true);
      expect(ruleIdentity.database_rule_record_id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
    });

    it('allows sigma_document_id to be null when rule YAML is unassigned or unparsed', () => {
      const draftRule: RuleIdentifierTriple = {
        logical_rule_id: 'LR-NET-C2-003',
        database_rule_record_id: '20394fa2-0229-6b52-ce8e-191d21d25c41',
        sigma_document_id: null,
      };

      expect(draftRule.sigma_document_id).toBeNull();
    });
  });

  describe('Normalized Record Envelope, Non-Coercion & Provenance Separation', () => {
    it('defaults verification_state to UNVERIFIED unless explicitly provided', () => {
      const envelope = createNormalizedEnvelope(
        { sample: 'value' },
        'RECORDED_RUNTIME_EVIDENCE',
        '/api/v1/tickets',
        'TICKET-001'
      );

      // Must be UNVERIFIED by default to avoid false-positive verification
      expect(envelope.verification_state).toBe('UNVERIFIED');
    });

    it('strictly separates client captured_at from DB persisted_at timestamp', () => {
      const dbPersistedTime = '2026-11-19T12:00:00.000Z';
      const beforeCapture = new Date().getTime();

      const envelope = createNormalizedEnvelope(
        { id: 'REC-001' },
        'RECORDED_RUNTIME_EVIDENCE',
        '/api/v1/tickets/TICKET-DEMO-FINAL-001',
        'TICKET-DEMO-FINAL-001',
        'RUNTIME_VERIFIED',
        dbPersistedTime
      );

      const afterCapture = new Date().getTime();
      const capturedTime = new Date(envelope.captured_at).getTime();

      // captured_at represents the client acquisition time (now)
      expect(capturedTime).toBeGreaterThanOrEqual(beforeCapture);
      expect(capturedTime).toBeLessThanOrEqual(afterCapture);

      // persisted_at represents the authoritative DB timestamp (past event)
      expect(envelope.persisted_at).toBe(dbPersistedTime);
      expect(envelope.persisted_at).not.toBe(envelope.captured_at);
    });

    it('preserves null and undefined values without silent coercion to 0 or false', () => {
      interface MockPayload {
        execution_count: number | null;
        is_verified: boolean | null;
        status_message: string | null;
      }

      const payload: MockPayload = {
        execution_count: null,
        is_verified: null,
        status_message: null,
      };

      const envelope: NormalizedRecordEnvelope<MockPayload> = createNormalizedEnvelope(
        payload,
        'RECORDED_RUNTIME_EVIDENCE',
        '/api/v1/mock-test',
        'REC-001',
        'STATIC_CONTRACT_VERIFIED',
        null,
        null,
        ['execution_count', 'is_verified', 'status_message']
      );

      expect(envelope.evidence_class).toBe('RECORDED_RUNTIME_EVIDENCE');
      expect(envelope.source_endpoint).toBe('/api/v1/mock-test');
      expect(envelope.source_record_id).toBe('REC-001');
      expect(envelope.verification_state).toBe('STATIC_CONTRACT_VERIFIED');
      expect(envelope.persisted_at).toBeNull();
      expect(envelope.raw_status).toBeNull();
      expect(envelope.missing_fields).toEqual(['execution_count', 'is_verified', 'status_message']);

      // Crucial: verify that null fields are NOT coerced to 0, false, or ''
      expect(envelope.data.execution_count).toBeNull();
      expect(envelope.data.execution_count).not.toBe(0);
      expect(envelope.data.is_verified).toBeNull();
      expect(envelope.data.is_verified).not.toBe(false);
      expect(envelope.data.status_message).toBeNull();
      expect(envelope.data.status_message).not.toBe('');
    });
  });
});
