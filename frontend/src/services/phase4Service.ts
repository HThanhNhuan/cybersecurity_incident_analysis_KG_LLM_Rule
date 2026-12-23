/**
 * Phase 4 Evidence Domain API Service.
 * Read-only scientific endpoints connecting to FastAPI backend:
 * - GET /api/v1/generation-runs/{id}/stage9-diagnostics
 * - GET /api/v1/generation-runs/{id}/transformation-trace
 * - GET /api/v1/generation-runs/{id}/conformance-evidence
 * - GET /api/v1/generation-runs/{id}/rule-integrity
 * - GET /api/v1/rules/{id}/transformation-trace
 * - GET /api/v1/rules/{id}/conformance-evidence
 * - GET /api/v1/rules/{id}/integrity-check
 */

import { api } from '@/api/client';
import type {
  Stage9DiagnosticsResponse,
  SpecificationToSigmaTraceResponse,
  RuleConformanceEvidenceResponse,
  ArtifactIntegrityResponse,
} from '@/types/phase4';

export const phase4Service = {
  /** Retrieve Stage 9 verification diagnostics, confidence breakdown, and derived failure constraints for a run. */
  async getStage9Diagnostics(runId: string): Promise<Stage9DiagnosticsResponse> {
    return api.get<Stage9DiagnosticsResponse>(
      `/generation-runs/${encodeURIComponent(runId)}/stage9-diagnostics`
    );
  },

  /** Retrieve specification-to-Sigma transformation trace for a generation run. */
  async getRunTransformationTrace(runId: string): Promise<SpecificationToSigmaTraceResponse> {
    return api.get<SpecificationToSigmaTraceResponse>(
      `/generation-runs/${encodeURIComponent(runId)}/transformation-trace`
    );
  },

  /** Retrieve 5D rule conformance validation details and Splunk SPL translation results for a generation run. */
  async getRunConformanceEvidence(runId: string): Promise<RuleConformanceEvidenceResponse> {
    return api.get<RuleConformanceEvidenceResponse>(
      `/generation-runs/${encodeURIComponent(runId)}/conformance-evidence`
    );
  },

  /** Verify cryptographic SHA-256 integrity and artifact boundaries for a run's rule. */
  async getRunRuleIntegrity(runId: string): Promise<ArtifactIntegrityResponse> {
    return api.get<ArtifactIntegrityResponse>(
      `/generation-runs/${encodeURIComponent(runId)}/rule-integrity`
    );
  },

  /** Retrieve specification-to-Sigma transformation trace for a rule by rule ID. */
  async getRuleTransformationTrace(ruleId: string): Promise<SpecificationToSigmaTraceResponse> {
    return api.get<SpecificationToSigmaTraceResponse>(
      `/rules/${encodeURIComponent(ruleId)}/transformation-trace`
    );
  },

  /** Retrieve 5D rule conformance validation details and Splunk SPL translation results by rule ID. */
  async getRuleConformanceEvidence(ruleId: string): Promise<RuleConformanceEvidenceResponse> {
    return api.get<RuleConformanceEvidenceResponse>(
      `/rules/${encodeURIComponent(ruleId)}/conformance-evidence`
    );
  },

  /** Verify cryptographic SHA-256 integrity and artifact boundaries for a rule by rule ID. */
  async getRuleArtifactIntegrity(ruleId: string): Promise<ArtifactIntegrityResponse> {
    return api.get<ArtifactIntegrityResponse>(
      `/rules/${encodeURIComponent(ruleId)}/integrity-check`
    );
  },
};
