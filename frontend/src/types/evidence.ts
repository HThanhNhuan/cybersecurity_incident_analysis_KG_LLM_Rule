/**
 * Authoritative Evidence and Data Source Normalization Types
 * Modeled according to the SigmaGen Grounded CTI Phase 4 Sprint 1 Contract Specification.
 *
 * Establishes formal boundaries across:
 * 1. Canonical Evidence Classes (Frozen Research vs Recorded Runtime vs Host Live Observation)
 * 2. Rule Identifier Namespaces (logical_rule_id vs database_rule_record_id vs sigma_document_id)
 * 3. Normalized Record Envelopes (provenance tracking, verification state, non-coercion semantics)
 *
 * Governance:
 * - FAIL-CLOSED: Unknown or unvalidated endpoints return null and NEVER acquire an evidence class.
 * - UNVERIFIED-BY-DEFAULT: Default verification state is UNVERIFIED unless explicitly verified.
 * - TEMPORAL SEPARATION: Persisted event timestamp is tracked distinctly from client capture time.
 */

/**
 * Three mutually exclusive canonical evidence classes across the demonstrator:
 * - FROZEN_RESEARCH_EVIDENCE: Static, peer-reviewed, reproducible research baseline datasets
 *   (e.g., authoritative benchmark cases, ablation study metrics, ground-truth labels). Immutable.
 * - RECORDED_RUNTIME_EVIDENCE: Historical transaction logs and execution records persisted in the database
 *   (e.g., generation runs, recorded webhook deliveries, past evaluation runs, stored ticket snapshots).
 * - HOST_LIVE_OBSERVATION: Ephemeral, point-in-time telemetry observed on the host system at the moment
 *   of inquiry (e.g., FastAPI /health check, host capabilities, live network connectivity). Dynamic.
 */
export type CanonicalEvidenceClass =
  | 'FROZEN_RESEARCH_EVIDENCE'
  | 'RECORDED_RUNTIME_EVIDENCE'
  | 'HOST_LIVE_OBSERVATION';

/**
 * Verification state of an endpoint contract or data record:
 * - RUNTIME_VERIFIED: Active HTTP GET invocation against live engine succeeded (HTTP 200 + Pydantic schema match).
 * - HTTP_OK_SCHEMA_UNVERIFIED: Endpoint returns HTTP 200 OK, but lacks a declared Pydantic response model.
 * - STATIC_CONTRACT_VERIFIED: Static FastAPI route, Pydantic model, and database column verified (mutating endpoints).
 * - RECORDED_BASELINE: Authoritative frozen research or database baseline verified via hash or ledger count.
 * - UNVERIFIED: Contract has not undergone automated runtime or static verification. Default state.
 */
export type VerificationState =
  | 'RUNTIME_VERIFIED'
  | 'HTTP_OK_SCHEMA_UNVERIFIED'
  | 'STATIC_CONTRACT_VERIFIED'
  | 'RECORDED_BASELINE'
  | 'UNVERIFIED';

/**
 * Three distinct rule identification namespaces to eliminate semantic confusion:
 * 1. logical_rule_id: The logical detection rule family identifier (e.g., LR-WIN-PS-001)
 * 2. database_rule_record_id: The primary key UUID in the relational database (table sigma_rules.id)
 * 3. sigma_document_id: The UUID declared inside the Sigma rule YAML specification header (yaml.id)
 */
export interface RuleIdentifierTriple {
  logical_rule_id: string;
  database_rule_record_id: string;
  sigma_document_id?: string | null;
}

/**
 * Source provenance metadata identifying where and how a record was obtained.
 */
export interface RecordProvenance {
  evidence_class: CanonicalEvidenceClass | null;
  source_endpoint: string;
  source_record_id: string | null;
  captured_at: string; // ISO 8601 UTC when client fetched or wrapped the record
  persisted_at: string | null; // Authoritative event timestamp from the database or artifact
  verification_state: VerificationState;
  raw_status?: string | number | null;
}

/**
 * Normalized Record Envelope ensuring data provenance, evidence classification,
 * source endpoint tracking, and strict non-coercion of missing/null values.
 */
export interface NormalizedRecordEnvelope<T> {
  data: T;
  evidence_class: CanonicalEvidenceClass | null;
  source_endpoint: string;
  source_record_id: string | null;
  captured_at: string; // Client acquisition timestamp (ISO 8601 UTC)
  persisted_at: string | null; // Authoritative DB event timestamp (created_at / evaluated_at / etc.)
  verification_state: VerificationState;
  raw_status?: string | number | null;
  missing_fields?: string[];
  metadata?: Record<string, unknown>;
}

/**
 * Helper to construct a NormalizedRecordEnvelope preserving null/missing semantics.
 * Strictly avoids coercing null/undefined to 0, false, or placeholder strings.
 * Defaults verification_state to 'UNVERIFIED' to enforce fail-closed security.
 */
export function createNormalizedEnvelope<T>(
  data: T,
  evidenceClass: CanonicalEvidenceClass | null,
  sourceEndpoint: string,
  sourceRecordId: string | null,
  verificationState: VerificationState = 'UNVERIFIED',
  persistedAt: string | null = null,
  rawStatus?: string | number | null,
  missingFields?: string[],
  metadata?: Record<string, unknown>,
  capturedAt?: string | null
): NormalizedRecordEnvelope<T> {
  return {
    data,
    evidence_class: evidenceClass,
    source_endpoint: sourceEndpoint,
    source_record_id: sourceRecordId,
    captured_at: capturedAt ?? new Date().toISOString(),
    persisted_at: persistedAt,
    verification_state: verificationState,
    raw_status: rawStatus !== undefined ? rawStatus : null,
    missing_fields: missingFields ?? [],
    metadata: metadata ?? {},
  };
}

/**
 * Type guard for CanonicalEvidenceClass
 */
export function isCanonicalEvidenceClass(value: unknown): value is CanonicalEvidenceClass {
  return (
    typeof value === 'string' &&
    ['FROZEN_RESEARCH_EVIDENCE', 'RECORDED_RUNTIME_EVIDENCE', 'HOST_LIVE_OBSERVATION'].includes(value)
  );
}

// Validated Route Patterns (Exact match after query and fragment removal)
const FROZEN_RESEARCH_PATTERNS: RegExp[] = [
  /^\/api\/v1\/cases\/authoritative$/,
  /^\/api\/v1\/cases\/authoritative\/[^/?#]+$/,
  /^\/api\/v1\/research\/ablation-results$/,
  /^\/api\/v1\/generation-runs\/[^/?#]+\/research-trace$/,
];

const HOST_LIVE_OBSERVATION_PATTERNS: RegExp[] = [
  /^\/api\/v1\/health$/,
  /^\/api\/v1\/capabilities$/,
];

const RECORDED_RUNTIME_PATTERNS: RegExp[] = [
  /^\/api\/v1\/dashboard\/summary$/,
  /^\/api\/v1\/tickets$/,
  /^\/api\/v1\/tickets\/[^/?#]+$/,
  /^\/api\/v1\/generation-runs$/,
  /^\/api\/v1\/generation-runs\/[^/?#]+$/,
  /^\/api\/v1\/rules$/,
  /^\/api\/v1\/rules\/[^/?#]+$/,
  /^\/api\/v1\/rules\/[^/?#]+\/validations$/,
  /^\/api\/v1\/rules\/[^/?#]+\/translations$/,
  /^\/api\/v1\/rules\/[^/?#]+\/provenance$/,
  /^\/api\/v1\/rules\/[^/?#]+\/replay-runs$/,
  /^\/api\/v1\/rules\/[^/?#]+\/evaluation-runs$/,
  /^\/api\/v1\/webhook-deliveries$/,
  /^\/api\/v1\/webhook-deliveries\/[^/?#]+$/,
];

/**
 * Utility to classify known endpoints into their canonical evidence classes.
 * FAIL-CLOSED: If the endpoint is not an exact match for a known route pattern,
 * it returns null. Unknown endpoints NEVER acquire an evidence class.
 */
export function classifyEndpointEvidence(endpointUrl: string): CanonicalEvidenceClass | null {
  if (!endpointUrl || typeof endpointUrl !== 'string') {
    return null;
  }

  // Strip query string and fragment for route matching
  const pathname = endpointUrl.split('?')[0].split('#')[0].trim();

  for (const pattern of FROZEN_RESEARCH_PATTERNS) {
    if (pattern.test(pathname)) {
      return 'FROZEN_RESEARCH_EVIDENCE';
    }
  }

  for (const pattern of HOST_LIVE_OBSERVATION_PATTERNS) {
    if (pattern.test(pathname)) {
      return 'HOST_LIVE_OBSERVATION';
    }
  }

  for (const pattern of RECORDED_RUNTIME_PATTERNS) {
    if (pattern.test(pathname)) {
      return 'RECORDED_RUNTIME_EVIDENCE';
    }
  }

  // FAIL CLOSED: Unknown or unmatched routes acquire no evidence class
  return null;
}
