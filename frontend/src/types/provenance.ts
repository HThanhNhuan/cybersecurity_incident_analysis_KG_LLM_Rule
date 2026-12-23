/**
 * Rule Provenance domain API types.
 * Modeled after backend/api/schemas/provenance.py.
 */

import type { RuleSummaryResponse } from './rules';

export interface RuleProvenanceResponse {
  rule: RuleSummaryResponse;
  lineage: Record<string, unknown>;
}

