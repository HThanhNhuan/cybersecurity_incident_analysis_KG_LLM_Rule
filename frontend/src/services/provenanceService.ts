/**
 * Provenance Domain API Service.
 * Operations:
 * - GET /api/v1/rules/{rule_id}/provenance
 */

import { api } from '@/api/client';
import type { RuleProvenanceResponse } from '@/types/provenance';

export const provenanceService = {
  /** Retrieve complete relational lineage graph linking ticket to evaluation. */
  async getRuleProvenance(ruleId: string): Promise<RuleProvenanceResponse> {
    return api.get<RuleProvenanceResponse>(
      `/rules/${encodeURIComponent(ruleId)}/provenance`
    );
  },
};

