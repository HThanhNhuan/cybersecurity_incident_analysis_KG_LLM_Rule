/**
 * Sigma Rule Domain API Service.
 * Operations:
 * - GET /api/v1/rules
 * - GET /api/v1/rules/{rule_id}
 * - GET /api/v1/rules/{rule_id}/validations
 * - GET /api/v1/rules/{rule_id}/translations
 *
 * NOTE: Strictly NO validateRule / POST /rules/{id}/validate endpoint.
 */

import { api } from '@/api/client';
import type {
  RuleDetailResponse,
  RuleListQueryParams,
  RuleListResponse,
  TranslationRunResponse,
  ValidationRunResponse,
} from '@/types/rules';

export const ruleService = {
  /** List compiled Sigma rules with filtering and pagination. */
  async list(params?: RuleListQueryParams): Promise<RuleListResponse> {
    return api.get<RuleListResponse>('/rules', { params });
  },

  /** Retrieve complete detail of a Sigma rule including YAML and execution history. */
  async get(ruleId: string): Promise<RuleDetailResponse> {
    return api.get<RuleDetailResponse>(`/rules/${encodeURIComponent(ruleId)}`);
  },

  /** List external Sigma conformance validation records for a rule. */
  async getValidations(ruleId: string): Promise<ValidationRunResponse[]> {
    return api.get<ValidationRunResponse[]>(
      `/rules/${encodeURIComponent(ruleId)}/validations`
    );
  },

  /** List SIEM query translation records for a rule. */
  async getTranslations(ruleId: string): Promise<TranslationRunResponse[]> {
    return api.get<TranslationRunResponse[]>(
      `/rules/${encodeURIComponent(ruleId)}/translations`
    );
  },
};

