/**
 * Authoritative Case Domain API Service.
 * Operations:
 * - GET /api/v1/cases/authoritative
 * - GET /api/v1/cases/authoritative/{case_id}
 * - POST /api/v1/cases/authoritative/{case_id}/open
 */

import { api } from '@/api/client';
import type {
  AuthoritativeCaseDetail,
  AuthoritativeCaseSummary,
  E2ResearchSummaryResponse,
  FrozenE2CaseDetail,
  FrozenE2CaseSummary,
  OpenFrozenCaseResponse,
} from '@/types/cases';

export const caseService = {
  /** List summary descriptions of the three authoritative frozen research cases. */
  async listAuthoritative(): Promise<AuthoritativeCaseSummary[]> {
    return api.get<AuthoritativeCaseSummary[]>('/cases/authoritative');
  },

  /** Inspect full metadata and projected state of an authoritative frozen case. */
  async getAuthoritative(caseId: string): Promise<AuthoritativeCaseDetail> {
    return api.get<AuthoritativeCaseDetail>(
      `/cases/authoritative/${encodeURIComponent(caseId)}`
    );
  },

  /** Idempotently project an authoritative frozen case into SQLite. */
  async openAuthoritative(caseId: string): Promise<OpenFrozenCaseResponse> {
    return api.post<OpenFrozenCaseResponse>(
      `/cases/authoritative/${encodeURIComponent(caseId)}/open`
    );
  },

  /** List all 16 frozen E2 M3 benchmark cases (task03j_e2_brgdg_v1). */
  async listFrozenE2(): Promise<FrozenE2CaseSummary[]> {
    return api.get<FrozenE2CaseSummary[]>('/cases/e2-research');
  },

  /** Read-only, manifest-verified frozen E2 M3 case detail (0 DB writes, 0 LLM calls). */
  async getFrozenE2Detail(caseId: string): Promise<FrozenE2CaseDetail> {
    return api.get<FrozenE2CaseDetail>(
      `/cases/e2-research/${encodeURIComponent(caseId)}/detail`
    );
  },

  /** Idempotently project a frozen E2 M3 benchmark case into SQLite (0 LLM calls). */
  async openFrozenE2(caseId: string): Promise<OpenFrozenCaseResponse> {
    return api.post<OpenFrozenCaseResponse>(
      `/cases/e2-research/${encodeURIComponent(caseId)}/open`
    );
  },

  /** Fetch source-bound Primary E2 & Supplementary BP-EGDG summary (0 LLM calls). */
  async getE2ResearchSummary(): Promise<E2ResearchSummaryResponse> {
    return api.get<E2ResearchSummaryResponse>('/research/e2-summary');
  },
};

