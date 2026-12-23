/**
/**
 * Common shared API types and pagination parameters.
 * Modeled after backend/api/schemas/common.py.
 */

export interface ErrorDetail {
  code: string;
  message: string;
  stage?: string | null;
}

export interface ErrorResponse {
  error: ErrorDetail;
  generation_run_id?: string | null;
}

export interface PaginationParams {
  limit?: number;
  offset?: number;
}

