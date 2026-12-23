/**
 * Typed Fetch API Client for the SigmaGen Demonstrator Backend.
 * Connects to the FastAPI REST API baseline with graduated client timeouts,
 * cooperative abort handling, and explicit duplicate-submission safeguards.
 */

export interface BackendErrorDetail {
  code: string;
  message: string;
  stage?: string | null;
}

export interface BackendErrorEnvelope {
  error: BackendErrorDetail;
  generation_run_id?: string | null;
}

export interface ValidationItem {
  loc: (string | number)[];
  msg: string;
  type: string;
}

export class ApiError extends Error {
  public status: number;
  public errorCode: string;
  public stage?: string;
  public generationRunId?: string;
  public details?: unknown;

  constructor(
    status: number,
    message: string,
    errorCode: string = 'API_ERROR',
    stage?: string,
    generationRunId?: string,
    details?: unknown
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.errorCode = errorCode;
    this.stage = stage;
    this.generationRunId = generationRunId;
    this.details = details;
  }
}

export interface RequestOptions extends RequestInit {
  params?: Record<string, string | number | boolean | undefined | null> | object;
  timeoutMs?: number;
}

export const DEFAULT_GET_TIMEOUT_MS = 30_000;
export const DEFAULT_MUTATION_TIMEOUT_MS = 60_000;
export const LONG_RUNNING_TIMEOUT_MS = 180_000;

const DEFAULT_BASE_URL = 'http://127.0.0.1:8000/api/v1';

export function getApiBaseUrl(): string {
  const envUrl = import.meta.env.VITE_API_BASE_URL;
  if (envUrl && typeof envUrl === 'string' && envUrl.trim().length > 0) {
    return envUrl.trim().replace(/\/+$/, '');
  }
  return DEFAULT_BASE_URL;
}

export async function apiClient<T>(endpoint: string, options: RequestOptions = {}): Promise<T> {
  const baseUrl = getApiBaseUrl();
  const cleanEndpoint = endpoint.startsWith('/') ? endpoint : `/${endpoint}`;
  let url = `${baseUrl}${cleanEndpoint}`;

  // Determine request method and graduated timeout
  const method = (options.method || 'GET').toUpperCase();
  const isMutation = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method);
  const defaultTimeout = isMutation ? DEFAULT_MUTATION_TIMEOUT_MS : DEFAULT_GET_TIMEOUT_MS;
  const timeoutMs =
    typeof options.timeoutMs === 'number' && options.timeoutMs > 0
      ? options.timeoutMs
      : defaultTimeout;

  // Setup abort controller and timeout timer
  const controller = new AbortController();
  let timedOut = false;
  let userAborted = false;

  if (options.signal) {
    if (options.signal.aborted) {
      throw new ApiError(0, 'Request was aborted by the client.', 'CLIENT_ABORTED');
    }
    options.signal.addEventListener('abort', () => {
      userAborted = true;
      controller.abort();
    });
  }

  const timeoutId = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  // Handle Query Parameters
  if (options.params) {
    const searchParams = new URLSearchParams();
    for (const [key, value] of Object.entries(options.params as Record<string, unknown>)) {
      if (value !== undefined && value !== null) {
        searchParams.append(key, String(value));
      }
    }
    const queryString = searchParams.toString();
    if (queryString) {
      url += (url.includes('?') ? '&' : '?') + queryString;
    }
  }

  const headers = new Headers(options.headers || {});
  if (!headers.has('Accept')) {
    headers.set('Accept', 'application/json');
  }
  if (options.body && !(options.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const config: RequestInit = {
    ...options,
    headers,
    signal: controller.signal,
  };

  try {
    const response = await fetch(url, config);

    // Parse Response
    let data: unknown = null;
    const contentType = response.headers.get('content-type');
    if (contentType && contentType.includes('application/json')) {
      try {
        data = await response.json();
      } catch {
        data = null;
      }
    } else {
      data = await response.text();
    }

    if (!response.ok) {
      let errorMessage = `HTTP ${response.status} ${response.statusText}`;
      let errorCode = 'HTTP_ERROR';
      let stage: string | undefined = undefined;
      let generationRunId: string | undefined = undefined;

      if (data && typeof data === 'object') {
        const envelope = data as Record<string, any>;

        // Case A: Canonical backend error envelope { error: { code, message, stage }, generation_run_id }
        if (envelope.error && typeof envelope.error === 'object') {
          const err = envelope.error;
          if (err.message) errorMessage = String(err.message);
          if (err.code) errorCode = String(err.code);
          if (err.stage) stage = String(err.stage);
          if (envelope.generation_run_id) generationRunId = String(envelope.generation_run_id);
        }
        // Case B: Standard FastAPI validation error { detail: [...] | string }
        else if (envelope.detail !== undefined) {
          errorCode = 'VALIDATION_ERROR';
          if (typeof envelope.detail === 'string') {
            errorMessage = envelope.detail;
          } else if (Array.isArray(envelope.detail)) {
            const msgs = envelope.detail.map((d: any) => {
              const loc = Array.isArray(d.loc) ? d.loc.join(' -> ') : '';
              return loc ? `${loc}: ${d.msg || 'invalid'}` : d.msg || 'invalid';
            });
            errorMessage = msgs.join('; ');
          }
        }
        // Case C: Flat legacy format fallback { message, error_code }
        else {
          if (envelope.message) errorMessage = String(envelope.message);
          if (envelope.error_code) errorCode = String(envelope.error_code);
        }
      }

      throw new ApiError(
        response.status,
        errorMessage,
        errorCode,
        stage,
        generationRunId,
        data
      );
    }

    return data as T;
  } catch (err) {
    if (err instanceof ApiError) {
      throw err;
    }
    if (userAborted) {
      throw new ApiError(0, 'Request was aborted by the client.', 'CLIENT_ABORTED', undefined, undefined, err);
    }
    if (timedOut) {
      let timeoutMessage = `Request timed out after ${timeoutMs}ms.`;
      if (isMutation) {
        timeoutMessage +=
          ' The operation timed out on the client, but may still be completing on the server. Please check the run or rule status before retrying to prevent accidental duplicate submissions.';
      }
      throw new ApiError(408, timeoutMessage, 'REQUEST_TIMEOUT', undefined, undefined, {
        timeoutMs,
        method,
        endpoint,
      });
    }
    if (err instanceof Error && err.name === 'AbortError') {
      if (userAborted) {
        throw new ApiError(0, 'Request was aborted by the client.', 'CLIENT_ABORTED', undefined, undefined, err);
      }
    }
    // Network or fetch abort error
    const message = err instanceof Error ? err.message : 'Network connection failed';
    throw new ApiError(0, message, 'NETWORK_DISCONNECTED', undefined, undefined, err);
  } finally {
    clearTimeout(timeoutId);
  }
}

export const api = {
  get: <T>(endpoint: string, options?: RequestOptions) =>
    apiClient<T>(endpoint, { ...options, method: 'GET' }),
  post: <T>(endpoint: string, body?: unknown, options?: RequestOptions) =>
    apiClient<T>(endpoint, {
      ...options,
      method: 'POST',
      body: body !== undefined ? JSON.stringify(body) : undefined,
    }),
  put: <T>(endpoint: string, body?: unknown, options?: RequestOptions) =>
    apiClient<T>(endpoint, {
      ...options,
      method: 'PUT',
      body: body !== undefined ? JSON.stringify(body) : undefined,
    }),
  delete: <T>(endpoint: string, options?: RequestOptions) =>
    apiClient<T>(endpoint, { ...options, method: 'DELETE' }),
  longPost: <T>(endpoint: string, body?: unknown, options?: RequestOptions) =>
    apiClient<T>(endpoint, {
      timeoutMs: LONG_RUNNING_TIMEOUT_MS,
      ...options,
      method: 'POST',
      body: body !== undefined ? JSON.stringify(body) : undefined,
    }),
};
