import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import {
  apiClient,
  api,
  ApiError,
  DEFAULT_GET_TIMEOUT_MS,
  DEFAULT_MUTATION_TIMEOUT_MS,
  LONG_RUNNING_TIMEOUT_MS,
} from '@/api/client';

describe('API Client & Error Envelope', () => {
  const originalFetch = global.fetch;

  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    global.fetch = originalFetch;
  });

  it('parses successful JSON responses', async () => {
    const mockData = { status: 'healthy', version: '4.0.0' };
    global.fetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      headers: new Headers({ 'content-type': 'application/json' }),
      json: async () => mockData,
    });

    const result = await api.get('/health');
    expect(result).toEqual(mockData);
  });

  it('normalizes canonical backend error envelope with stage and generation_run_id', async () => {
    const backendError = {
      error: {
        code: 'STAGE_EXECUTION_FAILED',
        message: 'Graph fusion stage encountered invalid node mapping',
        stage: 'graph_fusion',
      },
      generation_run_id: 'gen-8f92a1',
    };

    global.fetch = vi.fn().mockResolvedValue({
      ok: false,
      status: 422,
      statusText: 'Unprocessable Entity',
      headers: new Headers({ 'content-type': 'application/json' }),
      json: async () => backendError,
    });

    try {
      await apiClient('/generation-runs/run-1');
      expect.fail('Expected ApiError to be thrown');
    } catch (err) {
      expect(err).toBeInstanceOf(ApiError);
      const apiErr = err as ApiError;
      expect(apiErr.status).toBe(422);
      expect(apiErr.errorCode).toBe('STAGE_EXECUTION_FAILED');
      expect(apiErr.message).toBe('Graph fusion stage encountered invalid node mapping');
      expect(apiErr.stage).toBe('graph_fusion');
      expect(apiErr.generationRunId).toBe('gen-8f92a1');
    }
  });

  it('handles FastAPI validation detail array payload as fallback', async () => {
    const fastApiValidation = {
      detail: [
        { loc: ['body', 'ticket_id'], msg: 'field required', type: 'value_error.missing' },
        { loc: ['body', 'threshold'], msg: 'must be between 0 and 1', type: 'value_error.number' },
      ],
    };

    global.fetch = vi.fn().mockResolvedValue({
      ok: false,
      status: 422,
      statusText: 'Unprocessable Entity',
      headers: new Headers({ 'content-type': 'application/json' }),
      json: async () => fastApiValidation,
    });

    try {
      await api.post('/generation-runs', {});
      expect.fail('Expected ApiError to be thrown');
    } catch (err) {
      expect(err).toBeInstanceOf(ApiError);
      const apiErr = err as ApiError;
      expect(apiErr.status).toBe(422);
      expect(apiErr.errorCode).toBe('VALIDATION_ERROR');
      expect(apiErr.message).toContain('body -> ticket_id: field required');
      expect(apiErr.message).toContain('body -> threshold: must be between 0 and 1');
    }
  });

  it('handles FastAPI validation detail string payload as fallback', async () => {
    const fastApiError = {
      detail: 'Rule with given ID not found in catalog',
    };

    global.fetch = vi.fn().mockResolvedValue({
      ok: false,
      status: 404,
      statusText: 'Not Found',
      headers: new Headers({ 'content-type': 'application/json' }),
      json: async () => fastApiError,
    });

    try {
      await api.get('/rules/missing-id');
      expect.fail('Expected ApiError to be thrown');
    } catch (err) {
      expect(err).toBeInstanceOf(ApiError);
      const apiErr = err as ApiError;
      expect(apiErr.status).toBe(404);
      expect(apiErr.errorCode).toBe('VALIDATION_ERROR');
      expect(apiErr.message).toBe('Rule with given ID not found in catalog');
    }
  });

  it('normalizes network disconnects and fetch failures to NETWORK_DISCONNECTED with status 0', async () => {
    global.fetch = vi.fn().mockRejectedValue(new TypeError('Failed to fetch'));

    try {
      await api.get('/system/health');
      expect.fail('Expected ApiError to be thrown');
    } catch (err) {
      expect(err).toBeInstanceOf(ApiError);
      const apiErr = err as ApiError;
      expect(apiErr.status).toBe(0);
      expect(apiErr.errorCode).toBe('NETWORK_DISCONNECTED');
      expect(apiErr.message).toContain('Failed to fetch');
    }
  });

  describe('Graduated Timeout Policy and Abort Handling', () => {
    it('defines expected timeout constants', () => {
      expect(DEFAULT_GET_TIMEOUT_MS).toBe(30_000);
      expect(DEFAULT_MUTATION_TIMEOUT_MS).toBe(60_000);
      expect(LONG_RUNNING_TIMEOUT_MS).toBe(180_000);
    });

    it('aborts on timeout and returns REQUEST_TIMEOUT with duplicate warning on POST', async () => {
      vi.useFakeTimers();
      try {
        global.fetch = vi.fn().mockImplementation((_url, config) => {
          return new Promise((_, reject) => {
            config.signal.addEventListener('abort', () => {
              const abortErr = new Error('The operation was aborted');
              abortErr.name = 'AbortError';
              reject(abortErr);
            });
          });
        });

        const reqPromise = api.post('/tickets/TKT-01/generation-runs', {}, { timeoutMs: 1000 });
        vi.advanceTimersByTime(1100);

        await expect(reqPromise).rejects.toMatchObject({
          name: 'ApiError',
          status: 408,
          errorCode: 'REQUEST_TIMEOUT',
          message: expect.stringContaining('The operation timed out on the client, but may still be completing on the server. Please check the run or rule status before retrying to prevent accidental duplicate submissions.'),
        });
      } finally {
        vi.useRealTimers();
      }
    });

    it('aborts on timeout on GET without duplicate submission warning', async () => {
      vi.useFakeTimers();
      try {
        global.fetch = vi.fn().mockImplementation((_url, config) => {
          return new Promise((_, reject) => {
            config.signal.addEventListener('abort', () => {
              const abortErr = new Error('The operation was aborted');
              abortErr.name = 'AbortError';
              reject(abortErr);
            });
          });
        });

        const reqPromise = api.get('/tickets/TKT-01', { timeoutMs: 500 });
        vi.advanceTimersByTime(600);

        await expect(reqPromise).rejects.toMatchObject({
          name: 'ApiError',
          status: 408,
          errorCode: 'REQUEST_TIMEOUT',
        });
      } finally {
        vi.useRealTimers();
      }
    });

    it('handles explicit client-initiated abort with CLIENT_ABORTED', async () => {
      const controller = new AbortController();
      global.fetch = vi.fn().mockImplementation((_url, config) => {
        return new Promise((_, reject) => {
          config.signal.addEventListener('abort', () => {
            const abortErr = new Error('The operation was aborted');
            abortErr.name = 'AbortError';
            reject(abortErr);
          });
        });
      });

      const reqPromise = api.get('/cases', { signal: controller.signal });
      controller.abort();

      await expect(reqPromise).rejects.toMatchObject({
        name: 'ApiError',
        status: 0,
        errorCode: 'CLIENT_ABORTED',
        message: 'Request was aborted by the client.',
      });
    });

    it('rejects immediately if signal is already aborted prior to call', async () => {
      const controller = new AbortController();
      controller.abort();

      await expect(api.get('/cases', { signal: controller.signal })).rejects.toMatchObject({
        name: 'ApiError',
        status: 0,
        errorCode: 'CLIENT_ABORTED',
      });
    });
  });
});
