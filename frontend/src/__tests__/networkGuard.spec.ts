import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import {
  guardFetch,
  getBlockedNetworkCalls,
  clearBlockedNetworkCalls,
  setNetworkGuardStrictMode,
  isNetworkGuardStrictMode,
  installGlobalNetworkGuard,
  TEST_API_BASE_URL,
} from './setup/networkGuard';
import { installBackend, FIX_A } from './helpers/lineageFixtures';
import { generationService } from '@/services/generationService';
import { ruleService } from '@/services/ruleService';
import { evaluationService } from '@/services/evaluationService';

describe('APP-4.4E / E3-B0 & B0.1: Deterministic Test Network Guard', () => {
  beforeEach(() => {
    clearBlockedNetworkCalls();
    setNetworkGuardStrictMode(true);
    installGlobalNetworkGuard();
  });

  afterEach(() => {
    clearBlockedNetworkCalls();
    setNetworkGuardStrictMode(true);
    installGlobalNetworkGuard();
  });

  it('configures isolated test API base URL rather than localhost', () => {
    expect(TEST_API_BASE_URL).toBe('http://api.test.invalid/api/v1');
    expect(import.meta.env.VITE_API_BASE_URL).toBe('http://api.test.invalid/api/v1');
  });

  it('blocks unmocked fetch requests immediately and returns TypeError without opening sockets', async () => {
    const targetUrl = 'http://api.test.invalid/api/v1/generation-runs/test-id/research-trace';

    let caughtError: unknown = null;
    try {
      await guardFetch(targetUrl);
    } catch (err) {
      caughtError = err;
    }

    expect(caughtError).toBeInstanceOf(TypeError);
    expect((caughtError as TypeError).message).toContain('[NetworkGuard] Unmocked network request blocked: GET');
    expect((caughtError as TypeError).message).toContain(targetUrl);

    const blockedCalls = getBlockedNetworkCalls();
    expect(blockedCalls).toHaveLength(1);
    expect(blockedCalls[0].method).toBe('GET');
    expect(blockedCalls[0].url).toBe(targetUrl);
    expect(blockedCalls[0].timestamp).toBeGreaterThan(0);

    // Clear blocked calls so afterEach does not fail on this intentional probe
    clearBlockedNetworkCalls();
  });

  it('records correct HTTP method when specified in init', async () => {
    const postUrl = 'http://api.test.invalid/api/v1/rules/draft';
    try {
      await guardFetch(postUrl, { method: 'POST', body: JSON.stringify({ test: true }) });
    } catch {
      // Expected
    }

    const blockedCalls = getBlockedNetworkCalls();
    expect(blockedCalls).toHaveLength(1);
    expect(blockedCalls[0].method).toBe('POST');
    expect(blockedCalls[0].url).toBe(postUrl);

    clearBlockedNetworkCalls();
  });

  it('allows toggling strict mode and diagnostic mode', () => {
    expect(isNetworkGuardStrictMode()).toBe(true);
    setNetworkGuardStrictMode(false);
    expect(isNetworkGuardStrictMode()).toBe(false);
    setNetworkGuardStrictMode(true);
    expect(isNetworkGuardStrictMode()).toBe(true);
  });

  it('proves unmocked /cases/authoritative request causes a strict violation', async () => {
    const authoritativeUrl = `${TEST_API_BASE_URL}/cases/authoritative`;

    // Attempting unmocked fetch to /cases/authoritative
    let blockedErr: unknown = null;
    try {
      await guardFetch(authoritativeUrl);
    } catch (err) {
      blockedErr = err;
    }

    expect(blockedErr).toBeInstanceOf(TypeError);
    expect((blockedErr as TypeError).message).toContain(
      `[NetworkGuard] Unmocked network request blocked: GET ${authoritativeUrl}`
    );

    // Assert that strict mode validation flags this call
    const calls = getBlockedNetworkCalls();
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe(authoritativeUrl);

    // Verify error format matching strict violation in afterEach
    const list = calls.map((c) => `  - [${c.method}] ${c.url}`).join('\n');
    expect(list).toContain(`- [GET] ${authoritativeUrl}`);

    // Clear calls to preserve state for afterEach
    clearBlockedNetworkCalls();
    expect(getBlockedNetworkCalls()).toHaveLength(0);
  });

  it('ensures globalThis.fetch and window.fetch remain protected after vi.restoreAllMocks()', () => {
    vi.restoreAllMocks();

    expect(globalThis.fetch).toBe(guardFetch);
    if (typeof window !== 'undefined') {
      expect(window.fetch).toBe(guardFetch);
    }
  });

  it('installBackend() provides comprehensive service mocks with zero unmocked network calls', async () => {
    installBackend([FIX_A]);

    // Test research trace mock
    await expect(generationService.getResearchTrace(FIX_A.runId)).rejects.toThrow('research trace not found');

    // Test validations mock
    const validations = await ruleService.getValidations(FIX_A.ruleId);
    expect(validations).toEqual([]);

    // Test translations mock
    const translations = await ruleService.getTranslations(FIX_A.ruleId);
    expect(translations).toEqual([]);

    // Test evaluations mock
    const evaluations = await evaluationService.listForRule(FIX_A.ruleId);
    expect(evaluations).toEqual([]);

    // Verify no unmocked network calls were triggered
    expect(getBlockedNetworkCalls()).toHaveLength(0);
  });

  it('allows explicit test-level mocks to override fetch cleanly and restores guard afterwards', async () => {
    const mockResponse = new Response(JSON.stringify({ status: 'mocked' }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
    const customFetch = vi.fn().mockResolvedValue(mockResponse);
    globalThis.fetch = customFetch;

    const res = await fetch('http://api.test.invalid/api/v1/mocked-endpoint');
    const data = await res.json();

    expect(customFetch).toHaveBeenCalledTimes(1);
    expect(data).toEqual({ status: 'mocked' });
    expect(getBlockedNetworkCalls()).toHaveLength(0);

    // Restore guard
    installGlobalNetworkGuard();
    expect(globalThis.fetch).toBe(guardFetch);
  });
});
