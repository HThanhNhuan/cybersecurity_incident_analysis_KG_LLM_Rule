import { describe, it, expect } from 'vitest';
import router from '@/router';

describe('Vue Router Configuration', () => {
  it('redirects root / to /dashboard', async () => {
    await router.push('/');
    await router.isReady();
    expect(router.currentRoute.value.path).toBe('/dashboard');
  });

  it('redirects legacy /notifications to /activity', async () => {
    await router.push('/notifications');
    await router.isReady();
    expect(router.currentRoute.value.path).toBe('/activity');
  });

  it('resolves all 10 canonical frozen routes', async () => {
    const canonicalPaths = [
      '/dashboard',
      '/activity',
      '/tickets',
      '/cases',
      '/generation-runs',
      '/rules',
      '/evaluation',
      '/research',
      '/webhooks',
      '/system',
    ];

    for (const path of canonicalPaths) {
      await router.push(path);
      await router.isReady();
      expect(router.currentRoute.value.path).toBe(path);
      expect(router.currentRoute.value.meta?.title).toBeDefined();
    }
  });

  it('resolves parameterized subroutes for runs, rules, and traces', async () => {
    await router.push('/generation-runs/test-run-123');
    await router.isReady();
    expect(router.currentRoute.value.path).toBe('/generation-runs/test-run-123');
    expect(router.currentRoute.value.params.runId).toBe('test-run-123');

    await router.push('/rules/test-rule-456');
    await router.isReady();
    expect(router.currentRoute.value.path).toBe('/rules/test-rule-456');
    expect(router.currentRoute.value.params.ruleId).toBe('test-rule-456');

    await router.push('/research/trace/test-trace-789');
    await router.isReady();
    expect(router.currentRoute.value.path).toBe('/research/trace/test-trace-789');
    expect(router.currentRoute.value.params.runId).toBe('test-trace-789');
  });
});

