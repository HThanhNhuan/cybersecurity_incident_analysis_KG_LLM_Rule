/**
 * useWorkspaceAnalytics.ts
 * Authoritative generation run corpus analytics for Analysis Workspace (AW-01).
 *
 * Lineage & Integrity Requirements:
 * - Aggregates across the COMPLETE corpus of generation runs, strictly decoupled
 *   from local table pagination or user search/filter state.
 * - Handles pagination traversal if total runs exceed single page limit.
 * - Accurately categorizes run statuses (COMPLETED, FAILED, RUNNING).
 */
import { ref, computed } from 'vue';
import { generationService } from '@/services/generationService';
import type { GenerationRunResponse } from '@/types/generation';

export interface WorkspaceAnalyticsState {
  totalRuns: number;
  completedRuns: number;
  failedRuns: number;
  runningRuns: number;
  completedPercent: number;
  failedPercent: number;
  isLoading: boolean;
  error: string | null;
  corpusRuns: GenerationRunResponse[];
}

export function useWorkspaceAnalytics() {
  const corpusRuns = ref<GenerationRunResponse[]>([]);
  const totalRuns = ref<number>(0);
  const isLoading = ref<boolean>(false);
  const error = ref<string | null>(null);

  async function fetchCorpusAnalytics(): Promise<void> {
    isLoading.value = true;
    error.value = null;

    try {
      // First page with max allowed limit (100)
      const firstPage = await generationService.listRuns({ limit: 100, offset: 0 });
      const items = [...firstPage.items];
      const reportedTotal = typeof firstPage.total === 'number' ? firstPage.total : firstPage.items.length;

      // If corpus exceeds 100, traverse subsequent pages
      let currentOffset = 100;
      while (items.length < reportedTotal && currentOffset < reportedTotal) {
        const nextPage = await generationService.listRuns({ limit: 100, offset: currentOffset });
        if (!nextPage.items || nextPage.items.length === 0) break;
        items.push(...nextPage.items);
        currentOffset += nextPage.items.length;
      }

      corpusRuns.value = items;
      totalRuns.value = reportedTotal;
    } catch (err) {
      error.value = err instanceof Error ? err.message : 'Failed to fetch generation run corpus';
      corpusRuns.value = [];
      totalRuns.value = 0;
    } finally {
      isLoading.value = false;
    }
  }

  const completedRuns = computed(() => {
    return corpusRuns.value.filter((r) => r.status === 'COMPLETED').length;
  });

  const failedRuns = computed(() => {
    return corpusRuns.value.filter((r) => r.status === 'FAILED').length;
  });

  const runningRuns = computed(() => {
    return corpusRuns.value.filter((r) => r.status === 'RUNNING').length;
  });

  const completedPercent = computed(() => {
    const total = totalRuns.value || corpusRuns.value.length;
    if (total === 0) return 0;
    return Math.round((completedRuns.value / total) * 1000) / 10;
  });

  const failedPercent = computed(() => {
    const total = totalRuns.value || corpusRuns.value.length;
    if (total === 0) return 0;
    return Math.round((failedRuns.value / total) * 1000) / 10;
  });

  return {
    corpusRuns,
    totalRuns,
    completedRuns,
    failedRuns,
    runningRuns,
    completedPercent,
    failedPercent,
    isLoading,
    error,
    fetchCorpusAnalytics,
  };
}
