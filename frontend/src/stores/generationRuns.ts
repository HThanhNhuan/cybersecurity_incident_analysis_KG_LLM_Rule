import { defineStore } from 'pinia';
import { generationService } from '@/services/generationService';
import type { GenerationRunResponse } from '@/types/generation';
import {
  getRecentRunIds,
  addRecentRunId,
  removeRecentRunId,
  clearRecentRunIds,
} from '@/utils/recentRunIds';

export const useGenerationRunsStore = defineStore('generationRuns', {
  state: () => ({
    // Currently inspected run
    currentRunId: null as string | null,
    currentRun: null as GenerationRunResponse | null,
    loading: false,
    error: null as unknown | null,
    requestSeq: 0,

    // Locally tracked recent run IDs
    recentRunIds: [] as string[],

    // Generation runs catalog / list from real backend API
    runsList: [] as GenerationRunResponse[],
    totalRuns: 0,
    listLoading: false,
    listError: null as unknown | null,
    filterStatus: 'ALL' as string,
    filterTimeRange: '7d' as string,
    searchQuery: '' as string,
    currentPage: 1,
    pageSize: 8,
  }),

  getters: {
    hasRecentRuns(state): boolean {
      return state.recentRunIds.length > 0;
    },
    isFailed(state): boolean {
      return state.currentRun?.status === 'FAILED';
    },
    isCompleted(state): boolean {
      return state.currentRun?.status === 'COMPLETED';
    },
    filteredRuns(state): GenerationRunResponse[] {
      let items = state.runsList;
      if (state.filterStatus && state.filterStatus !== 'ALL') {
        const target = state.filterStatus.toUpperCase();
        items = items.filter(
          (r) =>
            r.status.toUpperCase() === target ||
            r.current_stage.toUpperCase() === target ||
            (r.generation_architecture && r.generation_architecture.toUpperCase() === target)
        );
      }
      if (state.searchQuery && state.searchQuery.trim()) {
        const q = state.searchQuery.trim().toLowerCase();
        items = items.filter(
          (r) =>
            r.id.toLowerCase().includes(q) ||
            (r.ticket_business_id && r.ticket_business_id.toLowerCase().includes(q)) ||
            (r.ticket_id && r.ticket_id.toLowerCase().includes(q)) ||
            (r.logical_rule_id && r.logical_rule_id.toLowerCase().includes(q)) ||
            (r.rule_id && r.rule_id.toLowerCase().includes(q)) ||
            (r.ticket_title && r.ticket_title.toLowerCase().includes(q))
        );
      }
      return items;
    },
  },

  actions: {
    /**
     * Fetch list of generation runs from backend API with optional filtering and pagination.
     */
    async loadRunsList(params?: {
      status?: string;
      limit?: number;
      offset?: number;
    }): Promise<GenerationRunResponse[]> {
      this.listLoading = true;
      this.listError = null;
      try {
        const limit = params?.limit ?? 50;
        const offset = params?.offset ?? 0;
        const status = params?.status ?? (this.filterStatus !== 'ALL' ? this.filterStatus : undefined);

        const res = await generationService.listRuns({
          status,
          limit,
          offset,
        });

        this.runsList = res.items || [];
        this.totalRuns = res.total || 0;
        return this.runsList;
      } catch (err) {
        this.listError = err;
        return [];
      } finally {
        this.listLoading = false;
      }
    },

    /**
     * Load recent run IDs from client localStorage.
     */
    loadRecentIds(): void {
      this.recentRunIds = getRecentRunIds();
    },

    /**
     * Add a run ID to local recent storage.
     */
    addRecentId(id: string): void {
      this.recentRunIds = addRecentRunId(id);
    },

    /**
     * Remove a run ID from local recent storage.
     */
    removeRecentId(id: string): void {
      this.recentRunIds = removeRecentRunId(id);
    },

    /**
     * Clear all locally tracked run IDs.
     */
    clearRecentIds(): void {
      clearRecentRunIds();
      this.recentRunIds = [];
    },

    /**
     * Fetch a specific generation run by ID with race-safety sequence protection.
     */
    async loadRun(runId: string): Promise<GenerationRunResponse | null> {
      const trimmedId = runId ? runId.trim() : '';
      if (!trimmedId) {
        this.currentRunId = null;
        this.currentRun = null;
        this.error = null;
        this.loading = false;
        return null;
      }

      this.currentRunId = trimmedId;
      this.loading = true;
      this.error = null;

      // Monotonic sequence token guard
      const currentSeq = ++this.requestSeq;

      try {
        const run = await generationService.get(trimmedId);

        // Discard stale response if a newer run was requested in-flight
        if (this.currentRunId !== trimmedId || currentSeq !== this.requestSeq) {
          return null;
        }

        this.currentRun = run;

        // On successful fetch, record ID into recent IDs
        this.addRecentId(trimmedId);

        return run;
      } catch (err) {
        if (this.currentRunId === trimmedId && currentSeq === this.requestSeq) {
          this.error = err;
          this.currentRun = null;
        }
        return null;
      } finally {
        if (this.currentRunId === trimmedId && currentSeq === this.requestSeq) {
          this.loading = false;
        }
      }
    },

    /**
     * Explicitly reload currently inspected run.
     */
    async refresh(): Promise<void> {
      if (this.currentRunId) {
        await this.loadRun(this.currentRunId);
      }
    },
  },
});

