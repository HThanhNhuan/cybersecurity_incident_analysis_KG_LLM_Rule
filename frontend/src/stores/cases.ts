import { defineStore } from 'pinia';
import { caseService } from '@/services/caseService';
import type {
  AuthoritativeCaseSummary,
  AuthoritativeCaseDetail,
  OpenFrozenCaseResponse,
} from '@/types/cases';

export const useCasesStore = defineStore('cases', {
  state: () => ({
    // Catalog list
    items: [] as AuthoritativeCaseSummary[],
    listLoading: false,
    listError: null as unknown | null,

    // Selected case detail & race safety
    selectedCaseId: null as string | null,
    selectedCase: null as AuthoritativeCaseDetail | null,
    detailLoading: false,
    detailError: null as unknown | null,
    detailRequestSeq: 0,

    // Synchronous case projection / open
    openLoading: false,
    openError: null as unknown | null,
    lastOpenResult: null as OpenFrozenCaseResponse | null,
  }),

  getters: {
    totalCases(state): number {
      return state.items.length;
    },

    hasCases(state): boolean {
      return state.items.length > 0;
    },

    currentSummary(state): AuthoritativeCaseSummary | undefined {
      if (!state.selectedCaseId) return undefined;
      return state.items.find((c) => c.case_id === state.selectedCaseId);
    },
  },

  actions: {
    /**
     * Fetch complete list of authoritative benchmark cases.
     * Auto-selects the first case on initial load if no selection is set.
     */
    async loadCases(): Promise<void> {
      this.listLoading = true;
      this.listError = null;

      try {
        const cases = await caseService.listAuthoritative();
        this.items = cases;

        // Auto-select first case if items exist and current selection is not in list
        if (cases.length > 0) {
          const alreadySelected = cases.some((c) => c.case_id === this.selectedCaseId);
          if (!alreadySelected || !this.selectedCaseId) {
            await this.selectCase(cases[0].case_id);
          }
        } else {
          await this.selectCase(null);
        }
      } catch (err) {
        this.listError = err;
      } finally {
        this.listLoading = false;
      }
    },

    /**
     * Select a benchmark case and fetch its authoritative detail.
     * Uses monotonic sequence token to guard against race conditions.
     */
    async selectCase(caseId: string | null): Promise<void> {
      if (!caseId) {
        this.selectedCaseId = null;
        this.selectedCase = null;
        this.detailError = null;
        this.detailLoading = false;
        this.openError = null;
        this.lastOpenResult = null;
        return;
      }

      this.selectedCaseId = caseId;
      this.detailLoading = true;
      this.detailError = null;
      this.openError = null;
      this.lastOpenResult = null;

      // Increment sequence counter for race safety
      const currentSeq = ++this.detailRequestSeq;

      try {
        const detail = await caseService.getAuthoritative(caseId);

        // Discard stale response if selection changed during in-flight fetch
        if (this.selectedCaseId !== caseId || currentSeq !== this.detailRequestSeq) {
          return;
        }

        this.selectedCase = detail;
      } catch (err) {
        if (this.selectedCaseId === caseId && currentSeq === this.detailRequestSeq) {
          this.detailError = err;
        }
      } finally {
        if (this.selectedCaseId === caseId && currentSeq === this.detailRequestSeq) {
          this.detailLoading = false;
        }
      }
    },

    /**
     * Synchronously and idempotently project the selected frozen case into SQLite.
     * Disables re-entrant calls while pending.
     */
    async openSelectedCase(): Promise<OpenFrozenCaseResponse | null> {
      if (!this.selectedCaseId || this.openLoading) {
        return null;
      }

      const caseIdToOpen = this.selectedCaseId;
      this.openLoading = true;
      this.openError = null;
      this.lastOpenResult = null;

      try {
        const res = await caseService.openAuthoritative(caseIdToOpen);
        this.lastOpenResult = res;

        // If the selected case matches, update known projected IDs
        if (this.selectedCase && this.selectedCase.case_id === caseIdToOpen) {
          if (res.generation_run?.id) {
            this.selectedCase.generation_run_id = res.generation_run.id;
          }
          if (res.rule?.id) {
            this.selectedCase.rule_id = res.rule.id;
          }
        }

        // Also update summary item in items array
        const summaryItem = this.items.find((c) => c.case_id === caseIdToOpen);
        if (summaryItem) {
          if (res.generation_run?.id) {
            summaryItem.generation_run_id = res.generation_run.id;
          }
          if (res.rule?.id) {
            summaryItem.rule_id = res.rule.id;
          }
        }

        return res;
      } catch (err) {
        this.openError = err;
        return null;
      } finally {
        this.openLoading = false;
      }
    },

    /**
     * Refresh catalog and current selected detail without redundant duplicate requests.
     */
    async refresh(): Promise<void> {
      const previouslySelectedId = this.selectedCaseId;

      await this.loadCases();

      if (
        previouslySelectedId &&
        this.selectedCaseId === previouslySelectedId
      ) {
        await this.selectCase(previouslySelectedId);
      }
    },
  },
});
