import { defineStore } from 'pinia';
import { caseService } from '@/services/caseService';
import { generationService } from '@/services/generationService';
import { ticketService } from '@/services/ticketService';
import type { E2ResearchSummaryResponse } from '@/types/cases';
import type {
  ResearchIntegrationTrace,
  AblationComparison,
  AblationQueryParams,
  AblationSuiteResults,
} from '@/types/research';

export type ResearchTab = 'trace' | 'ablation' | 'comparison';
export type E2SummaryStatus = 'idle' | 'loading' | 'ready' | 'unavailable' | 'integrity_failed' | 'stale';

function isValidE2SummaryPayload(payload: unknown): payload is E2ResearchSummaryResponse {
  if (!payload || typeof payload !== 'object') return false;
  const candidate = payload as Partial<E2ResearchSummaryResponse>;
  return (
    typeof candidate.methodology_version === 'string' &&
    typeof candidate.research_decision === 'string' &&
    typeof candidate.manifest_sha256 === 'string' &&
    Boolean(candidate.cohort_summary) &&
    Array.isArray(candidate.comparative_configs)
  );
}

export const useResearchStore = defineStore('research', {
  state: () => ({
    // Active View Mode: 'trace', 'ablation', or 'comparison'
    activeTab: 'trace' as ResearchTab,

    // --- RESEARCH TRACE STATE ---
    traceRunId: '' as string,
    trace: null as ResearchIntegrationTrace | null,
    traceLoading: false,
    traceError: null as unknown | null,
    traceRequestSeq: 0,

    // --- CONTROLLED ABLATION STATE ---
    ablationTicketId: '' as string,
    experimentId: '' as string,
    ablation: null as AblationComparison | null,
    ablationRunning: false,
    ablationError: null as unknown | null,
    ablationRequestSeq: 0,

    // --- APP-4.4B PAIRED SUITE STATE ---
    suiteResults: null as AblationSuiteResults | null,
    suiteLoading: false,
    suiteError: null as unknown | null,
    selectedPairId: '' as string,

    // --- AUTHORITATIVE E2 RESEARCH SUMMARY STATE ---
    e2Summary: null as E2ResearchSummaryResponse | null,
    e2SummaryStatus: 'idle' as E2SummaryStatus,
    e2SummaryLoading: false,
    e2SummaryError: null as string | null,
    e2SummaryRequestSeq: 0,
  }),

  getters: {
    hasTrace(state): boolean {
      return state.trace !== null;
    },
    hasAblation(state): boolean {
      return state.ablation !== null;
    },
  },

  actions: {
    setActiveTab(tab: ResearchTab): void {
      this.activeTab = tab;
    },

    setTraceRunId(runId: string): void {
      this.traceRunId = runId.trim();
    },

    setAblationTicketId(ticketId: string): void {
      const sanitized = ticketId.trim();
      if (sanitized === this.ablationTicketId) return;

      this.ablationTicketId = sanitized;
      // Invalidate active ablation context on ticket change
      this.ablationRequestSeq++;
      this.ablationRunning = false;
      this.ablation = null;
      this.ablationError = null;
    },

    setExperimentId(id: string): void {
      this.experimentId = id.trim();
    },

    /**
     * Loads a persisted ResearchIntegrationTrace for a specific generation run ID.
     * Guarded by monotonic sequence token traceRequestSeq and targetRunId.
     */
    async loadTrace(runId: string): Promise<ResearchIntegrationTrace | null> {
      const sanitized = runId.trim();
      if (!sanitized) return null;

      this.traceRunId = sanitized;
      const seq = ++this.traceRequestSeq;
      const targetRunId = sanitized;
      this.traceLoading = true;
      this.traceError = null;

      try {
        const traceResult = await generationService.getResearchTrace(targetRunId);
        if (seq !== this.traceRequestSeq || targetRunId !== this.traceRunId) {
          return traceResult;
        }

        this.trace = traceResult;
        return traceResult;
      } catch (err) {
        if (seq === this.traceRequestSeq && targetRunId === this.traceRunId) {
          this.traceError = err;
        }
        throw err;
      } finally {
        if (seq === this.traceRequestSeq && targetRunId === this.traceRunId) {
          this.traceLoading = false;
        }
      }
    },

    /**
     * Executes a synchronous controlled ablation comparison on a ticket.
     * Guarded by monotonic sequence token ablationRequestSeq, targetTicketId, and double-submit prevention.
     */
    async runAblation(ticketId?: string, experimentId?: string): Promise<AblationComparison | null> {
      const targetTicketId = (ticketId ?? this.ablationTicketId).trim();
      if (!targetTicketId || this.ablationRunning) return null;

      this.ablationTicketId = targetTicketId;
      if (experimentId !== undefined) {
        this.experimentId = experimentId.trim();
      }

      const seq = ++this.ablationRequestSeq;
      this.ablationRunning = true;
      this.ablationError = null;

      const params: AblationQueryParams | undefined = this.experimentId
        ? { experiment_id: this.experimentId }
        : undefined;

      try {
        const comparison = await ticketService.runAblation(targetTicketId, params);
        if (seq !== this.ablationRequestSeq || targetTicketId !== this.ablationTicketId) {
          return comparison;
        }

        this.ablation = comparison;
        return comparison;
      } catch (err) {
        if (seq === this.ablationRequestSeq && targetTicketId === this.ablationTicketId) {
          this.ablationError = err;
        }
        throw err;
      } finally {
        if (seq === this.ablationRequestSeq && targetTicketId === this.ablationTicketId) {
          this.ablationRunning = false;
        }
      }
    },

    clearTrace(): void {
      this.traceRequestSeq++;
      this.trace = null;
      this.traceRunId = '';
      this.traceLoading = false;
      this.traceError = null;
    },

    clearAblation(): void {
      this.ablationRequestSeq++;
      this.ablation = null;
      this.ablationTicketId = '';
      this.experimentId = '';
      this.ablationRunning = false;
      this.ablationError = null;
    },

    setSelectedPairId(id: string): void {
      this.selectedPairId = id.trim();
    },

    async loadE2Summary(): Promise<E2ResearchSummaryResponse | null> {
      const seq = ++this.e2SummaryRequestSeq;
      if (this.e2Summary !== null) {
        this.e2SummaryStatus = 'stale';
      } else {
        this.e2SummaryStatus = 'loading';
      }
      this.e2SummaryLoading = true;
      this.e2SummaryError = null;
      try {
        const result = await caseService.getE2ResearchSummary();
        if (seq !== this.e2SummaryRequestSeq) {
          return null;
        }
        if (!isValidE2SummaryPayload(result)) {
          this.e2Summary = null;
          this.e2SummaryStatus = 'integrity_failed';
          this.e2SummaryError = 'Malformed E2 research summary payload';
          return null;
        }
        this.e2Summary = result;
        this.e2SummaryStatus = 'ready';
        return result;
      } catch (err: unknown) {
        if (seq === this.e2SummaryRequestSeq) {
          const msg = err instanceof Error ? err.message : 'E2 summary API unavailable';
          this.e2Summary = null;
          this.e2SummaryStatus = msg.toLowerCase().includes('integrity') || msg.toLowerCase().includes('manifest')
            ? 'integrity_failed'
            : 'unavailable';
          this.e2SummaryError = msg;
        }
        return null;
      } finally {
        if (seq === this.e2SummaryRequestSeq) {
          this.e2SummaryLoading = false;
        }
      }
    },

    async loadAblationSuite(): Promise<AblationSuiteResults | null> {
      if (this.suiteResults && !this.suiteError) {
        return this.suiteResults;
      }
      this.suiteLoading = true;
      this.suiteError = null;
      try {
        const results = await ticketService.getAblationResults();
        this.suiteResults = results;
        if (!this.selectedPairId && results.pairs && results.pairs.length > 0) {
          this.selectedPairId = results.pairs[0].pair_id;
        }
        return results;
      } catch (err) {
        this.suiteError = err;
        return null;
      } finally {
        this.suiteLoading = false;
      }
    },
  },
});

