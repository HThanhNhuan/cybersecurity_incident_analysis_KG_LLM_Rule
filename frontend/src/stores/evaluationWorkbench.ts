import { defineStore } from 'pinia';
import { replayService } from '@/services/replayService';
import { evaluationService } from '@/services/evaluationService';
import type { ReplayRunResponse } from '@/types/replay';
import type {
  ApprovedDatasetSummary,
  EvaluationCreateRequest,
  EvaluationRunResponse,
} from '@/types/evaluation';

export type WorkbenchTab = 'replay' | 'evaluation';

export const useEvaluationWorkbenchStore = defineStore('evaluationWorkbench', {
  state: () => ({
    // Active Tab: 'replay' or 'evaluation'
    activeTab: 'replay' as WorkbenchTab,

    // Target Rule Identifier
    ruleId: '' as string,

    // Optional Authoritative Case ID Hint for Evaluation
    caseIdHint: '' as string,

    // Approved Application Evaluation Dataset Selector
    datasets: [] as ApprovedDatasetSummary[],
    datasetsLoading: false,
    datasetsError: null as unknown | null,
    selectedDatasetId: '' as string,
    selectedDatasetVersion: '' as string,

    // --- REPLAY STATE ---
    replayHistory: [] as ReplayRunResponse[],
    replayHistoryLoading: false,
    replayHistoryLoaded: false,
    replayHistoryError: null as unknown | null,
    selectedReplay: null as ReplayRunResponse | null,
    replayExecuting: false,
    replayExecuteError: null as unknown | null,
    replayHistoryRequestSeq: 0,
    replayExecutionRequestSeq: 0,

    // --- EVALUATION STATE ---
    evaluationHistory: [] as EvaluationRunResponse[],
    evaluationHistoryLoading: false,
    evaluationHistoryLoaded: false,
    evaluationHistoryError: null as unknown | null,
    selectedEvaluation: null as EvaluationRunResponse | null,
    evaluationExecuting: false,
    evaluationExecuteError: null as unknown | null,
    evaluationHistoryRequestSeq: 0,
    evaluationExecutionRequestSeq: 0,
  }),

  getters: {
    /**
     * Replay history sorted presentation-only by executed_at descending (newest first).
     */
    sortedReplayHistory(state): ReplayRunResponse[] {
      return [...state.replayHistory].sort((a, b) => {
        const timeA = a.executed_at ? new Date(a.executed_at).getTime() : 0;
        const timeB = b.executed_at ? new Date(b.executed_at).getTime() : 0;
        return timeB - timeA;
      });
    },

    /**
     * Evaluation history sorted presentation-only by evaluated_at descending (newest first).
     */
    sortedEvaluationHistory(state): EvaluationRunResponse[] {
      return [...state.evaluationHistory].sort((a, b) => {
        const timeA = a.evaluated_at ? new Date(a.evaluated_at).getTime() : 0;
        const timeB = b.evaluated_at ? new Date(b.evaluated_at).getTime() : 0;
        return timeB - timeA;
      });
    },

    /**
     * Whether a non-empty rule ID is currently targeted.
     */
    hasRuleId(state): boolean {
      return state.ruleId.trim().length > 0;
    },

    /**
     * Whether the active evaluation run has ground truth available.
     */
    isGroundTruthAvailable(state): boolean {
      return state.selectedEvaluation?.ground_truth_status === 'AVAILABLE';
    },

    /**
     * Scientific Confusion Matrix Gate:
     * Only true when ground truth is AVAILABLE AND all four matrix cells (TP, FP, TN, FN) are non-null.
     */
    isConfusionMatrixComplete(state): boolean {
      const e = state.selectedEvaluation;
      if (!e) return false;
      if (e.ground_truth_status !== 'AVAILABLE') return false;
      return e.tp !== null && e.fp !== null && e.tn !== null && e.fn !== null;
    },

    replayHistoryState(state): 'NOT_LOADED' | 'LOADING' | 'REQUEST_FAILED' | 'EMPTY' | 'AVAILABLE' {
      if (state.replayHistoryLoading) return 'LOADING';
      if (state.replayHistoryError) return 'REQUEST_FAILED';
      if (!state.replayHistoryLoaded) return 'NOT_LOADED';
      return state.replayHistory.length > 0 ? 'AVAILABLE' : 'EMPTY';
    },

    evaluationHistoryState(state): 'NOT_LOADED' | 'LOADING' | 'REQUEST_FAILED' | 'EMPTY' | 'AVAILABLE' {
      if (state.evaluationHistoryLoading) return 'LOADING';
      if (state.evaluationHistoryError) return 'REQUEST_FAILED';
      if (!state.evaluationHistoryLoaded) return 'NOT_LOADED';
      return state.evaluationHistory.length > 0 ? 'AVAILABLE' : 'EMPTY';
    },
  },

  actions: {
    /**
     * Sets the targeted Rule ID.
     * When changing rules, resets previous results and history to prevent race condition leaks.
     * Increments all four monotonic request sequence counters and explicitly resets execution flags.
     */
    setRuleId(newRuleId: string): void {
      const sanitized = newRuleId.trim();
      if (sanitized === this.ruleId) return;

      this.ruleId = sanitized;

      // Invalidate all four sequence counters so in-flight requests from earlier rule context cannot mutate new-rule state
      this.replayHistoryRequestSeq++;
      this.replayExecutionRequestSeq++;
      this.evaluationHistoryRequestSeq++;
      this.evaluationExecutionRequestSeq++;

      // Explicitly release execution loading state flags for the new UI context
      this.replayExecuting = false;
      this.evaluationExecuting = false;

      // Reset active domain artifacts & incompatible dataset selection
      this.selectedDatasetId = '';
      this.selectedDatasetVersion = '';

      this.selectedReplay = null;
      this.replayHistory = [];
      this.replayHistoryLoaded = false;
      this.replayHistoryError = null;
      this.replayExecuteError = null;

      this.selectedEvaluation = null;
      this.evaluationHistory = [];
      this.evaluationHistoryLoaded = false;
      this.evaluationHistoryError = null;
      this.evaluationExecuteError = null;

      // Load both independent histories in parallel via GET requests
      if (this.ruleId) {
        void Promise.allSettled([this.loadReplayHistory(), this.loadEvaluationHistory()]);
      }
    },

    /**
     * Switches workbench tab.
     * Lazy-loads domain history only if not yet loaded and not currently loading.
     */
    setActiveTab(tab: WorkbenchTab): void {
      if (this.activeTab === tab) return;
      this.activeTab = tab;

      if (!this.ruleId) return;

      if (tab === 'replay' && !this.replayHistoryLoaded && !this.replayHistoryLoading) {
        void this.loadReplayHistory();
      } else if (
        tab === 'evaluation' &&
        !this.evaluationHistoryLoaded &&
        !this.evaluationHistoryLoading
      ) {
        void this.loadEvaluationHistory();
      }
    },

    setCaseIdHint(hint: string): void {
      this.caseIdHint = hint;
    },

    /**
     * Loads telemetry replay history for the currently targeted rule.
     * Guarded by monotonic sequence token replayHistoryRequestSeq and targetRuleId.
     */
    async loadReplayHistory(): Promise<void> {
      if (!this.ruleId) return;

      const seq = ++this.replayHistoryRequestSeq;
      const targetRuleId = this.ruleId;
      this.replayHistoryLoading = true;
      this.replayHistoryError = null;

      try {
        const history = await replayService.listForRule(targetRuleId);
        if (seq !== this.replayHistoryRequestSeq || targetRuleId !== this.ruleId) return;

        this.replayHistory = history;
        this.replayHistoryLoaded = true;

        // Auto-select newest if none currently selected
        if (!this.selectedReplay && history.length > 0) {
          const sorted = [...history].sort((a, b) => {
            const timeA = a.executed_at ? new Date(a.executed_at).getTime() : 0;
            const timeB = b.executed_at ? new Date(b.executed_at).getTime() : 0;
            return timeB - timeA;
          });
          this.selectedReplay = sorted[0];
        }
      } catch (err) {
        if (seq !== this.replayHistoryRequestSeq || targetRuleId !== this.ruleId) return;
        this.replayHistoryError = err;
      } finally {
        if (seq === this.replayHistoryRequestSeq && targetRuleId === this.ruleId) {
          this.replayHistoryLoading = false;
        }
      }
    },

    /**
     * Executes a synchronous telemetry replay run for the currently targeted rule.
     * Calls POST /api/v1/rules/{rule_id}/replay-runs with NO request payload.
     * Guarded by monotonic sequence token replayExecutionRequestSeq and targetRuleId.
     */
    async executeReplay(): Promise<ReplayRunResponse | null> {
      if (!this.ruleId || this.replayExecuting) return null;

      const seq = ++this.replayExecutionRequestSeq;
      const targetRuleId = this.ruleId;
      this.replayExecuting = true;
      this.replayExecuteError = null;

      try {
        const result = await replayService.create(targetRuleId);
        if (seq !== this.replayExecutionRequestSeq || targetRuleId !== this.ruleId) {
          return result;
        }

        // Immediately set the authoritative result
        this.selectedReplay = result;

        // Synchronously refresh replay history list through canonical history sequencing
        try {
          await this.loadReplayHistory();
        } catch {
          // loadReplayHistory owns its own error state (replayHistoryError); do not couple to execution failure
        }

        return result;
      } catch (err) {
        if (seq === this.replayExecutionRequestSeq && targetRuleId === this.ruleId) {
          this.replayExecuteError = err;
        }
        throw err;
      } finally {
        if (seq === this.replayExecutionRequestSeq && targetRuleId === this.ruleId) {
          this.replayExecuting = false;
        }
      }
    },

    /**
     * Selects a specific replay run from history or lookup.
     */
    selectReplay(replay: ReplayRunResponse): void {
      this.selectedReplay = replay;
    },

    /**
     * Loads scientific evaluation history for the currently targeted rule.
     * Guarded by monotonic sequence token evaluationHistoryRequestSeq and targetRuleId.
     */
    async loadEvaluationHistory(): Promise<void> {
      if (!this.ruleId) return;

      const seq = ++this.evaluationHistoryRequestSeq;
      const targetRuleId = this.ruleId;
      this.evaluationHistoryLoading = true;
      this.evaluationHistoryError = null;

      try {
        const history = await evaluationService.listForRule(targetRuleId);
        if (seq !== this.evaluationHistoryRequestSeq || targetRuleId !== this.ruleId) return;

        this.evaluationHistory = history;
        this.evaluationHistoryLoaded = true;

        // Auto-select newest if none currently selected
        if (!this.selectedEvaluation && history.length > 0) {
          const sorted = [...history].sort((a, b) => {
            const timeA = a.evaluated_at ? new Date(a.evaluated_at).getTime() : 0;
            const timeB = b.evaluated_at ? new Date(b.evaluated_at).getTime() : 0;
            return timeB - timeA;
          });
          this.selectedEvaluation = sorted[0];
        }
      } catch (err) {
        if (seq !== this.evaluationHistoryRequestSeq || targetRuleId !== this.ruleId) return;
        this.evaluationHistoryError = err;
      } finally {
        if (seq === this.evaluationHistoryRequestSeq && targetRuleId === this.ruleId) {
          this.evaluationHistoryLoading = false;
        }
      }
    },

    async loadDatasets(): Promise<void> {
      if (this.datasetsLoading) return;
      this.datasetsLoading = true;
      this.datasetsError = null;
      try {
        this.datasets = await evaluationService.listDatasets();
      } catch (err) {
        this.datasetsError = err;
      } finally {
        this.datasetsLoading = false;
      }
    },

    /**
     * Executes a synchronous scientific benchmark evaluation run for the targeted rule.
     * Calls POST /api/v1/rules/{rule_id}/evaluation-runs with optional { case_id } hint only.
     * Guarded by monotonic sequence token evaluationExecutionRequestSeq and targetRuleId.
     */
    async executeEvaluation(): Promise<EvaluationRunResponse | null> {
      if (!this.ruleId || this.evaluationExecuting) return null;

      const seq = ++this.evaluationExecutionRequestSeq;
      const targetRuleId = this.ruleId;
      this.evaluationExecuting = true;
      this.evaluationExecuteError = null;

      // Approved dataset or optional case_id hint payload
      const trimmedDatasetId = this.selectedDatasetId.trim();
      const trimmedDatasetVersion = this.selectedDatasetVersion.trim();
      const trimmedHint = this.caseIdHint.trim();
      const payload: EvaluationCreateRequest | undefined = trimmedDatasetId
        ? {
            dataset_id: trimmedDatasetId,
            ...(trimmedDatasetVersion ? { dataset_version: trimmedDatasetVersion } : {}),
          }
        : trimmedHint
          ? { case_id: trimmedHint }
          : undefined;

      try {
        const result = await evaluationService.create(targetRuleId, payload);
        if (seq !== this.evaluationExecutionRequestSeq || targetRuleId !== this.ruleId) {
          return result;
        }

        // Immediately set the authoritative result
        this.selectedEvaluation = result;

        // Synchronously refresh evaluation history list through canonical history sequencing
        try {
          await this.loadEvaluationHistory();
        } catch {
          // loadEvaluationHistory owns its own error state (evaluationHistoryError); do not couple to execution failure
        }

        return result;
      } catch (err) {
        if (seq === this.evaluationExecutionRequestSeq && targetRuleId === this.ruleId) {
          this.evaluationExecuteError = err;
        }
        throw err;
      } finally {
        if (seq === this.evaluationExecutionRequestSeq && targetRuleId === this.ruleId) {
          this.evaluationExecuting = false;
        }
      }
    },

    /**
     * Selects a specific evaluation run from history or lookup.
     */
    selectEvaluation(evalRun: EvaluationRunResponse): void {
      this.selectedEvaluation = evalRun;
    },

    /**
     * Explicit manual refresh of the currently active tab history.
     */
    async refreshActiveTab(): Promise<void> {
      if (this.activeTab === 'replay') {
        await this.loadReplayHistory();
      } else {
        await this.loadEvaluationHistory();
      }
    },
  },
});

