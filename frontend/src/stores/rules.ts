import { defineStore } from 'pinia';
import { ruleService } from '@/services/ruleService';
import type {
  RuleDetailResponse,
  RuleListQueryParams,
  RuleSummaryResponse,
  TranslationRunResponse,
  ValidationRunResponse,
} from '@/types/rules';

export const useRulesStore = defineStore('rules', {
  state: () => ({
    // Catalog List State
    items: [] as RuleSummaryResponse[],
    total: 0,
    limit: 10,
    offset: 0,

    // Server-side Filters
    statusFilter: 'ALL',
    logicalRuleFilter: '',
    authoritativeCaseFilter: '',

    // Client-side Presentation-only Filters
    localLevelFilter: 'ALL',
    localSearch: '',

    // List Loading & Error State
    listLoading: false,
    listError: null as unknown | null,

    // Selected Rule Detail Workspace State
    selectedRuleId: null as string | null,
    selectedRule: null as RuleDetailResponse | null,
    detailLoading: false,
    detailError: null as unknown | null,
    detailRequestSeq: 0,

    // Dedicated Validation History
    validations: [] as ValidationRunResponse[],
    validationsLoading: false,
    validationsError: null as unknown | null,

    // Dedicated Translation History
    translations: [] as TranslationRunResponse[],
    translationsLoading: false,
    translationsError: null as unknown | null,
  }),

  getters: {
    /**
     * Client-side filtered rows for the currently loaded page.
     * Evaluates localSearch and localLevelFilter over current page items only.
     */
    filteredItems(state): RuleSummaryResponse[] {
      return state.items.filter((item) => {
        // Level filter check
        if (state.localLevelFilter && state.localLevelFilter.toUpperCase() !== 'ALL') {
          if (item.level.toUpperCase() !== state.localLevelFilter.toUpperCase()) {
            return false;
          }
        }

        // Search query check (logical_rule_id, title, and id)
        const q = state.localSearch.trim().toLowerCase();
        if (q) {
          const matchId = item.id.toLowerCase().includes(q);
          const matchLogical = item.logical_rule_id.toLowerCase().includes(q);
          const matchTitle = item.title.toLowerCase().includes(q);
          if (!matchId && !matchLogical && !matchTitle) {
            return false;
          }
        }

        return true;
      });
    },

    isLocalFilterActive(state): boolean {
      return (
        state.localSearch.trim().length > 0 ||
        (state.localLevelFilter !== '' && state.localLevelFilter.toUpperCase() !== 'ALL')
      );
    },

    hasRules(state): boolean {
      return state.items.length > 0;
    },

    /**
     * Validation history sorted by evaluated_at descending (newest first).
     * Presentation derivation that does not mutate source array.
     */
    sortedValidations(state): ValidationRunResponse[] {
      return [...state.validations].sort((a, b) => {
        const timeA = a.evaluated_at ? new Date(a.evaluated_at).getTime() : 0;
        const timeB = b.evaluated_at ? new Date(b.evaluated_at).getTime() : 0;
        return timeB - timeA;
      });
    },

    /**
     * Most recent validation record for top-level summary presentation.
     */
    latestValidation(): ValidationRunResponse | null {
      const sorted = this.sortedValidations;
      return sorted.length > 0 ? sorted[0] : null;
    },

    /**
     * Translation history sorted by translated_at descending (newest first).
     * Presentation derivation that does not mutate source array.
     */
    sortedTranslations(state): TranslationRunResponse[] {
      return [...state.translations].sort((a, b) => {
        const timeA = a.translated_at ? new Date(a.translated_at).getTime() : 0;
        const timeB = b.translated_at ? new Date(b.translated_at).getTime() : 0;
        return timeB - timeA;
      });
    },
  },

  actions: {
    /**
     * Load the Sigma rules catalog using supported server query parameters only.
     * Never leaks localSearch or localLevelFilter to the API.
     */
    async loadRules(): Promise<void> {
      this.listLoading = true;
      this.listError = null;

      const params: RuleListQueryParams = {
        limit: this.limit,
        offset: this.offset,
      };

      if (this.statusFilter && this.statusFilter.toUpperCase() !== 'ALL') {
        params.status = this.statusFilter.toUpperCase();
      }

      if (this.logicalRuleFilter && this.logicalRuleFilter.trim()) {
        params.logical_rule_id = this.logicalRuleFilter.trim();
      }

      if (this.authoritativeCaseFilter && this.authoritativeCaseFilter.trim()) {
        params.authoritative_case_id = this.authoritativeCaseFilter.trim();
      }

      try {
        const res = await ruleService.list(params);
        this.items = res.items || [];
        this.total = res.total ?? 0;
        this.limit = res.limit ?? 10;
        this.offset = res.offset ?? 0;
      } catch (err) {
        this.listError = err;
      } finally {
        this.listLoading = false;
      }
    },

    /**
     * Set the server-side status filter and reload catalog from offset 0.
     */
    async setStatusFilter(status: string): Promise<void> {
      this.statusFilter = status;
      this.offset = 0;
      await this.loadRules();
    },

    /**
     * Set client-side search query (operates on current page only).
     */
    setLocalSearch(query: string): void {
      this.localSearch = query;
    },

    /**
     * Set client-side severity level filter (operates on current page only).
     */
    setLocalLevelFilter(level: string): void {
      this.localLevelFilter = level;
    },

    /**
     * Advance to the next catalog page if available.
     */
    async nextPage(): Promise<void> {
      if (this.offset + this.limit < this.total) {
        this.offset += this.limit;
        await this.loadRules();
      }
    },

    /**
     * Return to the previous catalog page if available.
     */
    async previousPage(): Promise<void> {
      if (this.offset > 0) {
        this.offset = Math.max(0, this.offset - this.limit);
        await this.loadRules();
      }
    },

    /**
     * Refresh the current catalog view.
     */
    async refreshList(): Promise<void> {
      await this.loadRules();
    },

    /**
     * Fetch complete rule workspace (detail, validations, translations) with
     * isolated error domains and monotonic sequence race protection.
     */
    async loadRuleWorkspace(ruleId: string): Promise<void> {
      const cleanId = (ruleId || '').trim();
      if (!cleanId) {
        this.clearSelectedRule();
        return;
      }

      const isSwitchingRule = this.selectedRuleId !== cleanId;
      this.selectedRuleId = cleanId;
      if (isSwitchingRule) {
        this.selectedRule = null;
        this.validations = [];
        this.translations = [];
      }
      this.detailLoading = true;
      this.validationsLoading = true;
      this.translationsLoading = true;
      this.detailError = null;
      this.validationsError = null;
      this.translationsError = null;

      // Monotonic sequence token guard for race safety
      const currentSeq = ++this.detailRequestSeq;

      // Parallel fetch with error isolation via allSettled
      const [detailResult, valResult, transResult] = await Promise.allSettled([
        ruleService.get(cleanId),
        ruleService.getValidations(cleanId),
        ruleService.getTranslations(cleanId),
      ]);

      // If a newer rule load was requested while in flight, discard late response
      if (this.selectedRuleId !== cleanId || currentSeq !== this.detailRequestSeq) {
        return;
      }

      // Handle Rule Detail Result
      if (detailResult.status === 'fulfilled') {
        this.selectedRule = detailResult.value;
        this.detailError = null;
      } else {
        this.selectedRule = null;
        this.detailError = detailResult.reason;
      }
      this.detailLoading = false;

      // Handle Dedicated Validations Result
      if (valResult.status === 'fulfilled') {
        this.validations = valResult.value || [];
        this.validationsError = null;
      } else {
        this.validations = [];
        this.validationsError = valResult.reason;
      }
      this.validationsLoading = false;

      // Handle Dedicated Translations Result
      if (transResult.status === 'fulfilled') {
        this.translations = transResult.value || [];
        this.translationsError = null;
      } else {
        this.translations = [];
        this.translationsError = transResult.reason;
      }
      this.translationsLoading = false;
    },

    /**
     * Refresh the currently inspected rule workspace.
     */
    async refreshDetail(): Promise<void> {
      if (this.selectedRuleId) {
        await this.loadRuleWorkspace(this.selectedRuleId);
      }
    },

    /**
     * Reset selected rule workspace state.
     */
    clearSelectedRule(): void {
      this.selectedRuleId = null;
      this.selectedRule = null;
      this.validations = [];
      this.translations = [];
      this.detailError = null;
      this.validationsError = null;
      this.translationsError = null;
      this.detailLoading = false;
      this.validationsLoading = false;
      this.translationsLoading = false;
    },
  },
});

