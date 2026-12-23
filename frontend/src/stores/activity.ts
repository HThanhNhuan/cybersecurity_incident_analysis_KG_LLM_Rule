import { defineStore } from 'pinia';
import { webhookService } from '@/services/webhookService';
import type {
  WebhookDeliveryResponse,
  WebhookDeliveryStatus,
  WebhookEventType,
  WebhookListQueryParams,
} from '@/types/webhooks';

export type ActivityCategory =
  | 'ALL'
  | 'GENERATION'
  | 'RULE_READY'
  | 'REPLAY'
  | 'EVALUATION';

export const useActivityStore = defineStore('activity', {
  state: () => ({
    items: [] as WebhookDeliveryResponse[],
    total: 0,
    loading: false,
    error: null as string | null,
    selectedItem: null as WebhookDeliveryResponse | null,

    // Client-side category filter
    categoryFilter: 'ALL' as ActivityCategory,

    // Optional server query params
    eventTypeFilter: '' as WebhookEventType | '',
    deliveryStatusFilter: '' as WebhookDeliveryStatus | '',

    // Client search over loaded records
    searchQuery: '',

    requestSeq: 0,
  }),

  getters: {
    filteredItems(state): WebhookDeliveryResponse[] {
      let result = state.items;

      // 1. Category Filter (client-side)
      if (state.categoryFilter !== 'ALL') {
        result = result.filter((item) => {
          switch (state.categoryFilter) {
            case 'GENERATION':
              return item.event_type.startsWith('generation.');
            case 'RULE_READY':
              return item.event_type === 'rule.ready';
            case 'REPLAY':
              return item.event_type === 'replay.completed';
            case 'EVALUATION':
              return item.event_type === 'evaluation.completed';
            default:
              return true;
          }
        });
      }

      // 2. Exact event type filter (if specified client-side or server-side)
      if (state.eventTypeFilter) {
        result = result.filter((item) => item.event_type === state.eventTypeFilter);
      }

      // 3. Exact delivery status filter
      if (state.deliveryStatusFilter) {
        result = result.filter((item) => item.delivery_status === state.deliveryStatusFilter);
      }

      // 4. Client Search over bounded records (event_id, resource_id)
      const q = state.searchQuery.trim().toLowerCase();
      if (q) {
        result = result.filter(
          (item) =>
            item.event_id.toLowerCase().includes(q) ||
            item.resource_id.toLowerCase().includes(q)
        );
      }

      return result;
    },

    itemCount(state): number {
      return state.items.length;
    },

    /** Sum of recorded attempt_count across loaded records (sample scope). */
    totalHttpAttempts(state): number {
      return state.items.reduce((sum, item) => {
        const attempts = typeof item.attempt_count === 'number' && !isNaN(item.attempt_count) ? item.attempt_count : 0;
        return sum + Math.max(0, attempts);
      }, 0);
    },

    /** Number of records where at least one dispatch attempt occurred (attempt_count > 0). */
    deliveriesAttemptedCount(state): number {
      return state.items.filter((item) => (item.attempt_count ?? 0) > 0).length;
    },

    /** Number of records where delivery transport status is strictly DELIVERED. */
    transportDeliveredCount(state): number {
      return state.items.filter((item) => item.delivery_status === 'DELIVERED').length;
    },

    /** Number of records where event_type is strictly 'rule.ready' (kept separate from transport status). */
    ruleReadyEventCount(state): number {
      return state.items.filter((item) => item.event_type === 'rule.ready').length;
    },

    /** Number of generation pipeline workflow event records. */
    workflowEventCount(state): number {
      return state.items.filter((item) => item.event_type.startsWith('generation.')).length;
    },

    /** Number of records where transport delivery failed (delivery_status === 'FAILED'). */
    deliveryFailureCount(state): number {
      return state.items.filter((item) => item.delivery_status === 'FAILED').length;
    },

    /** True when backend total exceeds the bounded 100-item fetch window. */
    isBounded(state): boolean {
      return state.total > state.items.length;
    },
  },

  actions: {
    async loadActivity(): Promise<void> {
      const seq = ++this.requestSeq;
      this.loading = true;
      this.error = null;

      try {
        const params: WebhookListQueryParams = {
          limit: 100,
          offset: 0,
        };

        if (this.eventTypeFilter) {
          params.event_type = this.eventTypeFilter;
        }
        if (this.deliveryStatusFilter) {
          params.delivery_status = this.deliveryStatusFilter;
        }

        const resp = await webhookService.list(params);

        if (seq !== this.requestSeq) {
          return;
        }

        this.items = resp.items;
        this.total = resp.total;

        // Keep selectedItem in sync if already selected
        if (this.selectedItem) {
          const updated = this.items.find((i) => i.id === this.selectedItem?.id);
          if (updated) {
            this.selectedItem = updated;
          }
        }
      } catch (err) {
        if (seq !== this.requestSeq) {
          return;
        }
        this.error = err instanceof Error ? err.message : 'Failed to load activity feed';
      } finally {
        if (seq === this.requestSeq) {
          this.loading = false;
        }
      }
    },

    selectItem(item: WebhookDeliveryResponse | null): void {
      this.selectedItem = item;
    },

    setCategory(category: ActivityCategory): void {
      this.categoryFilter = category;
    },

    setSearch(query: string): void {
      this.searchQuery = query;
    },

    async setEventType(type: WebhookEventType | ''): Promise<void> {
      this.eventTypeFilter = type;
      return this.loadActivity();
    },

    async setDeliveryStatus(status: WebhookDeliveryStatus | ''): Promise<void> {
      this.deliveryStatusFilter = status;
      return this.loadActivity();
    },

    async refresh(): Promise<void> {
      return this.loadActivity();
    },
  },
});

