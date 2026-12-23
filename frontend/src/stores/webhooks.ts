import { defineStore } from 'pinia';
import { webhookService } from '@/services/webhookService';
import type {
  WebhookDeliveryListResponse,
  WebhookDeliveryResponse,
  WebhookDeliveryStatus,
  WebhookEventType,
  WebhookListQueryParams,
} from '@/types/webhooks';

export const useWebhooksStore = defineStore('webhooks', {
  state: () => ({
    items: [] as WebhookDeliveryResponse[],
    total: 0,
    limit: 20,
    offset: 0,
    eventTypeFilter: '' as WebhookEventType | '',
    statusFilter: '' as WebhookDeliveryStatus | '',
    loading: false,
    error: null as string | null,

    selectedDelivery: null as WebhookDeliveryResponse | null,
    targetDeliveryId: null as string | null,
    detailLoading: false,
    detailError: null as string | null,

    listRequestSeq: 0,
    detailRequestSeq: 0,
  }),

  getters: {
    hasActiveFilter(state): boolean {
      return Boolean(state.eventTypeFilter || state.statusFilter);
    },
    currentPage(state): number {
      return Math.floor(state.offset / state.limit) + 1;
    },
    totalPages(state): number {
      return Math.max(1, Math.ceil(state.total / state.limit));
    },
  },

  actions: {
    async loadDeliveries(overrideParams?: WebhookListQueryParams): Promise<void> {
      const seq = ++this.listRequestSeq;
      this.loading = true;
      this.error = null;

      try {
        const params: WebhookListQueryParams = {
          limit: this.limit,
          offset: this.offset,
          ...overrideParams,
        };

        if (this.eventTypeFilter) {
          params.event_type = this.eventTypeFilter;
        }
        if (this.statusFilter) {
          params.delivery_status = this.statusFilter;
        }

        const resp: WebhookDeliveryListResponse = await webhookService.list(params);

        // Discard stale response
        if (seq !== this.listRequestSeq) {
          return;
        }

        this.items = resp.items;
        this.total = resp.total;
        this.limit = resp.limit;
        this.offset = resp.offset;
      } catch (err) {
        if (seq !== this.listRequestSeq) {
          return;
        }
        this.error = err instanceof Error ? err.message : 'Failed to load webhook deliveries';
      } finally {
        if (seq === this.listRequestSeq) {
          this.loading = false;
        }
      }
    },

    async selectDelivery(id: string): Promise<void> {
      const seq = ++this.detailRequestSeq;
      this.targetDeliveryId = id;
      this.detailLoading = true;
      this.detailError = null;

      // Optimistically use summary from list items if already present
      const cached = this.items.find((item) => item.id === id);
      if (cached) {
        this.selectedDelivery = cached;
      }

      try {
        const resp: WebhookDeliveryResponse = await webhookService.get(id);

        // Discard stale detail selection
        if (seq !== this.detailRequestSeq || this.targetDeliveryId !== id) {
          return;
        }

        this.selectedDelivery = resp;
      } catch (err) {
        if (seq !== this.detailRequestSeq || this.targetDeliveryId !== id) {
          return;
        }
        this.detailError = err instanceof Error ? err.message : 'Failed to load delivery details';
      } finally {
        if (seq === this.detailRequestSeq) {
          this.detailLoading = false;
        }
      }
    },

    clearSelection(): void {
      this.selectedDelivery = null;
      this.targetDeliveryId = null;
      this.detailError = null;
    },

    async setEventType(type: WebhookEventType | ''): Promise<void> {
      this.eventTypeFilter = type;
      this.offset = 0;
      return this.loadDeliveries();
    },

    async setStatus(status: WebhookDeliveryStatus | ''): Promise<void> {
      this.statusFilter = status;
      this.offset = 0;
      return this.loadDeliveries();
    },

    async setPage(offset: number, limit?: number): Promise<void> {
      this.offset = Math.max(0, offset);
      if (limit) {
        this.limit = limit;
      }
      return this.loadDeliveries();
    },

    async refresh(): Promise<void> {
      const p1 = this.loadDeliveries();
      if (this.selectedDelivery?.id) {
        const p2 = this.selectDelivery(this.selectedDelivery.id);
        await Promise.allSettled([p1, p2]);
      } else {
        await p1;
      }
    },
  },
});

