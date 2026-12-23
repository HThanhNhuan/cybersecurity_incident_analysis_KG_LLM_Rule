import { defineStore } from 'pinia';
import { dashboardService } from '@/services/dashboardService';
import { webhookService } from '@/services/webhookService';
import type { DashboardSummaryResponse } from '@/types/dashboard';
import type { WebhookDeliveryResponse } from '@/types/webhooks';

export const useDashboardStore = defineStore('dashboard', {
  state: () => ({
    summary: null as DashboardSummaryResponse | null,
    summaryLoading: false,
    summaryError: null as unknown | null,

    activity: [] as WebhookDeliveryResponse[],
    activityTotal: 0,
    activityLoading: false,
    activityError: null as unknown | null,

    isRefreshing: false,
  }),

  actions: {
    async loadSummary(): Promise<void> {
      this.summaryLoading = true;
      this.summaryError = null;
      try {
        const data = await dashboardService.getSummary();
        this.summary = data;
      } catch (err) {
        this.summaryError = err;
      } finally {
        this.summaryLoading = false;
      }
    },

    async loadActivity(): Promise<void> {
      this.activityLoading = true;
      this.activityError = null;
      try {
        const res = await webhookService.list({ limit: 10, offset: 0 });
        this.activity = res.items || [];
        this.activityTotal = res.total ?? (res.items ? res.items.length : 0);
      } catch (err) {
        this.activityError = err;
      } finally {
        this.activityLoading = false;
      }
    },

    async refreshDashboard(): Promise<void> {
      if (this.isRefreshing) return;
      this.isRefreshing = true;
      try {
        await Promise.allSettled([this.loadSummary(), this.loadActivity()]);
      } finally {
        this.isRefreshing = false;
      }
    },
  },
});

