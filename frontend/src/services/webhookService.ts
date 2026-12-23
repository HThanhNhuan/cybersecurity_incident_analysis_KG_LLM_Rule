/**
 * Outbound Webhooks Domain API Service.
 * Operations:
 * - GET /api/v1/webhook-deliveries
 * - GET /api/v1/webhook-deliveries/{delivery_id}
 *
 * NOTE: There are no send(), retry(), or configure() mutation endpoints in the REST contract.
 */

import { api } from '@/api/client';
import type {
  WebhookDeliveryListResponse,
  WebhookDeliveryResponse,
  WebhookListQueryParams,
} from '@/types/webhooks';

export const webhookService = {
  /** Retrieve paginated audit log of outbound webhook deliveries. */
  async list(params?: WebhookListQueryParams): Promise<WebhookDeliveryListResponse> {
    return api.get<WebhookDeliveryListResponse>('/webhook-deliveries', { params });
  },

  /** Retrieve detailed delivery status for a specific webhook attempt. */
  async get(deliveryId: string): Promise<WebhookDeliveryResponse> {
    return api.get<WebhookDeliveryResponse>(
      `/webhook-deliveries/${encodeURIComponent(deliveryId)}`
    );
  },
};

