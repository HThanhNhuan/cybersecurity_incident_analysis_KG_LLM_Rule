/**
 * Outbound Webhook Delivery domain API types.
 * Modeled after backend/api/schemas/webhooks.py
 * and backend/application/webhooks/webhook_models.py.
 */

export type WebhookEventType =
  | 'generation.completed'
  | 'generation.failed'
  | 'rule.ready'
  | 'evaluation.completed'
  | 'replay.completed';

export type WebhookDeliveryStatus = 'PENDING' | 'DELIVERED' | 'FAILED' | 'DISABLED';

export interface WebhookDeliveryResponse {
  id: string;
  event_id: string;
  event_type: WebhookEventType;
  resource_id: string;
  target_url: string;
  attempt_count: number;
  delivery_status: WebhookDeliveryStatus;
  last_http_status: number | null;
  last_error: string | null;
  created_at: string;
  last_attempt_at: string | null;
  delivered_at: string | null;
}

export interface WebhookListQueryParams {
  limit?: number;
  offset?: number;
  event_type?: WebhookEventType;
  delivery_status?: WebhookDeliveryStatus;
}

export interface WebhookDeliveryListResponse {
  items: WebhookDeliveryResponse[];
  total: number;
  limit: number;
  offset: number;
}

