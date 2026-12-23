<script setup lang="ts">
import { onMounted, computed, ref } from 'vue';
import { useRouter } from 'vue-router';
import {
  Radio,
  RotateCw,
  ExternalLink,
  X,
  AlertCircle,
  Clock,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Info,
  Shield,
  Cpu,
  Lock,
  Layers,
  FileCode,
  AlertTriangle,
} from 'lucide-vue-next';

import { useWebhooksStore } from '@/stores/webhooks';
import { useSystemStore } from '@/stores/system';
import PageHero from '@/components/common/PageHero.vue';
import MetricCard from '@/components/common/MetricCard.vue';
import PanelCard from '@/components/common/PanelCard.vue';
import StatusBadge from '@/components/common/StatusBadge.vue';
import DataTable, { type TableColumn } from '@/components/common/DataTable.vue';
import LoadingSkeleton from '@/components/common/LoadingSkeleton.vue';
import ErrorPanel from '@/components/common/ErrorPanel.vue';
import SecondaryButton from '@/components/common/SecondaryButton.vue';
import type { WebhookDeliveryResponse, WebhookDeliveryStatus, WebhookEventType } from '@/types/webhooks';
import { formatTimestamp } from '@/utils/formatters';
import { redactUrl, redactDiagnostic } from '@/utils/redaction';

const router = useRouter();
const webhooksStore = useWebhooksStore();
const systemStore = useSystemStore();

const showHypotheticalFailure = ref(false);

const columns: TableColumn[] = [
  { key: 'event_type', label: 'Event Type', width: '220px', monospace: true },
  { key: 'resource_id', label: 'Resource ID', monospace: true },
  { key: 'delivery_status', label: 'Status', width: '130px' },
  { key: 'last_http_status', label: 'HTTP', width: '90px', align: 'center', monospace: true },
  { key: 'attempt_count', label: 'Attempts', width: '100px', align: 'center', monospace: true },
  { key: 'created_at', label: 'Created', width: '170px', monospace: true },
];

const EVENT_TYPE_OPTIONS: { label: string; value: WebhookEventType | '' }[] = [
  { label: 'All Event Types', value: '' },
  { label: 'generation.completed', value: 'generation.completed' },
  { label: 'generation.failed', value: 'generation.failed' },
  { label: 'rule.ready', value: 'rule.ready' },
  { label: 'evaluation.completed', value: 'evaluation.completed' },
  { label: 'replay.completed', value: 'replay.completed' },
];

const STATUS_OPTIONS: { label: string; value: WebhookDeliveryStatus | '' }[] = [
  { label: 'All Statuses', value: '' },
  { label: 'DELIVERED', value: 'DELIVERED' },
  { label: 'PENDING', value: 'PENDING' },
  { label: 'FAILED', value: 'FAILED' },
  { label: 'DISABLED', value: 'DISABLED' },
];

onMounted(() => {
  webhooksStore.loadDeliveries();
  if (!systemStore.capabilities) {
    systemStore.loadCapabilities();
  }
});

export type DispatcherState = 'DISABLED' | 'AVAILABLE' | 'STALE' | 'UNKNOWN' | 'NOT_OBSERVED';

const dispatcherState = computed((): DispatcherState => {
  if (systemStore.capabilitiesError && !systemStore.capabilities) {
    return 'UNKNOWN';
  }
  if (systemStore.isCapabilitiesStale) {
    return 'STALE';
  }
  if (!systemStore.capabilities) {
    return 'NOT_OBSERVED';
  }
  const status = systemStore.capabilities.components?.webhooks;
  if (status === 'DISABLED') {
    return 'DISABLED';
  }
  if (status === 'AVAILABLE') {
    return 'AVAILABLE';
  }
  if (status) {
    return 'UNKNOWN';
  }
  return 'NOT_OBSERVED';
});

const isWebhooksDisabled = computed(() => {
  return dispatcherState.value === 'DISABLED';
});

const dispatcherBadgeLabel = computed(() => {
  switch (dispatcherState.value) {
    case 'DISABLED':
      return 'DISABLED (Policy)';
    case 'AVAILABLE':
      return 'ACTIVE';
    case 'STALE':
      return 'STALE_RETAINED';
    case 'UNKNOWN':
      return 'UNKNOWN';
    case 'NOT_OBSERVED':
    default:
      return 'NOT_OBSERVED';
  }
});

const dispatcherConfigLabel = computed(() => {
  switch (dispatcherState.value) {
    case 'DISABLED':
      return 'DISABLED by policy (RUNTIME_OBSERVATION)';
    case 'AVAILABLE':
      return 'AVAILABLE (RUNTIME_OBSERVATION)';
    case 'STALE':
      return 'STALE_RETAINED (Observation stale)';
    case 'UNKNOWN':
      return 'UNKNOWN (Observation unverified)';
    case 'NOT_OBSERVED':
    default:
      return 'NOT_OBSERVED (Telemetry unprobed)';
  }
});

// Accurate, sample-scoped KPI metrics (Prompt §3.4)
const totalHttpAttemptsSample = computed(() => {
  return webhooksStore.items.reduce((sum, item) => sum + (Number(item.attempt_count) || 0), 0);
});

const deliveriesAttemptedSample = computed(() => {
  return webhooksStore.items.filter((item) => (Number(item.attempt_count) || 0) > 0).length;
});

const transportDeliveredCount = computed(() => {
  return webhooksStore.items.filter((i) => i.delivery_status === 'DELIVERED').length;
});

const failedCount = computed(() => {
  return webhooksStore.items.filter((i) => i.delivery_status === 'FAILED').length;
});

const disabledCount = computed(() => {
  return webhooksStore.items.filter((i) => i.delivery_status === 'DISABLED').length;
});

function handleRowClick(row: WebhookDeliveryResponse) {
  if (webhooksStore.selectedDelivery?.id === row.id) {
    webhooksStore.clearSelection();
  } else {
    webhooksStore.selectDelivery(row.id);
  }
}

function handleNavigateResource(item: WebhookDeliveryResponse) {
  if (!item.resource_id) return;
  if (item.event_type.startsWith('generation.')) {
    router.push(`/generation-runs/${encodeURIComponent(item.resource_id)}`);
  } else if (item.event_type === 'rule.ready') {
    router.push(`/rules/${encodeURIComponent(item.resource_id)}`);
  } else if (item.event_type.startsWith('replay.') || item.event_type.startsWith('evaluation.')) {
    router.push({ path: '/evaluation', query: { ruleId: item.resource_id } });
  }
}

const resourceLinkText = computed(() => {
  const item = webhooksStore.selectedDelivery;
  if (!item) return '';
  if (item.event_type.startsWith('generation.')) {
    return 'View Generation Run';
  } else if (item.event_type === 'rule.ready') {
    return 'View Sigma Rule';
  } else if (item.event_type.startsWith('replay.') || item.event_type.startsWith('evaluation.')) {
    return 'Open Evaluation Workbench';
  }
  return 'Inspect Resource';
});
</script>

<template>
  <div class="webhooks-view view-container">
    <PageHero
      eyebrow="EXTERNAL SIEM INTEGRATION & DISPATCH"
      title="Outbound Webhooks & SIEM Telemetry"
      subtitle="Audit outbound dispatch events, delivery logs, HMAC-SHA256 capability, and SIEM endpoint readiness."
      :icon="Radio"
      hologram="webhook"
    >
      <template #flow>
        <div class="webhook-delivery-flow font-mono" aria-hidden="true">
          <div class="flow-pill active">
            <span class="step-num">1</span>
            <span class="step-text">Event Trigger</span>
          </div>
          <span class="flow-arrow">→</span>
          <div class="flow-pill active">
            <span class="step-num">2</span>
            <span class="step-text">HMAC Signature</span>
          </div>
          <span class="flow-arrow">→</span>
          <div class="flow-pill active">
            <span class="step-num">3</span>
            <span class="step-text">SSRF Validation</span>
          </div>
          <span class="flow-arrow">→</span>
          <div class="flow-pill">
            <span class="step-num">4</span>
            <span class="step-text">SIEM Delivery</span>
          </div>
        </div>
      </template>

      <template #metadata>
        <div class="hero-badge-group">
          <div class="hero-badge" data-testid="b11-dispatcher-badge">
            <span class="badge-label font-mono">DISPATCHER</span>
            <span
              class="badge-value font-mono"
              :class="{
                'text-amber': dispatcherState === 'DISABLED' || dispatcherState === 'STALE',
                'text-emerald': dispatcherState === 'AVAILABLE',
                'text-slate text-dim': dispatcherState === 'UNKNOWN' || dispatcherState === 'NOT_OBSERVED',
              }"
            >
              {{ dispatcherBadgeLabel }}
            </span>
          </div>
          <div class="hero-badge" data-testid="b11-total-deliveries-badge">
            <span class="badge-label font-mono">TOTAL DELIVERIES</span>
            <span class="badge-value text-cyan font-mono">{{ webhooksStore.total }}</span>
          </div>
          <div class="hero-badge" data-testid="b11-http-attempts-badge">
            <span class="badge-label font-mono">HTTP ATTEMPTS</span>
            <span class="badge-value text-slate font-mono">
              {{ totalHttpAttemptsSample > 0 ? `${totalHttpAttemptsSample} RECORDED` : '0 RECORDED' }}
            </span>
          </div>
        </div>
      </template>

      <template #actions>
        <SecondaryButton
          :icon="RotateCw"
          :disabled="webhooksStore.loading"
          aria-label="Refresh Delivery Log"
          data-testid="b11-refresh-btn"
          @click="webhooksStore.refresh()"
        >
          Refresh Delivery Log
        </SecondaryButton>
      </template>
    </PageHero>

    <!-- Webhook Metrics Grid (Mathematically Sound & Sample-Scoped, NO fake deltas) -->
    <section class="webhooks-kpi-grid" aria-label="Webhook Delivery Metrics" data-testid="b11-kpi-grid">
      <MetricCard
        label="Total Deliveries (Registered)"
        :value="webhooksStore.total"
        :icon="Radio"
        :helper="`${webhooksStore.total} registered | ${totalHttpAttemptsSample} sample attempts`"
        accent="indigo"
        data-testid="kpi-total-deliveries"
      />
      <MetricCard
        label="HTTP Attempts (Sample)"
        :value="totalHttpAttemptsSample"
        :icon="Clock"
        helper="Sum of recorded attempt_count in sample"
        accent="cyan"
        data-testid="kpi-http-attempts"
      />
      <MetricCard
        label="Transport Delivered (Sample)"
        :value="transportDeliveredCount"
        :icon="CheckCircle2"
        helper="Transport status DELIVERED in sample"
        accent="teal"
        data-testid="kpi-transport-delivered"
      />
      <MetricCard
        label="Disabled / Inactive (Sample)"
        :value="disabledCount"
        :icon="AlertCircle"
        helper="Disabled by policy in configuration"
        accent="amber"
        data-testid="kpi-disabled-count"
      />
    </section>

    <!-- Neutral Explanatory Banner if Webhooks Disabled (Blueprint §3) -->
    <div v-if="isWebhooksDisabled" class="disabled-banner glass-panel" role="status" data-testid="b11-disabled-banner">
      <Info class="w-5 h-5 text-cyan flex-shrink-0" />
      <div class="banner-content">
        <span class="banner-title font-semibold text-primary">Outbound Delivery Disabled</span>
        <span class="banner-desc text-xs text-secondary">
          Outbound delivery currently disabled by policy (WEBHOOK_ENABLED=false); persisted audit records remain inspectable.
        </span>
      </div>
    </div>

    <!-- Filters Bar -->
    <div class="filters-bar glass-panel" data-testid="b11-filters-bar">
      <div class="filter-group">
        <label class="filter-label" for="webhook-event-type-filter">Event Type:</label>
        <select
          id="webhook-event-type-filter"
          v-model="webhooksStore.eventTypeFilter"
          class="filter-select font-mono"
          aria-label="Filter by Event Type"
          data-testid="b11-event-type-filter"
          @change="webhooksStore.setEventType(webhooksStore.eventTypeFilter)"
        >
          <option v-for="opt in EVENT_TYPE_OPTIONS" :key="opt.label" :value="opt.value">
            {{ opt.label }}
          </option>
        </select>
      </div>

      <div class="filter-group">
        <label class="filter-label" for="webhook-status-filter">Status:</label>
        <select
          id="webhook-status-filter"
          v-model="webhooksStore.statusFilter"
          class="filter-select font-mono"
          aria-label="Filter by Delivery Status"
          data-testid="b11-status-filter"
          @change="webhooksStore.setStatus(webhooksStore.statusFilter)"
        >
          <option v-for="opt in STATUS_OPTIONS" :key="opt.label" :value="opt.value">
            {{ opt.label }}
          </option>
        </select>
      </div>

      <div class="filter-summary text-dim font-mono text-xs">
        <span>Total Deliveries: {{ webhooksStore.total }}</span>
      </div>
    </div>

    <!-- Main Content Layout (Table + Inspector) -->
    <div class="webhooks-content-layout">
      <!-- Left / Table Column -->
      <div class="table-column">
        <!-- Error State -->
        <div v-if="webhooksStore.error" class="error-wrap mb-4">
          <ErrorPanel
            title="Failed to Load Webhook Deliveries"
            :error="webhooksStore.error"
            retryable
            @retry="webhooksStore.refresh()"
          />
        </div>

        <DataTable
          :columns="columns"
          :rows="webhooksStore.items"
          row-key="id"
          :loading="webhooksStore.loading"
          clickable-rows
          :selected-row-key="webhooksStore.selectedDelivery?.id ?? null"
          empty-title="No webhook delivery records found."
          empty-description="No delivery records match current filter parameters."
          data-testid="b11-data-table"
          @row-click="handleRowClick"
        >
          <!-- Custom Slot for Event Type -->
          <template #cell-event_type="{ row }">
            <span class="font-mono text-xs text-violet font-semibold">
              {{ row.event_type }}
            </span>
          </template>

          <!-- Custom Slot for Resource ID -->
          <template #cell-resource_id="{ row }">
            <span class="font-mono text-xs text-cyan truncate-cell" :title="row.resource_id">
              {{ row.resource_id }}
            </span>
          </template>

          <!-- Custom Slot for Status -->
          <template #cell-delivery_status="{ row }">
            <StatusBadge :status="row.delivery_status" size="sm" />
          </template>

          <!-- Custom Slot for HTTP -->
          <template #cell-last_http_status="{ row }">
            <span class="font-mono text-xs">
              {{ row.last_http_status !== null && row.last_http_status !== undefined ? row.last_http_status : '—' }}
            </span>
          </template>

          <!-- Custom Slot for Created At -->
          <template #cell-created_at="{ row }">
            <span class="font-mono text-xs text-dim">
              {{ formatTimestamp(row.created_at) }}
            </span>
          </template>
        </DataTable>

        <!-- Pagination Controls -->
        <div class="pagination-bar glass-panel" v-if="webhooksStore.total > 0" data-testid="b11-pagination-bar">
          <span class="pagination-info font-mono text-xs text-dim">
            Showing {{ webhooksStore.offset + 1 }}–{{ Math.min(webhooksStore.offset + webhooksStore.limit, webhooksStore.total) }} of {{ webhooksStore.total }}
          </span>

          <div class="pagination-buttons">
            <button
              type="button"
              class="page-btn"
              aria-label="Previous Page"
              data-testid="b11-prev-page-btn"
              :disabled="webhooksStore.offset === 0 || webhooksStore.loading"
              @click="webhooksStore.setPage(Math.max(0, webhooksStore.offset - webhooksStore.limit))"
            >
              <ChevronLeft class="w-4 h-4" />
              <span>Previous</span>
            </button>

            <span class="page-current font-mono text-xs text-dim">
              Page {{ webhooksStore.currentPage }} of {{ webhooksStore.totalPages }}
            </span>

            <button
              type="button"
              class="page-btn"
              aria-label="Next Page"
              data-testid="b11-next-page-btn"
              :disabled="webhooksStore.offset + webhooksStore.limit >= webhooksStore.total || webhooksStore.loading"
              @click="webhooksStore.setPage(webhooksStore.offset + webhooksStore.limit)"
            >
              <span>Next</span>
              <ChevronRight class="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>

      <!-- Right / Detail Inspector Column -->
      <aside class="inspector-column" aria-label="Webhook Delivery Detail Inspector" data-testid="b11-inspector-column">
        <PanelCard
          v-if="webhooksStore.selectedDelivery"
          title="Delivery Inspector"
          subtitle="Persisted transport outcome & target metadata"
          :icon="CheckCircle2"
        >
          <template #actions>
            <button
              type="button"
              class="close-inspector-btn"
              aria-label="Close delivery inspector"
              data-testid="b11-close-inspector-btn"
              @click="webhooksStore.clearSelection()"
            >
              <X class="w-4 h-4" />
            </button>
          </template>

          <!-- Detail Loading / Error -->
          <div v-if="webhooksStore.detailLoading" class="detail-loading">
            <LoadingSkeleton variant="card" />
            <LoadingSkeleton variant="text" :lines="4" />
          </div>

          <div v-else-if="webhooksStore.detailError" class="detail-error">
            <ErrorPanel
              title="Detail Error"
              :error="webhooksStore.detailError"
              retryable
              @retry="webhooksStore.selectDelivery(webhooksStore.selectedDelivery!.id)"
            />
          </div>

          <div v-else class="inspector-body" data-testid="b11-inspector-body">
            <div class="inspector-field">
              <span class="field-label">Delivery ID</span>
              <span class="field-value font-mono text-cyan select-all" data-testid="b11-detail-delivery-id">
                {{ webhooksStore.selectedDelivery.id }}
              </span>
            </div>

            <div class="inspector-field">
              <span class="field-label">Event ID</span>
              <span class="field-value font-mono text-cyan select-all">
                {{ webhooksStore.selectedDelivery.event_id }}
              </span>
            </div>

            <div class="inspector-field">
              <span class="field-label">Event Type</span>
              <span class="field-value font-mono text-violet font-semibold">
                {{ webhooksStore.selectedDelivery.event_type }}
              </span>
            </div>

            <div class="inspector-field">
              <span class="field-label">Resource ID</span>
              <span class="field-value font-mono text-cyan select-all">
                {{ webhooksStore.selectedDelivery.resource_id }}
              </span>
            </div>

            <!-- Target URL: Rendered strictly as plain text (Blueprint §5.2) with sensitive parameters redacted -->
            <div class="inspector-field">
              <span class="field-label">Target URL</span>
              <span class="field-value font-mono text-dim select-all plain-url" data-testid="b11-detail-target-url">
                {{ redactUrl(webhooksStore.selectedDelivery.target_url) }}
              </span>
            </div>

            <div class="inspector-row">
              <div class="inspector-field half">
                <span class="field-label">Status</span>
                <div class="status-wrap">
                  <StatusBadge :status="webhooksStore.selectedDelivery.delivery_status" size="sm" />
                </div>
              </div>
              <div class="inspector-field half">
                <span class="field-label">HTTP Status</span>
                <span class="field-value font-mono">
                  {{
                    webhooksStore.selectedDelivery.last_http_status !== null && webhooksStore.selectedDelivery.last_http_status !== undefined
                      ? webhooksStore.selectedDelivery.last_http_status
                      : '— (TRANSMISSION NOT ATTEMPTED)'
                  }}
                </span>
              </div>
            </div>

            <!-- Attempt Count: aggregate count only, NO retry timeline (Blueprint §5.2) -->
            <div class="inspector-field">
              <span class="field-label">Attempt Count</span>
              <span class="field-value font-mono">
                {{ webhooksStore.selectedDelivery.attempt_count }}
              </span>
            </div>

            <!-- Last Error -->
            <div class="inspector-field">
              <span class="field-label">Last Error</span>
              <span class="field-value font-mono text-xs" :class="webhooksStore.selectedDelivery.last_error ? 'text-error' : 'text-dim'" data-testid="b11-detail-last-error">
                {{ redactDiagnostic(webhooksStore.selectedDelivery.last_error) }}
              </span>
            </div>

            <div class="inspector-divider"></div>

            <!-- HMAC Signature & Transmission Status (§5.3) -->
            <div class="inspector-field">
              <span class="field-label">HMAC-SHA256 Capability</span>
              <span class="field-value text-xs text-dim">
                Configured via hashlib in backend/application/webhooks/webhook_signing.py
              </span>
            </div>
            <div class="inspector-field">
              <span class="field-label">Active Signature</span>
              <span class="field-value font-mono text-xs text-dim">
                {{
                  webhooksStore.selectedDelivery.attempt_count > 0 || webhooksStore.selectedDelivery.delivery_status === 'DELIVERED'
                    ? 'Dispatch attempted (HMAC header not persisted in SQLite)'
                    : 'None generated or transmitted for unattempted dispatch'
                }}
              </span>
            </div>

            <!-- Persisted Payload Panel (§5.4) -->
            <div class="inspector-field payload-panel glass-panel">
              <span class="field-label text-cyan">Persisted Payload Status</span>
              <span class="font-mono text-xs font-semibold text-dim">PAYLOAD NOT RECORDED</span>
              <p class="text-xs text-dim mt-1">
                Application SQLite table <code>webhook_deliveries</code> stores transport metadata (id, event_id, event_type, resource_id, target_url, attempt_count, delivery_status) but does not serialize raw HTTP dispatch bodies to disk.
              </p>
            </div>

            <div class="inspector-divider"></div>

            <div class="inspector-field">
              <span class="field-label">Created At</span>
              <span class="field-value font-mono text-dim">
                {{ formatTimestamp(webhooksStore.selectedDelivery.created_at) }}
              </span>
            </div>

            <div class="inspector-field">
              <span class="field-label">Last Attempt</span>
              <span class="field-value font-mono text-dim">
                {{ webhooksStore.selectedDelivery.last_attempt_at ? formatTimestamp(webhooksStore.selectedDelivery.last_attempt_at) : '—' }}
              </span>
            </div>

            <div class="inspector-field">
              <span class="field-label">Delivered At</span>
              <span class="field-value font-mono text-dim">
                {{ webhooksStore.selectedDelivery.delivered_at ? formatTimestamp(webhooksStore.selectedDelivery.delivered_at) : '—' }}
              </span>
            </div>

            <!-- Resource Navigation Link -->
            <div class="inspector-actions">
              <button
                type="button"
                class="resource-link-btn"
                data-testid="b11-navigate-resource-btn"
                @click="handleNavigateResource(webhooksStore.selectedDelivery)"
              >
                <span>{{ resourceLinkText }}</span>
                <ExternalLink class="w-4 h-4" />
              </button>
            </div>
          </div>
        </PanelCard>

        <!-- No Item Selected Placeholder -->
        <PanelCard
          v-else
          title="Delivery Inspector"
          subtitle="Select a delivery record from the table to view transport details"
        >
          <div class="inspector-empty" data-testid="b11-inspector-empty">
            <Clock class="w-8 h-8 text-dim mb-2" />
            <p class="inspector-empty-title">No Delivery Selected</p>
            <p class="inspector-empty-desc">
              Select a webhook delivery row from the table to inspect transport outcomes, attempt counts, and target configuration.
            </p>
          </div>
        </PanelCard>
      </aside>
    </div>

    <!-- Section 6: Integrated Platform Configuration & Environment Readiness Panel (Blueprint §6) -->
    <section class="section-container mt-6" aria-label="Platform Configuration & Environment Readiness">
      <PanelCard
        title="Platform Configuration & Environment Readiness"
        subtitle="Inspection of LLM provider readiness, research runtime container, pySigma engine, and SSRF policies."
        :icon="Shield"
      >
        <div class="platform-config-grid" data-testid="b11-platform-config-grid">
          <!-- 1. LLM Integration Readiness -->
          <div class="config-card glass-panel">
            <div class="config-header">
              <Cpu class="w-4 h-4 text-violet" />
              <h4 class="config-title">LLM Integration Readiness</h4>
            </div>
            <div class="config-item">
              <span class="config-label">Active Mode</span>
              <span class="config-val font-mono text-xs">
                {{ systemStore.capabilities?.components?.llm_drafting ? `${systemStore.capabilities.components.llm_drafting} (RUNTIME_OBSERVATION)` : 'Controlled Demonstrator (DOCUMENTED_SPECIFICATION)' }}
              </span>
            </div>
            <div class="config-item">
              <span class="config-label">API Key Status</span>
              <span class="config-val font-mono text-xs text-cyan">SECRET_REDACTED</span>
            </div>
            <div class="config-item">
              <span class="config-label">Guard Policy</span>
              <span class="config-val font-mono text-xs text-dim">Deterministic bounded process telemetry (DOCUMENTED_POLICY)</span>
            </div>
          </div>

          <!-- 2. Research Runtime Container -->
          <div class="config-card glass-panel">
            <div class="config-header">
              <Layers class="w-4 h-4 text-cyan" />
              <h4 class="config-title">Research Runtime Container</h4>
            </div>
            <div class="config-item">
              <span class="config-label">Runtime Flag</span>
              <span class="config-val font-mono text-xs">
                {{ systemStore.capabilities?.components?.research_runtime || 'NOT_OBSERVED' }}
              </span>
            </div>
            <div class="config-item">
              <span class="config-label">Graph Model</span>
              <span class="config-val font-mono text-xs">
                {{ systemStore.capabilities?.components?.knowledge_graph || 'NOT_OBSERVED' }}
              </span>
            </div>
            <div class="config-item">
              <span class="config-label">Cache Status</span>
              <span class="config-val font-mono text-xs text-dim">NOT_OBSERVED (Cache telemetry uninstrumented)</span>
            </div>
          </div>

          <!-- 3. pySigma Engine & Compilers -->
          <div class="config-card glass-panel">
            <div class="config-header">
              <FileCode class="w-4 h-4 text-teal" />
              <h4 class="config-title">pySigma Engine & Compilers</h4>
            </div>
            <div class="config-item">
              <span class="config-label">Validation Engine</span>
              <span class="config-val font-mono text-xs">
                {{ systemStore.capabilities?.components?.sigma_validator || 'NOT_OBSERVED' }}
              </span>
            </div>
            <div class="config-item">
              <span class="config-label">Translator</span>
              <span class="config-val font-mono text-xs text-cyan">
                {{ systemStore.capabilities?.components?.sigma_translator || 'NOT_OBSERVED' }}
              </span>
            </div>
            <div class="config-item">
              <span class="config-label">Compiler Readiness</span>
              <span class="config-val font-mono text-xs text-dim">
                {{ systemStore.capabilities?.components?.sigma_compiler || 'NOT_OBSERVED' }}
              </span>
            </div>
            <div class="config-item">
              <span class="config-label">Database</span>
              <span class="config-val font-mono text-xs text-dim">
                {{ systemStore.health?.database || 'NOT_OBSERVED' }}
              </span>
            </div>
          </div>

          <!-- 4. SSRF & Dispatch Policy -->
          <div class="config-card glass-panel">
            <div class="config-header">
              <Lock class="w-4 h-4 text-indigo" />
              <h4 class="config-title">SSRF & Dispatch Policy</h4>
            </div>
            <div class="config-item">
              <span class="config-label">Target URL Policy</span>
              <span class="config-val font-mono text-xs">Strict SSRF & Private IP Filter (DOCUMENTED_POLICY)</span>
            </div>
            <div class="config-item">
              <span class="config-label">Dispatcher</span>
              <span
                class="config-val font-mono text-xs"
                :class="{
                  'text-amber': dispatcherState === 'DISABLED' || dispatcherState === 'STALE',
                  'text-emerald': dispatcherState === 'AVAILABLE',
                  'text-dim': dispatcherState === 'UNKNOWN' || dispatcherState === 'NOT_OBSERVED',
                }"
              >
                {{ dispatcherConfigLabel }}
              </span>
            </div>
            <div class="config-item">
              <span class="config-label">Target Endpoint</span>
              <span class="config-val font-mono text-xs text-dim">
                {{ dispatcherState === 'AVAILABLE' ? 'CONFIGURED (Redacted in public API)' : 'DISABLED / NOT_CONFIGURED' }}
              </span>
            </div>
            <div class="config-item">
              <span class="config-label">HMAC Dispatcher</span>
              <span class="config-val font-mono text-xs text-dim">HMAC-SHA256 (DOCUMENTED_CAPABILITY)</span>
            </div>
          </div>
        </div>
      </PanelCard>
    </section>

    <!-- Section 7: Delivery Failure & Error Boundary State (Blueprint §7 Educational State) -->
    <section class="section-container mt-6" aria-label="Error Boundary State Demonstration">
      <div class="sim-toggle-row">
        <button
          type="button"
          class="sim-toggle-btn font-mono text-xs"
          data-testid="b11-toggle-failure-preview-btn"
          @click="showHypotheticalFailure = !showHypotheticalFailure"
        >
          {{ showHypotheticalFailure ? 'Hide Hypothetical Failure Preview' : 'Show Delivery Failure Error Boundary Preview' }}
        </button>
      </div>

      <div v-if="showHypotheticalFailure" class="hypothetical-failure-panel glass-panel" data-testid="b11-hypothetical-failure-panel">
        <div class="watermark-banner">
          <AlertTriangle class="w-5 h-5 text-amber flex-shrink-0" />
          <div class="watermark-text">
            <span class="font-bold text-amber">HYPOTHETICAL DESIGN STATE — NOT AN OBSERVED HISTORICAL RECORD</span>
            <span class="text-xs text-dim">Demonstration of prospective error boundary for external SIEM dispatch timeout</span>
          </div>
        </div>

        <div class="sim-diagnostic-grid mt-4">
          <div class="sim-field">
            <span class="text-xs text-dim font-mono">SIMULATED TARGET:</span>
            <span class="font-mono text-xs">https://siem.enterprise.corp:443/api/v1/alerts (Hypothetical Endpoint)</span>
          </div>
          <div class="sim-field">
            <span class="text-xs text-dim font-mono">SIMULATED ERROR:</span>
            <span class="font-mono text-xs text-error">HTTPConnectTimeout (Simulated 5000ms boundary)</span>
          </div>
          <div class="sim-field">
            <span class="text-xs text-dim font-mono">FAIL-CLOSED POLICY:</span>
            <span class="text-xs text-dim">Illustrates fail-closed error handling without claiming an observed production incident.</span>
          </div>
        </div>
      </div>
    </section>
  </div>
</template>

<style scoped>
.webhooks-view {
  display: flex;
  flex-direction: column;
  gap: var(--space-xl);
}

/* Delivery Pipeline Flow in Hero */
.webhook-delivery-flow {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.flow-pill {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  border-radius: var(--radius-sm);
  background: rgba(15, 23, 42, 0.7);
  border: 1px solid rgba(148, 163, 184, 0.16);
  font-size: 11px;
  color: #94A3B8;
}

.flow-pill.active {
  background: rgba(34, 211, 238, 0.12);
  border-color: rgba(34, 211, 238, 0.4);
  color: #22D3EE;
  box-shadow: 0 0 10px rgba(34, 211, 238, 0.2);
}

.flow-pill .step-num {
  font-weight: 800;
}

.flow-arrow {
  color: #64748B;
  font-size: 12px;
}

/* KPI Grid */
.webhooks-kpi-grid {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: var(--space-md);
  margin-bottom: var(--space-xl);
}

@media (max-width: 1024px) {
  .webhooks-kpi-grid {
    grid-template-columns: repeat(2, 1fr);
  }
}

@media (max-width: 640px) {
  .webhooks-kpi-grid {
    grid-template-columns: 1fr;
  }
}

.disabled-banner {
  padding: var(--space-md) var(--space-lg);
  border-left: 3px solid var(--color-accent-cyan);
  display: flex;
  align-items: center;
  gap: var(--space-md);
  border-radius: var(--radius-md);
}

.banner-content {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.filters-bar {
  padding: var(--space-md) var(--space-lg);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-md);
  flex-wrap: wrap;
  border-radius: var(--radius-md);
}

.filter-group {
  display: flex;
  align-items: center;
  gap: var(--space-sm);
}

.filter-label {
  font-size: 12px;
  font-weight: 500;
  color: var(--color-text-muted);
}

.filter-select {
  height: 36px;
  padding: 0 12px;
  border-radius: var(--radius-md);
  background: var(--color-surface, #ffffff);
  border: 1px solid var(--border-default);
  color: var(--color-text-primary);
  font-size: 12px;
  cursor: pointer;
}

.filter-select:focus {
  outline: none;
  border-color: var(--border-highlight);
}

.webhooks-content-layout {
  display: grid;
  grid-template-columns: minmax(0, 1.5fr) minmax(0, 1fr);
  gap: var(--space-xl);
  align-items: start;
}

.table-column {
  display: flex;
  flex-direction: column;
  gap: var(--space-md);
  min-width: 0;
}

.truncate-cell {
  max-width: 220px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  display: inline-block;
}

.pagination-bar {
  padding: var(--space-sm) var(--space-md);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-md);
  flex-wrap: wrap;
  border-radius: var(--radius-md);
}

.pagination-buttons {
  display: flex;
  align-items: center;
  gap: var(--space-sm);
}

.page-btn {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 6px 12px;
  border-radius: var(--radius-sm);
  background: var(--color-surface, #ffffff);
  border: 1px solid var(--border-default);
  color: var(--color-text-secondary);
  font-size: 12px;
  cursor: pointer;
  transition: all var(--transition-fast);
}

.page-btn:hover:not(:disabled) {
  border-color: var(--border-highlight);
  color: var(--color-text-primary);
}

.page-btn:disabled {
  opacity: 0.4;
  cursor: not-allowed;
}

.inspector-column {
  position: sticky;
  top: calc(var(--header-height) + var(--space-lg));
}

.close-inspector-btn {
  background: transparent;
  border: none;
  color: var(--color-text-muted);
  cursor: pointer;
  padding: 4px;
  border-radius: var(--radius-xs);
  display: flex;
  align-items: center;
  justify-content: center;
  min-width: 44px;
  min-height: 44px;
}

.close-inspector-btn:hover {
  color: var(--color-text-primary);
  background: rgba(0, 0, 0, 0.05);
}

.inspector-body {
  display: flex;
  flex-direction: column;
  gap: var(--space-md);
}

.inspector-field {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.inspector-row {
  display: flex;
  gap: var(--space-md);
}

.inspector-field.half {
  flex: 1;
}

.field-label {
  font-size: 11px;
  font-weight: 500;
  color: var(--color-text-muted);
  text-transform: uppercase;
  letter-spacing: 0.04em;
}

.field-value {
  font-size: 13px;
  word-break: break-all;
  color: var(--color-text-primary);
}

.plain-url {
  background: rgba(15, 23, 42, 0.04);
  padding: 6px 8px;
  border-radius: var(--radius-xs);
  border: 1px solid var(--border-default);
  font-size: 12px;
}

.payload-panel {
  padding: var(--space-sm) var(--space-md);
  border-radius: var(--radius-sm);
}

.inspector-divider {
  height: 1px;
  background: var(--border-default);
  margin: var(--space-xs) 0;
}

.inspector-actions {
  margin-top: var(--space-sm);
}

.resource-link-btn {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  padding: 10px 16px;
  border-radius: var(--radius-md);
  background: rgba(139, 92, 246, 0.12);
  border: 1px solid var(--border-highlight);
  color: var(--color-primary-violet);
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
  min-height: 44px;
  transition: all var(--transition-fast);
}

.resource-link-btn:hover {
  background: rgba(139, 92, 246, 0.22);
}

.inspector-empty {
  padding: var(--space-2xl) var(--space-xl);
  display: flex;
  flex-direction: column;
  align-items: center;
  text-align: center;
}

.inspector-empty-title {
  font-size: 14px;
  font-weight: 600;
  color: var(--color-text-primary);
  margin-bottom: 4px;
}

.inspector-empty-desc {
  font-size: 12px;
  color: var(--color-text-muted);
  line-height: 1.5;
  max-width: 280px;
}

/* Platform Configuration & Readiness Grid */
.platform-config-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
  gap: var(--space-md);
  padding: var(--space-sm) 0;
}

.config-card {
  padding: var(--space-md);
  border-radius: var(--radius-md);
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.config-header {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 4px;
}

.config-title {
  font-size: 13px;
  font-weight: 600;
  color: var(--color-text-primary);
  margin: 0;
}

.config-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-sm);
}

.config-label {
  font-size: 11px;
  color: var(--color-text-secondary);
}

.config-val {
  font-size: 11px;
}

/* Hypothetical Failure State */
.sim-toggle-row {
  display: flex;
  justify-content: flex-end;
}

.sim-toggle-btn {
  padding: 6px 12px;
  border-radius: var(--radius-sm);
  background: rgba(217, 119, 6, 0.1);
  border: 1px dashed var(--color-status-warning);
  color: var(--color-status-warning);
  cursor: pointer;
  min-height: 44px;
  display: inline-flex;
  align-items: center;
}

.sim-toggle-btn:hover {
  background: rgba(217, 119, 6, 0.2);
}

.hypothetical-failure-panel {
  padding: var(--space-lg);
  border-radius: var(--radius-md);
  border: 1px dashed var(--color-status-warning);
  margin-top: var(--space-sm);
}

.watermark-banner {
  display: flex;
  align-items: center;
  gap: var(--space-md);
  padding-bottom: var(--space-sm);
  border-bottom: 1px dashed var(--border-default);
}

.watermark-text {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.sim-diagnostic-grid {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.sim-field {
  display: flex;
  align-items: center;
  gap: var(--space-md);
  flex-wrap: wrap;
}

.text-violet { color: var(--color-primary-violet); }
.text-cyan { color: var(--color-accent-cyan); }
.text-teal { color: var(--color-accent-teal); }
.text-dim { color: var(--color-text-dim); }
.text-slate { color: #64748B; }
.text-error { color: var(--color-status-error); }

@media (max-width: 1024px) {
  .webhooks-content-layout {
    grid-template-columns: 1fr;
  }
  .inspector-column {
    position: static;
  }
}
</style>
