<script setup lang="ts">
import { onMounted, computed } from 'vue';
import { useRouter } from 'vue-router';
import {
  Activity,
  RotateCw,
  Search,
  ExternalLink,
  X,
  Filter,
  CheckCircle2,
  Clock,
  Layers,
  Cpu,
  FileCode,
  Radio,
  AlertTriangle,
  Info,
} from 'lucide-vue-next';

import { useActivityStore, type ActivityCategory } from '@/stores/activity';
import PageHero from '@/components/common/PageHero.vue';
import MetricCard from '@/components/common/MetricCard.vue';
import PanelCard from '@/components/common/PanelCard.vue';
import StatusBadge from '@/components/common/StatusBadge.vue';
import LoadingSkeleton from '@/components/common/LoadingSkeleton.vue';
import ErrorPanel from '@/components/common/ErrorPanel.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import ActivityItem from '@/components/activity/ActivityItem.vue';
import SecondaryButton from '@/components/common/SecondaryButton.vue';
import type { WebhookDeliveryResponse, WebhookDeliveryStatus, WebhookEventType } from '@/types/webhooks';
import { formatTimestamp } from '@/utils/formatters';

const router = useRouter();
const activityStore = useActivityStore();

// Semantically distinct, source-specific metrics derived directly from activityStore getters
const totalHttpAttempts = computed(() => activityStore.totalHttpAttempts);
const deliveriesAttemptedCount = computed(() => activityStore.deliveriesAttemptedCount);
const transportDeliveredCount = computed(() => activityStore.transportDeliveredCount);
const ruleReadyEventCount = computed(() => activityStore.ruleReadyEventCount);
const workflowCount = computed(() => activityStore.workflowEventCount);
const deliveryFailureCount = computed(() => activityStore.deliveryFailureCount);

const CATEGORY_TABS: { label: string; value: ActivityCategory }[] = [
  { label: 'All', value: 'ALL' },
  { label: 'Generation', value: 'GENERATION' },
  { label: 'Rule Ready', value: 'RULE_READY' },
  { label: 'Replay', value: 'REPLAY' },
  { label: 'Evaluation', value: 'EVALUATION' },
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
  activityStore.loadActivity();
});

function handleSelect(item: WebhookDeliveryResponse) {
  if (activityStore.selectedItem?.id === item.id) {
    activityStore.selectItem(null);
  } else {
    activityStore.selectItem(item);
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
  const item = activityStore.selectedItem;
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

function humanizedMessage(item: WebhookDeliveryResponse): string {
  if (item.event_type === 'generation.completed') {
    return `Generation run ${item.resource_id} completed.`;
  } else if (item.event_type === 'generation.failed') {
    return `Generation run ${item.resource_id} failed during pipeline execution. See run log for details.`;
  } else if (item.event_type === 'rule.ready') {
    return `Detection rule ${item.resource_id} reached RULE_READY.`;
  } else if (item.event_type.startsWith('evaluation.')) {
    return `Evaluation run recorded for resource ${item.resource_id}.`;
  } else if (item.event_type.startsWith('replay.')) {
    return `Telemetry replay recorded for resource ${item.resource_id}.`;
  }
  return `Lifecycle dispatch event ${item.event_type} recorded for ${item.resource_id}.`;
}
</script>

<template>
  <div class="activity-view view-container">
    <!-- Page Hero -->
    <PageHero
      eyebrow="CYBER-THREAT RESEARCH OPERATIONS • AUDIT TRAIL"
      title="Operational Activity Feed"
      subtitle="Operational lifecycle notifications, subsystem audit trails, and automated dispatch telemetry."
      :icon="Activity"
      hologram="bell"
    >
      <template #metadata>
        <div class="hero-badge-group">
          <div class="hero-badge">
            <span class="badge-label font-mono">TOTAL WEBHOOK RECORDS</span>
            <span class="badge-value text-cyan font-mono">
              {{ activityStore.total }}
              <template v-if="activityStore.isBounded"> (Showing {{ activityStore.items.length }})</template>
            </span>
          </div>
          <div class="hero-badge" data-testid="prq-api-01-hero-badge">
            <span class="badge-label font-mono">GLOBAL FEED</span>
            <span class="badge-value text-amber font-mono">CONTRACT-BLOCKED</span>
          </div>
          <div class="hero-badge">
            <span class="badge-label font-mono">SOURCE AUDIT</span>
            <span class="badge-value font-mono">WEBHOOK DELIVERIES</span>
          </div>
        </div>
      </template>

      <template #actions>
        <SecondaryButton
          :icon="RotateCw"
          :disabled="activityStore.loading"
          aria-label="Refresh Feed"
          @click="activityStore.refresh()"
        >
          Refresh Feed
        </SecondaryButton>
      </template>
    </PageHero>

    <!-- PRQ-API-01 Capability & Prerequisite Status Banner -->
    <div class="prq-blocker-banner glass-panel" data-testid="prq-api-01-notice">
      <div class="banner-icon-col">
        <AlertTriangle class="w-6 h-6 text-amber flex-shrink-0" aria-hidden="true" />
      </div>
      <div class="banner-content-col">
        <div class="banner-badge-row">
          <span class="prq-tag font-mono font-bold">PRQ-API-01: NOT_IMPLEMENTED_PREREQUISITE</span>
          <span class="status-pill font-mono" data-testid="prq-api-01-status">CONTRACT-BLOCKED</span>
        </div>
        <h3 class="banner-heading">Unified Activity Feed Endpoint Unavailable (GET /api/v1/activity)</h3>
        <p class="banner-explanation font-mono text-secondary">
          A platform-wide unified activity endpoint is not implemented in the current backend contract. An aggregated, cross-subsystem chronological activity ledger is therefore unavailable. In accordance with thesis scientific governance, synthetic cross-domain activity events are <strong>not</strong> fabricated on the client.
        </p>
        <p class="banner-subnote font-mono text-muted">
          For authoritative operational audit trails, navigate directly to the dedicated subsystem ledgers below, or inspect the verified source-specific webhook deliveries stream.
        </p>
      </div>
    </div>

    <!-- Cross-Ledger Operational Navigation Console -->
    <section class="supported-ledgers-section" aria-label="Supported Operational Subsystem Ledgers" data-testid="supported-ledgers-nav">
      <h3 class="section-title font-mono text-xs text-muted uppercase">Authoritative Subsystem Ledgers</h3>
      <div class="ledgers-grid">
        <router-link to="/generation-runs" class="ledger-nav-card glass-panel">
          <div class="ledger-icon-wrap bg-blue-subtle text-blue">
            <Cpu class="w-5 h-5" />
          </div>
          <div class="ledger-info">
            <h4 class="ledger-title font-mono">Generation Runs Ledger</h4>
            <p class="ledger-desc">12-stage pipeline execution histories, AST verification, and duration breakdowns.</p>
          </div>
          <span class="ledger-route font-mono text-xs text-cyan">/generation-runs &rarr;</span>
        </router-link>

        <router-link to="/rules" class="ledger-nav-card glass-panel">
          <div class="ledger-icon-wrap bg-emerald-subtle text-emerald">
            <FileCode class="w-5 h-5" />
          </div>
          <div class="ledger-info">
            <h4 class="ledger-title font-mono">Sigma Rules Catalog</h4>
            <p class="ledger-desc">Compiled detection rules, tripartite ID taxonomy, and YAML AST definitions.</p>
          </div>
          <span class="ledger-route font-mono text-xs text-cyan">/rules &rarr;</span>
        </router-link>

        <router-link to="/evaluation" class="ledger-nav-card glass-panel">
          <div class="ledger-icon-wrap bg-violet-subtle text-violet">
            <CheckCircle2 class="w-5 h-5" />
          </div>
          <div class="ledger-info">
            <h4 class="ledger-title font-mono">Telemetry Replay & Evaluation</h4>
            <p class="ledger-desc">Empirical telemetry match replay and authoritative ground-truth confusion matrices.</p>
          </div>
          <span class="ledger-route font-mono text-xs text-cyan">/evaluation &rarr;</span>
        </router-link>

        <router-link to="/webhooks" class="ledger-nav-card glass-panel">
          <div class="ledger-icon-wrap bg-amber-subtle text-amber">
            <Radio class="w-5 h-5" />
          </div>
          <div class="ledger-info">
            <h4 class="ledger-title font-mono">Outbound Webhooks</h4>
            <p class="ledger-desc">SIEM outbound notification dispatches, transport status, and payload audit.</p>
          </div>
          <span class="ledger-route font-mono text-xs text-cyan">/webhooks &rarr;</span>
        </router-link>
      </div>
    </section>

    <!-- Source-Specific Audit Section (Webhook Deliveries) -->
    <section class="source-audit-section" data-testid="source-specific-ledger" aria-label="Source-Specific Webhook Delivery Records">
      <div class="section-header-row">
        <div>
          <h3 class="section-heading font-mono">Source-Specific Audit: Outbound Webhook Delivery Records</h3>
          <p class="section-subheading text-muted font-mono text-xs">
            Directly backed by GET /api/v1/webhook-deliveries. Reflects SIEM dispatch notifications only (not a unified system feed).
          </p>
        </div>
      </div>

      <!-- Operational KPI Cards Grid -->
      <div class="activity-kpi-grid" aria-label="Source-Specific Webhook Audit Metrics">
        <MetricCard
          label="Loaded Audit Records"
          :value="activityStore.items.length"
          :icon="Layers"
          helper="Persisted delivery records (sample)"
          accent="cyan"
          data-testid="kpi-loaded-records"
        />
        <MetricCard
          label="HTTP Delivery Attempts"
          :value="totalHttpAttempts"
          :icon="Radio"
          helper="Sum of recorded attempt_count in sample"
          accent="teal"
          data-testid="kpi-http-attempts"
        />
        <MetricCard
          label="Deliveries Attempted"
          :value="deliveriesAttemptedCount"
          :icon="Cpu"
          helper="Records with attempt_count > 0"
          accent="violet"
          data-testid="kpi-deliveries-attempted"
        />
        <MetricCard
          label="Delivery Failures"
          :value="deliveryFailureCount"
          :icon="AlertTriangle"
          helper="Dispatches with status FAILED or error"
          accent="amber"
          data-testid="kpi-delivery-failures"
        />
      </div>

      <!-- Filter & Search Controls -->
      <div class="activity-controls glass-panel">
        <!-- Category Tabs -->
        <div class="category-tabs" role="tablist" aria-label="Activity Categories">
          <button
            v-for="tab in CATEGORY_TABS"
            :key="tab.value"
            type="button"
            role="tab"
            class="tab-btn"
            :class="{ active: activityStore.categoryFilter === tab.value }"
            :aria-selected="activityStore.categoryFilter === tab.value"
            @click="activityStore.setCategory(tab.value)"
          >
            {{ tab.label }}
          </button>
        </div>

        <!-- Search & Dropdowns -->
        <div class="filter-row">
          <div class="search-wrap">
            <Search class="search-icon w-4 h-4 text-dim" />
            <input
              v-model="activityStore.searchQuery"
              type="search"
              class="search-input font-mono"
              placeholder="Filter by event ID or resource ID..."
              aria-label="Filter by event or resource ID"
            />
          </div>

          <div class="select-group">
            <label class="sr-only" for="activity-event-type-filter">Filter by Event Type</label>
            <select
              id="activity-event-type-filter"
              v-model="activityStore.eventTypeFilter"
              class="control-select font-mono"
              aria-label="Filter by Event Type"
              @change="activityStore.loadActivity()"
            >
              <option v-for="opt in EVENT_TYPE_OPTIONS" :key="opt.label" :value="opt.value">
                {{ opt.label }}
              </option>
            </select>

            <label class="sr-only" for="activity-delivery-status-filter">Filter by Delivery Status</label>
            <select
              id="activity-delivery-status-filter"
              v-model="activityStore.deliveryStatusFilter"
              class="control-select font-mono"
              aria-label="Filter by Delivery Status"
              @change="activityStore.loadActivity()"
            >
              <option v-for="opt in STATUS_OPTIONS" :key="opt.label" :value="opt.value">
                {{ opt.label }}
              </option>
            </select>
          </div>
        </div>
      </div>

      <!-- Main Content Layout (Desktop 60/40 Split) -->
      <div class="activity-content-layout">
        <!-- Left Column: Activity Feed List -->
        <div class="activity-list-column">
          <!-- Loading State -->
          <div v-if="activityStore.loading && activityStore.items.length === 0" class="loading-state">
            <LoadingSkeleton variant="card" />
            <LoadingSkeleton variant="text" :lines="6" />
          </div>

          <!-- Error State -->
          <div v-else-if="activityStore.error" class="error-state">
            <ErrorPanel
              title="Failed to Load Activity Feed"
              :error="activityStore.error"
              retryable
              @retry="activityStore.refresh()"
            />
          </div>

          <!-- Empty State -->
          <div v-else-if="activityStore.filteredItems.length === 0" class="empty-state glass-panel">
            <EmptyState
              title="No operational lifecycle activity recorded yet."
              description="Operational lifecycle dispatches and outbound webhook deliveries will appear here as rules and evaluations run."
              :icon="Activity"
            />
          </div>

          <!-- Populated List -->
          <div v-else class="activity-items-list" role="feed" aria-label="Operational Activity Items">
            <ActivityItem
              v-for="item in activityStore.filteredItems"
              :key="item.id"
              :event-type="item.event_type"
              :resource-id="item.resource_id"
              :delivery-status="item.delivery_status"
              :created-at="item.created_at"
              :last-http-status="item.last_http_status"
              :selected="activityStore.selectedItem?.id === item.id"
              @click="handleSelect(item)"
            />
          </div>
        </div>

        <!-- Right Column: Activity Detail Inspector -->
        <aside class="activity-inspector-column" aria-label="Activity Detail Inspector">
          <PanelCard
            v-if="activityStore.selectedItem"
            title="Activity Event Inspector"
            subtitle="Authoritative WebhookDelivery audit metadata"
            :icon="CheckCircle2"
          >
            <template #actions>
              <button
                type="button"
                class="close-inspector-btn"
                aria-label="Close inspector"
                @click="activityStore.selectItem(null)"
              >
                <X class="w-4 h-4" />
              </button>
            </template>

            <div class="inspector-body">
              <!-- Full Message Summary Box -->
              <div class="inspector-message-box">
                <span class="message-box-label font-mono">FULL MESSAGE</span>
                <p class="message-box-text">
                  {{ humanizedMessage(activityStore.selectedItem) }}
                </p>
              </div>

              <div class="inspector-field">
                <span class="field-label">Event ID</span>
                <span class="field-value font-mono text-cyan select-all">
                  {{ activityStore.selectedItem.event_id }}
                </span>
              </div>

              <div class="inspector-field">
                <span class="field-label">Event Type</span>
                <span class="field-value font-mono text-violet">
                  {{ activityStore.selectedItem.event_type }}
                </span>
              </div>

              <div class="inspector-field">
                <span class="field-label">Resource ID</span>
                <span class="field-value font-mono text-cyan select-all">
                  {{ activityStore.selectedItem.resource_id }}
                </span>
              </div>

              <div class="inspector-row">
                <div class="inspector-field half">
                  <span class="field-label">Delivery Status</span>
                  <div class="status-wrap">
                    <StatusBadge :status="activityStore.selectedItem.delivery_status" size="sm" />
                  </div>
                </div>
                <div class="inspector-field half">
                  <span class="field-label">HTTP Status</span>
                  <span class="field-value font-mono">
                    {{ activityStore.selectedItem.last_http_status !== null && activityStore.selectedItem.last_http_status !== undefined ? activityStore.selectedItem.last_http_status : '—' }}
                  </span>
                </div>
              </div>

              <div class="inspector-row">
                <div class="inspector-field half">
                  <span class="field-label">Attempt Count</span>
                  <span class="field-value font-mono">
                    {{ activityStore.selectedItem.attempt_count }}
                  </span>
                </div>
                <div class="inspector-field half">
                  <span class="field-label">Delivery ID</span>
                  <span class="field-value font-mono text-dim text-xs select-all">
                    {{ activityStore.selectedItem.id.slice(0, 8) }}…
                  </span>
                </div>
              </div>

              <div class="inspector-divider"></div>

              <div class="inspector-field">
                <span class="field-label">Created At</span>
                <span class="field-value font-mono text-dim">
                  {{ formatTimestamp(activityStore.selectedItem.created_at) }}
                </span>
              </div>

              <div class="inspector-field">
                <span class="field-label">Last Attempt</span>
                <span class="field-value font-mono text-dim">
                  {{ activityStore.selectedItem.last_attempt_at ? formatTimestamp(activityStore.selectedItem.last_attempt_at) : '—' }}
                </span>
              </div>

              <div class="inspector-field">
                <span class="field-label">Delivered At</span>
                <span class="field-value font-mono text-dim">
                  {{ activityStore.selectedItem.delivered_at ? formatTimestamp(activityStore.selectedItem.delivered_at) : '—' }}
                </span>
              </div>

              <!-- Resource Navigation Link -->
              <div class="inspector-actions">
                <button
                  type="button"
                  class="resource-link-btn"
                  @click="handleNavigateResource(activityStore.selectedItem)"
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
            title="Activity Event Inspector"
            subtitle="Select an event from the feed to view delivery details"
          >
            <div class="inspector-empty">
              <Clock class="w-8 h-8 text-dim mb-2" />
              <p class="inspector-empty-title">No Event Selected</p>
              <p class="inspector-empty-desc">
                Select an operational lifecycle event from the activity feed to inspect its authoritative delivery metadata and navigate to associated resources.
              </p>
            </div>
          </PanelCard>
        </aside>
      </div>
    </section>
  </div>
</template>

<style scoped>
.activity-view {
  display: flex;
  flex-direction: column;
  gap: var(--space-xl);
  padding-bottom: var(--space-3xl);
}

.hero-badge-group {
  display: flex;
  align-items: center;
  gap: var(--space-sm);
  flex-wrap: wrap;
}

.hero-badge {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 4px 10px;
  background: #FFFFFF;
  border: 1px solid var(--border-primary, #CBD5E1);
  border-radius: var(--radius-sm);
  font-size: 11px;
}

.badge-label {
  color: var(--color-text-muted, #64748B);
  font-weight: 500;
  letter-spacing: 0.04em;
}

.badge-value {
  font-weight: 600;
}

/* PRQ Blocker Banner */
.prq-blocker-banner {
  display: flex;
  gap: var(--space-md);
  padding: var(--space-lg);
  border-radius: var(--radius-md);
  background: #FFFBEB;
  border: 1px solid #FDE68A;
  border-left: 4px solid #B45309;
}

.banner-icon-col {
  padding-top: 2px;
}

.banner-content-col {
  display: flex;
  flex-direction: column;
  gap: var(--space-xs);
}

.banner-badge-row {
  display: flex;
  align-items: center;
  gap: var(--space-sm);
  flex-wrap: wrap;
}

.prq-tag {
  font-size: 11px;
  color: #B45309;
  letter-spacing: 0.05em;
}

.status-pill {
  font-size: 10px;
  padding: 2px 6px;
  background: #FEE2E2;
  color: #B91C1C;
  border-radius: 4px;
  font-weight: 600;
}

.banner-heading {
  font-size: 15px;
  font-weight: 700;
  color: #0F172A;
  margin: 0;
}

.banner-explanation {
  font-size: 12px;
  line-height: 1.5;
  color: #475569;
  margin: 0;
}

.banner-subnote {
  font-size: 11px;
  color: #64748B;
  margin: 0;
}

/* Supported Ledgers Navigation Grid */
.supported-ledgers-section {
  display: flex;
  flex-direction: column;
  gap: var(--space-sm);
}

.ledgers-grid {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: var(--space-md);
}

.ledger-nav-card {
  display: flex;
  flex-direction: column;
  gap: var(--space-sm);
  padding: var(--space-md);
  border-radius: var(--radius-md);
  background: #FFFFFF;
  border: 1px solid var(--border-primary, #CBD5E1);
  text-decoration: none;
  transition: all var(--transition-fast, 150ms ease);
}

.ledger-nav-card:hover {
  border-color: var(--color-accent-blue, #1D4ED8);
  box-shadow: 0 4px 12px rgba(29, 78, 216, 0.08);
  transform: translateY(-1px);
}

.ledger-icon-wrap {
  width: 36px;
  height: 36px;
  border-radius: var(--radius-sm);
  display: flex;
  align-items: center;
  justify-content: center;
}

.bg-blue-subtle { background: #EFF6FF; }
.bg-emerald-subtle { background: #ECFDF5; }
.bg-violet-subtle { background: #F5F3FF; }
.bg-amber-subtle { background: #FFFBEB; }

.text-blue { color: #1D4ED8; }
.text-emerald { color: #047857; }
.text-violet { color: #7C3AED; }
.text-amber { color: #B45309; }

.ledger-info {
  display: flex;
  flex-direction: column;
  gap: 2px;
  flex: 1;
}

.ledger-title {
  font-size: 13px;
  font-weight: 600;
  color: #0F172A;
  margin: 0;
}

.ledger-desc {
  font-size: 11px;
  color: #64748B;
  line-height: 1.4;
  margin: 0;
}

.ledger-route {
  margin-top: auto;
  font-weight: 500;
}

/* Source Audit Section */
.source-audit-section {
  display: flex;
  flex-direction: column;
  gap: var(--space-md);
}

.section-header-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 var(--space-xs);
}

.section-heading {
  font-size: 14px;
  font-weight: 700;
  color: #0F172A;
  margin: 0;
}

/* KPI Metrics Grid */
.activity-kpi-grid {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: var(--space-md);
}

@media (max-width: 1024px) {
  .ledgers-grid {
    grid-template-columns: repeat(2, 1fr);
  }
  .activity-kpi-grid {
    grid-template-columns: repeat(2, 1fr);
  }
}

@media (max-width: 640px) {
  .ledgers-grid {
    grid-template-columns: 1fr;
  }
  .activity-kpi-grid {
    grid-template-columns: 1fr;
  }
}

/* Controls */
.activity-controls {
  padding: var(--space-md);
  border-radius: var(--radius-md);
  display: flex;
  flex-direction: column;
  gap: var(--space-md);
  background: #FFFFFF;
  border: 1px solid var(--border-primary, #CBD5E1);
}

.category-tabs {
  display: flex;
  gap: var(--space-xs);
  border-bottom: 1px solid var(--border-primary, #CBD5E1);
  padding-bottom: var(--space-xs);
  overflow-x: auto;
}

.tab-btn {
  padding: 6px 14px;
  font-size: 12px;
  font-weight: 500;
  color: #64748B;
  background: transparent;
  border: none;
  border-radius: var(--radius-sm);
  cursor: pointer;
  transition: all var(--transition-fast, 150ms ease);
}

.tab-btn:hover {
  color: #0F172A;
  background: #F1F5F9;
}

.tab-btn.active {
  color: #1D4ED8;
  background: #EFF6FF;
  font-weight: 600;
}

.filter-row {
  display: flex;
  gap: var(--space-md);
  align-items: center;
  flex-wrap: wrap;
}

.search-wrap {
  position: relative;
  flex: 1;
  min-width: 240px;
}

.search-icon {
  position: absolute;
  left: 10px;
  top: 50%;
  transform: translateY(-50%);
  pointer-events: none;
}

.search-input {
  width: 100%;
  padding: 8px 12px 8px 32px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border-primary, #CBD5E1);
  background: #F8FAFC;
  color: #0F172A;
  font-size: 12px;
}

.search-input:focus {
  outline: none;
  border-color: #1D4ED8;
  background: #FFFFFF;
}

.select-group {
  display: flex;
  gap: var(--space-sm);
  flex-wrap: wrap;
}

.control-select {
  padding: 8px 12px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border-primary, #CBD5E1);
  background: #F8FAFC;
  color: #0F172A;
  font-size: 12px;
  cursor: pointer;
}

.control-select:focus {
  outline: none;
  border-color: #1D4ED8;
}

/* Content Layout */
.activity-content-layout {
  display: grid;
  grid-template-columns: 1fr 380px;
  gap: var(--space-lg);
  align-items: start;
}

@media (max-width: 1024px) {
  .activity-content-layout {
    grid-template-columns: 1fr;
  }
}

.activity-list-column {
  display: flex;
  flex-direction: column;
  gap: var(--space-sm);
}

.activity-items-list {
  display: flex;
  flex-direction: column;
  gap: var(--space-xs);
}

/* Inspector */
.activity-inspector-column {
  position: sticky;
  top: var(--space-lg);
}

.close-inspector-btn {
  background: transparent;
  border: none;
  color: #64748B;
  cursor: pointer;
  padding: 4px;
}

.close-inspector-btn:hover {
  color: #0F172A;
}

.inspector-body {
  display: flex;
  flex-direction: column;
  gap: var(--space-sm);
  padding: var(--space-sm) 0;
}

.inspector-message-box {
  padding: var(--space-sm);
  border-radius: var(--radius-sm);
  background: #F8FAFC;
  border: 1px solid var(--border-primary, #CBD5E1);
  margin-bottom: var(--space-xs);
}

.message-box-label {
  font-size: 10px;
  color: #64748B;
  font-weight: 600;
  display: block;
  margin-bottom: 4px;
}

.message-box-text {
  font-size: 12px;
  line-height: 1.5;
  color: #0F172A;
  margin: 0;
}

.inspector-field {
  display: flex;
  flex-direction: column;
  gap: 2px;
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
  color: #64748B;
  font-weight: 500;
}

.field-value {
  font-size: 12px;
  color: #0F172A;
}

.inspector-divider {
  height: 1px;
  background: var(--border-primary, #CBD5E1);
  margin: var(--space-xs) 0;
}

.resource-link-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  width: 100%;
  padding: 10px;
  border-radius: var(--radius-sm);
  background: #1D4ED8;
  color: #FFFFFF;
  font-size: 12px;
  font-weight: 600;
  border: none;
  cursor: pointer;
  transition: background var(--transition-fast);
}

.resource-link-btn:hover {
  background: #1E40AF;
}

.inspector-empty {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  padding: var(--space-xl);
  text-align: center;
}

.inspector-empty-title {
  font-size: 14px;
  font-weight: 600;
  color: #0F172A;
  margin-bottom: 4px;
}

.inspector-empty-desc {
  font-size: 12px;
  color: #64748B;
  line-height: 1.5;
  max-width: 280px;
}

.text-cyan { color: #0284C7; }
.text-violet { color: #7C3AED; }
.text-emerald { color: #047857; }
.text-amber { color: #B45309; }
</style>
