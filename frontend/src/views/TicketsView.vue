<script setup lang="ts">
import { ref, computed, onMounted } from 'vue';
import { useRouter, useRoute } from 'vue-router';
import { Plus, Inbox } from 'lucide-vue-next';
import { useTicketsStore } from '@/stores/tickets';
import { useTicketAnalytics } from '@/composables/useTicketAnalytics';
import type {
  TicketResponse,
  TicketCreateRequest,
} from '@/types/tickets';

// Modular UI Components
import CompactModuleHeader from '@/components/common/CompactModuleHeader.vue';
import DisclosureSection from '@/components/common/DisclosureSection.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import ErrorPanel from '@/components/common/ErrorPanel.vue';

// Specialized ST Components
import TicketOverviewCards from '@/components/tickets/TicketOverviewCards.vue';
import SeverityDistributionChart from '@/components/tickets/SeverityDistributionChart.vue';
import TicketLifecycleChart from '@/components/tickets/TicketLifecycleChart.vue';
import IngestionActivityChart from '@/components/tickets/IngestionActivityChart.vue';
import QualityGateSummary from '@/components/tickets/QualityGateSummary.vue';
import ExtractedIntelligencePanel from '@/components/tickets/ExtractedIntelligencePanel.vue';
import IncidentRegistry from '@/components/tickets/IncidentRegistry.vue';
import IngestReportModal from '@/components/tickets/IngestReportModal.vue';
import TicketInspectorDrawer from '@/components/tickets/TicketInspectorDrawer.vue';

const router = useRouter();
const route = useRoute();
const ticketsStore = useTicketsStore();

// Full corpus analytics aggregator
const {
  analytics: corpusAnalytics,
  state: aggregationState,
  error: aggregationError,
  fetchCorpusAnalytics,
} = useTicketAnalytics();

// Modal and Drawer states
const isModalOpen = ref(false);
const isDrawerOpen = ref(false);

onMounted(async () => {
  // Concurrently load paginated store registry items and full corpus analytics
  const loadPromise = ticketsStore.loadTickets();
  const corpusPromise = fetchCorpusAnalytics().catch(() => {
    // Aggregation failure handled gracefully without breaking page mount
  });

  await Promise.allSettled([loadPromise, corpusPromise]);

  const queryTicketId = (route.query.ticketId || route.query.ticket_id) as string | undefined;
  if (queryTicketId) {
    await ticketsStore.selectTicket(queryTicketId);
  } else if (!ticketsStore.selectedTicketId && ticketsStore.items.length > 0) {
    await ticketsStore.selectTicket(ticketsStore.items[0].ticket_id);
  }
});

const drawerTitle = computed(() => {
  if (!ticketsStore.selectedTicket) return 'Ticket Inspector';
  return `Ticket Inspector — ${ticketsStore.selectedTicket.ticket_id}: ${ticketsStore.selectedTicket.title}`;
});

// Handlers
async function handleRowClick(ticket: TicketResponse): Promise<void> {
  await ticketsStore.selectTicket(ticket.ticket_id);
}

async function handleInspect(ticket: TicketResponse): Promise<void> {
  await ticketsStore.selectTicket(ticket.ticket_id);
  isDrawerOpen.value = true;
}

function handleOpenModal(): void {
  isModalOpen.value = true;
}

function handleLoadExampleInModal(): void {
  isModalOpen.value = true;
}

async function handleGenerateSigmaRule(ticketId?: string): Promise<void> {
  const targetId = ticketId || ticketsStore.selectedTicket?.ticket_id;
  if (!targetId) return;
  try {
    const run = await ticketsStore.generateForSelectedTicket({
      methodology: 'task03j_e2_brgdg_v1',
    });
    if (run?.id) {
      await router.push({ path: '/workspace', query: { runId: run.id } });
    }
  } catch {
    // Error captured in store
  }
}

function handleRunAblation(ticketId: string): void {
  if (!ticketId) return;
  router.push({
    path: '/research',
  });
}

async function handleCreateTicketSubmit(payload: TicketCreateRequest): Promise<void> {
  try {
    await ticketsStore.createTicket(payload);
    isModalOpen.value = false;
    // Re-fetch both page 1 and full corpus analytics on ingestion success
    await Promise.allSettled([
      ticketsStore.loadTickets(),
      fetchCorpusAnalytics(),
    ]);
  } catch {
    // Error preserved in store and displayed in modal
  }
}

async function handleRefresh(): Promise<void> {
  await ticketsStore.loadTickets();
  fetchCorpusAnalytics().catch(() => {});
}

async function handleResetFilters(): Promise<void> {
  await ticketsStore.setSeverityFilter('');
  await ticketsStore.setStatusFilter('');
  ticketsStore.setLocalSearch('');
}
</script>

<template>
  <div class="tickets-view-v05 theme-v05">
    <!-- Compact Azure Lavender Header -->
    <CompactModuleHeader
      eyebrow="SIGMAGEN · THREAT INTELLIGENCE"
      title="Security Incident Reports"
      description="Ingest, normalize, quality-gate, and inspect threat reports for grounded Sigma detection engineering."
      :icon="Inbox"
    >
      <template #actions>
        <button type="button" class="st-hero-btn primary-action" @click="handleOpenModal">
          <Plus class="icon-sm" aria-hidden="true" />
          <span>Ingest Ticket</span>
        </button>
        <button type="button" class="st-hero-btn secondary-action" @click="handleLoadExampleInModal">
          <span>Load Example</span>
        </button>
        <button
          v-if="ticketsStore.selectedTicket"
          type="button"
          class="st-hero-btn outline-action"
          data-testid="tickets-open-drawer-btn"
          @click="isDrawerOpen = true"
        >
          <span>Inspect Selected</span>
        </button>
      </template>
    </CompactModuleHeader>

    <!-- Error State on List Failure -->
    <section v-if="ticketsStore.listError" class="st-error-section mt-4">
      <ErrorPanel
        title="Ticket Catalog Unavailable"
        :error="ticketsStore.listError"
        :retryable="true"
        @retry="handleRefresh"
      />
    </section>

    <!-- Empty State when Total === 0 -->
    <section v-else-if="!ticketsStore.listLoading && ticketsStore.total === 0" class="st-empty-section mt-4">
      <EmptyState
        title="No security tickets available"
        description="Ingest a new threat report or ticket to initiate detection engineering."
      />
    </section>

    <!-- Main Workspace Surface -->
    <template v-else>
      <!-- Row 1: KPI Overview Cards -->
      <section class="st-kpi-row" aria-label="Incident Overview Metrics">
        <TicketOverviewCards
          :analytics="corpusAnalytics"
          :state="aggregationState"
        />
      </section>

      <!-- Row 2: Full-Width Incident Registry (Moved near top) -->
      <section class="st-registry-row" aria-label="Incident Registry">
        <IncidentRegistry
          :items="ticketsStore.visibleItems"
          :total="ticketsStore.total"
          :limit="ticketsStore.limit"
          :offset="ticketsStore.offset"
          :loading="ticketsStore.listLoading"
          :error="ticketsStore.listError"
          :severity-filter="ticketsStore.severityFilter"
          :status-filter="ticketsStore.statusFilter"
          :search-query="ticketsStore.localSearch"
          @update:severity-filter="ticketsStore.setSeverityFilter"
          @update:status-filter="ticketsStore.setStatusFilter"
          @update:search-query="ticketsStore.setLocalSearch"
          @reset-filters="handleResetFilters"
          @refresh="handleRefresh"
          @prev-page="ticketsStore.previousPage"
          @next-page="ticketsStore.nextPage"
          @row-click="handleRowClick"
          @inspect="handleInspect"
        />
      </section>

      <!-- Row 3: Expandable Supporting Analytics -->
      <DisclosureSection id="tickets-secondary-analytics" title="Secondary Threat Telemetry, Quality Gate &amp; Ingestion Analytics">
        <section class="st-analytics-grid" aria-label="Threat Telemetry &amp; Ingestion Analysis">
          <SeverityDistributionChart
            :stats="corpusAnalytics.severityStats"
            :total="corpusAnalytics.totalReports"
            :high-and-critical="corpusAnalytics.highCount + corpusAnalytics.criticalCount"
          />
          <TicketLifecycleChart
            :stats="corpusAnalytics.statusStats"
            :total="corpusAnalytics.totalReports"
          />
          <IngestionActivityChart
            :daily-stats="corpusAnalytics.dailyIngestion"
            :date-range="corpusAnalytics.ingestionDateRange"
            :total="corpusAnalytics.totalReports"
            :active-days="corpusAnalytics.activeIngestionDays"
            :peak-count="corpusAnalytics.peakDailyCount"
          />
          <QualityGateSummary
            :quality-gate="corpusAnalytics.qualityGate"
          />
        </section>

        <section class="st-intelligence-row mt-4" aria-label="Extracted Threat Intelligence Summary">
          <ExtractedIntelligencePanel
            :intelligence="corpusAnalytics.intelligence"
            :total-reports="corpusAnalytics.totalReports"
          />
        </section>
      </DisclosureSection>
    </template>

    <!-- Technical Inspection Drawer (Single Canonical Inspection Interface) -->
    <TicketInspectorDrawer
      :ticket="ticketsStore.selectedTicket"
      :is-open="isDrawerOpen"
      :title="drawerTitle"
      :generating="ticketsStore.generationLoading"
      :generation-error="ticketsStore.generationError"
      :last-generation-run="ticketsStore.lastGenerationRun"
      @close="isDrawerOpen = false"
      @generate="handleGenerateSigmaRule"
      @run-ablation="handleRunAblation"
    />

    <!-- Ingestion Modal Dialog -->
    <IngestReportModal
      :is-open="isModalOpen"
      :loading="ticketsStore.createLoading"
      :error="ticketsStore.createError"
      @close="isModalOpen = false"
      @submit="handleCreateTicketSubmit"
    />
  </div>
</template>

<style scoped>
.tickets-view-v05 {
  padding: 1.5rem 2rem 3rem;
  max-width: 1440px;
  margin: 0 auto;
  display: flex;
  flex-direction: column;
  gap: 1.5rem;
}

/* Glass Panels */
.glass {
  background: rgba(255, 255, 255, 0.78);
  backdrop-filter: blur(20px);
  -webkit-backdrop-filter: blur(20px);
  border: 1px solid rgba(255, 255, 255, 0.9);
  border-radius: 1.25rem;
  box-shadow: 0 10px 30px -10px rgba(124, 196, 250, 0.2);
}

/* Page Hero Light Glassmorphism */
.st-hero-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 1.5rem;
  padding: 1.5rem 2rem;
  background: linear-gradient(110deg, rgba(255, 255, 255, 0.85), rgba(217, 227, 255, 0.72));
  border: 1px solid rgba(255, 255, 255, 0.92);
}

.hero-left {
  max-width: 720px;
}

.hero-eyebrow-row {
  display: flex;
  align-items: center;
  gap: 0.625rem;
  flex-wrap: wrap;
  margin-bottom: 0.5rem;
}

.eyebrow {
  font-size: 0.6875rem;
  letter-spacing: 0.1em;
  color: #4265b6;
  font-weight: 700;
  text-transform: uppercase;
}

.hero-badge {
  font-size: 0.6875rem;
  font-weight: 700;
  padding: 0.15rem 0.5rem;
  border-radius: 0.375rem;
  background: rgba(37, 99, 235, 0.08);
  color: #2563eb;
  border: 1px solid rgba(37, 99, 235, 0.15);
}

.hero-provenance-tag {
  font-size: 0.6875rem;
  font-weight: 600;
  padding: 0.15rem 0.5rem;
  border-radius: 0.375rem;
  background: rgba(132, 220, 232, 0.15);
  color: #0891b2;
  border: 1px solid rgba(132, 220, 232, 0.25);
}

.hero-title {
  font-size: 1.875rem;
  font-weight: 800;
  color: #0b1d43;
  letter-spacing: -0.02em;
  margin: 0 0 0.375rem;
  line-height: 1.2;
}

.hero-subtitle {
  font-size: 0.9375rem;
  color: #475569;
  line-height: 1.5;
  margin: 0 0 1rem;
}

.hero-actions {
  display: flex;
  align-items: center;
  gap: 0.75rem;
  flex-wrap: wrap;
}

.st-hero-btn {
  display: inline-flex;
  align-items: center;
  gap: 0.5rem;
  padding: 0.55rem 1.15rem;
  font-size: 0.8125rem;
  font-weight: 600;
  border-radius: 0.625rem;
  cursor: pointer;
  transition: all 0.2s cubic-bezier(0.4, 0, 0.2, 1);
  border: 1px solid transparent;
}

.st-hero-btn.primary-action {
  background: #2563eb;
  color: #ffffff;
  border-color: #2563eb;
  box-shadow: 0 4px 12px rgba(37, 99, 235, 0.25);
}

.st-hero-btn.primary-action:hover {
  background: #1d4ed8;
  transform: translateY(-1px);
  box-shadow: 0 6px 16px rgba(37, 99, 235, 0.35);
}

.st-hero-btn.secondary-action {
  background: #ffffff;
  color: #18365f;
  border: 1px solid #d4def0;
}

.st-hero-btn.secondary-action:hover {
  background: #f8faff;
  border-color: #b5c7e8;
  transform: translateY(-1px);
}

.st-hero-btn.outline-action {
  background: transparent;
  color: #2563eb;
  border: 1px solid rgba(37, 99, 235, 0.3);
}

.st-hero-btn.outline-action:hover {
  background: rgba(37, 99, 235, 0.05);
  border-color: #2563eb;
}

.hero-illustration {
  flex-shrink: 0;
  display: flex;
  align-items: center;
  justify-content: center;
}

.shield-svg {
  filter: drop-shadow(0 8px 16px rgba(37, 99, 235, 0.15));
}

/* 2x2 Row-Aligned CSS Grid for Charts */
.st-analytics-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 20px;
  align-items: stretch;
}

/* Responsive adjustments */
@media (max-width: 1024px) {
  .st-analytics-grid {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 768px) {
  .tickets-view-v05 {
    padding: 1rem;
    gap: 1rem;
  }

  .st-hero-banner {
    flex-direction: column;
    align-items: flex-start;
    padding: 1.25rem;
  }

  .hero-illustration {
    display: none;
  }

  .hero-actions {
    width: 100%;
  }
}
</style>
