<script setup lang="ts">
import { ref, onMounted, computed, watch } from 'vue';
import { useRouter, useRoute } from 'vue-router';
import {
  Network,
  GitCompare,
  Search,
  History,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  ExternalLink,
  Loader2,
  FileCode,
  Layers,
  ArrowRight,
  ShieldAlert,
  Info,
} from 'lucide-vue-next';

import PageHero from '@/components/common/PageHero.vue';
import PrimaryButton from '@/components/common/PrimaryButton.vue';
import SecondaryButton from '@/components/common/SecondaryButton.vue';
import PanelCard from '@/components/common/PanelCard.vue';
import StatusBadge from '@/components/common/StatusBadge.vue';
import CodeViewer from '@/components/common/CodeViewer.vue';
import ErrorPanel from '@/components/common/ErrorPanel.vue';
import LoadingSkeleton from '@/components/common/LoadingSkeleton.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import AblationTable from '@/components/research/AblationTable.vue';
import NoKgVsKgComparison from '@/components/research/NoKgVsKgComparison.vue';

import { useResearchStore, type ResearchTab } from '@/stores/research';

const router = useRouter();
const route = useRoute();
const store = useResearchStore();

// Local form inputs
const runIdInput = ref('');
const ticketIdInput = ref('');
const experimentIdInput = ref('');
const recentRunIds = ref<string[]>([]);

onMounted(() => {
  if (route.query.tab === 'ablation') {
    store.setActiveTab('ablation');
  } else if (route.query.tab === 'trace') {
    store.setActiveTab('trace');
  } else if (route.query.tab === 'comparison') {
    store.setActiveTab('comparison');
  }

  const qTicketId = (route.query.ticketId || route.query.ticket_id) as string | undefined;
  if (qTicketId && typeof qTicketId === 'string' && qTicketId.trim()) {
    ticketIdInput.value = qTicketId.trim();
  } else if (store.ablationTicketId) {
    ticketIdInput.value = store.ablationTicketId;
  }

  const qRunId = (route.query.runId || route.query.run_id) as string | undefined;
  if (qRunId && typeof qRunId === 'string' && qRunId.trim()) {
    runIdInput.value = qRunId.trim();
  }

  // Load recent run IDs from localStorage (read-only, IDs only, reusing B.7 key)
  try {
    const raw = localStorage.getItem('recent_run_ids');
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        recentRunIds.value = parsed.filter((id) => typeof id === 'string' && id.trim().length > 0).slice(0, 5);
      }
    }
  } catch {
    // Failsafe if localStorage is unavailable
  }

  if (store.experimentId) {
    experimentIdInput.value = store.experimentId;
  }
});

// Watch query changes reactively
watch(
  () => [route.query.tab, route.query.ticketId, route.query.ticket_id, route.query.runId, route.query.run_id],
  ([newTab, newTicketId, newTicket_id, newRunId, newRun_id]) => {
    if (newTab === 'ablation' || newTab === 'trace' || newTab === 'comparison') {
      store.setActiveTab(newTab);
    }
    const qTicket = (newTicketId || newTicket_id) as string | undefined;
    if (qTicket && typeof qTicket === 'string' && qTicket.trim()) {
      ticketIdInput.value = qTicket.trim();
    }
    const qRun = (newRunId || newRun_id) as string | undefined;
    if (qRun && typeof qRun === 'string' && qRun.trim()) {
      runIdInput.value = qRun.trim();
    }
  }
);

// Match ablation result to active ticket ID to prevent state confusion
const matchingAblation = computed(() => {
  const abl = store.ablation;
  if (!abl) return null;
  const currentTicket = ticketIdInput.value.trim().toLowerCase();
  if (!currentTicket) return abl;
  if (abl.ticket_id && abl.ticket_id.toLowerCase() === currentTicket) {
    return abl;
  }
  return null;
});

function handleInspectTrace(idToInspect?: string): void {
  const targetId = (idToInspect ?? runIdInput.value).trim();
  if (!targetId) return;
  router.push({
    name: 'research-trace-detail',
    params: { runId: targetId },
  });
}

async function handleRunAblation(): Promise<void> {
  const sanitizedTicket = ticketIdInput.value.trim();
  if (!sanitizedTicket || store.ablationRunning) return;

  const sanitizedExperiment = experimentIdInput.value.trim() || undefined;
  try {
    await store.runAblation(sanitizedTicket, sanitizedExperiment);
  } catch {
    // Store owns ablationError; ErrorPanel renders it
  }
}

const isUpstreamIdentical = computed(() => {
  return store.ablation?.evidence_difference?.upstream_retrieval_identical === true;
});

const isUpstreamDivergent = computed(() => {
  return store.ablation?.evidence_difference?.upstream_retrieval_identical === false;
});

const formattedEvidenceDiff = computed(() => {
  if (!store.ablation?.evidence_difference) return '';
  return JSON.stringify(store.ablation.evidence_difference, null, 2);
});
</script>

<template>
  <div class="research-workbench-container">
    <!-- Page Hero with Process Strip -->
    <PageHero
      eyebrow="RESEARCH OBSERVABILITY • PROVENANCE & ABLATION"
      title="Research Trace & Controlled Ablation"
      subtitle="Inspect persisted generation provenance and compare same-input Flat Retrieval against KG-Assisted execution."
      :icon="Network"
      :process-steps="['CTI Evidence', 'Hybrid Retrieval', 'Runtime KG', 'Evidence Fusion', 'Sigma']"
    >
      <template #metadata>
        <div class="hero-badge-group">
          <div class="hero-badge">
            <span class="badge-label">PERSISTED TRACE</span>
            <span class="badge-value text-cyan">AVAILABLE</span>
          </div>
          <div class="hero-badge">
            <span class="badge-label">CONTROLLED ABLATION</span>
            <span class="badge-value text-violet">SAME-INPUT</span>
          </div>
          <div class="hero-badge">
            <span class="badge-label">ACCESS</span>
            <span class="badge-value text-emerald">READ ONLY</span>
          </div>
        </div>
      </template>
    </PageHero>

    <!-- Mode Tabs Bar -->
    <div class="tabs-nav-bar glass-panel" role="tablist" aria-label="Research Workbench Mode">
      <button
        id="tab-trace"
        role="tab"
        class="tab-btn"
        :class="{ 'is-active': store.activeTab === 'trace' }"
        :aria-selected="store.activeTab === 'trace'"
        aria-controls="panel-trace"
        @click="store.setActiveTab('trace')"
      >
        <Network class="w-4 h-4 tab-icon" aria-hidden="true" />
        <span class="tab-label font-mono">Research Trace</span>
      </button>

      <button
        id="tab-ablation"
        role="tab"
        class="tab-btn"
        :class="{ 'is-active': store.activeTab === 'ablation' }"
        :aria-selected="store.activeTab === 'ablation'"
        aria-controls="panel-ablation"
        @click="store.setActiveTab('ablation')"
      >
        <GitCompare class="w-4 h-4 tab-icon" aria-hidden="true" />
        <span class="tab-label font-mono">Controlled Ablation</span>
      </button>

      <button
        id="tab-comparison"
        role="tab"
        class="tab-btn"
        :class="{ 'is-active': store.activeTab === 'comparison' }"
        :aria-selected="store.activeTab === 'comparison'"
        aria-controls="panel-comparison"
        data-testid="tab-btn-comparison"
        @click="store.setActiveTab('comparison')"
      >
        <Layers class="w-4 h-4 tab-icon" aria-hidden="true" />
        <span class="tab-label font-mono">No-KG vs KG Comparison</span>
      </button>
    </div>

    <!-- TAB 1: RESEARCH TRACE LOOKUP -->
    <section
      v-if="store.activeTab === 'trace'"
      id="panel-trace"
      role="tabpanel"
      aria-labelledby="tab-trace"
      class="tab-panel-content"
    >
      <!-- Trace Lookup Card -->
      <PanelCard
        title="Persisted Research Trace Lookup"
        description="Enter a generation run UUID to reconstruct its 12-stage provenance audit and KG traversal records."
        :icon="Search"
      >
        <div class="lookup-form">
          <div class="form-group">
            <label for="trace-run-id-input" class="form-label font-mono">
              GENERATION RUN ID
            </label>
            <div class="input-with-action">
              <input
                id="trace-run-id-input"
                v-model="runIdInput"
                type="text"
                class="text-input font-mono"
                placeholder="Enter Generation Run UUID (e.g., 6cb694b7-535c-5461-a920-b51bdeebd822)"
                @keyup.enter="handleInspectTrace()"
              />
              <PrimaryButton
                :disabled="!runIdInput.trim()"
                @click="handleInspectTrace()"
              >
                <Search class="w-4 h-4" aria-hidden="true" />
                <span>Inspect Research Trace</span>
              </PrimaryButton>
            </div>
          </div>

          <!-- Recent Run IDs Quick-Select -->
          <div v-if="recentRunIds.length > 0" class="recent-runs-wrap">
            <div class="recent-runs-label font-mono text-dim">
              <History class="w-3.5 h-3.5" aria-hidden="true" />
              <span>RECENT RUN IDENTIFIERS:</span>
            </div>
            <div class="recent-runs-list">
              <button
                v-for="recentId in recentRunIds"
                :key="recentId"
                type="button"
                class="recent-id-pill font-mono"
                @click="handleInspectTrace(recentId)"
              >
                {{ recentId }}
              </button>
            </div>
          </div>
        </div>
      </PanelCard>

      <!-- Empty State / Instructions -->
      <div class="trace-empty-panel glass-panel">
        <EmptyState
          title="Select a Generation Run ID"
          description="Select a generation run ID to inspect persisted research provenance. Reconstructs ST1/ST2, retrieval evidence, KG edges, fusion, and deterministic compilation."
          :icon="Network"
        />
      </div>
    </section>

    <!-- TAB 2: CONTROLLED ABLATION -->
    <section
      v-else-if="store.activeTab === 'ablation'"
      id="panel-ablation"
      role="tabpanel"
      aria-labelledby="tab-ablation"
      class="tab-panel-content"
    >
      <!-- Scientific Methodology Notice Bar -->
      <div class="ablation-methodology-banner glass-panel">
        <div class="banner-header font-mono">
          <Info class="w-4 h-4 text-cyan" aria-hidden="true" />
          <span class="banner-title text-cyan font-semibold">METHODOLOGICAL BOUNDARIES: A0 METHOD D vs A1 FLAT-RRF ABLATION</span>
        </div>
        <p class="banner-text font-mono text-xs text-secondary mt-1">
          This workbench evaluates pairwise ablation under matched input tickets and frozen retrieval budgets. The offline smoke test verifies pipeline engineering determinism; downstream causal evaluation is independently governed by protocol revision 2.
        </p>
      </div>

      <!-- Ablation Input Panel -->
      <PanelCard
        title="Execute Controlled Ablation"
        description="Executes a controlled comparative ablation comparing Flat Retrieval (No KG) against KG-Assisted pipeline for identical CTI input."
        :icon="GitCompare"
      >
        <div class="ablation-form">
          <div class="form-grid">
            <div class="form-group">
              <label for="ablation-ticket-id" class="form-label font-mono">
                TICKET IDENTIFIER (REQUIRED)
              </label>
              <input
                id="ablation-ticket-id"
                v-model="ticketIdInput"
                type="text"
                class="text-input font-mono"
                placeholder="Enter Ticket UUID or Identifier (e.g., ticket-st2-powershell)"
                :disabled="store.ablationRunning"
                @keyup.enter="handleRunAblation()"
              />
            </div>

            <div class="form-group">
              <label for="ablation-experiment-id" class="form-label font-mono">
                EXPERIMENT ID (OPTIONAL)
              </label>
              <input
                id="ablation-experiment-id"
                v-model="experimentIdInput"
                type="text"
                class="text-input font-mono"
                placeholder="Optional experiment ID (leave empty for backend default)"
                :disabled="store.ablationRunning"
                @keyup.enter="handleRunAblation()"
              />
            </div>
          </div>

          <div class="action-row">
            <PrimaryButton
              :disabled="!ticketIdInput.trim() || store.ablationRunning"
              @click="handleRunAblation()"
            >
              <Loader2 v-if="store.ablationRunning" class="w-4 h-4 animate-spin" aria-hidden="true" />
              <GitCompare v-else class="w-4 h-4" aria-hidden="true" />
              <span>{{ store.ablationRunning ? 'Running Controlled Ablation...' : 'Run Controlled Ablation' }}</span>
            </PrimaryButton>
          </div>
        </div>
      </PanelCard>

      <!-- Ablation Error Panel -->
      <ErrorPanel
        v-if="store.ablationError"
        title="Ablation Execution Request Failed"
        :error="store.ablationError"
        :on-retry="handleRunAblation"
      />

      <!-- Ablation Loading State -->
      <div v-if="store.ablationRunning" class="ablation-loading glass-panel">
        <LoadingSkeleton variant="table-row" :lines="6" />
      </div>

      <!-- Ablation Results -->
      <template v-else-if="store.ablation">
        <div
          v-if="ticketIdInput.trim() && store.ablation.ticket_id?.toLowerCase() !== ticketIdInput.trim().toLowerCase()"
          class="ablation-empty-panel glass-panel"
        >
          <EmptyState
            :title="`No ablation comparison recorded for ticket ${ticketIdInput.trim()}`"
            description="Click 'Run Controlled Ablation' to compare Flat Retrieval (No KG) against KG-Assisted pipeline for this ticket."
            :icon="GitCompare"
          />
        </div>
        <div v-else class="ablation-results-stream">
        <!-- Identity & Provenance Bar -->
        <div class="identity-bar glass-panel">
          <div class="identity-item">
            <span class="meta-label font-mono text-dim">EXPERIMENT ID:</span>
            <span class="meta-val font-mono text-bright">{{ store.ablation.experiment_id }}</span>
          </div>
          <div class="identity-item">
            <span class="meta-label font-mono text-dim">TICKET ID:</span>
            <span class="meta-val font-mono text-cyan">{{ store.ablation.ticket_id }}</span>
          </div>
          <div class="identity-item">
            <span class="meta-label font-mono text-dim">TICKET FINGERPRINT:</span>
            <span class="meta-val font-mono text-muted">{{ store.ablation.ticket_fingerprint }}</span>
          </div>
          <div class="identity-item">
            <span class="meta-label font-mono text-dim">PROVIDER MODE:</span>
            <span class="meta-val font-mono text-violet">{{ store.ablation.provider_mode }}</span>
          </div>
        </div>

        <!-- Cross-Links to Generation Runs -->
        <div class="cross-links-grid">
          <router-link
            :to="{ name: 'generation-run-detail', params: { runId: encodeURIComponent(store.ablation.flat_run_id) } }"
            class="run-link-card glass-panel"
          >
            <div class="run-link-info">
              <span class="run-arch-label font-mono text-violet">FLAT RETRIEVAL RUN:</span>
              <span class="run-id-val font-mono">{{ store.ablation.flat_run_id }}</span>
            </div>
            <ExternalLink class="w-4 h-4 text-dim" aria-hidden="true" />
          </router-link>

          <router-link
            :to="{ name: 'generation-run-detail', params: { runId: encodeURIComponent(store.ablation.kg_run_id) } }"
            class="run-link-card glass-panel"
          >
            <div class="run-link-info">
              <span class="run-arch-label font-mono text-cyan">KG-ASSISTED RUN:</span>
              <span class="run-id-val font-mono">{{ store.ablation.kg_run_id }}</span>
            </div>
            <ExternalLink class="w-4 h-4 text-dim" aria-hidden="true" />
          </router-link>
        </div>

        <!-- Upstream Retrieval Equality Callout -->
        <div v-if="isUpstreamIdentical" class="upstream-callout is-identical glass-panel">
          <div class="callout-header font-mono">
            <CheckCircle2 class="w-4 h-4 text-teal" aria-hidden="true" />
            <span class="callout-title text-teal font-semibold">Upstream Retrieval: IDENTICAL</span>
          </div>
          <p class="callout-text text-secondary">
            Flat and KG-Assisted runs used the same upstream retrieved evidence set according to the backend ablation result.
          </p>
        </div>
        <div v-else-if="isUpstreamDivergent" class="upstream-callout is-divergent glass-panel">
          <div class="callout-header font-mono">
            <AlertTriangle class="w-4 h-4 text-amber" aria-hidden="true" />
            <span class="callout-title text-amber font-semibold">Upstream Retrieval Diverged</span>
          </div>
          <p class="callout-text text-secondary">
            Flat and KG-Assisted runs did not use identical upstream evidence. Controlled comparison validity is compromised.
          </p>
        </div>

        <!-- Primary Comparative Ablation Table -->
        <AblationTable
          :flat-metrics="store.ablation.flat_metrics"
          :kg-metrics="store.ablation.kg_metrics"
          :evidence-difference="store.ablation.evidence_difference"
          :scientific-claims-supported="store.ablation.scientific_claims_supported"
          :scientific-claims-rejected="store.ablation.scientific_claims_rejected"
        />

        <!-- ATT&CK Technique Coverage Breakdown -->
        <PanelCard
          title="ATT&CK Technique Coverage"
          description="MITRE ATT&CK technique identifiers observed across architectures."
          :icon="Layers"
        >
          <div class="technique-coverage-grid">
            <div class="arch-technique-col">
              <div class="col-head font-mono text-dim">FLAT RETRIEVAL COVERAGE:</div>
              <div v-if="store.ablation.flat_metrics.attack_technique_coverage.length > 0" class="chip-wrap">
                <span
                  v-for="t in store.ablation.flat_metrics.attack_technique_coverage"
                  :key="t"
                  class="technique-chip font-mono text-cyan"
                >
                  {{ t }}
                </span>
              </div>
              <p v-else class="text-dim font-mono text-sm">None recorded</p>
            </div>

            <div class="arch-technique-col">
              <div class="col-head font-mono text-dim">KG-ASSISTED COVERAGE:</div>
              <div v-if="store.ablation.kg_metrics.attack_technique_coverage.length > 0" class="chip-wrap">
                <span
                  v-for="t in store.ablation.kg_metrics.attack_technique_coverage"
                  :key="t"
                  class="technique-chip font-mono text-violet"
                >
                  {{ t }}
                </span>
              </div>
              <p v-else class="text-dim font-mono text-sm">None recorded</p>
            </div>
          </div>
        </PanelCard>

        <!-- Evidence Difference Raw JSON Inspector -->
        <PanelCard
          title="Evidence Difference Analysis"
          description="Comparative delta metrics and relational differences recorded between pipelines."
          :icon="FileCode"
        >
          <div v-if="formattedEvidenceDiff" class="evidence-diff-wrap">
            <CodeViewer language="json" :content="formattedEvidenceDiff" />
          </div>
          <p v-else class="text-dim font-mono text-sm">No evidence difference recorded.</p>
        </PanelCard>

        <!-- Scientific Claims Grid (Supported vs Rejected) -->
        <div class="claims-panels-grid">
          <!-- Supported Claims -->
          <div class="claim-card supported-panel glass-panel">
            <div class="claim-panel-header">
              <CheckCircle2 class="w-5 h-5 text-green" aria-hidden="true" />
              <h4 class="claim-panel-title font-mono text-green">
                Supported Scientific Claims ({{ store.ablation.scientific_claims_supported.length }})
              </h4>
            </div>
            <ul v-if="store.ablation.scientific_claims_supported.length > 0" class="claim-list">
              <li
                v-for="(claim, idx) in store.ablation.scientific_claims_supported"
                :key="idx"
                class="claim-list-item text-primary"
              >
                {{ claim }}
              </li>
            </ul>
            <p v-else class="claim-empty-msg font-mono text-dim">
              No supported scientific claims recorded.
            </p>
          </div>

          <!-- Rejected Claims (First-Class Visibility) -->
          <div class="claim-card rejected-panel glass-panel">
            <div class="claim-panel-header">
              <XCircle class="w-5 h-5 text-red" aria-hidden="true" />
              <h4 class="claim-panel-title font-mono text-red">
                Rejected / Unsupported Claims ({{ store.ablation.scientific_claims_rejected.length }})
              </h4>
            </div>
            <ul v-if="store.ablation.scientific_claims_rejected.length > 0" class="claim-list">
              <li
                v-for="(claim, idx) in store.ablation.scientific_claims_rejected"
                :key="idx"
                class="claim-list-item text-secondary"
              >
                {{ claim }}
              </li>
            </ul>
            <p v-else class="claim-empty-msg font-mono text-dim">
              No rejected scientific claims recorded.
            </p>
          </div>
        </div>

        <!-- Scientific Summary Panel -->
        <PanelCard
          title="Ablation Scientific Summary"
          description="Authoritative comparative execution summary generated by the research ablation harness."
          :icon="GitCompare"
        >
          <div class="summary-content">
            <p v-if="store.ablation.summary && store.ablation.summary.trim()" class="summary-text text-primary">
              {{ store.ablation.summary }}
            </p>
            <p v-else class="summary-empty text-dim font-mono">
              No ablation summary recorded.
            </p>
          </div>
        </PanelCard>
        </div>
      </template>

      <!-- Ablation Empty State -->
      <div v-else class="ablation-empty-panel glass-panel">
        <EmptyState
          :title="ticketIdInput.trim() ? `No ablation comparison recorded for ticket ${ticketIdInput.trim()}` : 'Enter a Persisted Ticket ID'"
          :description="ticketIdInput.trim() ? 'Click \'Run Controlled Ablation\' to compare Flat Retrieval (No KG) against KG-Assisted pipeline for this ticket.' : 'Enter a persisted ticket ID to run the same-input Flat vs KG-Assisted comparison.'"
          :icon="GitCompare"
        />
      </div>
    </section>

    <!-- TAB 3: NO-KG VS KG-ASSISTED EVIDENCE COMPARISON -->
    <section
      v-else-if="store.activeTab === 'comparison'"
      id="panel-comparison"
      role="tabpanel"
      aria-labelledby="tab-comparison"
      class="tab-panel-content"
    >
      <NoKgVsKgComparison />
    </section>
  </div>
</template>

<style scoped>
.research-workbench-container {
  display: flex;
  flex-direction: column;
  gap: var(--space-xl);
}

.ablation-methodology-banner {
  padding: 10px 14px;
  border-radius: var(--radius-md);
  background: rgba(34, 211, 238, 0.06);
  border: 1px solid rgba(34, 211, 238, 0.25);
  margin-bottom: var(--space-md);
}

.banner-header {
  display: flex;
  align-items: center;
  gap: var(--space-xs);
}

.banner-title {
  font-size: 11px;
  letter-spacing: 0.05em;
}

.banner-text {
  line-height: 1.4;
}

.static-badge {
  font-size: 10px;
  font-weight: 600;
  padding: 3px 8px;
  border-radius: var(--radius-sm);
  background: rgba(139, 92, 246, 0.15);
  border: 1px solid rgba(139, 92, 246, 0.35);
  color: var(--color-primary-purple);
  letter-spacing: 0.05em;
}

/* Tabs Navigation Bar */
.tabs-nav-bar {
  display: flex;
  align-items: center;
  gap: var(--space-sm);
  padding: 6px 12px;
  border-radius: var(--radius-lg);
}

.tab-btn {
  display: flex;
  align-items: center;
  gap: var(--space-sm);
  padding: 8px 16px;
  border-radius: var(--radius-md);
  background: transparent;
  border: 1px solid transparent;
  color: var(--color-text-muted);
  cursor: pointer;
  transition: all var(--transition-fast);
}

.tab-btn:hover {
  color: var(--color-text-primary);
  background: var(--bg-surface-hover);
}

.tab-btn.is-active {
  color: var(--color-accent-cyan);
  background: rgba(34, 211, 238, 0.12);
  border-color: rgba(34, 211, 238, 0.4);
}

.tab-icon {
  flex-shrink: 0;
}

.tab-label {
  font-size: 13px;
  font-weight: 500;
}

.tab-panel-content {
  display: flex;
  flex-direction: column;
  gap: var(--space-xl);
}

/* Lookup Form */
.lookup-form {
  display: flex;
  flex-direction: column;
  gap: var(--space-md);
}

.form-group {
  display: flex;
  flex-direction: column;
  gap: var(--space-xs);
}

.form-label {
  font-size: 11px;
  color: var(--color-text-muted);
  font-weight: 600;
  letter-spacing: 0.05em;
}

.input-with-action {
  display: flex;
  gap: var(--space-sm);
  align-items: center;
}

.text-input {
  flex: 1;
  background: var(--bg-code);
  border: 1px solid var(--border-default);
  border-radius: var(--radius-md);
  padding: 10px 14px;
  color: var(--color-text-primary);
  font-size: 13px;
  transition: border-color var(--transition-fast);
}

.text-input:focus {
  outline: none;
  border-color: var(--color-primary-violet);
  box-shadow: 0 0 0 2px rgba(139, 92, 246, 0.2);
}

.text-input:disabled {
  opacity: 0.6;
  cursor: not-allowed;
}

/* Recent Runs */
.recent-runs-wrap {
  display: flex;
  flex-direction: column;
  gap: var(--space-xs);
  padding-top: var(--space-sm);
  border-top: 1px solid var(--border-subtle);
}

.recent-runs-label {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 10px;
}

.recent-runs-list {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.recent-id-pill {
  background: rgba(148, 163, 184, 0.08);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-sm);
  padding: 4px 8px;
  color: var(--color-text-secondary);
  font-size: 11px;
  cursor: pointer;
  transition: all var(--transition-fast);
}

.recent-id-pill:hover {
  background: rgba(34, 211, 238, 0.15);
  border-color: var(--color-accent-cyan);
  color: var(--color-accent-cyan);
}

/* Ablation Form */
.ablation-form {
  display: flex;
  flex-direction: column;
  gap: var(--space-md);
}

.form-grid {
  display: grid;
  grid-template-columns: 2fr 1fr;
  gap: var(--space-md);
}

.action-row {
  display: flex;
  justify-content: flex-end;
}

/* Results Stream */
.ablation-results-stream {
  display: flex;
  flex-direction: column;
  gap: var(--space-xl);
}

.identity-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--space-lg);
  padding: 14px 20px;
  border-radius: var(--radius-md);
}

.identity-item {
  display: flex;
  align-items: center;
  gap: var(--space-xs);
  font-size: 12px;
}

.cross-links-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: var(--space-md);
}

.run-link-card {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 14px 18px;
  border-radius: var(--radius-md);
  text-decoration: none;
  transition: all var(--transition-fast);
}

.run-link-card:hover {
  border-color: var(--border-highlight);
  background: var(--bg-surface-hover);
}

.run-link-info {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.run-arch-label {
  font-size: 10px;
  font-weight: 600;
}

.run-id-val {
  font-size: 13px;
  color: var(--color-text-primary);
}

/* Upstream Callouts */
.upstream-callout {
  padding: 14px 18px;
  border-radius: var(--radius-md);
  display: flex;
  flex-direction: column;
  gap: var(--space-xs);
}

.upstream-callout.is-identical {
  border-left: 3px solid var(--color-status-success);
  background: rgba(34, 197, 94, 0.05);
}

.upstream-callout.is-divergent {
  border-left: 3px solid var(--color-status-warning);
  background: rgba(245, 158, 11, 0.05);
}

.callout-header {
  display: flex;
  align-items: center;
  gap: var(--space-xs);
}

.callout-title {
  font-size: 13px;
}

.callout-text {
  font-size: 12px;
  line-height: 1.5;
}

/* Technique Coverage */
.technique-coverage-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: var(--space-lg);
}

.arch-technique-col {
  display: flex;
  flex-direction: column;
  gap: var(--space-xs);
}

.col-head {
  font-size: 11px;
  font-weight: 600;
}

.chip-wrap {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.technique-chip {
  padding: 3px 8px;
  border-radius: var(--radius-sm);
  background: rgba(148, 163, 184, 0.1);
  border: 1px solid var(--border-subtle);
  font-size: 11px;
}

/* Claims Grid */
.claims-panels-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: var(--space-lg);
}

.claim-card {
  padding: var(--space-lg);
  border-radius: var(--radius-lg);
  display: flex;
  flex-direction: column;
  gap: var(--space-md);
}

.supported-panel {
  border-top: 3px solid var(--color-status-success);
}

.rejected-panel {
  border-top: 3px solid var(--color-status-error);
}

.claim-panel-header {
  display: flex;
  align-items: center;
  gap: var(--space-xs);
}

.claim-panel-title {
  font-size: 13px;
  font-weight: 600;
}

.claim-list {
  display: flex;
  flex-direction: column;
  gap: var(--space-xs);
  padding-left: 18px;
}

.claim-list-item {
  font-size: 13px;
  line-height: 1.5;
}

.claim-empty-msg {
  font-size: 12px;
}

.summary-content {
  padding: 4px 0;
}

.summary-text {
  font-size: 13px;
  line-height: 1.6;
}

.summary-empty {
  font-size: 12px;
}

.trace-empty-panel,
.ablation-empty-panel,
.ablation-loading {
  padding: var(--space-2xl);
  border-radius: var(--radius-lg);
}

/* Utilities */
.text-cyan { color: var(--color-accent-cyan); }
.text-violet { color: var(--color-primary-violet); }
.text-bright { color: var(--color-text-bright); }
.text-green { color: var(--color-status-success); }
.text-red { color: var(--color-status-error); }
.text-teal { color: var(--color-accent-teal); }
.text-amber { color: var(--color-status-warning); }

@media (max-width: 1024px) {
  .form-grid {
    grid-template-columns: 1fr;
  }
  .cross-links-grid,
  .technique-coverage-grid,
  .claims-panels-grid {
    grid-template-columns: 1fr;
  }
}
</style>
