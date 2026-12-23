<script setup lang="ts">
/**
 * Dashboard (APP-4.3 Batch 1A): Story-First priority order
 *   1. Investigation launcher (one dominant CTA)
 *   2. Choose or continue an incident (backend authoritative case registry)
 *   3. Recent investigations & rule outputs (actual persisted runs)
 *   4. Operational overview (3 backend counts)
 *   5. Secondary research & system information (progressive disclosure)
 *
 * Relocated from the previous dashboard (nothing deleted from the codebase):
 *   Rule Statuses donut        -> /rules (catalog), counts remain in KPI 3
 *   Run Activity panel         -> /generation-runs, counts remain in KPI 2
 *   Latest Notifications       -> disclosure "System, activity & integrations" and /activity
 *   System Capabilities        -> same disclosure and /system
 *   Frozen benchmark / pySigma -> disclosure "Research benchmark & Sigma conformance", /evaluation, /research
 */
import { computed, nextTick, onMounted, ref } from 'vue';
import { useRouter } from 'vue-router';
import { useDashboardStore } from '@/stores/dashboard';
import { useSystemStore } from '@/stores/system';
import { useActiveInvestigationStore, GUIDED_START_CASE_SEED } from '@/stores/activeInvestigation';
import { caseService } from '@/services/caseService';
import { generationService } from '@/services/generationService';
import DisclosureSection from '@/components/common/DisclosureSection.vue';
import ErrorPanel from '@/components/common/ErrorPanel.vue';
import type { AuthoritativeCaseSummary } from '@/types/cases';
import type { GenerationRunResponse } from '@/types/generation';
import { formatCount, formatScientificMetric, formatTimestamp } from '@/utils/formatters';
import { ruleOutcome } from '@/utils/ruleValidation';

const NOT_AVAILABLE = 'NOT_AVAILABLE';

const router = useRouter();
const dashboardStore = useDashboardStore();
const systemStore = useSystemStore();
const activeStore = useActiveInvestigationStore();

const summary = computed(() => dashboardStore.summary);

// ---- Authoritative cases (backend registry) --------------------------------
const cases = ref<AuthoritativeCaseSummary[]>([]);
const casesLoading = ref(true);
const casesError = ref<string | null>(null);
const openingCaseId = ref<string | null>(null);
const openMessage = ref<string | null>(null);

async function loadCases(): Promise<void> {
  casesLoading.value = true;
  casesError.value = null;
  try {
    cases.value = await caseService.listAuthoritative();
  } catch (e) {
    cases.value = [];
    casesError.value = e instanceof Error ? e.message : 'Failed to load authoritative cases';
  } finally {
    casesLoading.value = false;
  }
}

// ---- Recent runs ------------------------------------------------------------
const recentRuns = ref<GenerationRunResponse[]>([]);
const runsLoading = ref(true);
const runsError = ref<string | null>(null);

async function loadRuns(): Promise<void> {
  runsLoading.value = true;
  runsError.value = null;
  try {
    const res = await generationService.listRuns({ limit: 5 });
    recentRuns.value = res.items.slice(0, 5);
  } catch (e) {
    recentRuns.value = [];
    runsError.value = e instanceof Error ? e.message : 'Failed to load generation runs';
  } finally {
    runsLoading.value = false;
  }
}

// ---- CTA state machine ------------------------------------------------------
type CtaState = 'A' | 'B' | 'C';
const ctaState = computed<CtaState>(() => {
  if (activeStore.isVerified) return 'B';
  if (activeStore.hasHints) return 'C';
  return 'A';
});

const guidedStartCase = computed<AuthoritativeCaseSummary | null>(() => {
  const withRun = cases.value.filter((c) => !!c.generation_run_id);
  return withRun.find((c) => c.case_id === GUIDED_START_CASE_SEED) ?? withRun[0] ?? null;
});

const canRetry = computed(
  () => activeStore.hasHints && ['UNRESOLVED', 'PARTIAL', 'ERROR'].includes(activeStore.resolution)
);

async function openAnalysis(c: AuthoritativeCaseSummary): Promise<void> {
  if (!c.generation_run_id) return;
  openMessage.value = null;
  openingCaseId.value = c.case_id;
  try {
    await activeStore.beginInvestigation({
      caseId: c.case_id,
      ticketId: c.ticket_id,
      runId: c.generation_run_id,
    });
    if (activeStore.runConfirmed) {
      router.push(activeStore.workspaceUrl);
    } else {
      openMessage.value = `Could not open "${c.title}": ${activeStore.reasons.join(' ') || 'verification incomplete.'}`;
    }
  } finally {
    openingCaseId.value = null;
  }
}

async function startInvestigation(): Promise<void> {
  if (casesLoading.value) await loadCases();
  const c = guidedStartCase.value;
  if (!c) {
    router.push('/cases');
    return;
  }
  await openAnalysis(c);
}

function resumeInvestigation(): void {
  router.push(activeStore.workspaceUrl);
}

function selectInvestigation(): void {
  router.push('/workspace');
}

async function switchInvestigation(): Promise<void> {
  openMessage.value = null;
  await nextTick();
  const heading = document.getElementById('choose-incident-h');
  heading?.focus();
  heading?.scrollIntoView?.({ block: 'start', behavior: 'smooth' });
}

function lineageLabel(c: AuthoritativeCaseSummary): { text: string; cls: string } {
  if (activeStore.hints.caseId === c.case_id) {
    if (activeStore.resolution === 'VERIFIED') return { text: 'Lineage verified', cls: 'ok' };
    if (activeStore.resolution === 'INVALID') return { text: 'Lineage INVALID', cls: 'bad' };
    if (activeStore.resolution === 'ERROR') return { text: 'Verification ERROR', cls: 'bad' };
    if (activeStore.resolution === 'PARTIAL') return { text: 'Lineage PARTIAL', cls: 'warn' };
    if (activeStore.resolution === 'VERIFYING') return { text: 'Verifying…', cls: 'warn' };
  }
  if (c.generation_run_id && c.rule_id) return { text: 'Run and rule recorded', cls: '' };
  if (c.generation_run_id) return { text: 'Run recorded, no rule', cls: 'warn' };
  return { text: 'No persisted run', cls: 'warn' };
}

// ---- Runs table helpers ------------------------------------------------------
function runArchitecture(run: GenerationRunResponse): string {
  return run.generation_architecture || run.mode || NOT_AVAILABLE;
}

function statusChipClass(status?: string | null): string {
  if (status === 'COMPLETED') return 'ok';
  if (status === 'FAILED') return 'bad';
  if (status === 'RUNNING') return 'warn';
  return '';
}

function runWhen(run: GenerationRunResponse): string {
  const iso = run.completed_at || run.started_at;
  return iso ? formatTimestamp(iso) : NOT_AVAILABLE;
}

function runUrl(run: GenerationRunResponse): string {
  const qs = new URLSearchParams();
  if (run.authoritative_case_id) qs.set('caseId', run.authoritative_case_id);
  if (run.ticket_business_id) qs.set('ticketId', run.ticket_business_id);
  const q = qs.toString();
  return `/generation-runs/${encodeURIComponent(run.id)}${q ? `?${q}` : ''}`;
}

// ---- KPI (backend counts only) -----------------------------------------------
function count(v: number | null | undefined): string {
  return v === null || v === undefined ? NOT_AVAILABLE : formatCount(v);
}

const app = computed(() => summary.value?.application ?? null);
const bench = computed(() => summary.value?.controlled_benchmark ?? null);
const conformance = computed(() => summary.value?.sigma_conformance ?? null);

function metric(v: number | null | undefined): string {
  return v === null || v === undefined ? '—' : formatScientificMetric(v, 4);
}

function pct(v: number | null | undefined): string {
  return v === null || v === undefined ? NOT_AVAILABLE : `${(v * 100).toFixed(1)}%`;
}

const CAPABILITY_LABELS: Record<string, string> = {
  retrieval: 'Retrieval',
  knowledge_graph: 'Knowledge graph',
  grounding_adapter: 'Grounding adapter',
  llm_drafting: 'LLM drafting',
  webhooks: 'Webhooks',
};

const capabilityEntries = computed(() => {
  const comps = systemStore.capabilities?.components;
  if (!comps) return [] as [string, string][];
  return Object.entries(comps).map(
    ([k, v]) => [CAPABILITY_LABELS[k] ?? k.replace(/_/g, ' '), v ? String(v) : NOT_AVAILABLE] as [string, string]
  );
});

const recentActivity = computed(() => dashboardStore.activity.slice(0, 4));

// ---- Manual refresh (preserved capability) -----------------------------------
const isManualRefreshing = ref(false);
const isRefreshDisabled = computed(
  () =>
    isManualRefreshing.value ||
    dashboardStore.summaryLoading ||
    dashboardStore.activityLoading ||
    dashboardStore.isRefreshing ||
    systemStore.capabilitiesLoading
);

async function handleRefresh(): Promise<void> {
  if (isManualRefreshing.value) return;
  isManualRefreshing.value = true;
  try {
    await Promise.allSettled([
      dashboardStore.refreshDashboard(),
      systemStore.loadCapabilities(),
      loadCases(),
      loadRuns(),
    ]);
  } finally {
    isManualRefreshing.value = false;
  }
}

onMounted(async () => {
  const tasks: Promise<unknown>[] = [
    dashboardStore.loadSummary(),
    dashboardStore.loadActivity(),
    loadCases(),
    loadRuns(),
  ];
  if (!systemStore.capabilities && !systemStore.capabilitiesLoading) {
    tasks.push(systemStore.loadCapabilities());
  }
  if (activeStore.hasHints && ['UNRESOLVED', 'ERROR'].includes(activeStore.resolution)) {
    tasks.push(activeStore.verify());
  }
  await Promise.allSettled(tasks);
});
</script>

<template>
  <div class="view-container sf-page dashboard-page" data-testid="dashboard-page">
    <!-- SECTION 1: Investigation launcher (single compact intro, single dominant CTA) -->
    <section class="launcher sf-card" aria-labelledby="dashboard-h1" data-testid="launcher">
      <div class="launcher-text">
        <p class="sf-eyebrow">SigmaGen / Detection Engineering</p>
        <h1 id="dashboard-h1" class="sf-h1">Analyze Incidents. Generate Detection Rules.</h1>
        <p class="sf-lead">
          Trace a security incident through grounded retrieval and knowledge-graph context to a validated Sigma rule.
        </p>
      </div>

      <div class="launcher-actions">
        <div class="sf-actions" data-testid="cta-group" :data-cta-state="ctaState">
          <template v-if="ctaState === 'A'">
            <button type="button" class="sf-btn-primary" data-testid="cta-primary" @click="startInvestigation">
              Start Investigation
            </button>
            <button type="button" class="sf-btn-secondary" @click="router.push('/cases')">
              Explore Benchmark Cases
            </button>
          </template>
          <template v-else-if="ctaState === 'B'">
            <button type="button" class="sf-btn-primary" data-testid="cta-primary" @click="resumeInvestigation">
              Resume Investigation
            </button>
            <button type="button" class="sf-btn-secondary" data-testid="cta-switch" @click="switchInvestigation">
              Switch Investigation
            </button>
            <button type="button" class="sf-btn-text sf-subtle-link" @click="router.push('/cases')">
              Browse Cases
            </button>
          </template>
          <template v-else>
            <button type="button" class="sf-btn-primary" data-testid="cta-primary" @click="selectInvestigation">
              Select Investigation
            </button>
            <button
              v-if="canRetry"
              type="button"
              class="sf-btn-secondary"
              data-testid="cta-retry"
              @click="activeStore.verify()"
            >
              Retry verification
            </button>
            <button type="button" class="sf-btn-secondary" @click="router.push('/cases')">
              Explore Benchmark Cases
            </button>
          </template>
        </div>

        <p v-if="ctaState === 'A' && guidedStartCase" class="sf-meta" data-testid="cta-hint">
          Starts with: {{ guidedStartCase.title }}
        </p>
        <p v-else-if="ctaState === 'B'" class="sf-meta" data-testid="verified-strip">
          Verified: <strong>{{ activeStore.displayTitle }}</strong>
          <template v-if="activeStore.facts.ticketBusinessId"> · {{ activeStore.facts.ticketBusinessId }}</template>
          · stage {{ activeStore.facts.currentStage || NOT_AVAILABLE }}
          · architecture {{ activeStore.architectureDisplay }}
          · provider {{ activeStore.providerDisplay }}
        </p>
        <p
          v-else-if="ctaState === 'C'"
          class="sf-meta"
          :role="activeStore.resolution === 'VERIFYING' ? 'status' : 'alert'"
          data-testid="unresolved-note"
        >
          <template v-if="activeStore.resolution === 'VERIFYING'">Verifying saved investigation against the backend…</template>
          <template v-else>
            Saved investigation context is {{ activeStore.resolution }}. {{ activeStore.reasons[0] }}
          </template>
        </p>
      </div>
    </section>

    <!-- SECTION 2: Choose or continue an incident -->
    <section class="sf-section" aria-labelledby="choose-incident-h" data-testid="cases-section">
      <div class="sf-section-head">
        <h2 id="choose-incident-h" class="sf-h2" tabindex="-1">Choose an incident</h2>
        <span class="sf-meta">Authoritative benchmark cases · source: case registry API</span>
      </div>

      <p v-if="openMessage" class="sf-notice bad" role="alert" data-testid="open-message">{{ openMessage }}</p>

      <p v-if="casesLoading" class="sf-meta" role="status">Loading authoritative cases…</p>
      <div v-else-if="casesError" class="sf-notice bad" role="alert" data-testid="cases-error">
        Authoritative cases are {{ NOT_AVAILABLE }}: {{ casesError }}
        <button type="button" class="sf-btn-secondary" @click="loadCases">Retry</button>
      </div>
      <div v-else-if="cases.length === 0" class="sf-notice" data-testid="cases-empty">
        The backend lists no authoritative cases.
      </div>
      <div v-else class="sf-card sf-table-wrap">
        <table class="sf-table" aria-label="Authoritative benchmark cases">
          <thead>
            <tr>
              <th scope="col">Incident</th>
              <th scope="col">Lineage</th>
              <th scope="col"><span class="sr-only">Action</span></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="c in cases" :key="c.case_id" :class="{ 'is-selected': activeStore.hints.caseId === c.case_id }" data-testid="case-row">
              <td>
                <span class="sf-title-cell">{{ c.title }}</span>
                <span class="sf-meta case-meta">{{ c.ticket_id }} · {{ c.severity }}</span>
              </td>
              <td>
                <span class="sf-chip" :class="lineageLabel(c).cls">{{ lineageLabel(c).text }}</span>
              </td>
              <td class="cell-action">
                <button
                  v-if="c.generation_run_id"
                  type="button"
                  class="sf-btn-link"
                  :disabled="openingCaseId === c.case_id"
                  :aria-label="`Open Analysis for ${c.title}`"
                  @click="openAnalysis(c)"
                >
                  {{ openingCaseId === c.case_id ? 'Verifying…' : 'Open Analysis' }}
                </button>
                <RouterLink v-else class="sf-btn-link" to="/cases" :aria-label="`Project ${c.title} in Benchmark Library`">
                  Project in Library
                </RouterLink>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- SECTION 3: Recent investigations & rule outputs -->
    <section class="sf-section" aria-labelledby="recent-runs-h" data-testid="recent-runs-section">
      <div class="sf-section-head">
        <h2 id="recent-runs-h" class="sf-h2">Recent investigations &amp; rule outputs</h2>
        <RouterLink class="sf-btn-link" to="/generation-runs">View all</RouterLink>
      </div>

      <p v-if="runsLoading" class="sf-meta" role="status">Loading recent runs…</p>
      <div v-else-if="runsError" class="sf-notice bad" role="alert" data-testid="runs-error">
        Recent runs are {{ NOT_AVAILABLE }}: {{ runsError }}
        <button type="button" class="sf-btn-secondary" @click="loadRuns">Retry</button>
      </div>
      <p v-else-if="recentRuns.length === 0" class="sf-meta" data-testid="runs-empty">
        No generation runs are recorded yet.
      </p>
      <div v-else class="sf-card sf-table-wrap">
        <table class="sf-table" aria-label="Recent generation runs">
          <thead>
            <tr>
              <th scope="col">Incident</th>
              <th scope="col">Run status</th>
              <th scope="col">Architecture</th>
              <th scope="col">Rule outcome</th>
              <th scope="col">Last recorded</th>
              <th scope="col"><span class="sr-only">Action</span></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="run in recentRuns" :key="run.id" :class="{ 'is-selected': activeStore.facts.runId === run.id }" data-testid="run-row">
              <td>
                <span class="sf-title-cell">{{ run.ticket_title || run.ticket_business_id || NOT_AVAILABLE }}</span>
                <span v-if="run.ticket_business_id" class="sf-meta case-meta">{{ run.ticket_business_id }}</span>
              </td>
              <td>
                <span class="sf-chip" :class="statusChipClass(run.status)">{{ run.status }}</span>
                <span class="sf-meta case-meta">{{ run.current_stage }}</span>
              </td>
              <td class="sf-meta font-mono">{{ runArchitecture(run) }}</td>
              <td>
                <RouterLink
                  v-if="ruleOutcome(run).link"
                  :to="ruleOutcome(run).link!"
                  class="rule-link"
                  :class="ruleOutcome(run).cls"
                  data-testid="rule-outcome-link"
                >
                  <span class="rule-indicator-dot" :class="ruleOutcome(run).dotCls" aria-hidden="true"></span>
                  <span>{{ ruleOutcome(run).text }}</span>
                </RouterLink>
                <span v-else class="sf-meta rule-link-none" data-testid="rule-outcome-none">
                  {{ ruleOutcome(run).text }}
                </span>
              </td>
              <td class="sf-meta">{{ runWhen(run) }}</td>
              <td class="cell-action">
                <RouterLink
                  class="sf-btn-link"
                  :to="runUrl(run)"
                  :aria-label="`Open run for ${run.ticket_title || run.ticket_business_id || run.id}`"
                >
                  Open
                </RouterLink>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- SECTION 4: Operational overview (backend counts only) -->
    <section class="sf-section" aria-labelledby="overview-h" data-testid="kpi-section">
      <div class="sf-section-head">
        <h2 id="overview-h" class="sf-h2">Operational overview</h2>
        <span class="sf-meta">Counts from GET /api/v1/dashboard/summary</span>
        <button
          type="button"
          class="sf-btn-secondary"
          :class="{ 'is-loading': isManualRefreshing }"
          :disabled="isRefreshDisabled"
          aria-label="Refresh Dashboard Data"
          @click="handleRefresh"
        >
          Refresh data
        </button>
      </div>

      <ErrorPanel
        v-if="dashboardStore.summaryError && !summary"
        title="Dashboard Summary Unavailable"
        :error="dashboardStore.summaryError"
        retryable
        data-testid="summary-error"
        @retry="dashboardStore.loadSummary"
      />

      <div class="kpi-row">
        <div class="sf-card kpi kpi-accent-cyan" data-testid="kpi-incidents">
          <div class="kpi-header">
            <span class="sf-meta">Security incidents (tickets)</span>
            <span class="kpi-tag font-mono">INGESTED</span>
          </div>
          <span class="sf-value">{{ count(app?.ticket_count) }}</span>
          <span class="sf-meta">Ingested in the backend</span>
        </div>
        <div class="sf-card kpi kpi-accent-violet" data-testid="kpi-runs">
          <div class="kpi-header">
            <span class="sf-meta">Generation runs</span>
            <span class="kpi-tag font-mono">PIPELINE</span>
          </div>
          <span class="sf-value">{{ count(app?.generation_run_count) }}</span>
          <span class="sf-meta">
            {{ count(app?.completed_generation_count) }} completed · {{ count(app?.failed_generation_count) }} failed
          </span>
        </div>
        <div class="sf-card kpi kpi-accent-emerald" data-testid="kpi-rules">
          <div class="kpi-header">
            <span class="sf-meta">Active Sigma rules (catalog status)</span>
            <span class="kpi-tag font-mono">VALIDATED</span>
          </div>
          <span class="sf-value">{{ count(app?.active_rule_count) }}</span>
          <span class="sf-meta">
            of {{ count(app?.rule_count) }} catalogued · not a deployment claim
          </span>
        </div>
      </div>
    </section>

    <!-- SECTION 5: Secondary research & system information -->
    <section class="sf-section" aria-label="Research and system details" data-testid="secondary-section">
      <DisclosureSection
        id="research-disclosure"
        title="Research benchmark & Sigma conformance"
        summary="Controlled benchmark metrics, scope and limitations"
      >
        <div class="research-grid">
          <div data-testid="benchmark-block">
            <h3 class="sf-title-cell">Controlled benchmark</h3>
            <template v-if="bench">
              <p class="sf-meta">
                Scope: {{ bench.scope || NOT_AVAILABLE }} · checkpoint
                <span class="sf-id">{{ bench.research_checkpoint || NOT_AVAILABLE }}</span>
              </p>
              <dl class="metric-list">
                <div><dt>Macro Precision</dt><dd>{{ metric(bench.macro_precision) }}</dd></div>
                <div><dt>Macro Recall</dt><dd>{{ metric(bench.macro_recall) }}</dd></div>
                <div><dt>Macro F1</dt><dd data-testid="macro-f1">{{ metric(bench.macro_f1) }}</dd></div>
                <div><dt>Macro FPR</dt><dd>{{ metric(bench.macro_fpr) }}</dd></div>
              </dl>
              <p class="sf-meta">
                Leakage status: {{ bench.leakage_status || NOT_AVAILABLE }} · verdict: {{ bench.verdict || NOT_AVAILABLE }}
              </p>
              <p v-if="bench.note" class="sf-meta">{{ bench.note }}</p>
              <p class="sf-meta">
                These macro metrics belong only to the benchmark scope named above. They are not per-case results,
                not live-LLM results and not a global operational KPI.
              </p>
            </template>
            <p v-else class="sf-meta">{{ NOT_AVAILABLE }}</p>
          </div>

          <div data-testid="conformance-block">
            <h3 class="sf-title-cell">pySigma conformance</h3>
            <template v-if="conformance">
              <p class="sf-meta">Scope: {{ conformance.scope || NOT_AVAILABLE }}</p>
              <dl class="metric-list">
                <div><dt>pySigma parse rate</dt><dd>{{ pct(conformance.pysigma_parse_rate) }}</dd></div>
                <div><dt>JSON schema valid</dt><dd>{{ pct(conformance.json_schema_valid_rate) }}</dd></div>
                <div><dt>Overall status</dt><dd>{{ conformance.overall_status || NOT_AVAILABLE }}</dd></div>
              </dl>
              <p class="sf-meta">
                Syntax and schema conformance only. It does not measure runtime detection effectiveness or operational deployment status.
              </p>
            </template>
            <p v-else class="sf-meta">{{ NOT_AVAILABLE }}</p>
          </div>
        </div>
        <div class="sf-actions disclosure-links">
          <RouterLink class="sf-btn-link" to="/evaluation">Replay &amp; Evaluation</RouterLink>
          <RouterLink class="sf-btn-link" to="/research">Research Experiments</RouterLink>
          <RouterLink class="sf-btn-link" to="/rules">Detection Rules</RouterLink>
        </div>
      </DisclosureSection>

      <DisclosureSection
        id="system-disclosure"
        title="System, activity & integrations"
        summary="Capabilities, recent webhook events, notifications"
      >
        <div class="research-grid">
          <div data-testid="capabilities-block">
            <h3 class="sf-title-cell">System capabilities</h3>
            <p v-if="capabilityEntries.length === 0" class="sf-meta">{{ NOT_AVAILABLE }}</p>
            <ul v-else class="plain-list">
              <li v-for="[name, status] in capabilityEntries" :key="name" class="sf-meta">
                {{ name }}: <strong>{{ status }}</strong>
              </li>
            </ul>
          </div>
          <div data-testid="activity-block">
            <h3 class="sf-title-cell">Recent event deliveries</h3>
            <ErrorPanel
              v-if="dashboardStore.activityError"
              title="Activity Load Error"
              :error="dashboardStore.activityError"
              retryable
              @retry="dashboardStore.loadActivity"
            />
            <template v-else>
              <p class="sf-meta">Recorded outbound deliveries: {{ count(dashboardStore.activityTotal) }}</p>
              <p v-if="recentActivity.length === 0" class="sf-meta">No lifecycle notifications recorded.</p>
              <ul v-else class="plain-list">
                <li v-for="item in recentActivity" :key="item.id" class="sf-meta">
                  {{ item.event_type }} · {{ item.delivery_status }} · {{ formatTimestamp(item.created_at) }}
                </li>
              </ul>
            </template>
          </div>
        </div>
        <div class="sf-actions disclosure-links">
          <RouterLink class="sf-btn-link" to="/activity">Activity &amp; Notifications</RouterLink>
          <RouterLink class="sf-btn-link" to="/webhooks">Webhooks</RouterLink>
          <RouterLink class="sf-btn-link" to="/system">System Status</RouterLink>
        </div>
      </DisclosureSection>
    </section>
  </div>
</template>

<style scoped>
.dashboard-page {
  max-width: 1280px;
}

.launcher {
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding: 18px 22px;
  border-left: 3px solid #8B5CF6;
  background: linear-gradient(135deg, rgba(139, 92, 246, 0.08) 0%, rgba(15, 23, 42, 0.88) 60%);
}

.launcher-text {
  min-width: 0;
}

.launcher-actions {
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-width: 0;
}

.case-meta {
  display: block;
}

.cell-action {
  text-align: right;
  white-space: nowrap;
}

.rule-link {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 13.5px;
  text-decoration: none;
}

.rule-link-verified {
  color: #34D399;
}

.rule-link-verified:hover {
  text-decoration: underline;
  color: #6EE7B7;
}

.rule-link-failed {
  color: #FB7185;
}

.rule-link-failed:hover {
  text-decoration: underline;
  color: #FDA4AF;
}

.rule-link-recorded {
  color: #22D3EE;
}

.rule-link-recorded:hover {
  text-decoration: underline;
  color: #67E8F9;
}

.rule-indicator-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  display: inline-block;
  flex-shrink: 0;
}

.rule-indicator-dot.dot-verified {
  background-color: #34D399;
  box-shadow: 0 0 6px rgba(52, 211, 153, 0.4);
}

.rule-indicator-dot.dot-failed {
  background-color: #FB7185;
  box-shadow: 0 0 6px rgba(251, 113, 133, 0.4);
}

.rule-indicator-dot.dot-recorded {
  background-color: #94A3B8;
}

.rule-link-none {
  color: #64748B;
}

.kpi-row {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 14px;
}

.kpi {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.kpi-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 2px;
}

.kpi-tag {
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.06em;
  padding: 2px 6px;
  border-radius: 3px;
  background: rgba(255, 255, 255, 0.06);
  color: #94A3B8;
}

.kpi-accent-cyan {
  border-top: 2px solid #22D3EE;
}

.kpi-accent-cyan .kpi-tag {
  color: #22D3EE;
  background: rgba(34, 211, 238, 0.1);
}

.kpi-accent-violet {
  border-top: 2px solid #8B5CF6;
}

.kpi-accent-violet .kpi-tag {
  color: #A78BFA;
  background: rgba(139, 92, 246, 0.1);
}

.kpi-accent-emerald {
  border-top: 2px solid #34D399;
}

.kpi-accent-emerald .kpi-tag {
  color: #34D399;
  background: rgba(52, 211, 153, 0.1);
}

.kpi .sf-value {
  font-size: 28px;
  font-weight: 700;
  line-height: 1.1;
  color: #F8FAFC;
  letter-spacing: -0.02em;
}

.research-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
  gap: 20px;
}

.research-grid > div {
  min-width: 0;
}

.metric-list {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
  gap: 8px 16px;
  margin: 10px 0;
}

.metric-list dt {
  font-size: 13px;
  color: #A8B3C7;
}

.metric-list dd {
  margin: 2px 0 0;
  font-size: 18px;
  font-weight: 700;
  color: #F8FAFC;
}

.plain-list {
  list-style: none;
  margin: 8px 0 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.disclosure-links {
  margin-top: 14px;
}

.sf-subtle-link {
  background: none;
  border: none;
  color: #94A3B8;
  font-size: 13px;
  cursor: pointer;
  padding: 6px 10px;
  text-decoration: underline;
  text-underline-offset: 3px;
  transition: color 0.15s ease;
  white-space: nowrap;
}

.sf-subtle-link:hover {
  color: #E2E8F0;
}

@media (min-width: 900px) {
  .launcher {
    flex-direction: row;
    align-items: center;
    justify-content: space-between;
    gap: 28px;
  }

  .launcher-text {
    flex: 1 1 52%;
  }

  .launcher-actions {
    flex: 1 1 48%;
    align-items: flex-end;
  }

  .launcher-actions .sf-actions {
    justify-content: flex-end;
    flex-wrap: nowrap;
    gap: 10px;
  }

  .launcher-actions p {
    text-align: right;
  }
}

@media (max-width: 640px) {
  .launcher {
    padding: 14px 16px;
  }
  .launcher-actions .sf-actions {
    flex-direction: column;
    align-items: stretch;
    width: 100%;
    gap: 8px;
  }
  .launcher-actions .sf-btn-primary,
  .launcher-actions .sf-btn-secondary {
    width: 100%;
    text-align: center;
    justify-content: center;
  }
  .launcher-actions .sf-subtle-link {
    width: 100%;
    text-align: center;
    padding: 6px;
    font-size: 12px;
  }
}
</style>
