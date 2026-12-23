<script setup lang="ts">
/**
 * SIGMAGEN — PHASE 4 DASHBOARD COMPLETE VISUAL REDESIGN
 * Design Style: Light Glassmorphism (A+B+C Executive & Research Demonstrator)
 *
 * Section Hierarchy:
 *   Section A: Top Header Bar & Hero Banner (Launchpad & Dominant Primary CTA)
 *   Section B: Four Operational KPI Cards (Tickets, Runs, Rules, Benchmark Cases)
 *   Section C: Authoritative Benchmark Cases (3 Representative Research Cards)
 *   Section D: Pipeline Overview (12 Stages) & Execution Donut
 *   Section E: Recent Generation Runs Table (Live Runs from Backend)
 *   Section F: System Status & Capabilities (2x2 Glass Cards)
 *   Section G: Research Benchmark (Controlled / Frozen Artifact)
 *   Section H: System Events & Outbound Webhook Journal (Demonstrator Mode)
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
import DetectionWorkflow from '@/components/dashboard/DetectionWorkflow.vue';
import GenerationOutcomesChart from '@/components/dashboard/GenerationOutcomesChart.vue';
import type { AuthoritativeCaseSummary } from '@/types/cases';
import type { GenerationRunResponse } from '@/types/generation';
import { formatCount, formatScientificMetric, formatTimestamp } from '@/utils/formatters';
import { getRunStatusPresentation } from '@/utils/executionPresentation';
import { ruleOutcome } from '@/utils/ruleValidation';
import {
  Folder,
  Play,
  ShieldCheck,
  Layers,
  Crosshair,
  Laptop,
  Calendar,
  Network,
  Database,
  Eye,
  Check,
  X,
  AlertTriangle,
  HelpCircle,
  FlaskConical,
  Radio,
  Info,
  Menu,
  Bell,
  User,
  ArrowRight,
  Code2,
  Share2,
  FileText,
  RotateCw,
} from 'lucide-vue-next';

const emit = defineEmits<{
  (e: 'open-mobile-sidebar'): void;
  (e: 'open-command-palette'): void;
}>();

const NOT_AVAILABLE = 'NOT_AVAILABLE';

const router = useRouter();
const dashboardStore = useDashboardStore();
const systemStore = useSystemStore();
const activeStore = useActiveInvestigationStore();

const summary = computed(() => dashboardStore.summary);
const app = computed(() => summary.value?.application ?? null);
const bench = computed(() => summary.value?.controlled_benchmark ?? null);
const conformance = computed(() => summary.value?.sigma_conformance ?? null);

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

// 3 Canonical benchmark cases for showcase
const benchmarkCases = computed(() => {
  if (cases.value.length >= 3) {
    return cases.value.slice(0, 3);
  }
  return cases.value;
});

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

function formatRunId(id: string): string {
  if (!id) return NOT_AVAILABLE;
  if (id.length <= 10) return id.toUpperCase();
  return id.slice(0, 8).toUpperCase();
}

function runWhen(run: GenerationRunResponse): string {
  const iso = run.started_at || run.completed_at;
  return iso ? formatTimestamp(iso) : NOT_AVAILABLE;
}

function runUrl(run: GenerationRunResponse): string {
  const qs = new URLSearchParams();
  if (run.authoritative_case_id) qs.set('caseId', run.authoritative_case_id);
  if (run.ticket_business_id) qs.set('ticketId', run.ticket_business_id);
  const q = qs.toString();
  return `/generation-runs/${encodeURIComponent(run.id)}${q ? `?${q}` : ''}`;
}

// ---- Formatting helpers -----------------------------------------------------
function count(v: number | null | undefined): string {
  return v === null || v === undefined ? NOT_AVAILABLE : formatCount(v);
}

function metric(v: number | null | undefined): string {
  return v === null || v === undefined ? '—' : formatScientificMetric(v, 4);
}

function pct(v: number | null | undefined): string {
  return v === null || v === undefined ? NOT_AVAILABLE : `${(v * 100).toFixed(1)}%`;
}

// Donut calculation for Pipeline Runs (unify COMPLETED + SUCCEEDED under Successful)
const totalRunsCount = computed(() => app.value?.generation_run_count ?? 0);
const completedRunsCount = computed(
  () =>
    app.value?.successful_generation_count ??
    ((app.value?.completed_generation_count ?? 0) + (app.value?.succeeded_generation_count ?? 0))
);
const failedRunsCount = computed(() => app.value?.failed_generation_count ?? 0);
const abstainedRunsCount = computed(() => app.value?.abstained_generation_count ?? 0);
const runningRunsCount = computed(() => app.value?.running_generation_count ?? 0);
const otherRunsCount = computed(() =>
  Math.max(0, totalRunsCount.value - completedRunsCount.value - failedRunsCount.value - abstainedRunsCount.value - runningRunsCount.value)
);

// Ticket severity breakdown from live backend aggregation
const ticketSeverityCounts = computed(() => {
  const sev = dashboardStore.summary?.ticket_severity_counts;
  return {
    high: sev?.high ?? null,
    medium: sev?.medium ?? null,
    critical: sev?.critical ?? null,
  };
});

const operationalConformancePct = computed(() => {
  const conf = dashboardStore.summary?.operational_conformance;
  if (!conf || conf.denominator === 0 || conf.rate === null || conf.rate === undefined) {
    return 'N/A';
  }
  return `${(conf.rate * 100).toFixed(0)}%`;
});

const operationalConformanceTitle = computed(() => {
  const conf = dashboardStore.summary?.operational_conformance;
  if (!conf || conf.denominator === 0) {
    return 'No catalogued rules available to compute operational conformance';
  }
  return `Operational rule validation conformance: ${conf.numerator} / ${conf.denominator} rules verified (pySigma + schema)`;
});

const completedPercent = computed(() => {
  if (!totalRunsCount.value) return '0%';
  return `${((completedRunsCount.value / totalRunsCount.value) * 100).toFixed(1)}%`;
});

const failedPercent = computed(() => {
  if (!totalRunsCount.value) return '0%';
  return `${((failedRunsCount.value / totalRunsCount.value) * 100).toFixed(1)}%`;
});

// SVG Donut circumference: 2 * pi * 36 ~= 226.195
const DONUT_CIRCUMFERENCE = 226.195;
const completedDasharray = computed(() => {
  if (!totalRunsCount.value) return `0 ${DONUT_CIRCUMFERENCE}`;
  const stroke = (completedRunsCount.value / totalRunsCount.value) * DONUT_CIRCUMFERENCE;
  return `${stroke.toFixed(2)} ${DONUT_CIRCUMFERENCE}`;
});
const failedDasharray = computed(() => {
  if (!totalRunsCount.value) return `0 ${DONUT_CIRCUMFERENCE}`;
  const stroke = (failedRunsCount.value / totalRunsCount.value) * DONUT_CIRCUMFERENCE;
  return `${stroke.toFixed(2)} ${DONUT_CIRCUMFERENCE}`;
});
const abstainedDasharray = computed(() => {
  if (!totalRunsCount.value) return `0 ${DONUT_CIRCUMFERENCE}`;
  const stroke = (abstainedRunsCount.value / totalRunsCount.value) * DONUT_CIRCUMFERENCE;
  return `${stroke.toFixed(2)} ${DONUT_CIRCUMFERENCE}`;
});
const abstainedDashoffset = computed(() => {
  if (!totalRunsCount.value) return '0';
  const offset = -(((completedRunsCount.value + failedRunsCount.value) / totalRunsCount.value) * DONUT_CIRCUMFERENCE);
  return offset.toFixed(2);
});
const failedDashoffset = computed(() => {
  if (!totalRunsCount.value) return '0';
  const offset = -((completedRunsCount.value / totalRunsCount.value) * DONUT_CIRCUMFERENCE);
  return offset.toFixed(2);
});

// Recent activity (events from webhooks journal)
const recentActivity = computed(() => dashboardStore.activity.slice(0, 3));

// Connectivity indicator
const isConnected = computed(() => systemStore.connectivity === 'CONNECTED');
const connectionText = computed(() => {
  if (systemStore.connectivity === 'CONNECTED') return 'Backend Connected';
  if (systemStore.connectivity === 'DEGRADED') return 'Backend Degraded';
  return 'Backend Disconnected';
});

// App & Research checkpoints
const appVersion = computed(() => systemStore.health?.api_version ? `API ${systemStore.health.api_version}` : 'API v1');
const appCheckpoint = computed(() => systemStore.health?.app_checkpoint || 'NOT_RECORDED');
const researchCheckpoint = computed(() => systemStore.health?.research_checkpoint || 'NOT_RECORDED');

// Capabilities cards derived dynamically from health and runtime capabilities contract (FIX-01)
interface CapabilityCard {
  name: string;
  statusText: string;
  statusLevel: 'ok' | 'warn' | 'bad' | 'muted';
  iconType: 'database' | 'sigma' | 'network' | 'layers';
  verifiedSource: string;
}

const sqliteCapability = computed<CapabilityCard>(() => {
  if (systemStore.healthLoading && !systemStore.health) {
    return { name: 'SQLite Database', statusText: 'Verifying…', statusLevel: 'muted', iconType: 'database', verifiedSource: 'health' };
  }
  const dbStatus = systemStore.health?.database;
  if (dbStatus === 'CONNECTED') {
    return { name: 'SQLite Database', statusText: 'Connected', statusLevel: 'ok', iconType: 'database', verifiedSource: 'health.database' };
  }
  if (dbStatus === 'DISCONNECTED' || systemStore.isDatabaseError) {
    return { name: 'SQLite Database', statusText: 'Disconnected', statusLevel: 'bad', iconType: 'database', verifiedSource: 'health.database' };
  }
  if (systemStore.healthError) {
    return { name: 'SQLite Database', statusText: 'UNAVAILABLE', statusLevel: 'bad', iconType: 'database', verifiedSource: 'health.error' };
  }
  return { name: 'SQLite Database', statusText: 'NOT_VERIFIED', statusLevel: 'muted', iconType: 'database', verifiedSource: 'unverified' };
});

const pysigmaCapability = computed<CapabilityCard>(() => {
  // Scientific boundary: Do not infer pySigma runtime readiness from historical benchmark conformance,
  // grounding adapter status, or package installation alone.
  // Display NOT_VERIFIED unless an authoritative backend runtime probe exists in the health/capabilities contract.
  const probe = systemStore.capabilities?.components?.pysigma || systemStore.capabilities?.components?.pysigma_validator;
  if (probe === 'AVAILABLE') {
    return { name: 'pySigma Validator', statusText: 'Ready', statusLevel: 'ok', iconType: 'sigma', verifiedSource: 'capabilities.components.pysigma' };
  }
  if (probe === 'LIMITED') {
    return { name: 'pySigma Validator', statusText: 'Degraded', statusLevel: 'warn', iconType: 'sigma', verifiedSource: 'capabilities.components.pysigma' };
  }
  if (probe === 'UNAVAILABLE' || probe === 'DISABLED') {
    return { name: 'pySigma Validator', statusText: 'Unavailable', statusLevel: 'bad', iconType: 'sigma', verifiedSource: 'capabilities.components.pysigma' };
  }
  return {
    name: 'pySigma Validator',
    statusText: 'NOT_VERIFIED',
    statusLevel: 'muted',
    iconType: 'sigma',
    verifiedSource: 'no_runtime_probe',
  };
});

const neo4jCapability = computed<CapabilityCard>(() => {
  const kgComp = systemStore.capabilities?.components?.knowledge_graph;
  if (kgComp === 'AVAILABLE') {
    return { name: 'Neo4j Knowledge Graph', statusText: 'Ready', statusLevel: 'ok', iconType: 'network', verifiedSource: 'capabilities.components' };
  }
  if (kgComp === 'LIMITED') {
    return { name: 'Neo4j Knowledge Graph', statusText: 'Degraded', statusLevel: 'warn', iconType: 'network', verifiedSource: 'capabilities.components' };
  }
  if (kgComp === 'NOT_CONFIGURED' || kgComp === 'DISABLED' || kgComp === 'UNAVAILABLE') {
    return { name: 'Neo4j Knowledge Graph', statusText: 'Unavailable', statusLevel: 'bad', iconType: 'network', verifiedSource: 'capabilities.components' };
  }
  return { name: 'Neo4j Knowledge Graph', statusText: 'NOT_VERIFIED', statusLevel: 'muted', iconType: 'network', verifiedSource: 'unverified' };
});

const splunkCapability = computed<CapabilityCard>(() => {
  // Offline pySigma Splunk backend adapter — no live backend runtime probe contract exists.
  return {
    name: 'Splunk Translation',
    statusText: 'NOT_VERIFIED',
    statusLevel: 'muted',
    iconType: 'layers',
    verifiedSource: 'offline_translator_no_probe',
  };
});

// Outbound webhook dispatch banner mode text (FIX-02)
const webhookDispatchModeText = computed(() => {
  const webhooksComp = systemStore.capabilities?.components?.webhooks;
  const count = dashboardStore.activityTotal ?? dashboardStore.activity.length;
  const countStr = count === 1 ? '1 delivery record persisted' : `${count} delivery records persisted`;
  if (webhooksComp === 'AVAILABLE') {
    return `Outbound webhook dispatch is active (${countStr}).`;
  }
  if (webhooksComp === 'DISABLED') {
    return `Outbound webhook dispatch is disabled in local demonstrator mode (${countStr}).`;
  }
  if (webhooksComp === 'NOT_CONFIGURED') {
    return `Outbound webhook endpoint is not configured (${countStr}).`;
  }
  return `Outbound webhook journal in demonstrator mode (${countStr}).`;
});

// Capabilities entries for progressive disclosure
const capabilityEntries = computed(() => {
  const comps = systemStore.capabilities?.components;
  if (!comps) return [] as [string, string][];
  return Object.entries(comps).map(
    ([k, v]) => [k.replace(/_/g, ' '), v ? String(v) : NOT_AVAILABLE] as [string, string]
  );
});

// Manual refresh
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
      systemStore.loadHealth(),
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
  if (!systemStore.health && !systemStore.healthLoading) {
    tasks.push(systemStore.loadHealth());
  }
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
  <div class="dashboard-page view-container sf-page" data-testid="dashboard-page">
    <!-- SECTION A (Part 1): Top Navigation & Status Bar -->
    <header class="dashboard-top-bar" role="banner" aria-label="Dashboard Overview Bar">
      <div class="top-bar-left">
        <button
          type="button"
          class="mobile-hamburger-btn"
          aria-label="Open navigation menu"
          @click="emit('open-mobile-sidebar')"
        >
          <Menu class="w-5 h-5" aria-hidden="true" />
        </button>
        <div class="titles-wrap">
          <span class="page-title">Dashboard</span>
          <span class="page-subtitle">Operational Overview &amp; Research Demonstrator</span>
        </div>
      </div>

      <div class="top-bar-right">
        <!-- Backend Connection Pill -->
        <div
          class="glass-pill status-indicator-pill"
          :class="{ 'is-connected': isConnected, 'is-disconnected': !isConnected }"
          :title="connectionText"
        >
          <span class="status-dot" aria-hidden="true"></span>
          <span class="status-text">{{ connectionText }}</span>
        </div>

        <!-- API Version -->
        <div class="glass-pill font-mono">
          <span>{{ appVersion }}</span>
        </div>

        <!-- App Checkpoint -->
        <div class="glass-pill font-mono app-checkpoint-pill" title="Application Checkpoint">
          <span class="code-symbol">&lt;/&gt;</span>
          <span>App: {{ appCheckpoint }}</span>
        </div>

        <!-- Research Checkpoint -->
        <div class="glass-pill font-mono research-checkpoint-pill" title="Research Checkpoint">
          <FlaskConical class="w-3.5 h-3.5 text-lavender" aria-hidden="true" />
          <span>Research: {{ researchCheckpoint }}</span>
        </div>

        <!-- Notification Bell -->
        <button
          type="button"
          class="glass-icon-btn bell-btn"
          aria-label="View Activity Feed and Notifications"
          title="Activity Feed &amp; Notifications"
          @click="router.push('/activity')"
        >
          <Bell class="w-4 h-4" aria-hidden="true" />
          <span class="bell-dot" aria-hidden="true"></span>
        </button>

        <!-- User Profile Avatar -->
        <button
          type="button"
          class="glass-icon-btn user-btn"
          aria-label="User Profile and Command Palette"
          title="Command Palette (Ctrl+K)"
          @click="emit('open-command-palette')"
        >
          <User class="w-4 h-4" aria-hidden="true" />
        </button>
      </div>
    </header>

    <!-- SECTION A (Part 2): Compact Operational Welcome Header -->
    <section class="hero-glass-banner launcher sf-card" aria-labelledby="dashboard-h1" data-testid="launcher">
      <div class="hero-left launcher-text">
        <p class="hero-eyebrow sf-eyebrow font-mono">SIGMAGEN · GROUNDED DETECTION ENGINEERING</p>
        <h1 id="dashboard-h1" class="hero-title sf-h1">Analyze Incidents. Generate Detection Rules.</h1>
        <p class="hero-subtitle sf-lead">
          Security Ticket → Incident Understanding → Evidence &amp; Knowledge Graph → Grounded LLM Selection → Verification → Sigma Rule → Empirical Evaluation
        </p>

        <div class="hero-shortcuts" role="navigation" aria-label="Feature shortcuts">
          <button type="button" class="shortcut-pill" @click="router.push('/tickets')">
            <Layers class="w-4 h-4 text-blue" aria-hidden="true" />
            <span>New Investigation</span>
          </button>
          <button type="button" class="shortcut-pill" @click="router.push('/workspace')">
            <Network class="w-4 h-4 text-blue" aria-hidden="true" />
            <span>Open Investigation</span>
          </button>
        </div>
      </div>

      <!-- Right CTAs Cluster (context-sensitive recovery only; no duplicate primary shortcuts) -->
      <div class="hero-actions launcher-actions">
        <div class="cta-buttons-wrap sf-actions" data-testid="cta-group" :data-cta-state="ctaState">
          <template v-if="ctaState === 'A'">
            <button
              type="button"
              class="secondary-glass-cta sf-btn-secondary select-investigation-btn"
              data-testid="cta-primary"
              @click="router.push('/cases')"
            >
              <Folder class="w-4 h-4 text-blue" aria-hidden="true" />
              <span class="btn-label-text">Benchmark Library</span>
            </button>
          </template>
          <template v-else-if="ctaState === 'B'">
            <button
              type="button"
              class="primary-royal-cta sf-btn-primary"
              data-testid="cta-primary"
              @click="resumeInvestigation"
            >
              <Play class="w-4 h-4 fill-white" aria-hidden="true" />
              <span>Resume Investigation</span>
            </button>
            <button
              type="button"
              class="secondary-glass-cta sf-btn-secondary"
              data-testid="cta-switch"
              @click="switchInvestigation"
            >
              <RotateCw class="w-4 h-4 text-blue" aria-hidden="true" />
              <span>Switch Investigation</span>
            </button>
            <button
              type="button"
              class="sf-btn-text sf-subtle-link"
              @click="router.push('/cases')"
            >
              Browse Cases
            </button>
          </template>
          <template v-else>
            <button
              type="button"
              class="primary-royal-cta sf-btn-primary"
              data-testid="cta-primary"
              @click="selectInvestigation"
            >
              <Folder class="w-4 h-4 text-white" aria-hidden="true" />
              <span>Select Investigation</span>
            </button>
            <button
              v-if="canRetry"
              type="button"
              class="secondary-glass-cta sf-btn-secondary"
              data-testid="cta-retry"
              @click="activeStore.verify()"
            >
              <RotateCw class="w-4 h-4 text-blue" aria-hidden="true" />
              <span>Retry verification</span>
            </button>
            <button
              type="button"
              class="secondary-glass-cta sf-btn-secondary"
              @click="router.push('/cases')"
            >
              <span>Explore Benchmark Cases</span>
            </button>
          </template>
        </div>

        <!-- Investigation Context Subtitle Line (accessible / test compatibility) -->
        <div class="hero-context-line sr-only">
          <p v-if="ctaState === 'A' && guidedStartCase" class="context-hint sf-meta" data-testid="cta-hint">
            Starts with: <strong>{{ guidedStartCase.title }}</strong>
          </p>
          <p v-else-if="ctaState === 'B'" class="context-hint sf-meta" data-testid="verified-strip">
            Verified: <strong>{{ activeStore.displayTitle }}</strong>
            <template v-if="activeStore.facts.ticketBusinessId"> · {{ activeStore.facts.ticketBusinessId }}</template>
            · stage {{ activeStore.facts.currentStage || NOT_AVAILABLE }}
            · architecture {{ activeStore.architectureDisplay }}
            · provider {{ activeStore.providerDisplay }}
          </p>
          <p
            v-else-if="ctaState === 'C'"
            class="context-hint alert-hint sf-meta"
            :role="activeStore.resolution === 'VERIFYING' ? 'status' : 'alert'"
            data-testid="unresolved-note"
          >
            <template v-if="activeStore.resolution === 'VERIFYING'">Verifying saved investigation against the backend…</template>
            <template v-else>
              Saved investigation context is {{ activeStore.resolution }}. {{ activeStore.reasons[0] }}
            </template>
          </p>
        </div>
      </div>
    </section>

    <!-- SECTION B: Four Operational KPI Cards (Horizontal 3-Column Glass Design) -->
    <section class="kpi-section sf-section" aria-labelledby="kpi-h2" data-testid="kpi-section">
      <div class="sf-section-head">
        <h2 id="kpi-h2" class="sf-h2">Operational overview</h2>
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

      <div class="kpi-row kpi-glass-grid">
        <!-- KPI 1: CTI Tickets (Blue Accent) -->
        <div class="glass-card kpi sf-card kpi-tickets" data-testid="kpi-incidents">
          <div class="kpi-card-inner">
            <div class="kpi-icon-box icon-blue">
              <Folder class="w-6 h-6 text-blue" aria-hidden="true" />
            </div>
            <div class="kpi-main-block">
              <div class="kpi-titles">
                <span class="kpi-title">CTI Tickets</span>
                <span class="kpi-subtitle">(Ingested Threat Reports)</span>
              </div>
              <div class="kpi-value-block">
                <span class="kpi-value sf-value font-mono">{{ count(app?.ticket_count) }}</span>
              </div>
            </div>
            <div class="kpi-breakdown-box">
              <div class="kpi-sev-row pill-high font-mono">
                <span class="sev-dot dot-high" aria-hidden="true"></span>
                <span class="sev-label">High</span>
                <span class="sev-num">{{ ticketSeverityCounts.high }}</span>
              </div>
              <div class="kpi-sev-row pill-med font-mono">
                <span class="sev-dot dot-med" aria-hidden="true"></span>
                <span class="sev-label">Medium</span>
                <span class="sev-num">{{ ticketSeverityCounts.medium }}</span>
              </div>
              <div class="kpi-sev-row pill-crit font-mono">
                <span class="sev-dot dot-crit" aria-hidden="true"></span>
                <span class="sev-label">Critical</span>
                <span class="sev-num">{{ ticketSeverityCounts.critical }}</span>
              </div>
            </div>
          </div>
          <!-- Screen reader / test compatibility metadata -->
          <span class="sr-only sf-meta">Security incidents (tickets) · Ingested in the backend</span>
        </div>

        <!-- KPI 2: Generation Runs (Violet Accent) -->
        <div class="glass-card kpi sf-card kpi-runs" data-testid="kpi-runs">
          <div class="kpi-card-inner">
            <div class="kpi-icon-box icon-violet">
              <Play class="w-6 h-6 text-violet fill-none" aria-hidden="true" />
            </div>
            <div class="kpi-main-block">
              <div class="kpi-titles">
                <span class="kpi-title">Generation Runs</span>
                <span class="kpi-subtitle">(Pipeline Executions)</span>
              </div>
              <div class="kpi-value-block">
                <span class="kpi-value sf-value font-mono">{{ count(app?.generation_run_count) }}</span>
              </div>
            </div>
            <div class="kpi-status-badges-col">
              <div class="kpi-run-badge badge-completed font-mono">
                <Check class="w-3.5 h-3.5 text-emerald flex-shrink-0" aria-hidden="true" />
                <div class="badge-text-stack">
                  <span class="badge-status-label">Successful</span>
                  <span class="badge-pct-sub">({{ count(app?.completed_generation_count) }} comp + {{ count(app?.succeeded_generation_count) }} succ)</span>
                </div>
                <span class="badge-count-val">{{ count(app?.successful_generation_count ?? app?.completed_generation_count) }}</span>
              </div>
              <div class="kpi-run-badge badge-failed font-mono">
                <X class="w-3.5 h-3.5 text-rose flex-shrink-0" aria-hidden="true" />
                <div class="badge-text-stack">
                  <span class="badge-status-label">Failed / Abstained</span>
                  <span class="badge-pct-sub">({{ count(app?.failed_generation_count) }} fail · {{ count(app?.abstained_generation_count) }} abst)</span>
                </div>
                <span class="badge-count-val">{{ (app?.failed_generation_count ?? 0) + (app?.abstained_generation_count ?? 0) }}</span>
              </div>
            </div>
          </div>
          <span class="sr-only sf-meta">
            Generation runs · {{ count(app?.completed_generation_count) }} completed · {{ count(app?.succeeded_generation_count) }} succeeded · {{ count(app?.failed_generation_count) }} failed · {{ count(app?.abstained_generation_count) }} abstained
          </span>
        </div>

        <!-- KPI 3: Sigma Rules (Indigo Accent) -->
        <div class="glass-card kpi sf-card kpi-rules" data-testid="kpi-rules">
          <div class="kpi-card-inner">
            <div class="kpi-icon-box icon-indigo">
              <ShieldCheck class="w-6 h-6 text-indigo" aria-hidden="true" />
            </div>
            <div class="kpi-main-block">
              <div class="kpi-titles">
                <span class="kpi-title">Sigma Rules</span>
                <span class="kpi-subtitle">(Compiled &amp; Validated)</span>
              </div>
              <div class="kpi-value-block">
                <span class="kpi-value sf-value font-mono">{{ count(app?.active_rule_count) }}</span>
              </div>
            </div>
            <div class="kpi-conformance-card font-mono">
              <div
                class="conformance-badge font-mono"
                :title="operationalConformanceTitle"
              >
                <div class="conformance-check-circle">
                  <Check class="w-3.5 h-3.5 text-white" aria-hidden="true" />
                </div>
                <div class="conformance-text-stack">
                  <span class="conf-pct">{{ operationalConformancePct }}</span>
                  <span class="conf-word">Conformance</span>
                  <span class="conf-word">Verified</span>
                  <span class="sr-only">{{ operationalConformancePct }} Conformance</span>
                </div>
              </div>
            </div>
          </div>
          <span class="sr-only sf-meta">
            Active Sigma rules (catalog status) · of {{ count(app?.rule_count) }} catalogued · not a deployment claim
          </span>
        </div>

        <!-- KPI 4: Benchmark Cases (Cyan/Blue Accent) -->
        <div class="glass-card sf-card kpi-cases" data-testid="kpi-cases">
          <div class="kpi-card-inner">
            <div class="kpi-icon-box icon-cyan">
              <Layers class="w-6 h-6 text-blue" aria-hidden="true" />
            </div>
            <div class="kpi-main-block">
              <div class="kpi-titles">
                <span class="kpi-title">Benchmark Cases</span>
                <span class="kpi-subtitle">(Legacy vs E2 Cohort)</span>
              </div>
              <div class="kpi-value-block">
                <span class="kpi-value sf-value font-mono">{{ count(app?.frozen_case_count) }}</span>
              </div>
            </div>
            <div class="kpi-case-pills-col font-mono">
              <span class="case-subpill">Legacy APP-4.4D: {{ count(app?.frozen_case_count) }}</span>
              <span class="case-subpill">E2 Research Cohort: {{ count(app?.e2_research_case_count) }}</span>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- Component A: Detection Engineering Workflow (Zigzag Conceptual Pipeline) -->
    <DetectionWorkflow />

    <!-- Independent Two-Column Layout (TASK 01) -->
    <div class="dashboard-independent-columns row-grid pipeline-infrastructure-row" data-testid="dashboard-independent-columns">
      <!-- Left Column: Benchmark Cases + Recent Generation Runs (~62-64%) -->
      <div class="dashboard-column dashboard-column-left">
        <!-- Section C: Authoritative Benchmark Cases -->
        <section class="glass-panel cases-panel sf-section" aria-labelledby="choose-incident-h" data-testid="cases-section">
          <div class="panel-header sf-section-head">
            <div class="panel-header-title">
              <Crosshair class="w-5 h-5 text-blue" aria-hidden="true" />
              <h2 id="choose-incident-h" class="panel-title sf-h2" tabindex="-1">Authoritative Benchmark Cases (Historical APP-4.4D 3-Case Baseline)</h2>
            </div>
            <RouterLink to="/cases" class="panel-action-link sf-btn-link" aria-label="View All Benchmark Cases">
              <span>View All Cases</span>
              <ArrowRight class="w-3.5 h-3.5" aria-hidden="true" />
            </RouterLink>
          </div>

          <p v-if="openMessage" class="sf-notice bad" role="alert" data-testid="open-message">{{ openMessage }}</p>
          <p v-if="casesLoading" class="panel-state-text sf-meta" role="status">Loading authoritative cases…</p>
          <div v-else-if="casesError" class="sf-notice bad" role="alert" data-testid="cases-error">
            Authoritative cases are {{ NOT_AVAILABLE }}: {{ casesError }}
            <button type="button" class="sf-btn-secondary" @click="loadCases">Retry</button>
          </div>
          <div v-else-if="cases.length === 0" class="sf-notice" data-testid="cases-empty">
            The backend lists no authoritative cases.
          </div>
          <div v-else class="benchmark-cards-grid">
            <!-- Benchmark Cards -->
            <div
              v-for="(c, idx) in benchmarkCases"
              :key="c.case_id"
              class="benchmark-subcard"
              :class="[
                `case-card-${idx + 1}`,
                { 'is-selected': activeStore.hints.caseId === c.case_id }
              ]"
              data-testid="case-row"
            >
              <div class="subcard-top">
                <div class="case-badge-group">
                  <div class="case-icon-circle" :class="idx === 1 ? 'circle-purple' : (idx === 0 ? 'circle-blue' : 'circle-cyan')">
                    <Laptop v-if="idx === 0" class="w-4 h-4 text-blue" aria-hidden="true" />
                    <Calendar v-else-if="idx === 1" class="w-4 h-4 text-violet" aria-hidden="true" />
                    <Network v-else class="w-4 h-4 text-cyan" aria-hidden="true" />
                  </div>
                  <span class="case-label-pill font-mono">Case {{ idx < 9 ? `0${idx + 1}` : idx + 1 }}</span>
                </div>
                <span class="severity-pill font-mono" :class="`sev-${c.severity.toLowerCase()}`">{{ c.severity }}</span>
              </div>

              <div class="subcard-content">
                <h3 class="case-item-title sf-title-cell">{{ c.title }}</h3>
                <div class="case-badges-row">
                  <span class="mitre-tag font-mono">{{ c.logical_rule_id }}</span>
                  <span class="case-scope-tag font-mono">Frozen Ground-Truth</span>
                </div>
              </div>

              <div class="subcard-bottom">
                <div class="replay-status-wrap">
                  <template v-if="c.replay_status === 'PASS'">
                    <Check class="w-3.5 h-3.5 text-emerald" aria-hidden="true" />
                    <span class="replay-text font-mono text-emerald">Replay: PASS</span>
                  </template>
                  <template v-else-if="c.replay_status === 'NO_MATCH'">
                    <span class="replay-dash" aria-hidden="true">—</span>
                    <span class="replay-text font-mono text-muted">Replay: NO_MATCH</span>
                  </template>
                  <template v-else-if="c.replay_status === 'TOOL_ERROR'">
                    <AlertTriangle class="w-3.5 h-3.5 text-amber" aria-hidden="true" />
                    <span class="replay-text font-mono text-amber">Replay: TOOL_ERROR</span>
                  </template>
                  <template v-else>
                    <span class="replay-text font-mono text-muted">Replay: {{ c.replay_status || 'NOT_RUN' }}</span>
                  </template>
                </div>

                <div class="cell-action">
                  <button
                    type="button"
                    class="investigate-link-btn sf-btn-link"
                    :disabled="openingCaseId === c.case_id"
                    :aria-label="`Open Analysis for ${c.title}`"
                    @click="openAnalysis(c)"
                  >
                    <span>{{ openingCaseId === c.case_id ? 'Verifying…' : 'Investigate' }}</span>
                    <ArrowRight class="w-3.5 h-3.5" aria-hidden="true" />
                  </button>
                </div>
              </div>

              <!-- Accessible fallback lineage chip -->
              <span class="sr-only sf-chip" :class="lineageLabel(c).cls">{{ lineageLabel(c).text }}</span>
            </div>
          </div>
        </section>

        <!-- Section E: Recent Generation Runs -->
        <section class="glass-panel runs-panel sf-section" aria-labelledby="recent-runs-h2" data-testid="recent-runs-section">
          <div class="panel-header sf-section-head">
            <div class="panel-header-title">
              <Play class="w-5 h-5 text-blue" aria-hidden="true" />
              <h2 id="recent-runs-h2" class="panel-title sf-h2">Recent Generation Runs</h2>
            </div>
            <RouterLink to="/generation-runs" class="panel-action-link sf-btn-link" aria-label="View All Generation Runs">
              <span>View All Runs</span>
              <ArrowRight class="w-3.5 h-3.5" aria-hidden="true" />
            </RouterLink>
          </div>

          <p v-if="runsLoading" class="panel-state-text sf-meta" role="status">Loading recent runs…</p>
          <div v-else-if="runsError" class="sf-notice bad" role="alert" data-testid="runs-error">
            Recent runs are {{ NOT_AVAILABLE }}: {{ runsError }}
            <button type="button" class="sf-btn-secondary" @click="loadRuns">Retry</button>
          </div>
          <p v-else-if="recentRuns.length === 0" class="panel-state-text sf-meta" data-testid="runs-empty">
            No generation runs are recorded yet.
          </p>
          <div v-else class="runs-display-wrapper">
            <div class="table-scroll-affordance" aria-hidden="true">
              <span class="scroll-affordance-text font-mono">⟷ Scroll horizontally for full run metadata</span>
            </div>
            <!-- Desktop & Laptop: Semantic Glass Table -->
            <div class="glass-table-container sf-card sf-table-wrap desktop-runs-table" data-testid="desktop-runs-table">
              <table class="glass-table sf-table" aria-label="Recent generation runs">
                <thead>
                  <tr>
                    <th scope="col">Run ID</th>
                    <th scope="col">Ticket ID</th>
                    <th scope="col">Architecture</th>
                    <th scope="col">Terminal Stage</th>
                    <th scope="col" class="sr-only">Rule Outcome</th>
                    <th scope="col">Status</th>
                    <th scope="col">Started At</th>
                    <th scope="col" class="cell-action"><span class="sr-only">Action</span>Action</th>
                  </tr>
                </thead>
                <tbody>
                  <tr
                    v-for="run in recentRuns"
                    :key="run.id"
                    :class="{ 'is-selected': activeStore.facts.runId === run.id }"
                    data-testid="run-row"
                  >
                    <td class="font-mono text-primary font-bold">
                      {{ formatRunId(run.id) }}
                    </td>
                    <td>
                      <span class="sf-title-cell ticket-id-cell font-mono">{{ run.ticket_business_id || run.ticket_title || NOT_AVAILABLE }}</span>
                      <span v-if="run.ticket_title && run.ticket_title !== run.ticket_business_id" class="sr-only">{{ run.ticket_title }}</span>
                    </td>
                    <td>
                      <span class="arch-tag font-mono" :class="runArchitecture(run) === 'KG_ASSISTED' ? 'arch-kg' : 'arch-flat'">
                        {{ runArchitecture(run) }}
                      </span>
                    </td>
                    <td>
                      <span class="stage-tag font-mono">
                        {{ run.current_stage || NOT_AVAILABLE }}
                      </span>
                    </td>
                    <td class="sr-only">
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
                    <td>
                      <div
                        class="status-cell"
                        :class="`is-${getRunStatusPresentation(run.status).tone}`"
                      >
                        <Check v-if="getRunStatusPresentation(run.status).isSuccess" class="w-3.5 h-3.5 text-emerald" aria-hidden="true" />
                        <AlertTriangle v-else-if="getRunStatusPresentation(run.status).isAbstained" class="w-3.5 h-3.5 text-amber" aria-hidden="true" />
                        <RotateCw v-else-if="getRunStatusPresentation(run.status).isActive" class="w-3.5 h-3.5 text-blue" aria-hidden="true" />
                        <HelpCircle v-else-if="getRunStatusPresentation(run.status).isUnknown" class="w-3.5 h-3.5 text-muted" aria-hidden="true" />
                        <X v-else class="w-3.5 h-3.5 text-rose" aria-hidden="true" />
                        <span class="status-name font-mono">{{ run.status }}</span>
                      </div>
                    </td>
                    <td class="font-mono text-muted text-sm sf-meta">
                      {{ runWhen(run) }}
                    </td>
                    <td class="cell-action">
                      <RouterLink
                        :to="runUrl(run)"
                        class="action-view-link sf-btn-link"
                        :aria-label="`Open run for ${run.ticket_title || run.ticket_business_id || run.id}`"
                      >
                        <Eye class="w-3.5 h-3.5" aria-hidden="true" />
                        <span>View</span>
                      </RouterLink>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>

            <!-- Mobile: Dedicated Run Cards (FIX-V02) -->
            <div class="mobile-runs-cards" data-testid="mobile-runs-list" aria-label="Recent generation runs cards for mobile">
              <div
                v-for="run in recentRuns"
                :key="'mob-' + run.id"
                class="mobile-run-card"
                :class="{ 'is-selected': activeStore.facts.runId === run.id }"
                data-testid="mobile-run-card"
              >
                <div class="mobile-run-card-header">
                  <span class="mobile-run-id font-mono">{{ formatRunId(run.id) }}</span>
                  <div
                    class="status-cell"
                    :class="`is-${getRunStatusPresentation(run.status).tone}`"
                  >
                    <Check v-if="getRunStatusPresentation(run.status).isSuccess" class="w-3.5 h-3.5 text-emerald" aria-hidden="true" />
                    <AlertTriangle v-else-if="getRunStatusPresentation(run.status).isAbstained" class="w-3.5 h-3.5 text-amber" aria-hidden="true" />
                    <RotateCw v-else-if="getRunStatusPresentation(run.status).isActive" class="w-3.5 h-3.5 text-blue" aria-hidden="true" />
                    <HelpCircle v-else-if="getRunStatusPresentation(run.status).isUnknown" class="w-3.5 h-3.5 text-muted" aria-hidden="true" />
                    <X v-else class="w-3.5 h-3.5 text-rose" aria-hidden="true" />
                    <span class="status-name font-mono">{{ run.status }}</span>
                  </div>
                </div>

                <div class="mobile-run-incident">
                  <span class="mobile-incident-title">{{ run.ticket_title || run.ticket_business_id || NOT_AVAILABLE }}</span>
                  <span v-if="run.ticket_business_id" class="mobile-incident-tag font-mono">{{ run.ticket_business_id }}</span>
                </div>

                <div class="mobile-run-tags-row">
                  <span class="arch-tag font-mono" :class="runArchitecture(run) === 'KG_ASSISTED' ? 'arch-kg' : 'arch-flat'">
                    {{ runArchitecture(run) }}
                  </span>
                  <span class="stage-tag font-mono">
                    Stage: {{ run.current_stage || NOT_AVAILABLE }}
                  </span>
                </div>

                <div class="mobile-run-outcome-row">
                  <span class="mobile-outcome-label">Rule Outcome:</span>
                  <RouterLink
                    v-if="ruleOutcome(run).link"
                    :to="ruleOutcome(run).link!"
                    class="rule-link"
                    :class="ruleOutcome(run).cls"
                    data-testid="mobile-rule-outcome-link"
                  >
                    <span class="rule-indicator-dot" :class="ruleOutcome(run).dotCls" aria-hidden="true"></span>
                    <span>{{ ruleOutcome(run).text }}</span>
                  </RouterLink>
                  <span v-else class="sf-meta rule-link-none" data-testid="mobile-rule-outcome-none">
                    {{ ruleOutcome(run).text }}
                  </span>
                </div>

                <div class="mobile-run-card-footer">
                  <span class="mobile-run-time font-mono">{{ runWhen(run) }}</span>
                  <RouterLink
                    :to="runUrl(run)"
                    class="action-view-link sf-btn-link"
                    :aria-label="`Open run for ${run.ticket_title || run.ticket_business_id || run.id}`"
                  >
                    <Eye class="w-4 h-4" aria-hidden="true" />
                    <span>View Details</span>
                  </RouterLink>
                </div>
              </div>
            </div>
          </div>
        </section>

        <!-- Section G: Research Benchmark (Controlled / Frozen) -->
        <section class="glass-panel benchmark-panel" aria-labelledby="bench-h2" data-testid="benchmark-section">
          <div class="panel-header">
            <div class="panel-header-title">
              <FlaskConical class="w-5 h-5 text-lavender" aria-hidden="true" />
              <h2 id="bench-h2" class="panel-title">Research Benchmark (Controlled / Frozen)</h2>
            </div>
            <span class="representative-cases-badge font-mono">3 Frozen Representative Cases</span>
          </div>

          <div class="benchmark-body-layout">
            <!-- 4 Metrics Row -->
            <div class="benchmark-metrics-row">
              <div class="sci-metric-box">
                <span class="sci-label">Macro Precision</span>
                <span class="sci-value font-mono">{{ metric(bench?.macro_precision) }}</span>
              </div>
              <div class="sci-metric-box">
                <span class="sci-label">Macro Recall</span>
                <span class="sci-value font-mono">{{ metric(bench?.macro_recall) }}</span>
              </div>
              <div class="sci-metric-box">
                <span class="sci-label">Macro F1</span>
                <span class="sci-value font-mono" data-testid="macro-f1">{{ metric(bench?.macro_f1) }}</span>
              </div>
              <div class="sci-metric-box">
                <span class="sci-label">Macro FPR</span>
                <span class="sci-value font-mono">{{ metric(bench?.macro_fpr) }}</span>
              </div>
            </div>

            <!-- Provenance and Limitations Notes -->
            <div class="benchmark-provenance-list">
              <div class="prov-item prov-conformance">
                <ShieldCheck class="w-4 h-4 text-emerald" aria-hidden="true" />
                <span><strong>Sigma Conformance:</strong> {{ pct(conformance?.pysigma_parse_rate) }} pySigma / {{ pct(conformance?.json_schema_valid_rate) }} Schema ({{ conformance?.scope || NOT_AVAILABLE }}).</span>
              </div>
              <div class="prov-item">
                <Info class="w-4 h-4 text-blue" aria-hidden="true" />
                <span>Controlled benchmark baseline (frozen artifact APP-4.4D)</span>
              </div>
              <div class="prov-item">
                <Layers class="w-4 h-4 text-blue" aria-hidden="true" />
                <span>Scope: {{ bench?.scope || NOT_AVAILABLE }}</span>
              </div>
              <div class="prov-item">
                <Check class="w-4 h-4 text-emerald" aria-hidden="true" />
                <span>Leakage status: {{ bench?.leakage_status || 'UNVERIFIED' }} · verdict: {{ bench?.verdict || NOT_AVAILABLE }}</span>
              </div>
              <div class="prov-item prov-note sf-meta">
                <span>{{ bench?.note || 'Procedure-derived benchmark baseline. External validity not claimed.' }}</span>
              </div>
            </div>
          </div>
        </section>
      </div>

      <!-- Right Column: Pipeline Architecture + System Status & Capabilities + Webhook Journal (~36-38%) -->
      <div class="dashboard-column dashboard-column-right infrastructure-column">
        <!-- Section D: Pipeline Architecture -->
        <section class="glass-panel pipeline-panel" aria-labelledby="pipeline-h2" data-testid="pipeline-section">
          <div class="panel-header">
            <div class="panel-header-title">
              <Database class="w-5 h-5 text-blue" aria-hidden="true" />
              <h2 id="pipeline-h2" class="panel-title">Pipeline Architecture — Representative Stages</h2>
            </div>
          </div>

          <div class="pipeline-overview-body">
            <!-- Structured Canonical 12-Stage Pipeline Visual Workflow -->
            <div class="pipeline-steps-stepper" role="list" aria-label="12-Stage Pipeline Architecture Flow">
              <div class="pipeline-phases-container">
                <!-- Phase 1: Ingestion & Normalization -->
                <div class="pipeline-phase-block phase-blue-block" role="listitem">
                  <div class="phase-block-top">
                    <span class="phase-num-badge font-mono">Stage 1-2</span>
                    <span class="phase-block-title">Ingestion &amp; Normalization</span>
                  </div>
                  <div class="phase-substeps">
                    <div class="pipe-step-row">
                      <span class="stage-num font-mono">01</span>
                      <span class="step-label">CREATED</span>
                    </div>
                    <div class="pipe-step-row">
                      <span class="stage-num font-mono">02</span>
                      <span class="step-label">TICKET_INGESTED</span>
                    </div>
                  </div>
                </div>

                <!-- Flow Connector -->
                <div class="phase-connector" aria-hidden="true">→</div>

                <!-- Phase 2: Intelligence & Context -->
                <div class="pipeline-phase-block phase-cyan-block" role="listitem">
                  <div class="phase-block-top">
                    <span class="phase-num-badge font-mono">Stage 3-7</span>
                    <span class="phase-block-title">Threat Intelligence &amp; Graph Context</span>
                  </div>
                  <div class="phase-substeps">
                    <div class="pipe-step-row">
                      <span class="stage-num font-mono">03</span>
                      <span class="step-label">Threat Enrichment</span>
                    </div>
                    <div class="pipe-step-row">
                      <span class="stage-num font-mono">04-05</span>
                      <span class="step-label">Retrieval &amp; Graph Expansion</span>
                    </div>
                    <div class="pipe-step-row">
                      <span class="stage-num font-mono">06-07</span>
                      <span class="step-label">Context Fusion &amp; Assembly</span>
                    </div>
                  </div>
                </div>

                <!-- Flow Connector -->
                <div class="phase-connector" aria-hidden="true">→</div>

                <!-- Phase 3: Spec Drafting & Verification Gate -->
                <div class="pipeline-phase-block phase-violet-block" role="listitem">
                  <div class="phase-block-top">
                    <span class="phase-num-badge font-mono">Stage 8-9</span>
                    <span class="phase-block-title">Spec Drafting &amp; Gate</span>
                  </div>
                  <div class="phase-substeps">
                    <div class="pipe-step-row pipe-spec-draft" title="Stage 8: DRAFT_GENERATED (Unverified Draft)">
                      <span class="stage-num font-mono">Stage 8</span>
                      <span class="step-label">LLM Spec Drafting <em class="draft-sublabel">(Unverified Draft)</em></span>
                    </div>
                    <div class="pipe-step-pill spec-gate-pill" title="Stage 9: SPEC_VERIFIED (Deterministic Verification Gate)">
                      <ShieldCheck class="w-3.5 h-3.5 text-blue" aria-hidden="true" />
                      <span class="step-pill-text font-bold">Spec Verification Gate (Stage 9)</span>
                    </div>
                  </div>
                </div>

                <!-- Flow Connector -->
                <div class="phase-connector" aria-hidden="true">→</div>

                <!-- Phase 4: Compilation & Validation -->
                <div class="pipeline-phase-block phase-teal-block" role="listitem">
                  <div class="phase-block-top">
                    <span class="phase-num-badge font-mono">Stage 10-12</span>
                    <span class="phase-block-title">Compilation &amp; Validation</span>
                  </div>
                  <div class="phase-substeps">
                    <div class="pipe-step-row">
                      <span class="stage-num font-mono">Stage 10</span>
                      <span class="step-label">Sigma Rule Compilation</span>
                    </div>
                    <div class="pipe-step-row">
                      <span class="stage-num font-mono">Stage 11</span>
                      <span class="step-label">pySigma Conformance Validation</span>
                    </div>
                    <div class="pipe-step-row">
                      <span class="stage-num font-mono">Stage 12</span>
                      <span class="step-label">RULE_READY (Catalog Delivery)</span>
                    </div>
                  </div>
                </div>
              </div>
            </div>

            <!-- Right: Donut Chart -->
            <div class="donut-chart-wrapper" aria-label="Pipeline executions distribution">
              <div class="donut-card-title">
                <span>Runs Distribution</span>
              </div>
              <div class="donut-svg-box">
                <svg class="donut-svg" viewBox="0 0 100 100">
                  <!-- Background Ring -->
                  <circle cx="50" cy="50" r="36" fill="transparent" stroke="rgba(226, 232, 240, 0.7)" stroke-width="12" />
                  <!-- Completed Arc (Green) -->
                  <circle
                    cx="50"
                    cy="50"
                    r="36"
                    fill="transparent"
                    stroke="#059669"
                    stroke-width="12"
                    :stroke-dasharray="completedDasharray"
                    stroke-dashoffset="0"
                    transform="rotate(-90 50 50)"
                    stroke-linecap="round"
                  />
                  <!-- Failed Arc (Coral) -->
                  <circle
                    cx="50"
                    cy="50"
                    r="36"
                    fill="transparent"
                    stroke="#DC2626"
                    stroke-width="12"
                    :stroke-dasharray="failedDasharray"
                    :stroke-dashoffset="failedDashoffset"
                    transform="rotate(-90 50 50)"
                    stroke-linecap="round"
                  />
                  <!-- Abstained Arc (Amber) -->
                  <circle
                    v-if="abstainedRunsCount > 0"
                    cx="50"
                    cy="50"
                    r="36"
                    fill="transparent"
                    stroke="#D97706"
                    stroke-width="12"
                    :stroke-dasharray="abstainedDasharray"
                    :stroke-dashoffset="abstainedDashoffset"
                    transform="rotate(-90 50 50)"
                    stroke-linecap="round"
                  />
                </svg>
                <!-- Center Donut Counter -->
                <div class="donut-center-text">
                  <span class="center-number font-mono">{{ totalRunsCount }}</span>
                  <span class="center-label">Runs</span>
                </div>
              </div>

              <!-- Donut Legend -->
              <div class="donut-legend">
                <div class="legend-item">
                  <span class="legend-dot dot-emerald" aria-hidden="true"></span>
                  <span class="legend-text">Successful: {{ completedRunsCount }} ({{ completedPercent }})</span>
                </div>
                <div class="legend-item">
                  <span class="legend-dot dot-coral" aria-hidden="true"></span>
                  <span class="legend-text">Failed: {{ failedRunsCount }} ({{ failedPercent }})</span>
                </div>
                <div v-if="abstainedRunsCount > 0" class="legend-item">
                  <span class="legend-dot" style="background: #d97706" aria-hidden="true"></span>
                  <span class="legend-text">Abstained: {{ abstainedRunsCount }}</span>
                </div>
                <div v-if="runningRunsCount > 0" class="legend-item">
                  <span class="legend-dot" style="background: #4f67d8" aria-hidden="true"></span>
                  <span class="legend-text">Running: {{ runningRunsCount }}</span>
                </div>
                <div v-if="otherRunsCount > 0" class="legend-item">
                  <span class="legend-dot" style="background: #94a3b8" aria-hidden="true"></span>
                  <span class="legend-text">Other: {{ otherRunsCount }}</span>
                </div>
              </div>
            </div>
          </div>
        </section>

        <!-- Section F: System Status & Capabilities -->
        <section class="glass-panel capabilities-panel" aria-labelledby="capabilities-h2" data-testid="capabilities-section">
          <div class="panel-header">
            <div class="panel-header-title">
              <Layers class="w-5 h-5 text-blue" aria-hidden="true" />
              <h2 id="capabilities-h2" class="panel-title">System Status &amp; Capabilities</h2>
            </div>
          </div>

          <div class="capabilities-grid-2x2" data-testid="capabilities-block">
            <!-- Card 1: SQLite Database -->
            <div class="capability-subcard" data-testid="cap-sqlite">
              <div class="cap-icon-box" :class="sqliteCapability.statusLevel === 'ok' ? 'cap-green' : 'cap-neutral'">
                <Database class="w-5 h-5" :class="sqliteCapability.statusLevel === 'ok' ? 'text-emerald' : 'text-secondary'" aria-hidden="true" />
              </div>
              <div class="cap-info">
                <span class="cap-name">{{ sqliteCapability.name }}</span>
                <div class="cap-status">
                  <Check v-if="sqliteCapability.statusLevel === 'ok'" class="w-3.5 h-3.5 text-emerald" aria-hidden="true" />
                  <X v-else-if="sqliteCapability.statusLevel === 'bad'" class="w-3.5 h-3.5 text-rose" aria-hidden="true" />
                  <AlertTriangle v-else-if="sqliteCapability.statusLevel === 'warn'" class="w-3.5 h-3.5 text-amber" aria-hidden="true" />
                  <span v-else class="status-dot dot-neutral" aria-hidden="true"></span>
                  <span class="cap-status-text font-mono" :class="'status-' + sqliteCapability.statusLevel">{{ sqliteCapability.statusText }}</span>
                </div>
              </div>
            </div>

            <!-- Card 2: pySigma Validator -->
            <div class="capability-subcard" data-testid="cap-pysigma">
              <div class="cap-icon-box" :class="pysigmaCapability.statusLevel === 'ok' ? 'cap-green' : 'cap-neutral'">
                <span class="sigma-symbol font-mono" :class="pysigmaCapability.statusLevel === 'ok' ? 'text-emerald' : 'text-secondary'">∑</span>
              </div>
              <div class="cap-info">
                <span class="cap-name">{{ pysigmaCapability.name }}</span>
                <div class="cap-status">
                  <Check v-if="pysigmaCapability.statusLevel === 'ok'" class="w-3.5 h-3.5 text-emerald" aria-hidden="true" />
                  <X v-else-if="pysigmaCapability.statusLevel === 'bad'" class="w-3.5 h-3.5 text-rose" aria-hidden="true" />
                  <AlertTriangle v-else-if="pysigmaCapability.statusLevel === 'warn'" class="w-3.5 h-3.5 text-amber" aria-hidden="true" />
                  <span v-else class="status-dot dot-neutral" aria-hidden="true"></span>
                  <span class="cap-status-text font-mono" :class="'status-' + pysigmaCapability.statusLevel">{{ pysigmaCapability.statusText }}</span>
                </div>
              </div>
            </div>

            <!-- Card 3: Neo4j Knowledge Graph -->
            <div class="capability-subcard" data-testid="cap-neo4j">
              <div class="cap-icon-box" :class="neo4jCapability.statusLevel === 'ok' ? 'cap-blue' : 'cap-neutral'">
                <Network class="w-5 h-5" :class="neo4jCapability.statusLevel === 'ok' ? 'text-blue' : 'text-secondary'" aria-hidden="true" />
              </div>
              <div class="cap-info">
                <span class="cap-name">{{ neo4jCapability.name }}</span>
                <div class="cap-status">
                  <Check v-if="neo4jCapability.statusLevel === 'ok'" class="w-3.5 h-3.5 text-emerald" aria-hidden="true" />
                  <X v-else-if="neo4jCapability.statusLevel === 'bad'" class="w-3.5 h-3.5 text-rose" aria-hidden="true" />
                  <AlertTriangle v-else-if="neo4jCapability.statusLevel === 'warn'" class="w-3.5 h-3.5 text-amber" aria-hidden="true" />
                  <span v-else class="status-dot dot-neutral" aria-hidden="true"></span>
                  <span class="cap-status-text font-mono" :class="'status-' + neo4jCapability.statusLevel">{{ neo4jCapability.statusText }}</span>
                </div>
              </div>
            </div>

            <!-- Card 4: Splunk Translation -->
            <div class="capability-subcard" data-testid="cap-splunk">
              <div class="cap-icon-box cap-neutral">
                <Layers class="w-5 h-5 text-secondary" aria-hidden="true" />
              </div>
              <div class="cap-info">
                <span class="cap-name">{{ splunkCapability.name }}</span>
                <div class="cap-status">
                  <span class="status-dot dot-neutral" aria-hidden="true"></span>
                  <span class="cap-status-text font-mono status-muted">{{ splunkCapability.statusText }}</span>
                </div>
              </div>
            </div>
          </div>
        </section>

        <!-- Section H: System Events & Outbound Webhook Journal -->
        <section class="glass-panel journal-panel" aria-labelledby="journal-h2" data-testid="activity-section">
          <div class="panel-header">
            <div class="panel-header-title">
              <Radio class="w-5 h-5 text-blue" aria-hidden="true" />
              <h2 id="journal-h2" class="panel-title">System Events &amp; Outbound Webhook Journal</h2>
            </div>
            <RouterLink to="/webhooks" class="panel-action-link" aria-label="View All Webhook Deliveries">
              <span>View All</span>
              <ArrowRight class="w-3.5 h-3.5" aria-hidden="true" />
            </RouterLink>
          </div>

          <div class="journal-body-layout" data-testid="activity-block">
            <!-- Left: Real Events or Explicit Empty/Loading/Error States -->
            <div class="events-list">
              <p v-if="dashboardStore.activityLoading" class="panel-state-text sf-meta" role="status">
                Loading outbound event deliveries…
              </p>
              <ErrorPanel
                v-else-if="dashboardStore.activityError"
                title="Activity Load Error"
                :error="dashboardStore.activityError"
                retryable
                data-testid="journal-error"
                @retry="dashboardStore.loadActivity"
              />
              <div v-else-if="recentActivity.length === 0" class="journal-empty sf-notice" data-testid="journal-empty">
                No outbound webhook deliveries recorded.
              </div>
              <template v-else>
                <div v-for="item in recentActivity" :key="item.id" class="event-item-row" data-testid="journal-row">
                  <div class="event-left">
                    <span class="event-status-icon">
                      <Check v-if="item.delivery_status === 'DELIVERED'" class="w-3.5 h-3.5 text-emerald" aria-hidden="true" />
                      <X v-else-if="item.delivery_status === 'FAILED'" class="w-3.5 h-3.5 text-rose" aria-hidden="true" />
                      <RotateCw v-else-if="item.delivery_status === 'PENDING'" class="w-3.5 h-3.5 text-amber" aria-hidden="true" />
                      <Layers v-else class="w-3.5 h-3.5 text-muted" aria-hidden="true" />
                    </span>
                    <span
                      class="event-status-tag font-mono"
                      :class="{
                        'tag-delivered': item.delivery_status === 'DELIVERED',
                        'tag-failed': item.delivery_status === 'FAILED',
                        'tag-pending': item.delivery_status === 'PENDING',
                        'tag-disabled': item.delivery_status === 'DISABLED',
                      }"
                    >
                      {{ item.delivery_status }}
                    </span>
                    <span class="event-name font-mono" :title="item.event_type">{{ item.event_type }}</span>
                  </div>
                  <span class="event-time font-mono text-muted">{{ formatTimestamp(item.created_at) }}</span>
                </div>
              </template>
            </div>

            <!-- Right: Demonstrator Info Banner -->
            <div class="journal-info-card">
              <Info class="w-5 h-5 text-blue flex-shrink-0" aria-hidden="true" />
              <p class="journal-info-text">
                {{ webhookDispatchModeText }}
              </p>
            </div>
          </div>
        </section>
      </div>
    </div>

    <!-- Component B: Generation Outcomes by Architecture (Full Width) (TASK 02) -->
    <GenerationOutcomesChart class="outcomes-panel" />

    <!-- ACCESSIBILITY PROGRESSIVE DISCLOSURE -->
    <section class="sf-section progressive-disclosure-section" aria-label="Research details" data-testid="secondary-section">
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
      </DisclosureSection>
    </section>
  </div>
</template>

<style scoped>
/* =========================================================================
   LIGHT GLASSMORPHISM DASHBOARD STYLES
   Design System: Sky -> Lavender -> Glacier Background Canvas
   Main Glass Cards: 55% Opacity, 20px Blur, 1px Solid White 80% Border
   ========================================================================= */
.dashboard-page {
  --text-primary: #1E294B;
  --text-secondary: #526085;
  --accent-blue: #2563EB;

  display: flex;
  flex-direction: column;
  gap: 20px;
  padding: 24px 28px 40px;
  width: 100%;
  max-width: 1600px;
  margin: 0 auto;
  box-sizing: border-box;
  color: var(--text-primary);
  font-family: var(--font-sans);
}

/* -------------------------------------------------------------------------
   Section A (Part 1): Top Navigation Bar
   ------------------------------------------------------------------------- */
.dashboard-top-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 16px;
  width: 100%;
}

.top-bar-left {
  display: flex;
  align-items: center;
  gap: 14px;
}

.mobile-hamburger-btn {
  display: none;
  background: rgba(255, 255, 255, 0.7);
  border: 1px solid rgba(255, 255, 255, 0.9);
  border-radius: 10px;
  padding: 8px;
  color: var(--text-primary);
  cursor: pointer;
}

.titles-wrap {
  display: flex;
  flex-direction: column;
}

.page-title {
  font-size: 26px;
  font-weight: 800;
  color: var(--text-primary);
  letter-spacing: -0.02em;
  line-height: 1.2;
}

.page-subtitle {
  font-size: 13.5px;
  font-weight: 500;
  color: var(--text-secondary);
}

.top-bar-right {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
}

.glass-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  background: rgba(255, 255, 255, 0.72);
  backdrop-filter: blur(16px);
  -webkit-backdrop-filter: blur(16px);
  border: 1px solid rgba(255, 255, 255, 0.85);
  border-radius: 20px;
  padding: 5px 12px;
  font-size: 12px;
  font-weight: 600;
  color: var(--text-secondary);
  box-shadow: 0 2px 8px rgba(30, 41, 75, 0.04);
}

.status-indicator-pill.is-connected {
  color: #059669;
}

.status-indicator-pill .status-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: #10B981;
  box-shadow: 0 0 6px #10B981;
}

.status-indicator-pill.is-disconnected .status-dot {
  background: #F43F5E;
  box-shadow: 0 0 6px #F43F5E;
}

.code-symbol {
  font-weight: 700;
  color: var(--accent-blue);
}

.glass-icon-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 36px;
  height: 36px;
  border-radius: 50%;
  background: rgba(255, 255, 255, 0.75);
  border: 1px solid rgba(255, 255, 255, 0.9);
  color: var(--text-primary);
  cursor: pointer;
  position: relative;
  transition: all 0.2s ease;
  box-shadow: 0 2px 8px rgba(30, 41, 75, 0.04);
}

.glass-icon-btn:hover {
  background: rgba(255, 255, 255, 0.95);
  transform: translateY(-1px);
}

.bell-btn .bell-dot {
  position: absolute;
  top: 7px;
  right: 7px;
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: #EF4444;
  border: 1px solid white;
}

/* -------------------------------------------------------------------------
   Section A (Part 2): Hero Banner
   ------------------------------------------------------------------------- */
.hero-glass-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 24px;
  background: rgba(255, 255, 255, 0.55);
  backdrop-filter: blur(20px);
  -webkit-backdrop-filter: blur(20px);
  border: 1px solid rgba(255, 255, 255, 0.8);
  border-radius: 22px;
  padding: 24px 32px;
  box-shadow: 0 10px 32px rgba(30, 41, 75, 0.08);
  position: relative;
  overflow: hidden;
}

.hero-left {
  flex: 1.2;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.hero-eyebrow {
  font-size: 12.5px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--accent-blue);
  margin: 0;
}

.hero-title {
  font-size: 24px;
  font-weight: 800;
  color: var(--text-primary);
  margin: 0;
  letter-spacing: -0.02em;
  line-height: 1.25;
}

.hero-subtitle {
  font-size: 14px;
  font-weight: 500;
  color: var(--text-secondary);
  margin: 0 0 10px 0;
}

.hero-shortcuts {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
}

.shortcut-pill {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  background: rgba(255, 255, 255, 0.85);
  border: 1px solid rgba(255, 255, 255, 0.95);
  border-radius: 14px;
  padding: 7px 14px;
  font-size: 13px;
  font-weight: 600;
  color: var(--text-primary);
  cursor: pointer;
  transition: all 0.2s ease;
  box-shadow: 0 2px 8px rgba(30, 41, 75, 0.04);
}

.shortcut-pill:hover {
  background: #FFFFFF;
  transform: translateY(-1px);
  box-shadow: 0 4px 12px rgba(30, 41, 75, 0.08);
}

.hero-graphic {
  flex: 0 0 160px;
  display: flex;
  align-items: center;
  justify-content: center;
}

.isometric-stack-svg {
  width: 140px;
  height: 110px;
}

.hero-actions {
  flex: 0 0 auto;
  display: flex;
  flex-direction: column;
  gap: 8px;
  align-items: flex-end;
}

.cta-buttons-wrap {
  display: flex;
  flex-direction: column;
  gap: 10px;
  width: 210px;
}

.primary-royal-cta {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  background: var(--accent-blue);
  color: #FFFFFF;
  border: none;
  border-radius: 12px;
  padding: 11px 18px;
  font-size: 14px;
  font-weight: 700;
  cursor: pointer;
  transition: all 0.2s ease;
  box-shadow: 0 4px 14px rgba(37, 99, 235, 0.35);
}

.primary-royal-cta:hover {
  background: #1D4ED8;
  transform: translateY(-1px);
  box-shadow: 0 6px 18px rgba(37, 99, 235, 0.45);
}

.secondary-glass-cta {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  background: rgba(255, 255, 255, 0.85);
  color: var(--text-primary);
  border: 1px solid rgba(255, 255, 255, 0.95);
  border-radius: 12px;
  padding: 10px 18px;
  font-size: 13.5px;
  font-weight: 600;
  cursor: pointer;
  transition: all 0.2s ease;
  box-shadow: 0 2px 8px rgba(30, 41, 75, 0.04);
}

.secondary-glass-cta:hover {
  background: #FFFFFF;
  transform: translateY(-1px);
}

.hero-context-line {
  max-width: 250px;
  text-align: right;
}

.context-hint {
  font-size: 11.5px;
  color: var(--text-secondary);
  margin: 0;
  line-height: 1.35;
}

.alert-hint {
  color: #DC2626;
  font-weight: 600;
}

/* -------------------------------------------------------------------------
   Section B: Four Operational KPI Cards (B03 Redesign: Equal Height & Strong Hierarchy)
   ------------------------------------------------------------------------- */
.kpi-section {
  width: 100%;
}

.kpi-glass-grid {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 16px;
  width: 100%;
}

.glass-card {
  background: rgba(255, 255, 255, 0.82);
  backdrop-filter: blur(20px);
  -webkit-backdrop-filter: blur(20px);
  border: 1px solid rgba(203, 213, 225, 0.7);
  border-radius: 18px;
  padding: 20px;
  box-shadow: 0 8px 24px rgba(15, 23, 42, 0.05);
  transition: transform 0.2s ease, box-shadow 0.2s ease;
  box-sizing: border-box;
}

.glass-card:hover {
  transform: translateY(-2px);
  box-shadow: 0 12px 30px rgba(15, 23, 42, 0.09);
}

.kpi, .kpi-cases {
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 12px;
  min-height: 195px;
  height: 100%;
}

.kpi-tickets {
  border-left: 4px solid #2563EB;
}

.kpi-runs {
  border-left: 4px solid #7C3AED;
}

.kpi-rules {
  border-left: 4px solid #059669;
}

.kpi-cases {
  border-left: 4px solid #D97706;
}

.kpi-card-header {
  display: flex;
  align-items: center;
  gap: 12px;
}

.kpi-icon-box {
  width: 44px;
  height: 44px;
  border-radius: 12px;
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.icon-blue {
  background: rgba(37, 99, 235, 0.12);
}
.icon-violet {
  background: rgba(124, 58, 237, 0.12);
}
.icon-teal {
  background: rgba(5, 150, 105, 0.12);
}
.icon-amber {
  background: rgba(217, 119, 6, 0.12);
}

.icon-cyan {
  background: rgba(14, 165, 233, 0.12);
}
.icon-purple {
  background: rgba(124, 58, 237, 0.12);
}
.icon-indigo {
  background: rgba(37, 99, 235, 0.12);
}

.kpi-titles {
  display: flex;
  flex-direction: column;
}

.kpi-title {
  font-size: 14px;
  font-weight: 700;
  color: #0F172A;
  line-height: 1.25;
}

.kpi-subtitle {
  font-size: 11.5px;
  color: #64748B;
  font-weight: 500;
}

.kpi-value-block {
  margin: 6px 0;
}

.kpi-value {
  font-size: 36px;
  font-weight: 800;
  color: #0F172A;
  line-height: 1.05;
  letter-spacing: -0.02em;
}

.kpi-card-footer {
  display: flex;
  flex-direction: column;
  gap: 6px;
  width: 100%;
}

.kpi-pill-wrap {
  display: flex;
  align-items: center;
  gap: 6px;
}

.kpi-accent-pill {
  font-size: 11.5px;
  font-weight: 700;
  padding: 4px 10px;
  border-radius: 8px;
}

.pill-blue {
  background: rgba(37, 99, 235, 0.1);
  color: #1D4ED8;
  border: 1px solid rgba(37, 99, 235, 0.25);
}

.kpi-sub-meta {
  font-size: 11px;
  color: #64748B;
  font-weight: 600;
}

.kpi-split-bar {
  width: 100%;
  height: 6px;
  border-radius: 3px;
  background: rgba(226, 232, 240, 0.8);
  display: flex;
  overflow: hidden;
  margin-bottom: 2px;
}

.split-fill-completed {
  background: #059669;
  height: 100%;
  transition: width 0.3s ease;
}

.split-fill-failed {
  background: #DC2626;
  height: 100%;
  transition: width 0.3s ease;
}

.kpi-breakdown-list {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  width: 100%;
}

.breakdown-item {
  display: flex;
  align-items: center;
  gap: 4px;
  font-size: 11.5px;
  font-weight: 600;
}

.breakdown-label {
  font-weight: 600;
}

.breakdown-val {
  font-weight: 800;
}

.breakdown-subval {
  font-size: 10.5px;
  opacity: 0.85;
}

.text-success {
  color: #059669;
}

.text-danger {
  color: #DC2626;
}

.conformance-badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  background: rgba(5, 150, 105, 0.1);
  border: 1px solid rgba(5, 150, 105, 0.3);
  border-radius: 10px;
  padding: 5px 9px;
  font-size: 11.5px;
  font-weight: 700;
  color: #047857;
  width: fit-content;
}

.case-tags-list {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.case-tag {
  background: rgba(255, 255, 255, 0.95);
  border: 1px solid rgba(203, 213, 225, 0.8);
  border-radius: 6px;
  padding: 2px 8px;
  font-size: 11.5px;
  font-weight: 700;
  color: #0F172A;
}

.tag-amber {
  background: rgba(217, 119, 6, 0.1);
  border-color: rgba(217, 119, 6, 0.3);
  color: #B45309;
}

/* -------------------------------------------------------------------------
   Generic Panel & Grid Layouts (FIX-V01 Layout Whitespace & Alignment)
   ------------------------------------------------------------------------- */
.row-grid {
  display: grid;
  gap: 16px;
  width: 100%;
  align-items: start; /* FIX-V01: Prevents awkward vertical stretching across unequal panels */
}

.pipeline-infrastructure-row {
  grid-template-columns: 1.2fr 1fr;
  align-items: start;
}

.infrastructure-column {
  display: flex;
  flex-direction: column;
  gap: 16px;
  min-width: 0;
}

.glass-panel {
  background: rgba(255, 255, 255, 0.82);
  backdrop-filter: blur(20px);
  -webkit-backdrop-filter: blur(20px);
  border: 1px solid rgba(203, 213, 225, 0.7);
  border-radius: 20px;
  padding: 22px 24px;
  box-shadow: 0 10px 30px -4px rgba(15, 23, 42, 0.05);
  display: flex;
  flex-direction: column;
  gap: 18px;
  height: auto;
  box-sizing: border-box;
}

.panel-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  width: 100%;
}

.panel-header-title {
  display: flex;
  align-items: center;
  gap: 10px;
}

.panel-title {
  font-size: 18px;
  font-weight: 700;
  color: #0F172A;
  margin: 0;
  letter-spacing: -0.01em;
}

.panel-action-link {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 13px;
  font-weight: 700;
  color: #2563EB;
  text-decoration: none;
  transition: gap 0.2s ease;
}

.panel-action-link:hover {
  gap: 9px;
  color: #1D4ED8;
}

.panel-state-text {
  font-size: 14px;
  color: #475569;
  margin: 8px 0;
}

/* -------------------------------------------------------------------------
   Section C: Authoritative Benchmark Cases Cards (B03 Redesign)
   ------------------------------------------------------------------------- */
.benchmark-cards-grid {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 16px;
  width: 100%;
}

.benchmark-subcard {
  background: rgba(255, 255, 255, 0.85);
  border: 1px solid rgba(203, 213, 225, 0.7);
  border-radius: 18px;
  padding: 20px;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 14px;
  min-height: 220px;
  box-shadow: 0 4px 16px rgba(15, 23, 42, 0.04);
  transition: all 0.2s ease;
  box-sizing: border-box;
}

.benchmark-subcard:hover {
  transform: translateY(-2px);
  box-shadow: 0 8px 24px rgba(15, 23, 42, 0.08);
}

.case-card-1 {
  border-top: 3.5px solid #2563EB;
}

.case-card-2 {
  border-top: 3.5px solid #7C3AED;
}

.case-card-3 {
  border-top: 3.5px solid #0891B2;
}

.subcard-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.case-badge-group {
  display: flex;
  align-items: center;
  gap: 8px;
}

.case-icon-circle {
  width: 34px;
  height: 34px;
  border-radius: 50%;
  display: flex;
  align-items: center;
  justify-content: center;
}

.circle-blue {
  background: rgba(37, 99, 235, 0.12);
}
.circle-cyan {
  background: rgba(8, 145, 178, 0.12);
}
.circle-purple {
  background: rgba(124, 58, 237, 0.12);
}

.case-label-pill {
  font-size: 12px;
  font-weight: 700;
  background: rgba(15, 23, 42, 0.07);
  color: #0F172A;
  padding: 3px 9px;
  border-radius: 8px;
}

.subcard-content {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.case-item-title {
  font-size: 15px;
  font-weight: 700;
  color: #0F172A;
  margin: 0;
  line-height: 1.4;
  min-height: 42px;
}

.case-badges-row {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.mitre-tag {
  font-size: 11.5px;
  font-weight: 700;
  background: rgba(15, 23, 42, 0.06);
  color: #334155;
  padding: 3px 8px;
  border-radius: 6px;
}

.case-scope-tag {
  font-size: 11px;
  font-weight: 600;
  background: rgba(5, 150, 105, 0.08);
  color: #047857;
  padding: 2px 7px;
  border-radius: 6px;
}

.severity-pill {
  font-size: 11px;
  font-weight: 700;
  padding: 3px 9px;
  border-radius: 7px;
  letter-spacing: 0.02em;
}

.sev-high {
  background: rgba(220, 38, 38, 0.12);
  color: #DC2626;
  border: 1px solid rgba(220, 38, 38, 0.25);
}
.sev-medium {
  background: rgba(217, 119, 6, 0.12);
  color: #D97706;
  border: 1px solid rgba(217, 119, 6, 0.25);
}
.sev-critical {
  background: rgba(124, 58, 237, 0.12);
  color: #7C3AED;
  border: 1px solid rgba(124, 58, 237, 0.25);
}

.subcard-bottom {
  display: flex;
  align-items: center;
  justify-content: space-between;
  border-top: 1px solid rgba(226, 232, 240, 0.8);
  padding-top: 14px;
}

.replay-status-wrap {
  display: flex;
  align-items: center;
  gap: 5px;
}

.replay-text {
  font-size: 12px;
  font-weight: 700;
}

.investigate-link-btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 13px;
  font-weight: 700;
  color: #FFFFFF;
  background: linear-gradient(135deg, #2563EB 0%, #1D4ED8 100%);
  border: 1px solid rgba(255, 255, 255, 0.35);
  border-radius: 10px;
  padding: 8px 16px;
  min-height: 40px;
  cursor: pointer;
  box-shadow: 0 2px 8px rgba(37, 99, 235, 0.28);
  transition: all 0.2s ease;
}

.investigate-link-btn:hover {
  background: linear-gradient(135deg, #1D4ED8 0%, #1E40AF 100%);
  transform: translateY(-1px);
  box-shadow: 0 4px 12px rgba(37, 99, 235, 0.35);
}

.investigate-link-btn:focus-visible {
  outline: 2px solid #2563EB;
  outline-offset: 2px;
}

/* -------------------------------------------------------------------------
   Section D: Pipeline Architecture (B03 Redesign: Structured 4-Phase Grid)
   ------------------------------------------------------------------------- */
.pipeline-overview-body {
  display: flex;
  align-items: stretch;
  justify-content: space-between;
  gap: 18px;
  width: 100%;
}

.pipeline-steps-stepper {
  display: flex;
  flex-direction: column;
  flex: 1;
  min-width: 0;
}

.pipeline-phases-container {
  display: flex;
  align-items: stretch;
  gap: 8px;
  width: 100%;
  flex-wrap: wrap;
}

.pipeline-phase-block {
  flex: 1;
  min-width: 130px;
  background: rgba(255, 255, 255, 0.88);
  border: 1px solid rgba(203, 213, 225, 0.7);
  border-radius: 14px;
  padding: 12px 14px;
  display: flex;
  flex-direction: column;
  gap: 10px;
  box-shadow: 0 2px 8px rgba(15, 23, 42, 0.03);
  box-sizing: border-box;
}

.phase-blue-block {
  border-top: 3.5px solid #2563EB;
}

.phase-cyan-block {
  border-top: 3.5px solid #0891B2;
}

.phase-violet-block {
  border-top: 3.5px solid #7C3AED;
}

.phase-teal-block {
  border-top: 3.5px solid #059669;
}

.phase-block-top {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.phase-num-badge {
  font-size: 10.5px;
  font-weight: 700;
  color: #64748B;
  text-transform: uppercase;
  letter-spacing: 0.04em;
}

.phase-block-title {
  font-size: 13px;
  font-weight: 700;
  color: #0F172A;
  line-height: 1.25;
}

.phase-substeps {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.phase-connector {
  font-size: 16px;
  font-weight: 800;
  color: #94A3B8;
  display: flex;
  align-items: center;
  justify-content: center;
  user-select: none;
}

.pipe-step-row {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 12px;
  font-weight: 600;
  color: #334155;
}

.stage-num {
  font-size: 10.5px;
  font-weight: 700;
  background: rgba(15, 23, 42, 0.08);
  color: #0F172A;
  padding: 2px 6px;
  border-radius: 5px;
  min-width: 24px;
  text-align: center;
}

.spec-gate-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  background: rgba(37, 99, 235, 0.1);
  border: 1.5px solid rgba(37, 99, 235, 0.35);
  border-radius: 9px;
  padding: 5px 8px;
  color: #1D4ED8;
  font-size: 11.5px;
}

.pipe-spec-draft {
  background: rgba(245, 158, 11, 0.08);
  border-radius: 6px;
  padding: 4px 6px;
}

.draft-sublabel {
  font-size: 10.5px;
  font-style: italic;
  color: #B45309;
  font-weight: 500;
}

.donut-chart-wrapper {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 12px;
  flex: 0 0 170px;
  background: rgba(255, 255, 255, 0.85);
  border: 1px solid rgba(203, 213, 225, 0.7);
  border-radius: 16px;
  padding: 16px 14px;
  box-shadow: 0 2px 10px rgba(15, 23, 42, 0.03);
  box-sizing: border-box;
}

.donut-card-title {
  font-size: 12.5px;
  font-weight: 700;
  color: #0F172A;
}

.donut-svg-box {
  position: relative;
  width: 105px;
  height: 105px;
}

.donut-svg {
  width: 100%;
  height: 100%;
}

.donut-center-text {
  position: absolute;
  inset: 0;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  pointer-events: none;
}

.center-number {
  font-size: 24px;
  font-weight: 800;
  color: #0F172A;
  line-height: 1;
}

.center-label {
  font-size: 11px;
  font-weight: 600;
  color: #64748B;
}

.donut-legend {
  display: flex;
  flex-direction: column;
  gap: 4px;
  font-size: 11.5px;
  font-weight: 600;
  color: #475569;
  width: 100%;
}

.legend-item {
  display: flex;
  align-items: center;
  gap: 6px;
}

.legend-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  flex-shrink: 0;
}

.dot-emerald {
  background: #059669;
}
.dot-coral {
  background: #DC2626;
}

/* -------------------------------------------------------------------------
   Section E: Recent Generation Runs Table & Mobile Cards (FIX-V02)
   ------------------------------------------------------------------------- */
.runs-display-wrapper {
  width: 100%;
}

.desktop-runs-table {
  display: block;
}

.glass-table-container {
  background: rgba(255, 255, 255, 0.78);
  border: 1px solid rgba(255, 255, 255, 0.95);
  border-radius: 14px;
  overflow-x: auto;
  box-shadow: 0 4px 14px rgba(30, 41, 75, 0.04);
}

.glass-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12.5px;
  text-align: left;
}

.glass-table th {
  padding: 10px 14px;
  font-size: 11.5px;
  font-weight: 700;
  color: var(--text-secondary);
  border-bottom: 1px solid rgba(226, 232, 240, 0.8);
  white-space: nowrap;
}

.glass-table td {
  padding: 10px 14px;
  border-bottom: 1px solid rgba(226, 232, 240, 0.5);
  vertical-align: middle;
}

.glass-table tr:last-child td {
  border-bottom: none;
}

.arch-tag {
  font-size: 11px;
  font-weight: 700;
  padding: 3px 8px;
  border-radius: 6px;
}

.arch-kg {
  background: rgba(37, 99, 235, 0.12);
  color: var(--accent-blue);
}

.arch-flat {
  background: rgba(100, 116, 139, 0.12);
  color: #475569;
}

.stage-tag {
  font-size: 11px;
  font-weight: 600;
  background: rgba(167, 148, 248, 0.14);
  color: #6D28D9;
  padding: 3px 7px;
  border-radius: 6px;
}

.status-cell {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 11.5px;
  font-weight: 700;
}

.status-cell.is-completed {
  color: #059669;
}

.status-cell.is-failed {
  color: #E11D48;
}

.action-view-link {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-size: 12px;
  font-weight: 700;
  color: var(--accent-blue);
  text-decoration: none;
  min-height: 32px;
}

.action-view-link:hover {
  text-decoration: underline;
}

.rule-link {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  text-decoration: none;
}

.rule-link-verified {
  color: #047857;
}

.rule-link-failed {
  color: #B91C1C;
}

.rule-link-recorded {
  color: #0284C7;
}

.rule-indicator-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  display: inline-block;
  flex-shrink: 0;
}

.rule-indicator-dot.dot-verified {
  background-color: #059669;
  box-shadow: 0 0 4px rgba(5, 150, 105, 0.4);
}

.rule-indicator-dot.dot-recorded {
  background-color: #0284C7;
}

.rule-indicator-dot.dot-failed {
  background-color: #B91C1C;
}

/* Mobile Run Cards (hidden by default on desktop/tablet) */
.mobile-runs-cards {
  display: none;
}

.mobile-run-card {
  background: rgba(255, 255, 255, 0.78);
  border: 1px solid rgba(255, 255, 255, 0.95);
  border-radius: 16px;
  padding: 16px;
  display: flex;
  flex-direction: column;
  gap: 10px;
  box-shadow: 0 4px 14px rgba(30, 41, 75, 0.04);
}

.mobile-run-card.is-selected {
  border-color: var(--accent-blue);
  box-shadow: 0 0 0 2px rgba(37, 99, 235, 0.2);
}

.mobile-run-card-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.mobile-run-id {
  font-size: 14px;
  font-weight: 800;
  color: var(--text-primary);
}

.mobile-run-incident {
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.mobile-incident-title {
  font-size: 14px;
  font-weight: 700;
  color: var(--text-primary);
  line-height: 1.35;
}

.mobile-incident-tag {
  font-size: 12px;
  color: var(--text-secondary);
}

.mobile-run-tags-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.mobile-run-outcome-row {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 13px;
}

.mobile-outcome-label {
  font-weight: 600;
  color: var(--text-secondary);
}

.mobile-run-card-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  border-top: 1px solid rgba(226, 232, 240, 0.7);
  padding-top: 10px;
  margin-top: 2px;
}

.mobile-run-time {
  font-size: 12px;
  color: var(--text-secondary);
}

/* -------------------------------------------------------------------------
   Section F: System Status & Capabilities Grid
   ------------------------------------------------------------------------- */
.capabilities-grid-2x2 {
  display: grid;
  grid-template-columns: repeat(2, 1fr);
  gap: 12px;
}

.capability-subcard {
  background: rgba(255, 255, 255, 0.78);
  border: 1px solid rgba(255, 255, 255, 0.95);
  border-radius: 14px;
  padding: 14px;
  display: flex;
  align-items: center;
  gap: 12px;
  box-shadow: 0 4px 12px rgba(30, 41, 75, 0.04);
}

.cap-icon-box {
  width: 36px;
  height: 36px;
  border-radius: 10px;
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.cap-green {
  background: rgba(16, 185, 129, 0.14);
}
.cap-blue {
  background: rgba(37, 99, 235, 0.12);
}
.cap-teal {
  background: rgba(20, 184, 166, 0.14);
}
.cap-neutral {
  background: rgba(100, 116, 139, 0.12);
}

.sigma-symbol {
  font-size: 18px;
  font-weight: 800;
}

.cap-info {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.cap-name {
  font-size: 12.5px;
  font-weight: 700;
  color: var(--text-primary);
}

.cap-status {
  display: flex;
  align-items: center;
  gap: 5px;
  font-size: 11.5px;
  font-weight: 600;
}

.status-ok {
  color: #047857;
}
.status-warn {
  color: #B45309;
}
.status-bad {
  color: #BE123C;
}
.status-muted {
  color: #64748B;
}

.dot-neutral {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: #94A3B8;
}

/* -------------------------------------------------------------------------
   Section G: Research Benchmark (Controlled / Frozen) (FIX-V03 Readability)
   ------------------------------------------------------------------------- */
.representative-cases-badge {
  font-size: 11px;
  font-weight: 700;
  background: rgba(167, 148, 248, 0.18);
  color: #6D28D9;
  padding: 4px 10px;
  border-radius: 10px;
}

.benchmark-body-layout {
  display: flex;
  flex-direction: column;
  gap: 14px; /* FIX-V03: Spacious vertical stacked layout across full card width */
}

.benchmark-metrics-row {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 12px;
}

.sci-metric-box {
  background: rgba(255, 255, 255, 0.78);
  border: 1px solid rgba(255, 255, 255, 0.95);
  border-radius: 14px;
  padding: 12px 14px;
  display: flex;
  flex-direction: column;
  gap: 4px;
  text-align: center;
  box-shadow: 0 2px 8px rgba(30, 41, 75, 0.04);
}

.sci-label {
  font-size: 12px;
  font-weight: 700;
  color: var(--text-secondary);
  letter-spacing: -0.01em;
}

.sci-value {
  font-size: 24px;
  font-weight: 800;
  color: var(--text-primary);
}

.benchmark-provenance-list {
  background: rgba(255, 255, 255, 0.65);
  border: 1px solid rgba(255, 255, 255, 0.88);
  border-radius: 14px;
  padding: 12px 16px;
  display: flex;
  flex-direction: column;
  gap: 8px;
  font-size: 12.5px;
  font-weight: 600;
  color: var(--text-secondary);
}

.prov-item {
  display: flex;
  align-items: center;
  gap: 8px;
  line-height: 1.4;
}

.prov-note {
  border-top: 1px solid rgba(226, 232, 240, 0.7);
  padding-top: 8px;
  font-size: 12px;
  color: var(--text-secondary);
  font-style: italic;
}

/* -------------------------------------------------------------------------
   Section H: System Events & Outbound Webhook Journal
   ------------------------------------------------------------------------- */
.journal-body-layout {
  display: grid;
  grid-template-columns: 1fr 200px;
  gap: 16px;
  align-items: center;
}

.events-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.event-item-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  background: rgba(255, 255, 255, 0.78);
  border: 1px solid rgba(255, 255, 255, 0.95);
  border-radius: 10px;
  padding: 8px 12px;
  font-size: 12px;
}

.event-left {
  display: flex;
  align-items: center;
  gap: 8px;
}

.journal-empty {
  font-size: 13px;
  color: var(--text-secondary);
  padding: 14px;
  background: rgba(255, 255, 255, 0.65);
  border-radius: 10px;
  text-align: center;
}

.event-status-tag {
  font-size: 10px;
  font-weight: 700;
  padding: 2px 6px;
  border-radius: 5px;
}

.tag-delivered {
  background: rgba(16, 185, 129, 0.15);
  color: #047857;
}

.tag-failed {
  background: rgba(244, 63, 94, 0.15);
  color: #BE123C;
}

.tag-pending {
  background: rgba(245, 158, 11, 0.15);
  color: #B45309;
}

.tag-disabled {
  background: rgba(100, 116, 139, 0.15);
  color: #475569;
}

.disabled-tag {
  font-size: 10px;
  font-weight: 700;
  background: rgba(100, 116, 139, 0.15);
  color: #475569;
  padding: 2px 6px;
  border-radius: 5px;
}

.event-name {
  font-weight: 600;
  color: var(--text-primary);
}

.journal-info-card {
  background: rgba(255, 255, 255, 0.78);
  border: 1px solid rgba(255, 255, 255, 0.95);
  border-radius: 14px;
  padding: 14px;
  display: flex;
  align-items: flex-start;
  gap: 10px;
  height: 100%;
  box-sizing: border-box;
}

.journal-info-text {
  font-size: 12px;
  font-weight: 600;
  color: var(--text-secondary);
  margin: 0;
  line-height: 1.4;
}

/* -------------------------------------------------------------------------
   Progressive Disclosure Section (Dual Disclosure Blocks - FIX-V05)
   ------------------------------------------------------------------------- */
.progressive-disclosure-section {
  display: flex;
  flex-direction: column;
  gap: 12px;
  margin-top: 10px;
}

.research-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: 20px;
  padding: 14px 4px;
}

.metric-list {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
  gap: 10px;
  margin: 10px 0;
}

.metric-list dt {
  font-size: 11px;
  color: var(--text-secondary);
}

.metric-list dd {
  font-size: 16px;
  font-weight: 700;
  color: var(--text-primary);
  margin: 0;
  font-family: var(--font-mono);
}

.plain-list {
  list-style: none;
  padding: 0;
  margin: 8px 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

/* -------------------------------------------------------------------------
   Colors & Utilities
   ------------------------------------------------------------------------- */
.text-cyan {
  color: #0284C7;
}
.text-lavender {
  color: #7C3AED;
}
.text-blue {
  color: var(--accent-blue);
}
.text-teal {
  color: #0D9488;
}
.text-emerald {
  color: #059669;
}
.text-rose {
  color: #E11D48;
}
.text-amber {
  color: #D97706;
}
.text-muted {
  color: var(--text-secondary);
}

/* -------------------------------------------------------------------------
   Responsive Adaptations & Mobile Polish (FIX-V04)
   ------------------------------------------------------------------------- */
/* 1280px (Laptop Viewport) */
@media (max-width: 1280px) {
  .dashboard-page {
    padding: 20px 22px;
  }
  .pipeline-infrastructure-row {
    grid-template-columns: 1.15fr 1fr;
  }
  .cases-pipeline-row,
  .runs-capabilities-row {
    grid-template-columns: 1fr 340px;
  }
}

/* 768px - 1024px (Tablet Viewport) */
@media (max-width: 1024px) {
  .kpi-glass-grid {
    grid-template-columns: repeat(2, 1fr);
  }
  .benchmark-cards-grid {
    grid-template-columns: 1fr;
  }
  .pipeline-phases-container {
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    gap: 12px;
  }
  .phase-connector {
    display: none;
  }
  .pipeline-overview-body {
    flex-direction: column;
  }
  .donut-chart-wrapper {
    width: 100%;
    flex: auto;
  }
  .pipeline-infrastructure-row,
  .cases-pipeline-row,
  .runs-capabilities-row,
  .benchmark-journal-row {
    grid-template-columns: 1fr;
  }
  .hero-glass-banner {
    display: grid;
    grid-template-columns: minmax(0, 1.4fr) auto minmax(0, 1fr);
    align-items: center;
    gap: 16px;
    padding: 18px 22px;
  }
  .hero-glass-banner .hero-left {
    flex: none;
  }
  .hero-glass-banner .hero-title {
    font-size: 20px;
    line-height: 1.25;
  }
  .hero-glass-banner .hero-subtitle {
    font-size: 12.5px;
    line-height: 1.35;
    margin-bottom: 6px;
  }
  .hero-glass-banner .hero-shortcuts {
    gap: 6px;
  }
  .hero-glass-banner .shortcut-pill {
    font-size: 11.5px;
    padding: 4px 10px;
  }
  .hero-glass-banner .hero-graphic {
    display: flex;
    align-items: center;
    justify-content: center;
  }
  .hero-glass-banner .isometric-stack-svg {
    width: 95px;
    height: 75px;
  }
  .hero-glass-banner .hero-actions {
    display: flex;
    flex-direction: column;
    gap: 8px;
    align-items: flex-end;
    width: 100%;
  }
  .hero-glass-banner .cta-buttons-wrap {
    flex-direction: column;
    gap: 8px;
    width: 100%;
    max-width: 200px;
  }
  .hero-glass-banner .primary-royal-cta,
  .hero-glass-banner .secondary-glass-cta {
    min-height: 40px;
    padding: 8px 14px;
    font-size: 12.5px;
    justify-content: center;
    width: 100%;
  }
  .hero-context-line {
    text-align: right;
    max-width: 100%;
  }
}

/* < 768px (Mobile Viewport - FIX-V04 Mobile Typography & Touch Targets) */
@media (max-width: 767px) {
  .dashboard-page {
    padding: 16px 14px 30px;
    gap: 16px;
  }
  .mobile-hamburger-btn {
    display: inline-flex;
    min-width: 44px;
    min-height: 44px;
    align-items: center;
    justify-content: center;
  }
  .glass-icon-btn {
    min-width: 44px;
    min-height: 44px;
  }
  .page-title {
    font-size: 22px;
    line-height: 1.25;
  }
  .page-subtitle {
    font-size: 13px;
  }
  .top-bar-right .app-checkpoint-pill,
  .top-bar-right .research-checkpoint-pill {
    display: none;
  }

  /* Hero Banner on Mobile - FIX-B02-03 Mobile Vertical Density */
  .hero-glass-banner {
    padding: 16px 14px;
    gap: 14px;
  }
  .hero-title {
    font-size: 19px;
    line-height: 1.25;
  }
  .hero-subtitle {
    font-size: 13px;
    line-height: 1.4;
    margin-bottom: 4px;
  }
  .hero-shortcuts {
    gap: 6px;
  }
  .shortcut-pill {
    min-height: 44px;
    font-size: 13px;
    padding: 6px 12px;
  }
  .hero-graphic {
    align-self: center;
    flex: 0 0 auto;
  }
  .isometric-stack-svg {
    width: 90px;
    height: 68px;
  }
  .cta-buttons-wrap {
    flex-direction: column;
    width: 100%;
    gap: 10px;
  }
  .primary-royal-cta {
    min-height: 48px;
    font-size: 15px;
    width: 100%;
    justify-content: center;
  }
  .secondary-glass-cta {
    min-height: 44px;
    font-size: 14px;
    width: 100%;
    justify-content: center;
  }
  .hero-context-line {
    font-size: 12.5px;
  }

  /* KPIs on Mobile */
  .kpi-glass-grid {
    grid-template-columns: 1fr;
    gap: 14px;
  }
  .kpi-title {
    font-size: 14px;
  }
  .kpi-subtitle {
    font-size: 12px;
  }
  .kpi-value {
    font-size: 32px;
  }
  .breakdown-item {
    font-size: 12px;
  }

  /* Benchmark Cases on Mobile */
  .benchmark-cards-grid {
    grid-template-columns: 1fr;
    gap: 14px;
  }
  .case-item-title {
    font-size: 15px;
    min-height: auto;
  }
  .investigate-link-btn {
    min-height: 44px;
    font-size: 13.5px;
    padding: 8px 16px;
    width: 100%;
    justify-content: center;
  }

  /* Pipeline on Mobile */
  .pipeline-panel {
    padding: 18px 16px;
  }
  .pipeline-overview-body {
    flex-direction: column;
    gap: 20px;
  }
  .pipeline-phases-container {
    flex-direction: column;
    gap: 12px;
  }
  .phase-connector {
    display: none;
  }
  .donut-chart-wrapper {
    width: 100%;
    flex: auto;
  }
  .pipe-step-row {
    font-size: 13px;
  }
  .stage-num {
    font-size: 11px;
  }

  /* Recent Generation Runs on Mobile (FIX-V02) */
  .desktop-runs-table {
    display: none; /* Hide table on mobile */
  }
  .mobile-runs-cards {
    display: flex; /* Show dedicated card list */
    flex-direction: column;
    gap: 12px;
  }
  .action-view-link {
    min-height: 44px;
    font-size: 13.5px;
    padding: 6px 0;
  }

  /* Capabilities on Mobile */
  .capabilities-grid-2x2 {
    grid-template-columns: 1fr;
    gap: 10px;
  }
  .cap-name {
    font-size: 13.5px;
  }
  .cap-status {
    font-size: 12.5px;
  }

  /* Research Benchmark on Mobile (FIX-V03) */
  .benchmark-panel {
    padding: 18px 16px;
  }
  .benchmark-metrics-row {
    grid-template-columns: repeat(2, 1fr);
    gap: 10px;
  }
  .sci-label {
    font-size: 12px;
  }
  .sci-value {
    font-size: 20px;
  }
  .benchmark-provenance-list {
    font-size: 12.5px;
  }

  /* Webhook Journal on Mobile */
  .journal-panel {
    padding: 18px 16px;
  }
  .journal-body-layout {
    grid-template-columns: 1fr;
    gap: 14px;
  }
  .event-item-row {
    font-size: 12.5px;
    padding: 10px 12px;
  }
}


/* SigmaGen Dashboard — Hero Banner & 4 Operational Horizontal KPI Cards (A+B Exact Reference Match) */
.sf-page { gap: 16px; }

/* Section A Hero Banner */
.hero-glass-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  background: linear-gradient(135deg, rgba(255, 255, 255, 0.88) 0%, rgba(240, 246, 255, 0.82) 45%, rgba(235, 241, 255, 0.76) 100%);
  backdrop-filter: blur(24px);
  -webkit-backdrop-filter: blur(24px);
  border: 1px solid rgba(255, 255, 255, 0.95);
  border-radius: 20px;
  padding: 16px 24px;
  box-shadow: 0 8px 30px rgba(30, 41, 75, 0.07);
  position: relative;
  overflow: hidden;
}
.hero-left {
  flex: 1.3;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.hero-title {
  font-size: 23px;
  font-weight: 850;
  color: #0b1d43;
  margin: 0;
  letter-spacing: -0.02em;
  line-height: 1.25;
}
.hero-subtitle {
  font-size: 13px;
  font-weight: 500;
  color: #475569;
  margin: 0 0 8px 0;
}
.hero-shortcuts {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}
.shortcut-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  background: #ffffff;
  border: 1px solid rgba(226, 232, 240, 0.9);
  border-radius: 9999px;
  padding: 5px 13px;
  font-size: 12px;
  font-weight: 650;
  color: #1e293b;
  cursor: pointer;
  box-shadow: 0 2px 6px rgba(15, 23, 42, 0.04);
  transition: all 0.2s ease;
}
.shortcut-pill:hover {
  background: #f8fafc;
  transform: translateY(-1px);
  box-shadow: 0 4px 10px rgba(15, 23, 42, 0.08);
}
.sigma-symbol-pill {
  font-size: 14px;
  font-weight: 800;
  color: #4f46e5;
}
.hero-graphic {
  flex: 0 0 170px;
  display: flex;
  align-items: center;
  justify-content: center;
}
.isometric-stack-svg {
  width: 155px;
  height: 110px;
}
.hero-divider {
  width: 1px;
  height: 54px;
  background: linear-gradient(180deg, rgba(203, 213, 225, 0.1) 0%, rgba(203, 213, 225, 0.9) 50%, rgba(203, 213, 225, 0.1) 100%);
  display: flex;
  align-items: center;
  justify-content: center;
  position: relative;
  flex-shrink: 0;
  margin: 0 6px;
}
.hero-divider .divider-node {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: #ffffff;
  border: 1.5px solid #94a3b8;
  box-shadow: 0 0 6px rgba(148, 163, 184, 0.5);
}
.hero-actions {
  flex: 0 0 auto;
  display: flex;
  flex-direction: column;
  gap: 8px;
  align-items: flex-end;
}
.cta-buttons-wrap {
  display: flex;
  flex-direction: column;
  gap: 8px;
  width: 195px;
}
.primary-royal-cta {
  display: flex;
  align-items: center;
  justify-content: flex-start;
  gap: 10px;
  background: #2563eb;
  color: #ffffff;
  border: none;
  border-radius: 10px;
  padding: 10px 18px;
  font-size: 13.5px;
  font-weight: 700;
  cursor: pointer;
  box-shadow: 0 4px 14px rgba(37, 99, 235, 0.35);
  transition: all 0.2s ease;
  width: 100%;
}
.primary-royal-cta:hover {
  background: #1d4ed8;
  transform: translateY(-1px);
  box-shadow: 0 6px 18px rgba(37, 99, 235, 0.45);
}
.secondary-glass-cta {
  display: flex;
  align-items: center;
  justify-content: flex-start;
  gap: 10px;
  background: #ffffff;
  color: #0f172a;
  border: 1px solid #cbd5e1;
  border-radius: 10px;
  padding: 9px 18px;
  font-size: 13.5px;
  font-weight: 600;
  cursor: pointer;
  box-shadow: 0 2px 6px rgba(15, 23, 42, 0.04);
  transition: all 0.2s ease;
  width: 100%;
}
.secondary-glass-cta:hover {
  background: #f8fafc;
  transform: translateY(-1px);
}
.select-investigation-btn .btn-label-text {
  font-size: 13.5px;
  font-weight: 600;
  color: #0b1d43;
}

/* Section B: 4 Operational Horizontal KPI Cards */
.kpi-glass-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
  width: 100%;
  align-items: stretch;
}
.kpi-glass-grid > .kpi,
.kpi-glass-grid > .kpi-cases {
  min-height: 98px;
  height: 100%;
  padding: 12px 14px;
  gap: 0;
  position: relative;
  border-radius: 18px;
  overflow: visible;
  box-shadow: 0 6px 20px rgba(24, 48, 91, 0.07);
  background: rgba(255, 255, 255, 0.88);
  backdrop-filter: blur(20px);
  -webkit-backdrop-filter: blur(20px);
  border: 1px solid rgba(255, 255, 255, 0.95);
  display: flex;
  align-items: center;
  box-sizing: border-box;
  transition: transform 0.2s ease, box-shadow 0.2s ease;
}
.kpi-glass-grid > .kpi:hover,
.kpi-glass-grid > .kpi-cases:hover {
  transform: translateY(-2px);
  box-shadow: 0 10px 26px rgba(24, 48, 91, 0.11);
}
.kpi-glass-grid > .kpi::before,
.kpi-glass-grid > .kpi-cases::before {
  display: none !important;
}
.kpi-card-inner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  width: 100%;
  min-width: 0;
}
.kpi-icon-box {
  width: 48px;
  height: 48px;
  min-width: 48px;
  border-radius: 14px;
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}
.kpi-icon-box.icon-blue {
  background: radial-gradient(circle, rgba(235, 248, 255, 0.95) 0%, rgba(219, 234, 254, 0.65) 100%);
  border: 1px solid rgba(191, 219, 254, 0.8);
  box-shadow: 0 4px 12px rgba(37, 99, 235, 0.08);
}
.kpi-icon-box.icon-violet {
  background: radial-gradient(circle, rgba(245, 243, 255, 0.95) 0%, rgba(237, 233, 254, 0.65) 100%);
  border: 1px solid rgba(221, 214, 254, 0.8);
  box-shadow: 0 4px 12px rgba(124, 58, 237, 0.08);
}
.kpi-icon-box.icon-indigo {
  background: radial-gradient(circle, rgba(238, 242, 255, 0.95) 0%, rgba(224, 231, 255, 0.65) 100%);
  border: 1px solid rgba(199, 210, 254, 0.8);
  box-shadow: 0 4px 12px rgba(99, 102, 241, 0.08);
}
.kpi-icon-box.icon-cyan {
  background: radial-gradient(circle, rgba(239, 246, 255, 0.95) 0%, rgba(224, 242, 254, 0.65) 100%);
  border: 1px solid rgba(186, 230, 253, 0.8);
  box-shadow: 0 4px 12px rgba(2, 132, 199, 0.08);
}
.kpi-main-block {
  display: flex;
  flex-direction: column;
  gap: 1px;
  flex: 1 1 auto;
  min-width: 0;
}
.kpi-titles {
  display: flex;
  flex-direction: column;
  line-height: 1.15;
}
.kpi-title {
  font-size: 13.5px;
  font-weight: 750;
  color: #0b1d43;
  white-space: nowrap;
}
.kpi-subtitle {
  font-size: 10.5px;
  font-weight: 500;
  color: #64748b;
  white-space: nowrap;
}
.kpi-value-block {
  margin-top: 2px;
}
.kpi-value, .kpi-value.sf-value {
  font-size: 30px;
  font-weight: 850;
  color: #0b1d43;
  line-height: 1;
  letter-spacing: -0.02em;
}
.kpi-breakdown-box {
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-width: 86px;
  flex-shrink: 0;
}
.kpi-sev-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  padding: 2px 7px;
  border-radius: 6px;
  font-size: 10px;
}
.pill-high {
  background: rgba(254, 226, 226, 0.75);
  color: #991b1b;
}
.pill-med {
  background: rgba(254, 243, 199, 0.75);
  color: #92400e;
}
.pill-crit {
  background: rgba(243, 232, 255, 0.75);
  color: #6b21a8;
}
.sev-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  flex-shrink: 0;
}
.dot-high { background: #ef4444; }
.dot-med { background: #f59e0b; }
.dot-crit { background: #a855f7; }
.sev-label {
  font-weight: 600;
  margin-right: auto;
  margin-left: 2px;
}
.sev-num {
  font-weight: 750;
  color: #0f172a;
}
.kpi-status-badges-col {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 105px;
  flex-shrink: 0;
}
.kpi-run-badge {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  padding: 3px 7px;
  border-radius: 8px;
}
.badge-completed {
  background: rgba(220, 252, 231, 0.75);
  border: 1px solid rgba(134, 239, 172, 0.6);
  color: #15803d;
}
.badge-failed {
  background: rgba(254, 226, 226, 0.75);
  border: 1px solid rgba(252, 165, 165, 0.6);
  color: #b91c1c;
}
.badge-text-stack {
  display: flex;
  flex-direction: column;
  line-height: 1.1;
  margin-right: auto;
}
.badge-status-label {
  font-weight: 700;
  font-size: 10px;
}
.badge-pct-sub {
  font-size: 8.5px;
  font-weight: 600;
  opacity: 0.85;
}
.badge-count-val {
  font-size: 14px;
  font-weight: 800;
}
.kpi-conformance-card {
  min-width: 95px;
  flex-shrink: 0;
}
.conformance-badge {
  display: flex;
  align-items: center;
  gap: 7px;
  padding: 6px 9px;
  border-radius: 10px;
  background: rgba(220, 252, 231, 0.75);
  border: 1px solid rgba(134, 239, 172, 0.8);
}
.conformance-check-circle {
  width: 18px;
  height: 18px;
  border-radius: 50%;
  background: #22c55e;
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
  color: #ffffff;
}
.conformance-text-stack {
  display: flex;
  flex-direction: column;
  line-height: 1.15;
}
.conf-pct {
  font-size: 12.5px;
  font-weight: 850;
  color: #15803d;
}
.conf-word {
  font-size: 9px;
  font-weight: 700;
  color: #166534;
}
.kpi-case-pills-col {
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-width: 68px;
  flex-shrink: 0;
  align-items: flex-end;
}
.case-subpill {
  background: rgba(241, 245, 249, 0.9);
  border: 1px solid rgba(226, 232, 240, 0.9);
  border-radius: 6px;
  padding: 2px 7px;
  font-size: 10px;
  font-weight: 600;
  color: #334155;
  line-height: 1.2;
}
.benchmark-cards-grid { gap: 14px; align-items: stretch; }
.benchmark-subcard { min-height: 190px; padding: 18px; gap: 12px; background: #fff; border: 1px solid #d4ddeb; box-shadow: 0 9px 23px rgba(20,43,84,.09); }
.case-card-1 { background: linear-gradient(145deg,#ffffff 55%,#eaf1ff); border-top: 5px solid #2563eb; }
.case-card-2 { background: linear-gradient(145deg,#ffffff 55%,#f1eaff); border-top: 5px solid #7c3aed; }
.case-card-3 { background: linear-gradient(145deg,#ffffff 55%,#e5f8fb); border-top: 5px solid #0891b2; }
.case-item-title { font-size: 16px; line-height: 1.36; min-height: 0; color: #102342; }
.subcard-content { gap: 11px; }
.subcard-bottom { margin-top: auto; }
.replay-text { font-size: 12.5px; font-weight: 750; }
.pipeline-panel { background: linear-gradient(140deg,rgba(255,255,255,.93),rgba(233,240,255,.91)); }
.pipeline-overview-body { display: grid; grid-template-columns: minmax(0,1fr); gap: 16px; }
.pipeline-steps-stepper { min-width: 0; }
.pipeline-phases-container {
  display: grid; grid-template-columns: repeat(2,minmax(0,1fr));
  gap: 14px 18px; align-items: stretch; position: relative;
}
.pipeline-phase-block { min-width: 0; min-height: 172px; padding: 15px 16px; gap: 12px; border-radius: 16px; box-shadow: 0 6px 18px rgba(30,49,89,.09); }
.phase-blue-block { background: linear-gradient(145deg,#e7f0ff,#f8fbff); border: 1px solid #b7d1ff; border-top: 5px solid #2563eb; }
.phase-cyan-block { background: linear-gradient(145deg,#e0f7fb,#f8feff); border: 1px solid #a5dce8; border-top: 5px solid #0891b2; }
.phase-violet-block { background: linear-gradient(145deg,#f0e8ff,#fbf9ff); border: 1px solid #d5bfff; border-top: 5px solid #7c3aed; }
.phase-teal-block { background: linear-gradient(145deg,#e0f8ef,#f8fffc); border: 1px solid #a9e4cb; border-top: 5px solid #059669; }
.phase-block-top { gap: 6px; }
.phase-num-badge { font-size: 12px; font-weight: 800; color: #315078; }
.phase-block-title { font-size: 16px; font-weight: 800; color: #142442; line-height: 1.28; }
.phase-substeps { gap: 9px; }
.pipe-step-row { font-size: 13px; font-weight: 650; line-height: 1.4; align-items: flex-start; }
.stage-num { font-size: 11px; padding: 3px 6px; flex-shrink: 0; }
.step-label { overflow-wrap: anywhere; }
.phase-connector { display: none; }
.spec-gate-pill { padding: 8px; font-size: 12px; }
.donut-chart-wrapper { flex: auto; display: grid; grid-template-columns: minmax(0,1fr) auto minmax(0,1fr); gap: 16px; align-items: center; width: 100%; padding: 14px 18px; background: #fff; border: 1px solid #d5dff0; }
.donut-card-title { font-size: 15px; font-weight: 800; }
.donut-svg-box { width: 106px; height: 106px; }
.donut-legend { width: auto; font-size: 12px; gap: 9px; }
.panel-title { font-size: 18px; font-weight: 800; color: #102342; }
.glass-table { font-size: 13px; }
.glass-table th { font-size: 12px; color: #334155; }
@media (max-width: 1250px) {
 .kpi-glass-grid { grid-template-columns: repeat(2,minmax(0,1fr)); }
}
@media (max-width: 700px) {
 .kpi-glass-grid { grid-template-columns: minmax(0,1fr); }
 .pipeline-phases-container { grid-template-columns: minmax(0,1fr); }
 .pipeline-phase-block { min-height: 0; }
 .donut-chart-wrapper { grid-template-columns: 1fr; justify-items: center; text-align: center; }
 .donut-legend { justify-self: stretch; }
 .kpi-glass-grid > .kpi, .kpi-glass-grid > .kpi-cases { min-height: 98px; }
 .benchmark-subcard { min-height: 180px; }
}


/* V05 SPACE OPTIMIZATION — Independent two-column layout & Research-Integration Grid */
.dashboard-independent-columns {
  display: grid;
  grid-template-columns: minmax(0, 1.62fr) minmax(320px, 1fr);
  gap: 16px;
  align-items: start;
  width: 100%;
  min-width: 0;
}
.dashboard-column {
  display: flex;
  flex-direction: column;
  gap: 16px;
  min-width: 0;
}
.dashboard-column-left {
  min-width: 0;
}
.dashboard-column-right {
  min-width: 0;
}

/* Glass panel base overrides inside optimized sections */
.dashboard-independent-columns .glass-panel,
.outcomes-panel {
  min-width: 0;
  margin: 0;
}
.dashboard-independent-columns .glass-panel {
  padding: 16px 17px;
  border: 1px solid rgba(255, 255, 255, 0.85);
  border-radius: 19px;
  background: rgba(255, 255, 255, 0.76);
  box-shadow: 0 10px 28px rgba(24, 52, 109, 0.12);
}

.dashboard-independent-columns .panel-header {
  margin-bottom: 11px;
  gap: 8px;
}
.dashboard-independent-columns .panel-title {
  font-size: 16px;
  font-weight: 850;
  color: #0b1d43;
}

/* Benchmark cases compact subcards */
.dashboard-independent-columns .benchmark-cards-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 10px;
  align-items: stretch;
}
.dashboard-independent-columns .benchmark-subcard {
  padding: 12px 13px;
  min-height: 0;
  height: auto;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 8px;
  border-radius: 14px;
}
.dashboard-independent-columns .case-item-title {
  font-size: 13px;
  line-height: 1.35;
  font-weight: 800;
}
.dashboard-independent-columns .case-badges-row {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
}
.dashboard-independent-columns .case-scope-tag {
  font-size: 10px;
}
.dashboard-independent-columns .investigate-link-btn {
  width: 100%;
  justify-content: center;
  min-height: 40px;
}
.dashboard-independent-columns .subcard-bottom {
  display: flex;
  flex-direction: column;
  align-items: stretch;
  gap: 8px;
}

/* Pipeline Architecture inside right column */
.dashboard-independent-columns .pipeline-overview-body {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 120px;
  gap: 12px;
  align-items: center;
}
.dashboard-independent-columns .pipeline-phases-container {
  display: flex;
  flex-direction: column;
  gap: 7px;
}
.dashboard-independent-columns .pipeline-phase-block {
  min-height: 0;
  padding: 8px 10px;
  gap: 4px;
  border-radius: 10px;
  border-top-width: 3px;
  box-shadow: none;
}
.dashboard-independent-columns .phase-block-top {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 3px;
}
.dashboard-independent-columns .phase-block-title {
  font-size: 12px;
  font-weight: 750;
  color: #0b1d43;
  line-height: 1.25;
}
.dashboard-independent-columns .phase-num-badge {
  font-size: 9.5px;
  font-weight: 700;
  white-space: nowrap;
}
.dashboard-independent-columns .phase-substeps {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 10px;
  align-items: center;
}
.dashboard-independent-columns .pipe-step-row {
  font-size: 10.5px;
  gap: 4px;
  line-height: 1.25;
  white-space: nowrap;
  display: inline-flex;
  align-items: center;
}
.dashboard-independent-columns .stage-num {
  font-size: 9px;
  font-weight: 700;
  padding: 1px 4px;
  border-radius: 4px;
}
.dashboard-independent-columns .spec-gate-pill {
  padding: 3px 6px;
  font-size: 10px;
  white-space: nowrap;
}
.dashboard-independent-columns .donut-chart-wrapper {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  padding: 6px 2px;
  gap: 6px;
  min-width: 0;
  background: transparent;
  border: 0;
}
.dashboard-independent-columns .donut-svg-box {
  width: 96px;
  height: 96px;
}
.dashboard-independent-columns .donut-legend {
  font-size: 9.5px;
  line-height: 1.35;
  text-align: center;
}
.dashboard-independent-columns .donut-card-title {
  font-size: 11.5px;
  text-align: center;
}

/* Capabilities inside right column */
.dashboard-independent-columns .capabilities-grid-2x2 {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 9px;
}
.dashboard-independent-columns .capability-subcard {
  padding: 10px;
  min-width: 0;
}
.dashboard-independent-columns .cap-name {
  font-size: 11.5px;
  font-weight: 800;
}
.dashboard-independent-columns .cap-status-text {
  font-size: 10.5px;
  overflow-wrap: anywhere;
}

/* Webhook Journal in right column (TASK 04) */
.dashboard-independent-columns .journal-body-layout {
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-width: 0;
}
.dashboard-independent-columns .events-list {
  min-width: 0;
  overflow: hidden;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.dashboard-independent-columns .event-item-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 6px 9px;
  min-width: 0;
  overflow: hidden;
  border-radius: 8px;
}
.dashboard-independent-columns .event-left {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  overflow: hidden;
  flex: 1 1 auto;
}
.dashboard-independent-columns .event-status-tag {
  font-size: 9.5px;
  padding: 1px 5px;
  flex-shrink: 0;
}
.dashboard-independent-columns .event-name {
  font-size: 11px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  min-width: 0;
  max-width: 140px;
}
.dashboard-independent-columns .event-time {
  font-size: 10px;
  white-space: nowrap;
  flex-shrink: 0;
  color: #64748b;
}
.dashboard-independent-columns .journal-info-card {
  padding: 8px 10px;
  min-width: 0;
  border-radius: 10px;
  gap: 8px;
  background: rgba(255, 255, 255, 0.72);
  display: flex;
  align-items: flex-start;
}
.dashboard-independent-columns .journal-info-text {
  font-size: 10.5px;
  line-height: 1.35;
  word-break: break-word;
  overflow-wrap: break-word;
  margin: 0;
}

/* Recent Runs Table in Left Column */
.dashboard-independent-columns .runs-panel {
  min-width: 0;
  max-width: 100%;
  box-sizing: border-box;
}
.dashboard-independent-columns .runs-display-wrapper {
  min-width: 0;
  max-width: 100%;
  box-sizing: border-box;
}
.dashboard-independent-columns .glass-table-container {
  width: 100%;
  max-width: 100%;
  min-width: 0;
  overflow-x: auto;
  box-sizing: border-box;
  scrollbar-width: thin;
  scrollbar-color: rgba(37, 99, 235, 0.35) rgba(226, 232, 240, 0.6);
}
.dashboard-independent-columns .glass-table-container::-webkit-scrollbar {
  height: 6px;
}
.dashboard-independent-columns .glass-table-container::-webkit-scrollbar-thumb {
  background: rgba(37, 99, 235, 0.35);
  border-radius: 4px;
}
.dashboard-independent-columns .glass-table {
  width: 100%;
  min-width: 0;
  table-layout: auto;
}
.dashboard-independent-columns .glass-table th,
.dashboard-independent-columns .glass-table td {
  padding: 6px 4px !important;
  font-size: 10.5px !important;
  white-space: nowrap;
}
.dashboard-independent-columns .glass-table td .sf-title-cell {
  max-width: 80px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  display: inline-block;
}
.dashboard-independent-columns .glass-table .ticket-id-cell {
  font-weight: 750;
  color: #1d4ed8;
  background: rgba(37, 99, 235, 0.08);
  border: 1px solid rgba(37, 99, 235, 0.2);
  border-radius: 5px;
  padding: 2px 4px !important;
  font-size: 10px !important;
  max-width: 80px;
  overflow: hidden;
  text-overflow: ellipsis;
  display: inline-block;
}
.dashboard-independent-columns .glass-table .arch-tag,
.dashboard-independent-columns .glass-table .stage-tag {
  font-size: 9px !important;
  padding: 1px 3px !important;
}
.dashboard-independent-columns .glass-table .status-name {
  font-size: 9.5px;
}
.dashboard-independent-columns .glass-table .action-view-link {
  padding: 2px 5px;
  font-size: 10px;
}

/* Research Benchmark */
.benchmark-panel .benchmark-body-layout {
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.benchmark-panel .benchmark-metrics-row {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 8px;
}
.benchmark-panel .sci-metric-box {
  padding: 8px 10px;
  background: rgba(255, 255, 255, 0.65);
  border: 1px solid rgba(226, 232, 240, 0.8);
  border-radius: 10px;
  display: flex;
  flex-direction: column;
  gap: 3px;
}
.benchmark-panel .sci-value {
  font-size: 20px;
  font-weight: 850;
}
.benchmark-panel .sci-label {
  font-size: 10.5px;
  color: #475569;
}
.benchmark-panel .benchmark-provenance-list {
  font-size: 11.5px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.benchmark-panel .prov-conformance {
  color: #047857;
  background: rgba(16, 185, 129, 0.08);
  padding: 6px 10px;
  border-radius: 8px;
  border: 1px solid rgba(16, 185, 129, 0.2);
}
.activity-block-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.activity-total-pill {
  font-size: 10.5px;
  padding: 1px 6px;
  border-radius: 5px;
  background: rgba(37, 99, 235, 0.1);
  color: #1d4ed8;
  font-weight: 700;
}
.integrations-caps-list {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
}
.integration-cap-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 6px 9px;
  background: rgba(255, 255, 255, 0.7);
  border: 1px solid rgba(226, 232, 240, 0.7);
  border-radius: 8px;
  gap: 6px;
}
.cap-row-name {
  font-size: 11px;
  font-weight: 700;
  color: #1e293b;
}
.cap-row-pill {
  font-size: 9.5px;
  padding: 1px 5px;
  border-radius: 4px;
  font-weight: 700;
}
.cap-row-pill.pill-ok {
  background: rgba(16, 185, 129, 0.12);
  color: #047857;
}
.cap-row-pill.pill-neutral {
  background: rgba(100, 116, 139, 0.1);
  color: #475569;
}
.cap-row-pill.pill-warn {
  background: rgba(245, 158, 11, 0.12);
  color: #b45309;
}
.integrations-activity-list {
  display: flex;
  flex-direction: column;
  gap: 5px;
}
.integration-activity-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 5px 8px;
  background: rgba(255, 255, 255, 0.6);
  border-radius: 6px;
  font-size: 10.5px;
}
.activity-row-left {
  display: flex;
  align-items: center;
  gap: 6px;
  overflow: hidden;
}
.activity-status-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  flex-shrink: 0;
}
.activity-status-dot.dot-delivered { background-color: #10b981; }
.activity-status-dot.dot-failed { background-color: #ef4444; }
.activity-status-dot.dot-pending { background-color: #f59e0b; }
.activity-event-type {
  font-size: 10.5px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: 130px;
}
.activity-row-right {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-shrink: 0;
}
.activity-status-label {
  font-size: 9.5px;
  color: #64748b;
}
.activity-time-text {
  font-size: 9.5px;
}

/* Responsive Media Queries (Task 06) */
@media (max-width: 1350px) and (min-width: 1081px) {
  .dashboard-independent-columns {
    grid-template-columns: minmax(0, 1.85fr) minmax(280px, 1fr);
  }
  .dashboard-independent-columns .glass-table th,
  .dashboard-independent-columns .glass-table td {
    padding: 6px 3px !important;
    font-size: 10px !important;
  }
  .dashboard-independent-columns .glass-table .ticket-id-cell {
    max-width: 65px !important;
    font-size: 9.5px !important;
    padding: 1px 3px !important;
  }
  .dashboard-independent-columns .glass-table .arch-tag,
  .dashboard-independent-columns .glass-table .stage-tag {
    font-size: 8.5px !important;
    padding: 1px 2px !important;
  }
}
@media (max-width: 1080px) {
  .dashboard-independent-columns {
    display: flex;
    flex-direction: column;
    gap: 16px;
    width: 100%;
    max-width: 100%;
    min-width: 0;
  }
  .dashboard-column {
    display: contents;
  }
  /* Stacking order according to TASK 06 */
  .cases-panel { order: 1; }
  .pipeline-panel { order: 2; }
  .capabilities-panel { order: 3; }
  .journal-panel { order: 4; }
  .runs-panel {
    order: 5;
    width: 100% !important;
    max-width: 100% !important;
    min-width: 0 !important;
    box-sizing: border-box !important;
    overflow: hidden !important;
  }
  .runs-panel .runs-display-wrapper {
    width: 100% !important;
    max-width: 100% !important;
    min-width: 0 !important;
    box-sizing: border-box !important;
    overflow: hidden !important;
  }
  .runs-panel .glass-table-container {
    width: 100% !important;
    max-width: 100% !important;
    min-width: 0 !important;
    box-sizing: border-box !important;
    overflow-x: auto !important;
  }
  .benchmark-panel {
    order: 6;
  }
  .dashboard-independent-columns .pipeline-overview-body {
    grid-template-columns: minmax(0, 1fr) 150px;
  }
}
@media (max-width: 1080px) and (min-width: 651px) {
  .dashboard-independent-columns .glass-table {
    min-width: 760px !important;
    width: 760px !important;
  }
  .table-scroll-affordance {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    font-size: 10.5px;
    color: #64748b;
    margin-bottom: 6px;
    gap: 4px;
  }
}
@media (max-width: 650px) {
  .dashboard-independent-columns .benchmark-cards-grid {
    grid-template-columns: 1fr;
  }
  .dashboard-independent-columns .pipeline-overview-body {
    grid-template-columns: 1fr;
  }
  .dashboard-independent-columns .donut-chart-wrapper {
    display: grid;
    grid-template-columns: 1fr auto 1fr;
  }
  .benchmark-panel .benchmark-metrics-row {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

</style>
