<script setup lang="ts">
import { ref, computed, watch, onMounted } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  RotateCw,
  Copy,
  Check,
  AlertOctagon,
  AlertTriangle,
  FileCode,
  ShieldCheck,
  Clock,
  Activity,
  Layers,
  Terminal,
  ExternalLink,
  CheckCircle2,
  XCircle,
  MinusCircle,
} from 'lucide-vue-next';

import { useGenerationRunsStore } from '@/stores/generationRuns';
import { generationService } from '@/services/generationService';
import { ruleService } from '@/services/ruleService';
import { evaluationService } from '@/services/evaluationService';
import { adaptGenerationSteps } from '@/utils/generationPipelineAdapter';
import { CANONICAL_STAGES, normalizeStageName } from '@/utils/canonicalStages';
import { formatTimestamp, formatDuration } from '@/utils/formatters';
import type { GenerationRunResponse, GenerationStepResponse } from '@/types/generation';
import type { RuleDetailResponse, ValidationRunResponse, TranslationRunResponse } from '@/types/rules';
import type { EvaluationRunResponse } from '@/types/evaluation';

import PanelCard from '@/components/common/PanelCard.vue';
import StatusBadge from '@/components/common/StatusBadge.vue';
import CodeViewer from '@/components/common/CodeViewer.vue';
import PrimaryButton from '@/components/common/PrimaryButton.vue';
import SecondaryButton from '@/components/common/SecondaryButton.vue';
import LoadingSkeleton from '@/components/common/LoadingSkeleton.vue';
import ErrorPanel from '@/components/common/ErrorPanel.vue';

type DetailTab = 'overview' | 'stages' | 'artifacts' | 'diagnostics';

interface StageGroupDef {
  id: string;
  range: string;
  title: string;
  stageNames: string[];
}

const STAGE_GROUPS: readonly StageGroupDef[] = [
  {
    id: 'intake',
    range: '01–03',
    title: 'Intake & Enrichment',
    stageNames: ['CREATED', 'TICKET_INGESTED', 'ENRICHMENT_COMPLETED'],
  },
  {
    id: 'evidence',
    range: '04–07',
    title: 'Evidence & Context',
    stageNames: ['RETRIEVAL_COMPLETED', 'KG_COMPLETED', 'FUSION_COMPLETED', 'CONTEXT_BUILT'],
  },
  {
    id: 'proposal',
    range: '08',
    title: 'Detection Proposal',
    stageNames: ['DRAFT_GENERATED'],
  },
  {
    id: 'compilation',
    range: '09–12',
    title: 'Verification & Compilation',
    stageNames: ['SPEC_VERIFIED', 'RULE_COMPILED', 'RULE_VALIDATED', 'RULE_READY'],
  },
];

const route = useRoute();
const router = useRouter();
const generationRunsStore = useGenerationRunsStore();

const activeTab = ref<DetailTab>('overview');
const selectedStageName = ref<string>('CREATED');
const quickInputId = ref('');
const copiedField = ref<string | null>(null);

// Linked run-scoped artifacts (cleared strictly on every run change)
const e2Investigation = ref<Record<string, any> | null>(null);
const e2Loading = ref(false);
const ruleDetail = ref<RuleDetailResponse | null>(null);
const ruleValidations = ref<ValidationRunResponse[]>([]);
const ruleTranslations = ref<TranslationRunResponse[]>([]);
const ruleEvaluations = ref<EvaluationRunResponse[]>([]);
const linkedLoading = ref(false);
let activeLoadSeq = 0;

const runIdParam = computed(() => String(route.params.runId || ''));
const currentRun = computed<GenerationRunResponse | null>(() => generationRunsStore.currentRun);

function resetLinkedArtifacts(): void {
  e2Investigation.value = null;
  e2Loading.value = false;
  ruleDetail.value = null;
  ruleValidations.value = [];
  ruleTranslations.value = [];
  ruleEvaluations.value = [];
  linkedLoading.value = false;
}

async function loadRunAndArtifacts(runId: string): Promise<void> {
  const cleanId = runId.trim();
  const seq = ++activeLoadSeq;
  resetLinkedArtifacts();
  if (!cleanId) return;

  await generationRunsStore.loadRun(cleanId);
  if (seq !== activeLoadSeq) return;

  const run = generationRunsStore.currentRun;
  if (!run) return;

  // Pick a sensible default stage for Stage Trace
  const steps = run.steps || [];
  const failedOrLast =
    steps.find((s) => ['FAILED', 'ERROR', 'FAILURE'].includes((s.status || '').toUpperCase())) ||
    steps[steps.length - 1];
  selectedStageName.value = failedOrLast
    ? normalizeStageName(failedOrLast.stage_name) || 'CREATED'
    : 'CREATED';

  // Fetch E2 investigation & rule artifacts in parallel without leaking prior run data
  e2Loading.value = true;
  const e2Promise = generationService
    .getE2Investigation(cleanId)
    .then((data) => {
      if (seq === activeLoadSeq) e2Investigation.value = data as Record<string, any>;
    })
    .catch(() => {
      if (seq === activeLoadSeq) e2Investigation.value = null;
    })
    .finally(() => {
      if (seq === activeLoadSeq) e2Loading.value = false;
    });

  const targetRuleId = run.rule_id?.trim();
  let rulePromise: Promise<void> = Promise.resolve();
  if (targetRuleId) {
    linkedLoading.value = true;
    rulePromise = Promise.allSettled([
      ruleService.get(targetRuleId),
      ruleService.getValidations(targetRuleId),
      ruleService.getTranslations(targetRuleId),
      evaluationService.listForRule(targetRuleId),
    ])
      .then(([rRes, vRes, tRes, eRes]) => {
        if (seq !== activeLoadSeq) return;
        ruleDetail.value = rRes.status === 'fulfilled' ? rRes.value : null;
        ruleValidations.value = vRes.status === 'fulfilled' && Array.isArray(vRes.value) ? vRes.value : [];
        ruleTranslations.value = tRes.status === 'fulfilled' && Array.isArray(tRes.value) ? tRes.value : [];
        ruleEvaluations.value = eRes.status === 'fulfilled' && Array.isArray(eRes.value) ? eRes.value : [];
      })
      .finally(() => {
        if (seq === activeLoadSeq) linkedLoading.value = false;
      });
  }

  await Promise.all([e2Promise, rulePromise]);
}

onMounted(() => {
  if (import.meta.env.MODE !== 'test' && generationRunsStore.runsList.length === 0) {
    void generationRunsStore.loadRunsList({ limit: 50, offset: 0 });
  }
  if (runIdParam.value) {
    void loadRunAndArtifacts(runIdParam.value);
  }
});

watch(runIdParam, (newId, oldId) => {
  if (newId && newId !== oldId) {
    activeTab.value = 'overview';
    void loadRunAndArtifacts(newId);
  }
});

function handleRefresh(): void {
  if (runIdParam.value) {
    void loadRunAndArtifacts(runIdParam.value);
  }
}

function handleSwitchRun(nextRunId: string): void {
  const clean = nextRunId.trim();
  if (!clean || clean === runIdParam.value) return;
  router.push(`/generation-runs/${encodeURIComponent(clean)}`);
}

function handleQuickLookup(): void {
  const clean = quickInputId.value.trim();
  if (!clean) return;
  quickInputId.value = '';
  handleSwitchRun(clean);
}

async function copyText(key: string, text: string | null | undefined): Promise<void> {
  if (!text) return;
  try {
    if (navigator?.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      copiedField.value = key;
      setTimeout(() => {
        if (copiedField.value === key) copiedField.value = null;
      }, 1800);
    }
  } catch {
    // Ignore clipboard error in headless/sandbox environments
  }
}

// --- Stage & Pipeline Calculations ---

const adaptedStepsMap = computed(() => {
  const map = new Map<string, { step: GenerationStepResponse; normalizedStatus: string }>();
  const rawSteps = currentRun.value?.steps || [];
  const adapted = adaptGenerationSteps(rawSteps);
  for (let i = 0; i < rawSteps.length; i++) {
    const raw = rawSteps[i];
    const normName = normalizeStageName(raw.stage_name);
    if (normName) {
      map.set(normName, {
        step: raw,
        normalizedStatus: adapted[i]?.status || 'NOT_AVAILABLE',
      });
    }
  }
  return map;
});

const canonicalStagesView = computed(() => {
  return CANONICAL_STAGES.map((stage) => {
    const entry = adaptedStepsMap.value.get(stage.name);
    const step = entry?.step || null;
    const status = entry?.normalizedStatus || 'NOT_EXECUTED';
    const durMs =
      step && typeof step.duration_ms === 'number' && step.duration_ms >= 0
        ? step.duration_ms
        : null;
    return {
      order: stage.order,
      orderStr: String(stage.order).padStart(2, '0'),
      name: stage.name,
      label: stage.label,
      status,
      durationMs: durMs,
      durationFormatted: durMs !== null ? formatDuration(durMs) : '—',
      step,
    };
  });
});

const stageGroupsView = computed(() => {
  return STAGE_GROUPS.map((grp) => ({
    ...grp,
    stages: grp.stageNames
      .map((name) => canonicalStagesView.value.find((s) => s.name === name))
      .filter((s): s is NonNullable<typeof s> => Boolean(s)),
  }));
});

const successfulStagesCount = computed(() => {
  return canonicalStagesView.value.filter((s) => s.status === 'SUCCESS').length;
});

const failedStagesCount = computed(() => {
  return canonicalStagesView.value.filter((s) => s.status === 'FAILED').length;
});

const skippedStagesCount = computed(() => {
  return canonicalStagesView.value.filter((s) => s.status === 'SKIPPED').length;
});

function calcDurationMs(run: GenerationRunResponse | null): number | null {
  if (!run) return null;
  if (run.started_at && run.completed_at) {
    const diff = new Date(run.completed_at).getTime() - new Date(run.started_at).getTime();
    if (!Number.isNaN(diff) && diff >= 0) return diff;
  }
  const steps = run.steps || [];
  let sum = 0;
  let hasAny = false;
  for (const s of steps) {
    if (typeof s.duration_ms === 'number' && s.duration_ms >= 0) {
      sum += s.duration_ms;
      hasAny = true;
    }
  }
  return hasAny ? sum : null;
}

const totalDurationMs = computed(() => calcDurationMs(currentRun.value));

const totalRunDurationFormatted = computed(() => {
  if (totalDurationMs.value === null) return 'N/A';
  return formatDuration(totalDurationMs.value);
});

const stageDurationsList = computed(() => {
  const totalMs = totalDurationMs.value;
  let cumulativeMs = 0;
  return canonicalStagesView.value.map((st) => {
    if (st.durationMs !== null) {
      cumulativeMs += st.durationMs;
    }
    const pct =
      st.durationMs !== null && totalMs !== null && totalMs > 0
        ? Math.min(100, Math.max(0, (st.durationMs / totalMs) * 100))
        : 0;
    return {
      ...st,
      cumulativeFormatted: st.durationMs !== null ? formatDuration(cumulativeMs) : '—',
      percent: pct,
      percentFormatted:
        st.durationMs !== null && totalMs !== null && totalMs > 0
          ? `${pct.toFixed(1)}%`
          : '—',
    };
  });
});

const selectedStage = computed(() => {
  return (
    canonicalStagesView.value.find((s) => s.name === selectedStageName.value) ||
    canonicalStagesView.value[0]
  );
});

function selectStage(stageName: string, switchToTrace = false): void {
  selectedStageName.value = stageName;
  if (switchToTrace) {
    activeTab.value = 'stages';
  }
}

// --- Provider, Abstention, Failure & Rule Outcome Summaries ---

const providerTelemetry = computed<Record<string, any> | null>(() => {
  const pt = e2Investigation.value?.provider_telemetry;
  return pt && typeof pt === 'object' ? pt : null;
});

const isPreflightAbstained = computed(() => {
  if (!currentRun.value) return false;
  if (currentRun.value.status === 'ABSTAINED') return true;
  const outcome = String(providerTelemetry.value?.provider_outcome || '').toUpperCase();
  return outcome.includes('ABSTAIN') && Number(providerTelemetry.value?.dispatch_count ?? 0) === 0;
});

const diagnosticMessage = computed(() => {
  const run = currentRun.value;
  if (!run) return null;
  if (run.safe_error_message) return run.safe_error_message;
  if (run.error_code) return run.error_code;
  const bvViolations = e2Investigation.value?.behavioral_verification?.violations;
  if (Array.isArray(bvViolations) && bvViolations.length > 0) {
    return bvViolations.join('; ');
  }
  const feasReason = e2Investigation.value?.feasibility?.reason;
  if (feasReason) return String(feasReason);
  return null;
});

const latestValidation = computed<ValidationRunResponse | null>(() => {
  if (ruleValidations.value.length === 0) return null;
  return ruleValidations.value[0];
});

const latestEvaluation = computed<EvaluationRunResponse | null>(() => {
  if (ruleEvaluations.value.length === 0) return null;
  return ruleEvaluations.value[0];
});

const parsedSigmaLevel = computed(() => {
  const yaml = ruleDetail.value?.sigma_yaml || '';
  const match = yaml.match(/^\s*level:\s*([^\s#]+)/im);
  return match ? match[1].trim() : ruleDetail.value?.level || 'NOT_RECORDED';
});

const parsedSigmaStatus = computed(() => {
  const yaml = ruleDetail.value?.sigma_yaml || '';
  const match = yaml.match(/^\s*status:\s*([^\s#]+)/im);
  return match ? match[1].trim() : ruleDetail.value?.status || 'NOT_RECORDED';
});

const ruleOutcomeCard = computed(() => {
  const run = currentRun.value;
  if (!run) return { title: '—', badge: 'NOT_AVAILABLE', sub: 'No run loaded' };
  if (run.rule_id && ruleDetail.value) {
    const valStatus =
      latestValidation.value?.conformance_status ||
      ruleDetail.value.last_validation_status ||
      'VALIDATION_PENDING';
    const evalSummary = latestEvaluation.value
      ? `Evaluated (${latestEvaluation.value.evaluation_status})`
      : 'Not Evaluated';
    return {
      title: ruleDetail.value.logical_rule_id || ruleDetail.value.id.slice(0, 8),
      badge: valStatus,
      sub: `${valStatus} · ${evalSummary}`,
    };
  }
  if (run.rule_id) {
    return {
      title: run.rule_id.slice(0, 12) + '…',
      badge: run.status,
      sub: linkedLoading.value ? 'Loading rule details…' : 'Rule linked',
    };
  }
  if (run.status === 'ABSTAINED') {
    return {
      title: 'No Rule (Abstained)',
      badge: 'ABSTAINED',
      sub: diagnosticMessage.value || 'Preflight abstention — zero LLM dispatches',
    };
  }
  if (run.status === 'FAILED') {
    return {
      title: 'No Rule (Rejected)',
      badge: 'FAILED',
      sub: diagnosticMessage.value || 'Verification or pipeline rejection',
    };
  }
  return {
    title: 'No Rule Persisted',
    badge: run.status || 'UNKNOWN',
    sub: 'Rule has not been compiled',
  };
});

const selectionPredicates = computed<Record<string, any>[]>(() => {
  const spec = e2Investigation.value?.canonical_specification;
  if (spec && Array.isArray(spec.predicates)) return spec.predicates;
  const sel = e2Investigation.value?.selection_response?.selected_candidates;
  if (Array.isArray(sel)) return sel;
  return [];
});

const rawRunJson = computed(() => {
  return currentRun.value ? JSON.stringify(currentRun.value, null, 2) : '';
});

const rawE2Json = computed(() => {
  return e2Investigation.value ? JSON.stringify(e2Investigation.value, null, 2) : '';
});

function stageStatusClass(status: string): string {
  switch (status) {
    case 'SUCCESS':
      return 'stage-pill-success';
    case 'FAILED':
      return 'stage-pill-failed';
    case 'RUNNING':
      return 'stage-pill-running';
    case 'SKIPPED':
      return 'stage-pill-skipped';
    default:
      return 'stage-pill-muted';
  }
}
</script>

<template>
  <div class="gen-detail-page">
    <!-- 1. Compact Breadcrumb Header & Run Switcher -->
    <header class="detail-header-card">
      <div class="header-top-row">
        <div>
          <nav class="breadcrumb-nav" aria-label="Breadcrumb">
            <router-link to="/generation-runs" class="breadcrumb-link">Generation Runs</router-link>
            <span class="breadcrumb-sep">/</span>
            <span class="breadcrumb-current">Run Detail</span>
          </nav>
          <div class="title-row">
            <h1 class="page-title">Generation Run Detail</h1>
            <StatusBadge v-if="currentRun" :status="currentRun.status" size="md" />
            <span v-if="currentRun?.generation_architecture" class="meta-chip">
              {{ currentRun.generation_architecture }}
            </span>
            <span v-if="currentRun?.mode" class="meta-chip">
              Provider: {{ currentRun.mode }}
            </span>
          </div>
          <div v-if="currentRun" class="identity-subrow">
            <span class="id-label">Run ID:</span>
            <code class="id-code">{{ currentRun.id }}</code>
            <button
              type="button"
              class="icon-copy-btn"
              aria-label="Copy Run ID"
              @click="copyText('runId', currentRun.id)"
            >
              <Check v-if="copiedField === 'runId'" class="w-3.5 h-3.5 text-emerald-600" />
              <Copy v-else class="w-3.5 h-3.5 text-slate-500" />
            </button>
            <span class="dot-sep">•</span>
            <span class="id-label">Ticket:</span>
            <code class="id-code">{{ currentRun.ticket_id }}</code>
          </div>
        </div>

        <div class="header-actions-col">
          <div class="switcher-row">
            <select
              v-if="generationRunsStore.runsList.length > 0"
              :value="runIdParam"
              class="light-select"
              aria-label="Switch Generation Run"
              @change="handleSwitchRun(($event.target as HTMLSelectElement).value)"
            >
              <option v-for="r in generationRunsStore.runsList" :key="r.id" :value="r.id">
                {{ r.ticket_id }} · {{ r.status }} ({{ r.id.slice(0, 8) }})
              </option>
            </select>
            <div class="lookup-inline">
              <input
                v-model="quickInputId"
                type="text"
                class="light-input"
                placeholder="Jump to Run UUID…"
                aria-label="Jump to Run UUID"
                @keydown.enter="handleQuickLookup"
              />
              <SecondaryButton size="sm" :disabled="!quickInputId.trim()" @click="handleQuickLookup">
                Go
              </SecondaryButton>
            </div>
            <SecondaryButton size="sm" :icon="RotateCw" @click="handleRefresh">
              Refresh
            </SecondaryButton>
          </div>

          <div v-if="currentRun" class="cross-links-row">
            <router-link :to="`/workspace?runId=${currentRun.id}`" class="action-link-pill">
              <Activity class="w-3.5 h-3.5" />
              Analysis Workspace
            </router-link>
            <router-link :to="`/tickets?ticketId=${currentRun.ticket_id}`" class="action-link-pill">
              <ExternalLink class="w-3.5 h-3.5" />
              Security Ticket
            </router-link>
            <router-link
              v-if="currentRun.rule_id"
              :to="`/rules/${currentRun.rule_id}`"
              class="action-link-pill action-link-primary"
            >
              <FileCode class="w-3.5 h-3.5" />
              Detection Rule
            </router-link>
          </div>
        </div>
      </div>
    </header>

    <!-- Loading / Error States -->
    <div v-if="generationRunsStore.loading && !currentRun" class="section-block">
      <LoadingSkeleton height="120px" count="2" />
    </div>

    <div v-else-if="generationRunsStore.error" class="section-block">
      <ErrorPanel
        title="Unable to Load Generation Run"
        :error="generationRunsStore.error"
        retryable
        @retry="handleRefresh"
      />
    </div>

    <template v-else-if="currentRun">
      <!-- 2. Four Summary Cards -->
      <section class="summary-cards-grid" aria-label="Execution Summary">
        <div class="summary-card">
          <span class="card-kicker">Execution Status</span>
          <div class="card-main-row">
            <strong class="card-value">{{ currentRun.status }}</strong>
            <StatusBadge :status="currentRun.status" size="sm" />
          </div>
          <span class="card-sub">
            Stage: {{ currentRun.current_stage || 'NOT_RECORDED' }}
          </span>
        </div>

        <div class="summary-card">
          <span class="card-kicker">Successful Stages</span>
          <div class="card-main-row">
            <strong class="card-value">{{ successfulStagesCount }} / 12</strong>
          </div>
          <span class="card-sub">
            {{ failedStagesCount }} failed · {{ skippedStagesCount }} skipped
          </span>
        </div>

        <div class="summary-card">
          <span class="card-kicker">Recorded Duration</span>
          <div class="card-main-row">
            <strong class="card-value">{{ totalRunDurationFormatted }}</strong>
          </div>
          <span class="card-sub">
            {{ totalDurationMs !== null ? 'Measured stage/run duration' : 'Timing not recorded' }}
          </span>
        </div>

        <div class="summary-card">
          <span class="card-kicker">Rule Outcome</span>
          <div class="card-main-row">
            <strong class="card-value card-value-sm">{{ ruleOutcomeCard.title }}</strong>
            <StatusBadge :status="ruleOutcomeCard.badge" size="sm" />
          </div>
          <span class="card-sub" :title="ruleOutcomeCard.sub">
            {{ ruleOutcomeCard.sub }}
          </span>
        </div>
      </section>

      <!-- 3. Four-Group Interactive 12-Stage Pipeline -->
      <section class="pipeline-card" aria-label="12-Stage Execution Pipeline">
        <div class="pipeline-header">
          <div>
            <h2 class="section-title">12-Stage Execution Pipeline</h2>
            <p class="section-subtitle">Click any stage to inspect its execution trace, verification checks, and artifacts.</p>
          </div>
          <span class="pipeline-legend">
            <span class="legend-item"><span class="dot dot-ok" /> Success</span>
            <span class="legend-item"><span class="dot dot-bad" /> Failed</span>
            <span class="legend-item"><span class="dot dot-skip" /> Skipped</span>
            <span class="legend-item"><span class="dot dot-muted" /> Not Executed</span>
          </span>
        </div>

        <div class="pipeline-groups-grid">
          <div v-for="grp in stageGroupsView" :key="grp.id" class="pipeline-group">
            <div class="group-header">
              <span class="group-range">{{ grp.range }}</span>
              <span class="group-title">{{ grp.title }}</span>
            </div>
            <div class="group-stages">
              <button
                v-for="st in grp.stages"
                :key="st.name"
                type="button"
                class="stage-pill"
                :class="[
                  stageStatusClass(st.status),
                  { 'is-selected': selectedStageName === st.name },
                ]"
                @click="selectStage(st.name, true)"
              >
                <span class="stage-num">{{ st.orderStr }}</span>
                <span class="stage-label">{{ st.label }}</span>
                <span class="stage-dur">{{ st.durationFormatted }}</span>
              </button>
            </div>
          </div>
        </div>
      </section>

      <!-- 4. Four Horizontal Tabs -->
      <div class="tabs-bar" role="tablist" aria-label="Generation Run Detail Tabs">
        <button
          id="tab-overview"
          type="button"
          role="tab"
          class="detail-tab-btn"
          :class="{ 'is-active': activeTab === 'overview' }"
          :aria-selected="activeTab === 'overview'"
          @click="activeTab = 'overview'"
        >
          Overview
        </button>
        <button
          id="tab-stages"
          type="button"
          role="tab"
          class="detail-tab-btn"
          :class="{ 'is-active': activeTab === 'stages' }"
          :aria-selected="activeTab === 'stages'"
          @click="activeTab = 'stages'"
        >
          Stage Trace
        </button>
        <button
          id="tab-artifacts"
          type="button"
          role="tab"
          class="detail-tab-btn"
          :class="{ 'is-active': activeTab === 'artifacts' }"
          :aria-selected="activeTab === 'artifacts'"
          @click="activeTab = 'artifacts'"
        >
          Rule &amp; Artifacts
        </button>
        <button
          id="tab-diagnostics"
          type="button"
          role="tab"
          class="detail-tab-btn"
          :class="{ 'is-active': activeTab === 'diagnostics' }"
          :aria-selected="activeTab === 'diagnostics'"
          @click="activeTab = 'diagnostics'"
        >
          Diagnostics
        </button>
      </div>

      <!-- TAB 1: OVERVIEW -->
      <section v-if="activeTab === 'overview'" class="tab-content-stack" role="tabpanel">
        <!-- Failure / Abstention Banner -->
        <div
          v-if="currentRun.status === 'FAILED' || currentRun.status === 'ABSTAINED'"
          class="diagnostic-alert"
          :class="currentRun.status === 'ABSTAINED' ? 'alert-amber' : 'alert-red'"
          role="alert"
        >
          <AlertTriangle v-if="currentRun.status === 'ABSTAINED'" class="w-5 h-5 flex-shrink-0" />
          <AlertOctagon v-else class="w-5 h-5 flex-shrink-0" />
          <div>
            <div class="alert-title">
              {{ currentRun.status === 'ABSTAINED' ? 'Deterministic Preflight Abstention' : 'Generation / Verification Rejection' }}
            </div>
            <div class="alert-body">
              {{ diagnosticMessage || 'No further diagnostic message was recorded.' }}
            </div>
          </div>
        </div>

        <div class="overview-two-col">
          <PanelCard title="Run Identity & Provider Telemetry" :icon="Layers" highlight="default">
            <dl class="kv-grid">
              <div class="kv-item">
                <dt>Run ID</dt>
                <dd class="font-mono text-xs break-all">{{ currentRun.id }}</dd>
              </div>
              <div class="kv-item">
                <dt>Ticket ID</dt>
                <dd class="font-mono text-xs">{{ currentRun.ticket_id }}</dd>
              </div>
              <div class="kv-item">
                <dt>Methodology</dt>
                <dd class="font-mono text-xs">{{ currentRun.generation_architecture || 'NOT_RECORDED' }}</dd>
              </div>
              <div class="kv-item">
                <dt>Provider Mode</dt>
                <dd class="font-mono text-xs">{{ currentRun.mode || 'NOT_RECORDED' }}</dd>
              </div>
              <div class="kv-item">
                <dt>Started At</dt>
                <dd class="text-xs">{{ formatTimestamp(currentRun.started_at) }}</dd>
              </div>
              <div class="kv-item">
                <dt>Completed At</dt>
                <dd class="text-xs">{{ currentRun.completed_at ? formatTimestamp(currentRun.completed_at) : '—' }}</dd>
              </div>
              <div class="kv-item">
                <dt>Model / Dispatches</dt>
                <dd class="font-mono text-xs">
                  <template v-if="isPreflightAbstained && !providerTelemetry?.dispatch_count">
                    0 dispatches (preflight abstention — LLM not invoked)
                  </template>
                  <template v-else-if="providerTelemetry">
                    {{ providerTelemetry.model || 'NOT_RECORDED' }} · Dispatches: {{ providerTelemetry.dispatch_count ?? '—' }} · Responses: {{ providerTelemetry.response_count ?? '—' }}
                  </template>
                  <template v-else>
                    NOT_RECORDED
                  </template>
                </dd>
              </div>
              <div class="kv-item">
                <dt>Execution Origin</dt>
                <dd class="font-mono text-xs">
                  {{ providerTelemetry?.execution_origin || (currentRun.authoritative_case_id ? 'FROZEN_DEMO' : 'APPLICATION_RUNTIME') }}
                </dd>
              </div>
            </dl>
          </PanelCard>

          <PanelCard title="Stage Duration Breakdown" :icon="Clock" highlight="default">
            <div class="overflow-x-auto">
              <table class="light-table">
                <thead>
                  <tr>
                    <th>Stage</th>
                    <th>Status</th>
                    <th class="text-right">Duration</th>
                    <th class="text-right">Cumulative</th>
                    <th class="text-right">Share</th>
                  </tr>
                </thead>
                <tbody>
                  <tr
                    v-for="row in stageDurationsList"
                    :key="row.name"
                    class="clickable-row"
                    @click="selectStage(row.name, true)"
                  >
                    <td>
                      <span class="font-mono text-xs text-slate-400 mr-1.5">{{ row.orderStr }}</span>
                      <span class="font-medium text-slate-700">{{ row.label }}</span>
                    </td>
                    <td><StatusBadge :status="row.status" size="sm" /></td>
                    <td class="text-right font-mono text-xs">{{ row.durationFormatted }}</td>
                    <td class="text-right font-mono text-xs text-slate-500">{{ row.cumulativeFormatted }}</td>
                    <td class="text-right font-mono text-xs text-slate-500">{{ row.percentFormatted }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </PanelCard>
        </div>
      </section>

      <!-- TAB 2: STAGE TRACE (35% / 65% SPLIT) -->
      <section v-else-if="activeTab === 'stages'" class="stage-trace-split" role="tabpanel">
        <div class="trace-list-col">
          <div class="trace-list-card">
            <h3 class="trace-col-title">Pipeline Stages (01–12)</h3>
            <div class="trace-stage-list">
              <button
                v-for="st in canonicalStagesView"
                :key="st.name"
                type="button"
                class="trace-stage-item"
                :class="{ 'is-selected': selectedStageName === st.name }"
                @click="selectStage(st.name)"
              >
                <div class="trace-item-left">
                  <span class="trace-order">{{ st.orderStr }}</span>
                  <div>
                    <div class="trace-name">{{ st.label }}</div>
                    <div class="trace-raw-name">{{ st.name }}</div>
                  </div>
                </div>
                <div class="trace-item-right">
                  <StatusBadge :status="st.status" size="sm" />
                  <span class="trace-dur">{{ st.durationFormatted }}</span>
                </div>
              </button>
            </div>
          </div>
        </div>

        <div class="trace-detail-col">
          <PanelCard
            :title="`${selectedStage.orderStr}. ${selectedStage.label}`"
            :subtitle="selectedStage.name"
            :icon="Terminal"
            highlight="default"
          >
            <div class="stage-meta-strip">
              <StatusBadge :status="selectedStage.status" size="md" />
              <span class="meta-chip">Duration: {{ selectedStage.durationFormatted }}</span>
              <span v-if="selectedStage.step?.created_at" class="meta-chip">
                Recorded: {{ formatTimestamp(selectedStage.step.created_at) }}
              </span>
            </div>

            <!-- Stage-specific structured views for 08–12 -->
            <div v-if="selectedStage.name === 'DRAFT_GENERATED'" class="stage-structured-box">
              <h4 class="subblock-title">Model Selection &amp; Provider Outcome</h4>
              <p v-if="isPreflightAbstained" class="text-xs text-amber-800 bg-amber-50 border border-amber-200 rounded-lg p-3">
                Deterministic preflight abstention occurred before model dispatch ({{ diagnosticMessage || 'NO_SUPPORTED_CANDIDATE_MAPPING' }}).
              </p>
              <div v-else-if="e2Investigation?.selection_response" class="text-xs space-y-2">
                <div>
                  <strong>Decision:</strong>
                  <span class="font-mono ml-1">{{ e2Investigation.selection_response.decision || 'SELECT' }}</span>
                  · <strong>Selected Candidates:</strong>
                  <span class="font-mono ml-1">{{ selectionPredicates.length }}</span>
                </div>
                <div v-if="providerTelemetry" class="font-mono text-slate-600">
                  Model: {{ providerTelemetry.model }} · Outcome: {{ providerTelemetry.provider_outcome }} · Duration: {{ providerTelemetry.duration_ms ? formatDuration(providerTelemetry.duration_ms) : '—' }}
                </div>
              </div>
              <p v-else class="text-xs text-slate-500">No structured selection response recorded for this stage.</p>
            </div>

            <div v-else-if="selectedStage.name === 'SPEC_VERIFIED'" class="stage-structured-box">
              <h4 class="subblock-title">C0 &amp; Behavioral Verification (P43–P46)</h4>
              <div v-if="e2Investigation?.c0_verification || e2Investigation?.behavioral_verification" class="verif-grid">
                <div class="verif-card">
                  <span class="verif-label">C0 Structural Check</span>
                  <StatusBadge :status="e2Investigation?.c0_verification?.status || 'NOT_RECORDED'" size="sm" />
                </div>
                <div class="verif-card">
                  <span class="verif-label">Behavioral Verification (P43–P46)</span>
                  <StatusBadge :status="e2Investigation?.behavioral_verification?.status || 'NOT_RECORDED'" size="sm" />
                </div>
              </div>
              <div
                v-if="e2Investigation?.behavioral_verification?.violations?.length"
                class="mt-3 p-3 rounded-lg bg-rose-50 border border-rose-200 text-xs font-mono text-rose-800"
              >
                <strong>Violations:</strong> {{ e2Investigation.behavioral_verification.violations.join(', ') }}
              </div>
            </div>

            <div v-else-if="selectedStage.name === 'RULE_COMPILED'" class="stage-structured-box">
              <h4 class="subblock-title">Deterministic Sigma Compilation</h4>
              <div v-if="ruleDetail" class="text-xs space-y-1">
                <div><strong>Rule ID:</strong> <span class="font-mono">{{ ruleDetail.id }}</span></div>
                <div><strong>Logical Rule ID:</strong> <span class="font-mono">{{ ruleDetail.logical_rule_id }}</span></div>
                <div><strong>Artifact SHA-256:</strong> <span class="font-mono break-all">{{ ruleDetail.artifact_sha256 || 'NOT_RECORDED' }}</span></div>
              </div>
              <p v-else class="text-xs text-slate-500">Compilation did not produce a persisted Sigma rule.</p>
            </div>

            <div v-else-if="selectedStage.name === 'RULE_VALIDATED'" class="stage-structured-box">
              <h4 class="subblock-title">External Validation &amp; Conformance</h4>
              <div v-if="latestValidation" class="verif-grid">
                <div class="verif-card">
                  <span class="verif-label">Conformance Status</span>
                  <StatusBadge :status="latestValidation.conformance_status" size="sm" />
                </div>
                <div class="verif-card">
                  <span class="verif-label">pySigma Valid</span>
                  <span class="font-mono text-xs font-semibold">{{ latestValidation.pysigma_valid ? 'PASS' : 'FAIL' }}</span>
                </div>
                <div class="verif-card">
                  <span class="verif-label">JSON Schema Valid</span>
                  <span class="font-mono text-xs font-semibold">{{ latestValidation.schema_valid ? 'PASS' : 'FAIL' }}</span>
                </div>
              </div>
              <p v-else class="text-xs text-slate-500">External validation was not executed for this run.</p>
            </div>

            <div v-else-if="selectedStage.name === 'RULE_READY'" class="stage-structured-box">
              <h4 class="subblock-title">Rule Readiness &amp; Downstream Evaluation</h4>
              <div v-if="ruleDetail" class="text-xs space-y-2">
                <div>
                  <strong>Persisted Rule Status:</strong>
                  <StatusBadge :status="ruleDetail.status" size="sm" class="ml-1" />
                </div>
                <div v-if="latestEvaluation">
                  <strong>Latest Evaluation:</strong>
                  <span class="font-mono ml-1">{{ latestEvaluation.id }}</span>
                  (<StatusBadge :status="latestEvaluation.evaluation_status" size="sm" />)
                </div>
                <div v-else class="text-slate-500">No downstream evaluation recorded yet.</div>
              </div>
              <p v-else class="text-xs text-slate-500">Rule Ready stage was not reached.</p>
            </div>

            <details class="tech-details-box mt-4">
              <summary>Technical Details: Raw Stage Step Metadata</summary>
              <div class="mt-2">
                <CodeViewer
                  v-if="selectedStage.step?.step_metadata"
                  :content="JSON.stringify(selectedStage.step.step_metadata, null, 2)"
                  language="json"
                  :file-name="`${selectedStage.name}.json`"
                />
                <p v-else class="text-xs text-slate-500">No step metadata recorded.</p>
              </div>
            </details>
          </PanelCard>
        </div>
      </section>

      <!-- TAB 3: RULE & ARTIFACTS -->
      <section v-else-if="activeTab === 'artifacts'" class="tab-content-stack" role="tabpanel">
        <div v-if="!currentRun.rule_id || (!ruleDetail && !linkedLoading)" class="empty-rule-box">
          <MinusCircle class="w-10 h-10 text-slate-400" />
          <h3 class="empty-rule-title">No Sigma Rule Generated</h3>
          <p class="empty-rule-desc">
            {{
              currentRun.status === 'ABSTAINED'
                ? 'This run terminated in deterministic preflight abstention. No Sigma rule or downstream evaluation exists.'
                : currentRun.status === 'FAILED'
                  ? 'This run was rejected before Sigma compilation. No Sigma rule or downstream evaluation exists.'
                  : 'No persisted Sigma rule is linked to this generation run.'
            }}
          </p>
        </div>

        <template v-else-if="ruleDetail">
          <PanelCard title="Persisted Sigma Rule" :subtitle="ruleDetail.title" :icon="FileCode" highlight="default">
            <div class="rule-meta-grid">
              <div class="kv-item">
                <dt>Logical Rule ID</dt>
                <dd class="font-mono text-xs font-semibold">{{ ruleDetail.logical_rule_id }}</dd>
              </div>
              <div class="kv-item">
                <dt>Rule UUID</dt>
                <dd class="font-mono text-xs break-all">{{ ruleDetail.id }}</dd>
              </div>
              <div class="kv-item">
                <dt>Sigma YAML Level / Status</dt>
                <dd class="font-mono text-xs">{{ parsedSigmaLevel }} / {{ parsedSigmaStatus }}</dd>
              </div>
              <div class="kv-item">
                <dt>Artifact SHA-256</dt>
                <dd class="font-mono text-xs break-all">{{ ruleDetail.artifact_sha256 || 'NOT_RECORDED' }}</dd>
              </div>
            </div>

            <div v-if="selectionPredicates.length > 0" class="mt-4">
              <h4 class="subblock-title">Selected Predicates / Specification</h4>
              <div class="overflow-x-auto">
                <table class="light-table">
                  <thead>
                    <tr>
                      <th>Candidate / Requirement</th>
                      <th>Field</th>
                      <th>Modifier / Value</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr v-for="(pred, idx) in selectionPredicates" :key="idx">
                      <td class="font-mono text-xs">{{ pred.candidate_id || pred.requirement_id || `PRED-${idx + 1}` }}</td>
                      <td class="font-mono text-xs">{{ pred.field || pred.sigma_field || '—' }}</td>
                      <td class="font-mono text-xs">{{ pred.value || pred.pattern || JSON.stringify(pred) }}</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>

            <div class="mt-4">
              <h4 class="subblock-title">Sigma YAML</h4>
              <CodeViewer
                v-if="ruleDetail.sigma_yaml"
                :content="ruleDetail.sigma_yaml"
                language="yaml"
                :file-name="`${ruleDetail.logical_rule_id}.yml`"
              />
            </div>
          </PanelCard>

          <PanelCard title="Validation & Evaluation Continuity" :icon="ShieldCheck" highlight="default">
            <div class="overview-two-col">
              <div>
                <h4 class="subblock-title">Validation Records ({{ ruleValidations.length }})</h4>
                <div v-if="ruleValidations.length === 0" class="text-xs text-slate-500">
                  No validation records persisted.
                </div>
                <div v-else class="space-y-2">
                  <div v-for="v in ruleValidations" :key="v.id" class="mini-record-card">
                    <div class="flex items-center justify-between">
                      <span class="font-mono text-xs text-slate-700">{{ v.id.slice(0, 12) }}…</span>
                      <StatusBadge :status="v.conformance_status" size="sm" />
                    </div>
                    <div class="text-xs text-slate-500 mt-1 font-mono">
                      pySigma: {{ v.pysigma_valid ? 'PASS' : 'FAIL' }} · Schema: {{ v.schema_valid ? 'PASS' : 'FAIL' }}
                    </div>
                  </div>
                </div>
              </div>

              <div>
                <h4 class="subblock-title">Evaluation Records ({{ ruleEvaluations.length }})</h4>
                <div v-if="ruleEvaluations.length === 0" class="text-xs text-slate-500">
                  No evaluation records persisted for this rule.
                </div>
                <div v-else class="space-y-2">
                  <div v-for="ev in ruleEvaluations" :key="ev.id" class="mini-record-card">
                    <div class="flex items-center justify-between">
                      <span class="font-mono text-xs text-slate-700">{{ ev.dataset_id || ev.id.slice(0, 12) }}</span>
                      <StatusBadge :status="ev.evaluation_status" size="sm" />
                    </div>
                    <div class="text-xs text-slate-600 mt-1 font-mono">
                      TP={{ ev.tp ?? '—' }} FP={{ ev.fp ?? '—' }} TN={{ ev.tn ?? '—' }} FN={{ ev.fn ?? '—' }}
                    </div>
                    <router-link
                      :to="`/evaluation?ruleId=${ruleDetail.id}&tab=evaluation`"
                      class="inline-block mt-1.5 text-xs font-medium text-[#4F67D8] hover:underline"
                    >
                      Open in Evaluation Workbench →
                    </router-link>
                  </div>
                </div>
              </div>
            </div>
          </PanelCard>
        </template>
      </section>

      <!-- TAB 4: DIAGNOSTICS -->
      <section v-else-if="activeTab === 'diagnostics'" class="tab-content-stack" role="tabpanel">
        <PanelCard title="Run Diagnostics & Traceability" :icon="Activity" highlight="default">
          <div class="flex flex-wrap items-center justify-between gap-3 mb-4">
            <p class="text-xs text-slate-600">
              Inspect full run-scoped E2 artifacts, request payloads, and provenance hashes.
            </p>
            <router-link :to="`/research/trace/${currentRun.id}`" class="action-link-pill action-link-primary">
              <ExternalLink class="w-3.5 h-3.5" />
              Open Full Research Trace
            </router-link>
          </div>

          <details class="tech-details-box mb-3">
            <summary>Technical Details: Raw Generation Run JSON</summary>
            <div class="mt-2">
              <CodeViewer :content="rawRunJson" language="json" :file-name="`${currentRun.id}-run.json`" />
            </div>
          </details>

          <details class="tech-details-box">
            <summary>Technical Details: E2 Investigation Artifact Payload</summary>
            <div class="mt-2">
              <CodeViewer
                v-if="rawE2Json"
                :content="rawE2Json"
                language="json"
                :file-name="`${currentRun.id}-e2.json`"
              />
              <p v-else class="text-xs text-slate-500">No E2 investigation payload available.</p>
            </div>
          </details>
        </PanelCard>
      </section>
    </template>
  </div>
</template>

<style scoped>
.gen-detail-page {
  padding: 24px;
  background: #f0f3fc;
  min-height: 100%;
  display: flex;
  flex-direction: column;
  gap: 20px;
  color: #475569;
}

.detail-header-card {
  background: #ffffff;
  border: 1px solid #dce3f5;
  border-radius: 12px;
  padding: 20px;
}

.header-top-row {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 16px;
}

.breadcrumb-nav {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  color: #64748b;
  margin-bottom: 6px;
}

.breadcrumb-link {
  color: #4f67d8;
  font-weight: 500;
  text-decoration: none;
}

.breadcrumb-link:hover {
  text-decoration: underline;
}

.title-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
}

.page-title {
  margin: 0;
  font-size: 20px;
  font-weight: 700;
  color: #303f69;
}

.meta-chip {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 11px;
  padding: 3px 8px;
  border-radius: 6px;
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  color: #475569;
}

.identity-subrow {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  margin-top: 8px;
  font-size: 12px;
}

.id-label {
  color: #64748b;
}

.id-code {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  color: #303f69;
  background: #f5f7fd;
  padding: 2px 6px;
  border-radius: 4px;
}

.icon-copy-btn {
  border: none;
  background: transparent;
  cursor: pointer;
  padding: 2px;
  display: inline-flex;
  align-items: center;
}

.dot-sep {
  color: #94a3b8;
}

.header-actions-col {
  display: flex;
  flex-direction: column;
  align-items: flex-end;
  gap: 10px;
}

.switcher-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.lookup-inline {
  display: flex;
  align-items: center;
  gap: 6px;
}

.light-select,
.light-input {
  background: #ffffff;
  border: 1px solid #dce3f5;
  border-radius: 8px;
  padding: 6px 10px;
  font-size: 12px;
  color: #303f69;
}

.light-select:focus,
.light-input:focus {
  outline: none;
  border-color: #4f67d8;
}

.cross-links-row {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.action-link-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 6px 10px;
  border-radius: 8px;
  border: 1px solid #dce3f5;
  background: #f5f7fd;
  color: #303f69;
  font-size: 12px;
  font-weight: 500;
  text-decoration: none;
}

.action-link-pill:hover {
  background: #e3e9ff;
}

.action-link-primary {
  background: #4f67d8;
  border-color: #4f67d8;
  color: #ffffff;
}

.action-link-primary:hover {
  background: #4057c5;
}

.summary-cards-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 16px;
}

@media (max-width: 1024px) {
  .summary-cards-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

.summary-card {
  background: #ffffff;
  border: 1px solid #dce3f5;
  border-radius: 12px;
  padding: 16px 18px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.card-kicker {
  font-size: 11px;
  font-weight: 600;
  color: #64748b;
  text-transform: uppercase;
  letter-spacing: 0.04em;
}

.card-main-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.card-value {
  font-size: 20px;
  font-weight: 700;
  color: #303f69;
}

.card-value-sm {
  font-size: 15px;
}

.card-sub {
  font-size: 12px;
  color: #64748b;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.pipeline-card {
  background: #ffffff;
  border: 1px solid #dce3f5;
  border-radius: 12px;
  padding: 20px;
}

.pipeline-header {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
  margin-bottom: 16px;
}

.section-title {
  margin: 0;
  font-size: 15px;
  font-weight: 700;
  color: #303f69;
}

.section-subtitle {
  margin: 2px 0 0;
  font-size: 12px;
  color: #64748b;
}

.pipeline-legend {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  font-size: 11px;
  color: #64748b;
}

.legend-item {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}

.dot {
  width: 8px;
  height: 8px;
  border-radius: 999px;
}

.dot-ok {
  background: #10b981;
}
.dot-bad {
  background: #ef4444;
}
.dot-skip {
  background: #94a3b8;
}
.dot-muted {
  background: #cbd5e1;
}

.pipeline-groups-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}

@media (max-width: 1100px) {
  .pipeline-groups-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

.pipeline-group {
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  border-radius: 10px;
  padding: 12px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.group-header {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  font-weight: 600;
  color: #303f69;
}

.group-range {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 11px;
  color: #4f67d8;
  background: #e3e9ff;
  padding: 1px 6px;
  border-radius: 4px;
}

.group-stages {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.stage-pill {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  padding: 7px 10px;
  border-radius: 8px;
  border: 1px solid #dce3f5;
  background: #ffffff;
  cursor: pointer;
  text-align: left;
  font-size: 12px;
  color: #303f69;
}

.stage-pill.is-selected {
  border-color: #4f67d8;
  box-shadow: 0 0 0 2px rgba(79, 103, 216, 0.16);
}

.stage-pill-success {
  border-left: 3px solid #10b981;
}
.stage-pill-failed {
  border-left: 3px solid #ef4444;
  background: #fef2f2;
}
.stage-pill-running {
  border-left: 3px solid #4f67d8;
  background: #eef2ff;
}
.stage-pill-skipped {
  border-left: 3px solid #94a3b8;
  color: #64748b;
}
.stage-pill-muted {
  border-left: 3px solid #cbd5e1;
  color: #64748b;
}

.stage-num {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 11px;
  color: #64748b;
}

.stage-label {
  flex: 1;
  font-weight: 500;
}

.stage-dur {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 11px;
  color: #64748b;
}

.tabs-bar {
  display: flex;
  gap: 8px;
  border-bottom: 1px solid #dce3f5;
  padding-bottom: 4px;
}

.detail-tab-btn {
  padding: 8px 16px;
  border-radius: 8px;
  border: 1px solid transparent;
  background: transparent;
  color: #475569;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
}

.detail-tab-btn.is-active {
  background: #ffffff;
  border-color: #dce3f5;
  color: #4f67d8;
}

.tab-content-stack {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.diagnostic-alert {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 14px 16px;
  border-radius: 10px;
  border: 1px solid;
}

.alert-red {
  background: #fef2f2;
  border-color: #fecaca;
  color: #991b1b;
}

.alert-amber {
  background: #fffbeb;
  border-color: #fde68a;
  color: #92400e;
}

.alert-title {
  font-size: 13px;
  font-weight: 700;
}

.alert-body {
  font-size: 12px;
  margin-top: 2px;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
}

.overview-two-col {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 16px;
}

@media (max-width: 960px) {
  .overview-two-col {
    grid-template-columns: 1fr;
  }
}

.kv-grid,
.rule-meta-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
  margin: 0;
}

.kv-item dt {
  font-size: 11px;
  color: #64748b;
  margin-bottom: 2px;
}

.kv-item dd {
  margin: 0;
  color: #303f69;
}

.light-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
}

.light-table th {
  text-align: left;
  padding: 8px;
  border-bottom: 1px solid #dce3f5;
  color: #64748b;
  font-weight: 600;
}

.light-table td {
  padding: 8px;
  border-bottom: 1px solid #f1f5f9;
}

.clickable-row {
  cursor: pointer;
}

.clickable-row:hover {
  background: #f5f7fd;
}

.stage-trace-split {
  display: grid;
  grid-template-columns: 35% 65%;
  gap: 16px;
}

@media (max-width: 960px) {
  .stage-trace-split {
    grid-template-columns: 1fr;
  }
}

.trace-list-card {
  background: #ffffff;
  border: 1px solid #dce3f5;
  border-radius: 12px;
  padding: 16px;
}

.trace-col-title {
  margin: 0 0 12px;
  font-size: 13px;
  font-weight: 700;
  color: #303f69;
}

.trace-stage-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.trace-stage-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 8px 10px;
  border-radius: 8px;
  border: 1px solid #dce3f5;
  background: #f5f7fd;
  cursor: pointer;
  text-align: left;
}

.trace-stage-item.is-selected {
  background: #e3e9ff;
  border-color: #4f67d8;
}

.trace-item-left {
  display: flex;
  align-items: center;
  gap: 8px;
}

.trace-order {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 11px;
  color: #4f67d8;
  font-weight: 700;
}

.trace-name {
  font-size: 12px;
  font-weight: 600;
  color: #303f69;
}

.trace-raw-name {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 10px;
  color: #64748b;
}

.trace-item-right {
  display: flex;
  align-items: center;
  gap: 6px;
}

.trace-dur {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 11px;
  color: #64748b;
}

.stage-meta-strip {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.stage-structured-box {
  margin-top: 16px;
  padding: 14px;
  border-radius: 10px;
  background: #f5f7fd;
  border: 1px solid #dce3f5;
}

.subblock-title {
  margin: 0 0 8px;
  font-size: 12px;
  font-weight: 700;
  color: #303f69;
}

.verif-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
  gap: 10px;
}

.verif-card {
  background: #ffffff;
  border: 1px solid #dce3f5;
  border-radius: 8px;
  padding: 10px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.verif-label {
  font-size: 11px;
  color: #64748b;
}

.tech-details-box {
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  border-radius: 10px;
  padding: 10px 14px;
  font-size: 12px;
}

.tech-details-box summary {
  cursor: pointer;
  font-weight: 600;
  color: #303f69;
}

.empty-rule-box {
  background: #ffffff;
  border: 1px solid #dce3f5;
  border-radius: 12px;
  padding: 36px 20px;
  text-align: center;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 8px;
}

.empty-rule-title {
  margin: 0;
  font-size: 15px;
  font-weight: 700;
  color: #303f69;
}

.empty-rule-desc {
  margin: 0;
  font-size: 13px;
  color: #64748b;
  max-width: 520px;
}

.mini-record-card {
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  border-radius: 8px;
  padding: 10px;
}
</style>
