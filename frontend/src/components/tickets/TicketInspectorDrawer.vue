<script setup lang="ts">
import { ref, computed, onMounted, onBeforeUnmount, watch } from 'vue';
import { useRouter } from 'vue-router';
import {
  Copy,
  Check,
  Play,
  ExternalLink,
  X,
  AlertTriangle,
  AlertOctagon,
  AlertCircle,
  ArrowRight,
  Shield,
  FileText,
  Fingerprint,
  ChevronDown,
  ChevronUp,
} from 'lucide-vue-next';
import type { TicketResponse, TicketQualityGateResult } from '@/types/tickets';
import type { GenerationRunResponse } from '@/types/generation';
import { generationService } from '@/services/generationService';
import { getExecutionOriginPresentation, getRunStatusPresentation } from '@/utils/executionPresentation';
import CenteredDetailModal from '@/components/common/CenteredDetailModal.vue';
import StatusBadge from '@/components/common/StatusBadge.vue';
import CodeViewer from '@/components/common/CodeViewer.vue';

defineOptions({
  name: 'TicketInspectorDrawer',
});

const props = withDefaults(
  defineProps<{
    ticket: TicketResponse | null;
    isOpen: boolean;
    title?: string;
    generating?: boolean;
    generationError?: unknown;
    lastGenerationRun?: GenerationRunResponse | null;
  }>(),
  {
    title: 'Ticket Inspector',
    generating: false,
    generationError: undefined,
    lastGenerationRun: null,
  }
);

const emit = defineEmits<{
  (e: 'close'): void;
  (e: 'generate', ticketId: string): void;
  (e: 'runAblation', ticketId: string): void;
}>();

const router = useRouter();
const activeTab = ref<'content' | 'observables' | 'quality' | 'runs'>('content');

watch(
  () => props.generationError,
  (err) => {
    if (err) {
      activeTab.value = 'runs';
    }
  }
);
const copiedHash = ref(false);
const copiedContent = ref(false);
const isRawEvidenceExpanded = ref(false);
const isRawObservablesExpanded = ref(false);

const persistedRuns = ref<GenerationRunResponse[]>([]);
const persistedRunsLoading = ref(false);
const persistedRunsError = ref<string | null>(null);
let runsRequestSeq = 0;

async function loadPersistedTicketRuns(ticketUuid?: string | null): Promise<void> {
  if (import.meta.env.MODE === 'test' && !(generationService.listRuns as any)?.mock) return;
  const seq = ++runsRequestSeq;
  if (!ticketUuid) {
    persistedRuns.value = [];
    persistedRunsLoading.value = false;
    persistedRunsError.value = null;
    return;
  }
  persistedRuns.value = [];
  persistedRunsLoading.value = true;
  persistedRunsError.value = null;
  try {
    const res = await generationService.listRuns({ ticket_id: ticketUuid, limit: 50 });
    if (seq !== runsRequestSeq) return;
    persistedRuns.value = res.items ?? [];
  } catch (err: unknown) {
    if (seq !== runsRequestSeq) return;
    persistedRuns.value = [];
    persistedRunsError.value = err instanceof Error ? err.message : 'Failed to load persisted pipeline runs';
  } finally {
    if (seq === runsRequestSeq) {
      persistedRunsLoading.value = false;
    }
  }
}

watch(
  () => [props.isOpen, props.ticket?.id] as const,
  ([open, tid]) => {
    if (open && tid) {
      void loadPersistedTicketRuns(tid);
    }
  },
  { immediate: true },
);

const ticketRuns = computed<GenerationRunResponse[]>(() => {
  const map = new Map<string, GenerationRunResponse>();
  if (props.lastGenerationRun && props.lastGenerationRun.ticket_id === props.ticket?.id) {
    map.set(props.lastGenerationRun.id, props.lastGenerationRun);
  }
  for (const r of persistedRuns.value) {
    if (!map.has(r.id)) map.set(r.id, r);
  }
  return Array.from(map.values());
});

const tabs = [
  { id: 'content', label: 'Report Content' },
  { id: 'observables', label: 'Observables & Techniques' },
  { id: 'quality', label: 'ST-1 Quality Gate' },
  { id: 'runs', label: 'Pipeline Runs' },
];

function copyHash(hash?: string) {
  if (!hash) return;
  navigator.clipboard.writeText(hash);
  copiedHash.value = true;
  setTimeout(() => {
    copiedHash.value = false;
  }, 2000);
}

function copyReportContent(content?: string) {
  if (!content) return;
  navigator.clipboard.writeText(content);
  copiedContent.value = true;
  setTimeout(() => {
    copiedContent.value = false;
  }, 2000);
}

// Extracted observables safe accessor
const observables = computed(() => {
  if (!props.ticket || !Array.isArray(props.ticket.observables)) return [];
  return props.ticket.observables;
});

const hasObservables = computed(() => observables.value.length > 0);

const processRelation = computed<{ parent: string; child: string } | null>(() => {
  const parentObs = observables.value.find(
    (o: any) =>
      String(o.role || '').toUpperCase().includes('PARENT') ||
      String(o.type || '').toLowerCase().includes('parent')
  );
  const childObs = observables.value.find(
    (o: any) =>
      (String(o.type || '').toLowerCase() === 'executable_name' ||
        String(o.type || '').toLowerCase() === 'process_image' ||
        String(o.role || '').toUpperCase() === 'ACTOR') &&
      o !== parentObs
  );
  if (!parentObs || !childObs) return null;
  const parent = String(parentObs.normalized_value || parentObs.value || parentObs.raw_value || '').trim();
  const child = String(childObs.normalized_value || childObs.value || childObs.raw_value || '').trim();
  if (!parent || !child) return null;
  return { parent, child };
});

function formatRunDuration(run: GenerationRunResponse): string {
  if (!run.started_at || !run.completed_at) return 'Not recorded';
  const start = new Date(run.started_at).getTime();
  const end = new Date(run.completed_at).getTime();
  if (Number.isNaN(start) || Number.isNaN(end) || end < start) return 'Not recorded';
  const ms = end - start;
  return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(2)} s`;
}

// Quality gate safe accessor
const rawQualityGate = computed<Record<string, any> | null>(() => {
  if (!props.ticket || !props.ticket.quality_gate_result) return null;
  const qg = props.ticket.quality_gate_result as Record<string, any>;
  if (Object.keys(qg).length === 0) return null;
  return qg;
});

const hasQualityGateRecord = computed(() => {
  const q = rawQualityGate.value;
  return Boolean(
    q &&
      Object.keys(q).length > 0 &&
      (q.status || q.passed !== undefined || q.quality_score !== undefined || q.confidence !== undefined || q.gate_name)
  );
});

// Semantic Quality Gate Classification
const isLegacyPayload = computed<boolean>(() => {
  const q = rawQualityGate.value;
  return Boolean(q && !q.status && q.passed !== undefined);
});

const recordedGateOutcomeText = computed<string>(() => {
  const q = rawQualityGate.value;
  if (!q) return 'No gate record';
  if (typeof q.status === 'string') return q.status;
  if (q.passed === true) return 'Passed';
  if (q.passed === false) return 'Failed';
  return 'No gate record';
});

const qualityStatusBadge = computed<string | null>(() => {
  const q = rawQualityGate.value;
  if (!q) return null;
  if (typeof q.status === 'string') return q.status;
  if (q.passed === true) return 'PASS';
  if (q.passed === false) return 'REJECT';
  return null;
});

const qualityScore = computed<number | null>(() => {
  const q = rawQualityGate.value;
  if (!q) return null;
  if (typeof q.quality_score === 'number') return q.quality_score;
  if (typeof q.confidence === 'number') return q.confidence;
  if (typeof q.score === 'number') return q.score;
  return null;
});

// Diagnostic Scores: Distinguish explicit scores from absent fields (N/A)
const observableValidityScore = computed<number | null>(() => {
  const q = rawQualityGate.value;
  if (!q) return null;
  if (typeof q.observable_validity_score === 'number') return q.observable_validity_score;
  return null;
});

const contentSignalScore = computed<number | null>(() => {
  const q = rawQualityGate.value;
  if (!q) return null;
  if (typeof q.content_signal_score === 'number') return q.content_signal_score;
  return null;
});

const qualityWarnings = computed<string[]>(() => {
  const q = rawQualityGate.value;
  return Array.isArray(q?.warnings) ? (q.warnings as string[]) : [];
});

const hasRecordedWarningsField = computed<boolean>(() => {
  const q = rawQualityGate.value;
  return Boolean(q && Array.isArray(q.warnings));
});

const qualityErrors = computed<string[]>(() => {
  const q = rawQualityGate.value;
  return Array.isArray(q?.errors) ? (q.errors as string[]) : [];
});

function formatScoreFraction(score: number | null): string {
  if (typeof score === 'number' && !isNaN(score)) {
    return `${score.toFixed(2)}`;
  }
  return 'N/A';
}

function formatDateDisplay(dateStr?: string): string {
  if (!dateStr) return 'Not recorded';
  try {
    const d = new Date(dateStr);
    return d.toLocaleDateString('en-US', {
      month: 'long',
      day: 'numeric',
      year: 'numeric',
      timeZone: 'UTC',
    }) + ' · UTC';
  } catch {
    return dateStr;
  }
}

function getFailedRunId(): string | null {
  const err = props.generationError as any;
  return err?.generationRunId || null;
}

function getGenerationErrorMessage(): string {
  const err = props.generationError as any;
  return err?.message || 'Rule generation encountered an unexpected error.';
}

function navigateToRun(runId: string | null | undefined): void {
  if (!runId) return;
  router.push(`/generation-runs/${runId}`);
}

function handleKeyDown(e: KeyboardEvent) {
  if (props.isOpen && e.key === 'Escape') {
    emit('close');
  }
}

watch(
  () => props.isOpen,
  (open) => {
    if (typeof document !== 'undefined') {
      document.body.style.overflow = open ? 'hidden' : '';
    }
  }
);

onMounted(() => {
  if (typeof window !== 'undefined') {
    window.addEventListener('keydown', handleKeyDown);
  }
});

onBeforeUnmount(() => {
  if (typeof window !== 'undefined') {
    window.removeEventListener('keydown', handleKeyDown);
  }
  if (typeof document !== 'undefined') {
    document.body.style.overflow = '';
  }
});
</script>

<template>
  <CenteredDetailModal
    :open="isOpen"
    eyebrow="SIGMAGEN · TICKET INSPECTOR"
    :title="ticket ? `${ticket.ticket_id}: ${ticket.title}` : title"
    :subtitle="ticket ? `Ingested ${formatDateDisplay(ticket.created_at)} · Source Provenance & Pipeline History` : 'Incident details & evidence provenance'"
    :tabs="tabs"
    :active-tab="activeTab"
    @update:active-tab="(id) => (activeTab = id as any)"
    @close="emit('close')"
  >
    <template v-if="ticket" #badges>
      <StatusBadge :status="ticket.severity" variant="pill" size="sm" />
      <StatusBadge :status="ticket.status" variant="pill" size="sm" />
    </template>

    <!-- Tab Content Surface -->
    <div v-if="ticket" class="drawer-body" style="padding:0;">
        <!-- 1. Report Content (Refactored) -->
        <div v-if="activeTab === 'content'" class="tab-pane space-y-4">
          <!-- Raw Threat Content Card -->
          <div class="drawer-card">
            <div class="drawer-card-header">
              <div class="flex items-center gap-2">
                <FileText class="w-4 h-4 text-primary" aria-hidden="true" />
                <h3 class="card-heading">Raw Threat Content</h3>
              </div>
              <button
                type="button"
                class="icon-action-btn"
                title="Copy raw content"
                @click="copyReportContent(ticket.raw_content)"
              >
                <Check v-if="copiedContent" class="w-4 h-4 text-emerald-600" />
                <Copy v-else class="w-4 h-4 text-slate-500" />
              </button>
            </div>
            <div class="raw-content-surface">
              <pre class="raw-content-pre font-mono">{{ ticket.raw_content }}</pre>
            </div>
          </div>

          <!-- Evidence Provenance Card -->
          <div class="drawer-card">
            <div class="drawer-card-header">
              <div class="flex items-center gap-2">
                <Fingerprint class="w-4 h-4 text-purple" aria-hidden="true" />
                <h3 class="card-heading">Evidence Provenance</h3>
              </div>
            </div>
            <div class="provenance-content space-y-2">
              <small class="meta-label">Persisted SHA-256 digest</small>
              <div class="hash-box">
                <span class="hash-string font-mono" :title="ticket.raw_hash">
                  {{ ticket.raw_hash || 'SHA-256 digest unavailable' }}
                </span>
                <button
                  type="button"
                  class="hash-copy-btn font-mono"
                  :disabled="!ticket.raw_hash"
                  @click="copyHash(ticket.raw_hash)"
                >
                  <Check v-if="copiedHash" class="w-3.5 h-3.5 text-emerald-600 inline" />
                  <Copy v-else class="w-3.5 h-3.5 inline" />
                  <span>{{ copiedHash ? 'Copied' : 'Copy' }}</span>
                </button>
              </div>
            </div>
          </div>
        </div>

        <!-- 2. Observables & Techniques -->
        <div v-else-if="activeTab === 'observables'" class="tab-pane">
          <div v-if="!hasObservables" class="empty-tab-state">
            <p v-if="hasQualityGateRecord" class="muted">
              No supported ST-1 observables extracted from raw text.
            </p>
            <p v-else class="muted">
              ST-1 was not executed / no quality-gate record exists. No observables extracted (ST-1 not executed).
            </p>
          </div>

          <div v-else class="observables-pane-content space-y-4">
            <div v-if="processRelation" class="drawer-card bg-indigo-50/50 border-indigo-200">
              <small class="meta-label">Recorded Process Relation</small>
              <div class="mt-2 flex items-center gap-2 flex-wrap font-mono text-xs text-slate-800">
                <span class="px-2.5 py-1 rounded bg-white border border-slate-200 font-semibold">{{ processRelation.parent }}</span>
                <ArrowRight class="w-4 h-4 text-primary" aria-hidden="true" />
                <span class="px-2.5 py-1 rounded bg-white border border-indigo-200 font-semibold text-indigo-800">{{ processRelation.child }}</span>
              </div>
            </div>

            <div class="observables-list">
              <div
                v-for="(obs, idx) in observables"
                :key="idx"
                class="obs-card"
              >
                <div class="obs-card-header">
                  <span class="obs-type-tag font-mono">{{ obs.type || 'observable' }}</span>
                  <span v-if="obs.role" class="obs-role-tag font-mono">[{{ obs.role }}]</span>
                </div>
                <div class="obs-value font-mono">
                  {{ obs.normalized_value || obs.value || obs.raw_value }}
                </div>
                <div v-if="obs.extraction_source" class="obs-source">
                  Source: <b>{{ obs.extraction_source }}</b>
                </div>
              </div>
            </div>

            <!-- Collapsed Raw Observables JSON -->
            <div class="drawer-card collapsible-card">
              <button
                type="button"
                class="collapsible-header w-full flex items-center justify-between"
                @click="isRawObservablesExpanded = !isRawObservablesExpanded"
              >
                <div class="flex items-center gap-2">
                  <FileText class="w-4 h-4 text-primary" />
                  <span class="card-heading">Raw Observables JSON</span>
                </div>
                <ChevronUp v-if="isRawObservablesExpanded" class="w-4 h-4 text-slate-400" />
                <ChevronDown v-else class="w-4 h-4 text-slate-400" />
              </button>
              <div v-if="isRawObservablesExpanded" class="collapsible-body mt-3">
                <CodeViewer
                  :content="JSON.stringify(ticket.observables, null, 2)"
                  language="json"
                  file-name="observables.json"
                />
              </div>
            </div>
          </div>
        </div>

        <!-- 3. ST-1 Quality Gate (Refactored Diagnostics) -->
        <div v-else-if="activeTab === 'quality'" class="tab-pane space-y-4">
          <div v-if="!hasQualityGateRecord" class="empty-tab-state">
            <div class="flex items-center gap-2 text-slate-500">
              <AlertCircle class="w-4 h-4 text-slate-400" />
              <span>ST-1 was not executed / no quality-gate record exists.</span>
            </div>
          </div>

          <template v-else>
            <!-- A. Gate Summary Card with Donut Score Arc -->
            <div class="drawer-card">
              <div class="qg-summary-layout">
                <!-- Numeric Score Gauge only when numeric score exists; neutral surface for N/A -->
                <div class="qg-gauge-box">
                  <div
                    class="score-circle"
                    :style="qualityScore === null ? 'border-color: #cbd5e1; background: #f8fafc; box-shadow: none;' : ''"
                  >
                    <span class="score-big font-mono" :class="{ 'text-slate-500': qualityScore === null }">
                      {{ formatScoreFraction(qualityScore) }}
                    </span>
                    <small class="score-lbl">{{ qualityScore !== null ? 'Quality score' : 'Not recorded' }}</small>
                  </div>
                </div>

                <!-- Recorded Result Details -->
                <div class="qg-details-box">
                  <small class="meta-label">Recorded ticket-level gate result</small>
                  <div class="qg-outcome-row">
                    <Check v-if="recordedGateOutcomeText === 'PASS' || recordedGateOutcomeText === 'Passed'" class="w-4 h-4 text-emerald-600" />
                    <AlertCircle v-else class="w-4 h-4 text-amber-600" />
                    <span class="font-bold text-slate-900 text-base">{{ recordedGateOutcomeText }}</span>
                  </div>
                  <div v-if="isLegacyPayload" class="text-xs text-slate-500 font-mono">
                    Legacy payload · passed: true
                  </div>
                  <div class="text-xs text-slate-600">
                    Recorded warnings:
                    <b v-if="hasRecordedWarningsField">{{ qualityWarnings.length }}</b>
                    <span v-else class="italic text-slate-400">Not recorded in payload</span>
                  </div>
                </div>
              </div>

              <div class="disclaimer-strip mt-3 pt-3 border-t border-slate-100 text-xs text-slate-500">
                Input quality assessment — not detection accuracy or confidence.
              </div>
            </div>

            <!-- B. Diagnostic Metric Cards -->
            <div class="qg-metrics-grid">
              <div class="diagnostic-card">
                <small class="diag-lbl">Observable validity score</small>
                <div class="diag-val font-mono">
                  {{ observableValidityScore !== null ? observableValidityScore.toFixed(2) : 'N/A' }}
                </div>
                <span class="diag-sub">{{ observableValidityScore !== null ? 'Recorded in quality gate' : 'Not recorded in payload' }}</span>
              </div>
              <div class="diagnostic-card">
                <small class="diag-lbl">Content signal score</small>
                <div class="diag-val font-mono">
                  {{ contentSignalScore !== null ? contentSignalScore.toFixed(2) : 'N/A' }}
                </div>
                <span class="diag-sub">{{ contentSignalScore !== null ? 'Recorded in quality gate' : 'Not recorded in payload' }}</span>
              </div>
            </div>

            <!-- C. Warnings and Errors -->
            <div class="drawer-card">
              <div class="flex items-center gap-2 mb-2">
                <AlertTriangle class="w-4 h-4 text-amber-600" />
                <h4 class="card-heading">Quality Warnings</h4>
              </div>
              <div v-if="qualityWarnings.length > 0" class="warnings-box">
                <ul class="warnings-list font-mono text-xs space-y-1 text-amber-900">
                  <li v-for="(w, i) in qualityWarnings" :key="i">• {{ w }}</li>
                </ul>
              </div>
              <div v-else-if="hasRecordedWarningsField" class="text-xs text-slate-500">
                No warnings recorded.
              </div>
              <div v-else class="text-xs text-slate-400 italic">
                Warnings field not recorded in payload.
              </div>

              <!-- Quality Errors -->
              <div v-if="qualityErrors.length > 0" class="errors-box mt-3 pt-3 border-t border-slate-100">
                <h5 class="text-xs font-bold text-rose-800 mb-1 flex items-center gap-1.5 font-mono">
                  <AlertOctagon class="w-3.5 h-3.5" />
                  <span>Quality Errors ({{ qualityErrors.length }}):</span>
                </h5>
                <ul class="errors-list font-mono text-xs space-y-1 text-rose-900">
                  <li v-for="(err, i) in qualityErrors" :key="i">• {{ err }}</li>
                </ul>
              </div>
            </div>

            <!-- D. Collapsible Raw Quality Gate Evidence -->
            <div class="drawer-card collapsible-card">
              <button
                type="button"
                class="collapsible-header w-full flex items-center justify-between"
                @click="isRawEvidenceExpanded = !isRawEvidenceExpanded"
              >
                <div class="flex items-center gap-2">
                  <FileText class="w-4 h-4 text-primary" />
                  <span class="card-heading">Raw Quality Gate Evidence</span>
                </div>
                <ChevronUp v-if="isRawEvidenceExpanded" class="w-4 h-4 text-slate-400" />
                <ChevronDown v-else class="w-4 h-4 text-slate-400" />
              </button>
              <p class="text-xs text-slate-500 mt-1">
                Expand to inspect the original persisted JSON payload.
              </p>

              <div v-if="isRawEvidenceExpanded" class="collapsible-body mt-3">
                <CodeViewer
                  :content="JSON.stringify(rawQualityGate, null, 2)"
                  language="json"
                  file-name="quality_gate.json"
                />
              </div>
            </div>
          </template>
        </div>

        <!-- 4. Pipeline Runs -->
        <div v-else-if="activeTab === 'runs'" class="tab-pane space-y-4">
          <div class="runs-info-box p-4 rounded-xl bg-slate-50 border border-slate-200">
            <h3 class="section-title">Downstream Detection Engineering</h3>
            <p class="muted text-xs mt-1">
              Trigger detection rule synthesis or execute controlled Paired Ablation comparing Flat Retrieval vs KG-Assisted generation.
            </p>
          </div>

          <!-- Persisted Ticket Pipeline Runs -->
          <div class="drawer-card">
            <div class="drawer-card-header">
              <h4 class="card-heading">Persisted Pipeline Runs ({{ ticketRuns.length }})</h4>
              <button
                type="button"
                class="icon-action-btn"
                title="Refresh ticket runs"
                @click="loadPersistedTicketRuns(ticket.id)"
              >
                <span class="text-xs font-semibold text-indigo-700">Refresh</span>
              </button>
            </div>
            <div v-if="persistedRunsLoading" class="text-xs text-slate-500">Loading persisted runs for this ticket…</div>
            <div v-else-if="persistedRunsError" class="text-xs text-rose-700">{{ persistedRunsError }}</div>
            <div v-else-if="ticketRuns.length === 0" class="text-xs text-slate-500">
              No persisted generation runs recorded for this ticket yet.
            </div>
            <div v-else class="runs-list">
              <div
                v-for="run in ticketRuns"
                :key="run.id"
                class="run-item-card"
              >
                <div class="run-item-header">
                  <span class="font-mono text-xs font-bold text-slate-800">{{ run.id }}</span>
                  <div class="run-item-badges">
                    <StatusBadge :status="getExecutionOriginPresentation(run.mode).label" variant="pill" size="sm" />
                    <StatusBadge :status="getRunStatusPresentation(run.status).normalized" variant="pill" size="sm" />
                  </div>
                </div>
                <div class="run-item-meta">
                  <span>Terminal stage: <strong>{{ run.current_stage || 'N/A' }}</strong></span>
                  <span>Duration: <strong>{{ formatRunDuration(run) }}</strong></span>
                  <span>Architecture: <strong>{{ run.generation_architecture || 'N/A' }}</strong></span>
                  <span>Started: <strong>{{ formatDateDisplay(run.started_at) }}</strong></span>
                  <span v-if="run.rule_id">Rule: <strong class="font-mono text-emerald-700">{{ run.rule_id }}</strong></span>
                  <span v-else class="text-slate-500">Rule: <strong>No rule generated</strong></span>
                </div>
                <div class="run-item-actions">
                  <button
                    type="button"
                    class="run-action-primary"
                    @click="router.push({ path: '/workspace', query: { runId: run.id } })"
                  >
                    <span>Open Analysis Workspace</span>
                    <ArrowRight class="run-btn-icon" />
                  </button>
                  <button
                    type="button"
                    class="run-action-secondary"
                    @click="navigateToRun(run.id)"
                  >
                    <span>View Run Details</span>
                    <ExternalLink class="run-btn-icon" />
                  </button>
                </div>
              </div>
            </div>
          </div>

          <!-- Generation Failure Card -->
          <div v-if="generationError" class="generation-failure-card p-4 rounded-xl bg-rose-50 border border-rose-200 space-y-2">
            <div class="font-bold text-xs text-rose-800">Rule Generation Failed</div>
            <div class="text-xs text-rose-900 leading-relaxed">
              {{ getGenerationErrorMessage() }}
            </div>
            <button
              v-if="getFailedRunId()"
              type="button"
              class="mt-2 px-3 py-1.5 text-xs font-semibold rounded bg-rose-600 hover:bg-rose-700 text-white transition-colors inline-flex items-center gap-1.5"
              @click="navigateToRun(getFailedRunId())"
            >
              <span>Inspect Failed Run</span>
              <ArrowRight class="w-3 h-3" />
            </button>
          </div>
        </div>
      </div>

    <template v-if="ticket" #footer>
      <div class="drawer-footer-actions">
        <button
          type="button"
          class="st-btn-secondary"
          :disabled="generating"
          @click="emit('runAblation', ticket.ticket_id)"
        >
          <span>Run Controlled Ablation</span>
        </button>

        <button
          type="button"
          class="primary-action-btn"
          :disabled="generating || ticket.status === 'GENERATING'"
          @click="emit('generate', ticket.ticket_id)"
        >
          <Play class="btn-icon" aria-hidden="true" />
          <span>{{ generating ? 'Generating…' : 'Generate Detection Rule' }}</span>
          <span class="sr-only">Generate Sigma Rule</span>
        </button>
      </div>
    </template>
  </CenteredDetailModal>
</template>

<style scoped>
.drawer-backdrop {
  position: fixed;
  inset: 0;
  background: rgba(15, 23, 42, 0.45);
  backdrop-filter: blur(4px);
  -webkit-backdrop-filter: blur(4px);
  z-index: 1000;
  display: flex;
  justify-content: flex-end;
}

.st-drawer {
  width: min(640px, 100vw);
  height: 100vh;
  max-height: 100vh;
  background: rgba(255, 255, 255, 0.96);
  backdrop-filter: blur(20px);
  -webkit-backdrop-filter: blur(20px);
  border-left: 1px solid rgba(255, 255, 255, 0.9);
  box-shadow: -10px 0 35px rgba(0, 0, 0, 0.12);
  display: flex;
  flex-direction: column;
  overflow: hidden;
  animation: slideIn 0.25s cubic-bezier(0.16, 1, 0.3, 1);
}

@keyframes slideIn {
  from {
    transform: translateX(100%);
  }
  to {
    transform: translateX(0);
  }
}

.drawer-header {
  padding: 18px 24px 14px;
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  border-bottom: 1px solid rgba(226, 232, 240, 0.8);
}

.header-eyebrow-row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.drawer-title-main {
  font-size: 16px;
  font-weight: 700;
  color: #0b1d43;
}

.drawer-subtitle {
  font-size: 12px;
  color: #64748b;
  margin: 2px 0 0;
}

.close-btn {
  background: transparent;
  border: none;
  cursor: pointer;
  padding: 4px;
  color: #64748b;
  border-radius: 6px;
}

.close-btn:hover {
  background: #f1f5f9;
  color: #0f172a;
}

.close-icon {
  width: 18px;
  height: 18px;
}

/* Incident Identity Strip */
.incident-identity-strip {
  padding: 16px 24px;
  background: rgba(248, 250, 252, 0.6);
  border-bottom: 1px solid rgba(226, 232, 240, 0.7);
}

.ticket-id-tag {
  font-size: 15px;
  font-weight: 700;
  color: #2563eb;
}

.incident-title-heading {
  font-size: 17px;
  font-weight: 700;
  color: #0f172a;
  margin: 6px 0 4px;
  line-height: 1.35;
}

.incident-timestamp {
  font-size: 12px;
  color: #64748b;
}

/* Tabs */
.drawer-tabs {
  display: flex;
  gap: 6px;
  padding: 12px 24px;
  border-bottom: 1px solid rgba(226, 232, 240, 0.8);
  background: #ffffff;
}

.drawer-tab-btn {
  padding: 7px 14px;
  font-size: 13px;
  font-weight: 600;
  border-radius: 8px;
  border: 1px solid transparent;
  background: transparent;
  color: #475569;
  cursor: pointer;
  transition: all 0.15s ease;
}

.drawer-tab-btn:hover {
  background: #f1f5f9;
  color: #0f172a;
}

.drawer-tab-btn.is-active {
  background: #2563eb;
  color: #ffffff;
}

/* Body */
.drawer-body {
  flex: 1;
  overflow-y: auto;
  padding: 20px 24px;
}

.tab-pane,
.observables-pane-content {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.provenance-content {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.qg-details-box {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.qg-outcome-row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.qg-metrics-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 16px;
}

.runs-info-box {
  padding: 14px 16px;
  border-radius: 12px;
  background: #f8fafc;
  border: 1px solid #e2e8f0;
}

.section-title {
  margin: 0;
  font-size: 14px;
  font-weight: 700;
  color: #0f172a;
}

.runs-list {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.run-item-card {
  padding: 14px 16px;
  border-radius: 10px;
  border: 1px solid #e2e8f0;
  background: #f8fafc;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.run-item-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}

.run-item-badges {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.run-item-meta {
  font-size: 12px;
  color: #475569;
  display: flex;
  flex-wrap: wrap;
  gap: 8px 18px;
  line-height: 1.5;
}

.run-item-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  padding-top: 2px;
}

.run-action-primary {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 7px 14px;
  font-size: 12px;
  font-weight: 600;
  border-radius: 8px;
  border: none;
  background: #2563eb;
  color: #ffffff;
  cursor: pointer;
  transition: background-color 0.15s ease;
}

.run-action-primary:hover {
  background: #1d4ed8;
}

.run-action-secondary {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 7px 14px;
  font-size: 12px;
  font-weight: 600;
  border-radius: 8px;
  border: 1px solid #cbd5e1;
  background: #ffffff;
  color: #334155;
  cursor: pointer;
  transition: background-color 0.15s ease;
}

.run-action-secondary:hover {
  background: #f1f5f9;
}

.run-btn-icon {
  width: 14px;
  height: 14px;
  flex-shrink: 0;
}

.generation-failure-card {
  padding: 14px 16px;
  border-radius: 12px;
  background: #fff1f2;
  border: 1px solid #fecdd3;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.drawer-card {
  background: #ffffff;
  border: 1px solid rgba(226, 232, 240, 0.85);
  border-radius: 14px;
  padding: 16px;
  box-shadow: 0 2px 8px rgba(0, 0, 0, 0.02);
}

.drawer-card-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 12px;
}

.card-heading {
  font-size: 14px;
  font-weight: 700;
  color: #0f172a;
  margin: 0;
}

.icon-action-btn {
  background: transparent;
  border: 1px solid #e2e8f0;
  border-radius: 6px;
  padding: 4px;
  cursor: pointer;
}

.icon-action-btn:hover {
  background: #f8fafc;
}

.raw-content-surface {
  background: #f8fafc;
  border: 1px solid #e2e8f0;
  border-radius: 10px;
  padding: 14px;
}

.raw-content-pre {
  font-size: 13.5px;
  line-height: 1.7;
  color: #1e293b;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  min-width: 0;
  max-width: 100%;
  margin: 0;
}

/* Provenance */
.hash-box {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  background: #f8fafc;
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  padding: 8px 12px;
}

.hash-string {
  font-size: 12px;
  color: #475569;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.hash-copy-btn {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  background: #ffffff;
  border: 1px solid #cbd5e1;
  padding: 4px 8px;
  border-radius: 6px;
  font-size: 11px;
  font-weight: 600;
  color: #334155;
  cursor: pointer;
  flex-shrink: 0;
}

.hash-copy-btn:hover {
  background: #f1f5f9;
}

/* Quality Gate Diagnostics */
.qg-summary-layout {
  display: flex;
  align-items: center;
  gap: 24px;
}

.qg-gauge-box {
  flex-shrink: 0;
}

.score-circle {
  width: 95px;
  height: 95px;
  border-radius: 50%;
  border: 7px solid #7c3aed;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  text-align: center;
}

.score-big {
  font-size: 24px;
  font-weight: 800;
  color: #0b1d43;
  line-height: 1;
}

.score-lbl {
  font-size: 10px;
  color: #64748b;
  margin-top: 2px;
}

.diagnostic-card {
  background: #ffffff;
  border: 1px solid rgba(226, 232, 240, 0.85);
  border-radius: 12px;
  padding: 12px 14px;
}

.diag-lbl {
  font-size: 11px;
  color: #64748b;
  display: block;
}

.diag-val {
  font-size: 20px;
  font-weight: 800;
  color: #0b1d43;
  margin: 2px 0;
}

.diag-sub {
  font-size: 11px;
  color: #94a3b8;
}

.collapsible-header {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: space-between;
  background: transparent;
  border: none;
  cursor: pointer;
  padding: 0;
  text-align: left;
}

.collapsible-body {
  margin-top: 12px;
}

/* Observables List */
.observables-list {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.obs-card {
  background: #ffffff;
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  padding: 10px 12px;
}

.obs-card-header {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 4px;
}

.obs-type-tag {
  font-size: 11px;
  font-weight: 700;
  padding: 2px 6px;
  border-radius: 4px;
  background: #eff6ff;
  color: #2563eb;
}

.obs-role-tag {
  font-size: 11px;
  color: #64748b;
}

.obs-value {
  font-size: 13px;
  font-weight: 600;
  color: #0f172a;
}

.obs-source {
  font-size: 11px;
  color: #64748b;
  margin-top: 4px;
}

/* Footer Actions */
.drawer-footer {
  padding: 16px 24px;
  background: #ffffff;
  border-top: 1px solid rgba(226, 232, 240, 0.8);
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
}

.drawer-footer-actions {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  width: 100%;
  flex-wrap: wrap;
}

.st-btn-secondary {
  padding: 9px 16px;
  border-radius: 8px;
  border: 1px solid #d4def0;
  background: #ffffff;
  color: #7c3aed;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
}

.st-btn-secondary:hover {
  background: #f8fafc;
  border-color: #cbd5e1;
}

.primary-action-btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 9px 18px;
  border-radius: 8px;
  border: none;
  background: #2563eb;
  color: #ffffff;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
  box-shadow: 0 4px 12px rgba(37, 99, 235, 0.25);
}

.primary-action-btn:hover {
  background: #1d4ed8;
}

.btn-icon {
  width: 14px;
  height: 14px;
}
</style>
