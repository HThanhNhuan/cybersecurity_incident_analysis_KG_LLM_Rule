<script setup lang="ts">
/**
 * Phase1Intake.vue (AW-03 V08 Final Polish & Semantic Correction)
 * Authoritative implementation grounded in backend ST-1 Quality Gate,
 * TicketResponse DTO, GenerationRunResponse, and execution trace evidence.
 *
 * Milestone: SIGMAGEN_AW03_V08_FINAL_CORRECTION
 * Visual Reference: C:\CT502H\thesis-cti\AW_03_V08 (index.html, style.css, app.js)
 */
import { ref, computed, watch, nextTick } from 'vue';
import type { TicketResponse, TicketQualityGateResult } from '@/types/tickets';
import type { GenerationRunResponse, GenerationStepResponse } from '@/types/generation';
import { ArrowRight, Copy, Check, Eye, X } from 'lucide-vue-next';

const props = defineProps<{
  ticket: TicketResponse | null;
  run: GenerationRunResponse | null;
  researchTrace?: Record<string, any> | null;
  e2Investigation?: Record<string, any> | null;
}>();

const emit = defineEmits<{
  (e: 'next-phase'): void;
  (e: 'navigate-phase', phase: number): void;
}>();

// --- Sub-tab for Observable Ledger ---
const activeLedgerTab = ref<'obs' | 'rej'>('obs');

// --- Copy feedback states ---
const reportCopied = ref(false);
const hashCopied = ref(false);
const jsonCopied = ref(false);

// --- Inspector Modal State & Focus Management ---
const inspectorRef = ref<HTMLDialogElement | null>(null);
const inspectorData = ref<any>(null);
const inspectorTitle = ref<string>('Recorded evidence');
const lastActiveElement = ref<HTMLElement | null>(null);
const isUnavailableEvidence = ref(false);

// Reset modal state on investigation switch to prevent stale evidence
watch(
  () => [props.ticket?.id, props.run?.id],
  () => {
    closeInspector();
    activeLedgerTab.value = 'obs';
  }
);

function openInspector(data: any, title = 'Recorded evidence', unavailable = false) {
  lastActiveElement.value = document.activeElement as HTMLElement | null;
  inspectorData.value = data;
  inspectorTitle.value = title;
  isUnavailableEvidence.value = unavailable;

  nextTick(() => {
    if (inspectorRef.value) {
      if (typeof inspectorRef.value.showModal === 'function') {
        inspectorRef.value.showModal();
      } else {
        inspectorRef.value.setAttribute('open', '');
      }
    }
  });
}

function closeInspector() {
  if (inspectorRef.value) {
    if (typeof inspectorRef.value.close === 'function') {
      try {
        inspectorRef.value.close();
      } catch {}
    } else {
      inspectorRef.value.removeAttribute('open');
    }
  }
  inspectorData.value = null;
  isUnavailableEvidence.value = false;
  if (lastActiveElement.value && typeof lastActiveElement.value.focus === 'function') {
    lastActiveElement.value.focus();
  }
}

const inspectorJson = computed(() => {
  if (inspectorData.value === null || inspectorData.value === undefined) return '';
  return JSON.stringify(inspectorData.value, null, 2);
});

async function copyInspectorJson() {
  if (!inspectorJson.value) return;
  try {
    await navigator.clipboard.writeText(inspectorJson.value);
    jsonCopied.value = true;
    setTimeout(() => { jsonCopied.value = false; }, 2000);
  } catch {
    // Clipboard fallback
  }
}

async function copyReport() {
  const text = props.ticket?.raw_content;
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    reportCopied.value = true;
    setTimeout(() => { reportCopied.value = false; }, 2000);
  } catch (err) {
    console.error('Clipboard copy failed:', err);
    openInspector(text, 'Source Incident Report');
  }
}

async function copyHash() {
  const hash = props.ticket?.raw_hash;
  if (!hash) return;
  try {
    await navigator.clipboard.writeText(hash);
    hashCopied.value = true;
    setTimeout(() => { hashCopied.value = false; }, 2000);
  } catch (err) {
    console.error('Clipboard copy failed:', err);
    openInspector(hash, 'Source SHA-256 Fingerprint');
  }
}

// --- Authority Resolution: Ticket vs Run Stage 2 Metadata ---
const phase1Steps = computed<GenerationStepResponse[]>(() => {
  if (!props.run?.steps) return [];
  return props.run.steps.filter((s) =>
    ['CREATED', 'TICKET_INGESTED', 'ENRICHMENT_COMPLETED'].includes(s.stage_name)
  );
});

const isRunEvidence = computed(() => {
  return phase1Steps.value.length > 0;
});

const stage1Step = computed(() => {
  return props.run?.steps?.find((s) => s.stage_name === 'CREATED');
});

const stage2Step = computed(() => {
  return props.run?.steps?.find((s) => s.stage_name === 'TICKET_INGESTED');
});

const stage3Step = computed(() => {
  return props.run?.steps?.find((s) => s.stage_name === 'ENRICHMENT_COMPLETED');
});

const stage2Metadata = computed(() => {
  return (stage2Step.value?.step_metadata as Record<string, any>) || null;
});

const stage3Metadata = computed(() => {
  return (stage3Step.value?.step_metadata as Record<string, any>) || null;
});

// Quality Gate resolution: distinguish Stage 2, Frozen Benchmark, and Ticket-level records
const stage2Qg = computed<TicketQualityGateResult | null>(() => {
  const q = stage2Metadata.value?.quality_gate_result;
  if (q && typeof q === 'object' && Object.keys(q).length > 0) {
    return q as TicketQualityGateResult;
  }
  return null;
});

const isStage2Unavailable = computed<boolean>(() => {
  return (
    stage2Step.value?.status === 'NOT_AVAILABLE' ||
    stage2Metadata.value?.source === 'AUTHORITATIVE_FROZEN_ARTIFACT'
  );
});

const ticketQg = computed<TicketQualityGateResult | null>(() => {
  const tqg = props.ticket?.quality_gate_result as TicketQualityGateResult | undefined;
  if (tqg && typeof tqg === 'object' && Object.keys(tqg).length > 0) {
    return tqg;
  }
  return null;
});

const qgResult = computed<TicketQualityGateResult | null>(() => {
  if (stage2Qg.value && !isStage2Unavailable.value) {
    return stage2Qg.value;
  }
  if (ticketQg.value) {
    return ticketQg.value;
  }
  return null;
});

// Authoritative Quality Gate Provenance Display
const qgProvenanceDisplay = computed<string>(() => {
  if (stage2Qg.value && !isStage2Unavailable.value) {
    if (ticketQg.value) {
      return 'Recorded Stage 2 assessment (Ticket record preserved)';
    }
    return 'Recorded Stage 2 assessment';
  }

  if (ticketQg.value) {
    const isFrozen =
      isStage2Unavailable.value ||
      props.run?.mode === 'FROZEN_DEMO' ||
      !!props.run?.research_checkpoint;
    if (isFrozen) {
      return 'Imported frozen assessment';
    }
    return 'Recorded ticket-level assessment';
  }

  return 'Assessment provenance NOT_RECORDED';
});

// Helper validation functions matching prototype app.js
function isValidScore(v: unknown): v is number {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= 1;
}

function fmtScore(v: unknown): string {
  if (isValidScore(v)) return v.toFixed(4);
  if (props.run?.mode === 'FROZEN_E2_RESEARCH_REPLAY') return 'NOT_APPLICABLE (Frozen E2)';
  return 'NOT_RECORDED';
}

function countDisplay(v: unknown): string {
  return typeof v === 'number' && Number.isInteger(v) && v >= 0 ? String(v) : 'NOT_RECORDED';
}

// Stage Duration Formatter with zero preservation and negative guardrails
function formatDuration(v: unknown): string {
  if (typeof v === 'number' && Number.isFinite(v)) {
    if (v >= 0) return `${v} ms`;
    return 'N/A (Conflict)';
  }
  return 'NOT_RECORDED';
}

// Observables extraction
const recordedObservables = computed<any[]>(() => {
  if (isRunEvidence.value && Array.isArray(stage2Metadata.value?.observable_summaries)) {
    return stage2Metadata.value.observable_summaries;
  }
  if (Array.isArray(props.ticket?.observables)) {
    return props.ticket.observables;
  }
  return [];
});

// Rejected Candidates State: EMPTY, PRESENT, MISSING, MALFORMED
const rejectedCandidatesState = computed<'EMPTY' | 'PRESENT' | 'MISSING' | 'MALFORMED'>(() => {
  const q = qgResult.value;
  if (!q || !('rejected_observables' in q)) return 'MISSING';
  const rej = q.rejected_observables;
  if (rej === null || rej === undefined) return 'MISSING';
  if (!Array.isArray(rej)) return 'MALFORMED';
  return rej.length > 0 ? 'PRESENT' : 'EMPTY';
});

const rejectedObservablesList = computed<any[]>(() => {
  if (rejectedCandidatesState.value === 'PRESENT') {
    return qgResult.value!.rejected_observables!;
  }
  return [];
});

const rejectedCandidatesCountText = computed<string>(() => {
  if (rejectedCandidatesState.value === 'PRESENT') {
    return String(qgResult.value!.rejected_observables!.length);
  }
  if (rejectedCandidatesState.value === 'EMPTY') {
    return '0';
  }
  if (rejectedCandidatesState.value === 'MALFORMED') {
    return 'INCOMPLETE';
  }
  return '—';
});

// Gate Decision & Tone
const rawStatus = computed<string>(() => {
  const q = qgResult.value;
  if (!q) return 'NOT_RECORDED';
  if (typeof q.status === 'string' && q.status.trim()) {
    return q.status.trim().toUpperCase();
  }
  if (q.passed === true) {
    return 'PASSED · LEGACY FLAG';
  }
  if (q.passed === false) {
    return 'REJECT';
  }
  return 'NOT_RECORDED';
});

const qualityGateState = computed<'PASSED' | 'PASS_WITH_WARNINGS' | 'FAILED' | 'NOT_RECORDED'>(() => {
  const st = rawStatus.value;
  if (st === 'PASS_WITH_WARNINGS') return 'PASS_WITH_WARNINGS';
  if (st === 'PASS' || st === 'PASSED' || st === 'PASSED · LEGACY FLAG') {
    if (Array.isArray(qgResult.value?.warnings) && qgResult.value.warnings.length > 0) {
      return 'PASS_WITH_WARNINGS';
    }
    return 'PASSED';
  }
  if (st === 'REJECT' || st === 'FAILED' || st === 'FAIL') return 'FAILED';
  return 'NOT_RECORDED';
});

const statusTone = computed<'good' | 'warn' | 'bad' | ''>(() => {
  const st = rawStatus.value;
  if (st === 'PASS_WITH_WARNINGS' || qualityGateState.value === 'PASS_WITH_WARNINGS') return 'warn';
  if (st === 'PASS' || st === 'PASSED' || st === 'PASSED · LEGACY FLAG') return 'good';
  if (st === 'REJECT' || st === 'FAILED' || st === 'FAIL') return 'bad';
  return '';
});

// Composite quality score
const compositeScore = computed<number | null>(() => {
  const q = qgResult.value;
  if (!q) return null;
  const s = q.quality_score ?? q.score;
  return isValidScore(s) ? s : null;
});

// SVG gauge stroke color based on tone
const gaugeStroke = computed(() => {
  if (statusTone.value === 'warn') return '#d3a14d';
  if (statusTone.value === 'bad') return '#a33b45';
  return '#36a38f';
});

// 4 Component score fields with weights
const componentFields = [
  { label: 'Completeness', key: 'completeness_score', weight: 25 },
  { label: 'Observable validity', key: 'observable_validity_score', weight: 35 },
  { label: 'Content signal', key: 'content_signal_score', weight: 25 },
  { label: 'Provenance completeness', key: 'provenance_completeness', weight: 15 },
] as const;

const allComponentsValid = computed(() => {
  const q = qgResult.value as Record<string, any> | null;
  if (!q) return false;
  return componentFields.every((f) => isValidScore(q[f.key]));
});

const weightedSum = computed(() => {
  const q = qgResult.value as Record<string, any> | null;
  if (!q || !allComponentsValid.value) return 0;
  return componentFields.reduce((acc, f) => acc + (q[f.key] as number) * (f.weight / 100), 0);
});

// Provenance label for execution lineage
const provenanceText = computed<string>(() => {
  const tid = props.ticket?.ticket_id || '';
  if (tid.includes('LLM-001') || tid.includes('ST2-002') || tid.includes('DS-003')) {
    return 'IMPORTED_FROZEN';
  }
  return 'EXECUTED';
});

// Format ledger count text for compatibility
const ledgerCountDisplay = computed(() => {
  const count = recordedObservables.value.length;
  return count === 1 ? '1 record' : `${count} records`;
});

// Modal Inspector triggers
function inspectObservable(obs: any) {
  const typeName = obs.type || obs.claimed_type || 'UNKNOWN';
  openInspector(obs, `Observable [${typeName}]`);
}

function inspectRejectedCandidate(rej: any) {
  const claimed = rej.claimed_type || rej.type || 'UNKNOWN';
  openInspector(rej, `Rejected Candidate — Claimed type: ${claimed}`);
}

function inspectStageEvidence(step: GenerationStepResponse | undefined, stageName: string) {
  if (!step || step.status === 'NOT_AVAILABLE' || (!step.step_metadata && step.duration_ms === null)) {
    openInspector(
      {
        stage_name: stageName,
        status: step?.status || 'NOT_AVAILABLE',
        execution_mode: step?.execution_mode || 'NOT_RECORDED',
        evidence_availability: 'UNAVAILABLE',
        explanation: 'Stage execution artifact is unavailable in persisted records for this run.',
        recorded_step: step || null,
      },
      `Stage: ${stageName} (Evidence Unavailable)`,
      true
    );
    return;
  }
  openInspector(step, `Stage: ${stageName} Evidence`);
}
</script>

<template>
  <div
    class="phase1-container"
    role="tabpanel"
    id="phase-panel-1"
    aria-labelledby="phase-tab-1"
    data-testid="phase-1-intake"
  >
    <!-- Phase 1 Heading / Identity -->
    <div class="phase-heading">
      <div class="heading-meta">
        <small class="eyebrow">PHASE 01 / INCIDENT INTAKE</small>
        <h1 class="phase-title">Incident intake &amp; input quality</h1>
        <p class="phase-desc">
          Inspect recorded input evidence, deterministic quality assessment and extraction diagnostics.
        </p>
      </div>
      <div class="heading-badge">
        <span
          class="tag"
          :class="[
            statusTone === 'good' ? 'tag-good' : '',
            statusTone === 'warn' ? 'tag-warn' : '',
            statusTone === 'bad' ? 'tag-bad' : '',
            qualityGateState === 'PASS_WITH_WARNINGS' ? 'chip-warn' : '',
            qualityGateState === 'PASSED' ? 'chip-green' : '',
            qualityGateState === 'FAILED' ? 'chip-bad' : '',
          ]"
          data-testid="p1-status-badge"
        >
          Quality gate: {{ rawStatus }}
        </span>
      </div>
    </div>

    <!-- Section A: Summary Strip (4 KPI columns) -->
    <section class="summary-strip" aria-label="Incident summary metrics">
      <div class="summary-card">
        <small>Severity</small>
        <strong>{{ props.ticket?.severity ?? stage2Metadata?.severity ?? 'NOT_RECORDED' }}</strong>
      </div>
      <div class="summary-card">
        <small>Recorded observables</small>
        <strong>{{ recordedObservables.length > 0 ? recordedObservables.length : (props.ticket ? 0 : 'NOT_RECORDED') }}</strong>
      </div>
      <div class="summary-card">
        <small>Ticket status</small>
        <strong>{{ props.ticket?.status ?? 'NOT_RECORDED' }}</strong>
      </div>
      <div class="summary-card">
        <small>Quality gate</small>
        <strong :class="statusTone ? `text-${statusTone}` : ''">{{ rawStatus }}</strong>
      </div>
    </section>

    <!-- Two-Column Grid: Source Incident Report & ST-1 Quality Gate -->
    <div class="two-column-grid">
      <!-- Section B: Source Incident Report & Provenance -->
      <section class="glass-card source-card" id="source">
        <div class="card-header-row">
          <h2>Source Incident Report</h2>
          <button
            class="action-btn"
            id="copyReport"
            :disabled="!props.ticket?.raw_content"
            @click="copyReport"
            title="Copy raw CTI narrative to clipboard"
          >
            <component :is="reportCopied ? Check : Copy" class="icon-inline" />
            <span>{{ reportCopied ? 'Copied' : 'Copy report' }}</span>
          </button>
        </div>

        <div class="narrative" data-testid="p1-raw-content">
          {{ props.ticket?.raw_content || 'NOT_RECORDED' }}
        </div>
        <small class="text-muted-offset-note">Character span offset highlighting is not recorded for this report.</small>

        <div class="meta-row">
          <small>Characters</small>
          <span class="mono">{{ props.ticket?.raw_content?.length ?? 'NOT_RECORDED' }}</span>
        </div>
        <div class="meta-row">
          <small>Created at (as recorded)</small>
          <span class="mono">{{ props.ticket?.created_at || 'NOT_RECORDED' }}</span>
        </div>
        <div class="meta-row">
          <small>Updated at (as recorded)</small>
          <span class="mono">{{ props.ticket?.updated_at || 'NOT_RECORDED' }}</span>
        </div>

        <hr class="card-divider" />

        <div class="card-header-row">
          <h2>Source provenance</h2>
          <button
            class="action-btn"
            id="copyHash"
            :disabled="!props.ticket?.raw_hash"
            @click="copyHash"
            title="Copy SHA-256 fingerprint"
          >
            <component :is="hashCopied ? Check : Copy" class="icon-inline" />
            <span>{{ hashCopied ? 'Copied' : 'Copy hash' }}</span>
          </button>
        </div>

        <small class="text-muted-label">Stored SHA-256 fingerprint</small>
        <div class="hash-box" data-testid="p1-raw-hash">
          {{ props.ticket?.raw_hash || 'NOT_RECORDED' }}
        </div>

        <div class="meta-row">
          <small>Runtime integrity verification</small>
          <span class="tag tag-neutral">NOT_VERIFIED</span>
        </div>

        <div class="meta-row gatebody">
          <small>Execution Lineage</small>
          <span class="mono text-muted">{{ provenanceText }}</span>
        </div>

        <p v-if="isRunEvidence && !props.ticket?.raw_content" class="muted-note">
          Full ticket narrative and hash are not included in this run export. Stage 3 query text is not substituted.
        </p>
      </section>

      <!-- Section C: ST-1 Explainable Quality Gate -->
      <section class="glass-card quality-card" id="quality">
        <div class="card-header-row">
          <div>
            <h2>ST-1 Explainable Quality Gate</h2>
            <small class="subtitle-text">
              {{ qgProvenanceDisplay }}
            </small>
          </div>
          <span
            class="tag"
            :class="[
              statusTone === 'good' ? 'tag-good' : '',
              statusTone === 'warn' ? 'tag-warn' : '',
              statusTone === 'bad' ? 'tag-bad' : '',
            ]"
          >
            {{ rawStatus }}
          </span>
        </div>

        <!-- Semi-circular SVG Gauge -->
        <div class="gauge-container">
          <svg class="gauge-svg" viewBox="0 0 240 130">
            <!-- Background Arc Track -->
            <path
              d="M25 108 A95 95 0 0 1 215 108"
              fill="none"
              stroke="#e0e7f1"
              stroke-width="14"
              stroke-linecap="round"
            />
            <!-- Value Progress Arc -->
            <path
              v-if="compositeScore !== null"
              d="M25 108 A95 95 0 0 1 215 108"
              pathLength="100"
              :stroke-dasharray="`${compositeScore * 100} 100`"
              fill="none"
              :stroke="gaugeStroke"
              stroke-width="14"
              stroke-linecap="round"
            />
            <!-- Score Value Label -->
            <text
              x="120"
              y="88"
              text-anchor="middle"
              :font-size="compositeScore !== null ? 32 : 14"
              font-weight="bold"
              fill="#172e50"
            >
              {{ fmtScore(compositeScore) }}
            </text>
            <!-- Subtitle Label -->
            <text x="120" y="108" text-anchor="middle" font-size="11" fill="#607694">
              Composite quality score
            </text>
          </svg>
        </div>

        <!-- 4-Component Score Breakdown -->
        <div class="component-scores">
          <div
            v-for="field in componentFields"
            :key="field.key"
            class="component-score-block"
          >
            <div class="component-label-row">
              <span class="component-name">
                {{ field.label }} <small class="weight-tag">· {{ field.weight }}% weight</small>
              </span>
              <b class="component-val mono">
                {{ fmtScore(qgResult ? (qgResult as any)[field.key] : null) }}
              </b>
            </div>
            <div class="bar-track">
              <i
                v-if="qgResult && isValidScore((qgResult as any)[field.key])"
                class="bar-fill"
                :style="{ width: `${((qgResult as any)[field.key] as number) * 100}%` }"
              ></i>
            </div>
          </div>
        </div>

        <!-- Expandable Scoring Methodology Formula -->
        <details class="methodology-details">
          <summary>Scoring methodology</summary>
          <div class="details-body">
            <p class="formula-line">Q = 0.25C + 0.35V + 0.25S + 0.15P</p>
            <p v-if="allComponentsValid" class="formula-calc">
              Illustrative weighted sum: {{ weightedSum.toFixed(4) }} (rounded; stored score remains authoritative).
            </p>
            <p v-else class="formula-calc text-muted">
              Missing components are not reconstructed.
            </p>
            <small class="formula-note">Current source formula; historical configuration not verified.</small>
          </div>
        </details>

        <!-- Diagnostics (Warnings & Errors) -->
        <div class="diagnostic-container">
          <div
            class="diagnostic-block"
            :class="[
              Array.isArray(qgResult?.warnings) && qgResult.warnings.length > 0
                ? 'warn-diagnostic'
                : 'neutral-diagnostic'
            ]"
          >
            <b>warnings</b>
            <div v-if="Array.isArray(qgResult?.warnings)">
              <template v-if="qgResult.warnings.length > 0">
                <div v-for="(w, idx) in qgResult.warnings" :key="idx" class="diag-item">
                  {{ w }}
                </div>
              </template>
              <span v-else class="text-muted">Recorded empty list</span>
            </div>
            <span v-else class="text-muted">NOT_RECORDED</span>
          </div>

          <div
            class="diagnostic-block"
            :class="[
              Array.isArray(qgResult?.errors) && qgResult.errors.length > 0
                ? 'err-diagnostic'
                : 'neutral-diagnostic'
            ]"
          >
            <b>errors</b>
            <div v-if="Array.isArray(qgResult?.errors)">
              <template v-if="qgResult.errors.length > 0">
                <div v-for="(e, idx) in qgResult.errors" :key="idx" class="diag-item">
                  {{ e }}
                </div>
              </template>
              <span v-else class="text-muted">Recorded empty list</span>
            </div>
            <span v-else class="text-muted">NOT_RECORDED</span>
          </div>
        </div>
      </section>
    </div>

    <!-- Section E: Observable Extraction & Validation Ledger -->
    <section class="glass-card ledger-card" id="ledger">
      <div class="card-header-row">
        <h2>Observable Extraction &amp; Validation</h2>
        <span id="ledgercount" class="ledger-count-badge">{{ ledgerCountDisplay }}</span>
      </div>

      <!-- Counts Strip -->
      <div class="counts-strip">
        <div class="count-box">
          <small>Valid</small>
          <strong>{{ countDisplay(qgResult?.valid_observable_count) }}</strong>
        </div>
        <div class="count-box">
          <small>Invalid</small>
          <strong>{{ countDisplay(qgResult?.invalid_observable_count) }}</strong>
        </div>
        <div class="count-box">
          <small>Duplicates</small>
          <strong>{{ countDisplay(qgResult?.duplicate_observable_count) }}</strong>
        </div>
        <div class="count-box">
          <small>Candidates truncated</small>
          <strong>{{ countDisplay(qgResult?.observable_candidates_truncated) }}</strong>
        </div>
      </div>

      <p class="muted-note pre-extraction-note">
        Pre-extraction truncation: {{ countDisplay(qgResult?.pre_extraction_truncation_count) }}
      </p>

      <!-- E2 Authorized Observations vs Normalized Fields Boundary (R4 Phase 1) -->
      <div
        v-if="e2Investigation"
        class="e2-intake-boundary"
        style="margin: 12px 0; padding: 12px 14px; border-radius: 10px; border: 1px solid #DCE3F5; background: #F5F7FD;"
      >
        <div style="display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; margin-bottom: 8px;">
          <strong style="font-size: 12px; color: #303F69;">E2 Authorized Observation Boundary</strong>
          <span class="font-mono" style="font-size: 11px; color: #4F67D8;">
            Authorized facts: {{ Array.isArray(e2Investigation.observed_facts) ? e2Investigation.observed_facts.length : 0 }} ·
            Normalized fields: {{ e2Investigation.normalized_fields ? Object.keys(e2Investigation.normalized_fields).length : 0 }}
          </span>
        </div>
        <div style="font-size: 12px; color: #475569; line-height: 1.45;">
          Ticket observables ({{ recordedObservables.length }}) are kept distinct from authorized E2 observation facts
          ({{ Array.isArray(e2Investigation.observed_facts) ? e2Investigation.observed_facts.length : 0 }}) and Stage 2 ST-1 quality assessment.
        </div>
        <div
          v-if="Array.isArray(e2Investigation.observed_facts) && e2Investigation.observed_facts.length > 0"
          style="display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px;"
        >
          <span
            v-for="(fact, fi) in e2Investigation.observed_facts"
            :key="fact.observation_id || fi"
            class="font-mono"
            style="font-size: 11px; padding: 3px 8px; border-radius: 6px; background: #FFFFFF; border: 1px solid #DCE3F5; color: #303F69;"
          >
            {{ fact.alias || fact.observation_id }}: {{ fact.field || fact.observable_type }} = {{ fact.value }}
          </span>
        </div>
      </div>

      <!-- Sub-Tabs: Recorded Observables vs Rejected Candidates -->
      <div class="tabs-nav">
        <button
          class="tab-btn"
          :class="{ active: activeLedgerTab === 'obs' }"
          id="obsTab"
          @click="activeLedgerTab = 'obs'"
        >
          Recorded observables ({{ recordedObservables.length }})
        </button>
        <button
          class="tab-btn"
          :class="{ active: activeLedgerTab === 'rej' }"
          id="rejTab"
          @click="activeLedgerTab = 'rej'"
        >
          Rejected candidates ({{ rejectedCandidatesCountText }})
        </button>
      </div>

      <!-- Observables Table -->
      <div class="table-container" id="rows">
        <!-- Tab 1: Recorded Observables -->
        <table v-if="activeLedgerTab === 'obs'" class="data-table">
          <thead>
            <tr>
              <th>Type</th>
              <th>Recorded value</th>
              <th>Validation / role</th>
              <th class="text-right">Details</th>
            </tr>
          </thead>
          <tbody>
            <tr v-if="recordedObservables.length === 0">
              <td colspan="4" class="empty-table-cell">
                {{ props.ticket ? 'Recorded empty list' : 'NOT_RECORDED' }}
              </td>
            </tr>
            <tr v-for="(obs, idx) in recordedObservables" :key="idx">
              <td>
                <span class="tag-type">{{ obs.type || obs.claimed_type || obs.logsource_category || 'UNKNOWN' }}</span>
              </td>
              <td class="mono-cell">
                {{
                  obs.normalized_value ??
                  obs.value ??
                  obs.raw_value ??
                  (obs.normalized_fields
                    ? (obs.normalized_fields.CommandLine || obs.normalized_fields.Image || Object.values(obs.normalized_fields)[0])
                    : 'NOT_RECORDED')
                }}
              </td>
              <td>
                <span class="role-cell">
                  {{ obs.validation_status ?? (obs.normalized_fields ? 'STRUCTURED_TELEMETRY' : 'UNKNOWN') }} /
                  {{ obs.role ?? obs.observation_id ?? 'UNKNOWN' }}
                </span>
              </td>
              <td class="text-right">
                <button
                  class="action-btn-sm"
                  :data-i="idx"
                  @click="inspectObservable(obs)"
                  title="View observable evidence JSON"
                >
                  <Eye class="icon-inline" />
                  <span>View</span>
                </button>
              </td>
            </tr>
          </tbody>
        </table>

        <!-- Tab 2: Rejected Candidates -->
        <table v-else class="data-table">
          <thead>
            <tr>
              <th>Claimed type</th>
              <th>Raw candidate value</th>
              <th>Rejection reason</th>
              <th class="text-right">Details</th>
            </tr>
          </thead>
          <tbody>
            <tr v-if="rejectedCandidatesState === 'EMPTY'">
              <td colspan="4" class="empty-table-cell">
                Recorded empty list
              </td>
            </tr>
            <tr v-else-if="rejectedCandidatesState === 'MISSING'">
              <td colspan="4" class="empty-table-cell">
                NOT_RECORDED
              </td>
            </tr>
            <tr v-else-if="rejectedCandidatesState === 'MALFORMED'">
              <td colspan="4" class="empty-table-cell text-bad">
                Incomplete data: malformed rejected candidates record
              </td>
            </tr>
            <tr v-else v-for="(rej, idx) in rejectedObservablesList" :key="idx">
              <td>
                <span class="tag-type tag-bad">{{ rej.claimed_type || rej.type || 'UNKNOWN' }}</span>
              </td>
              <td class="mono-cell">
                {{ rej.raw_value ?? rej.value ?? 'NOT_RECORDED' }}
              </td>
              <td class="text-amber">
                {{ rej.reason || 'NOT_RECORDED' }}
              </td>
              <td class="text-right">
                <button
                  class="action-btn-sm"
                  :data-i="idx"
                  @click="inspectRejectedCandidate(rej)"
                  title="View rejection evidence JSON"
                >
                  <Eye class="icon-inline" />
                  <span>View</span>
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- Section F: Input Processing & Execution Trace -->
    <section class="glass-card timeline-card" id="timeline">
      <div class="card-header-row">
        <h2>Input Processing &amp; Execution Trace</h2>
      </div>

      <!-- 3-Column Stage Cards -->
      <div class="stages-grid">
        <!-- Stage 1: CREATED -->
        <div class="stage-card">
          <div class="stage-title-row">
            <b>01 · CREATED</b>
          </div>
          <p class="stage-sub">
            {{ stage1Step?.status ?? (props.ticket ? 'COMPLETED' : 'NOT_RECORDED') }} ·
            {{ stage1Step?.execution_mode ?? 'NOT_RECORDED' }}
          </p>
          <strong class="stage-duration mono">
            {{ formatDuration(stage1Step?.duration_ms) }}
          </strong>
          <div v-if="stage1Step" class="stage-action">
            <button
              class="action-btn-sm"
              data-stage="0"
              @click="inspectStageEvidence(stage1Step, 'CREATED')"
            >
              Inspect evidence
            </button>
          </div>
        </div>

        <!-- Stage 2: TICKET_INGESTED -->
        <div class="stage-card">
          <div class="stage-title-row">
            <b>02 · TICKET_INGESTED</b>
          </div>
          <p class="stage-sub">
            {{ stage2Step?.status ?? (props.ticket ? 'COMPLETED' : 'NOT_RECORDED') }} ·
            {{ stage2Step?.execution_mode ?? 'NOT_RECORDED' }}
          </p>
          <strong class="stage-duration mono">
            {{ formatDuration(stage2Step?.duration_ms) }}
          </strong>
          <div v-if="stage2Step" class="stage-action">
            <button
              class="action-btn-sm"
              data-stage="1"
              @click="inspectStageEvidence(stage2Step, 'TICKET_INGESTED')"
            >
              Inspect evidence
            </button>
          </div>
        </div>

        <!-- Stage 3: ENRICHMENT_COMPLETED -->
        <div class="stage-card">
          <div class="stage-title-row">
            <b>03 · ENRICHMENT_COMPLETED</b>
          </div>
          <p class="stage-sub">
            {{ stage3Step?.status ?? 'NOT_RECORDED' }} ·
            {{ stage3Step?.execution_mode ?? 'NOT_RECORDED' }}
          </p>
          <strong class="stage-duration mono">
            {{ formatDuration(stage3Step?.duration_ms) }}
          </strong>
          <div v-if="stage3Step" class="stage-action">
            <button
              class="action-btn-sm"
              data-stage="2"
              @click="inspectStageEvidence(stage3Step, 'ENRICHMENT_COMPLETED')"
            >
              Inspect evidence
            </button>
          </div>
        </div>
      </div>

      <!-- Stage 3 Grounded Metrics & Provenance Notice -->
      <div v-if="isRunEvidence" class="trace-metrics-footer">
        <p class="grounded-counts">
          Grounded evidence: <b>{{ countDisplay(stage3Metadata?.grounded_evidence_count) }}</b> ·
          Grounded entities: <b>{{ countDisplay(stage3Metadata?.grounded_entities_count) }}</b> ·
          Grounded attacks: <b>{{ countDisplay(stage3Metadata?.grounded_attacks_count) }}</b>
        </p>
        <small class="duration-gap-note">
          Stage 1 duration missing; no complete Phase 1 duration can be reported.
        </small>
      </div>
      <p v-else class="muted-note">
        No stage records in this ticket export. No execution status inferred.
      </p>
    </section>

    <!-- Section G: Scientific Boundary & Methodology Collapsible -->
    <section class="glass-card boundary-card">
      <details class="methodology-details">
        <summary>ST-1 methodology &amp; scientific boundaries</summary>
        <div class="details-body">
          <p>
            <strong>Pipeline flow:</strong> Raw CTI input → sanitization and extraction → validation and scoring → gate decision.
          </p>
          <p>
            <strong>Current source methodology:</strong>
            <code>Q = 0.25C + 0.35V + 0.25S + 0.15P</code>.
            Historical configuration is not independently verified.
          </p>
          <p>
            <strong>Scientific Boundary:</strong>
            Input quality is not detection accuracy, threat severity, LLM correctness or rule effectiveness.
            A stored hash is not runtime integrity verification.
            Observable validity is not KG resolution.
          </p>
        </div>
      </details>
    </section>

    <!-- Navigation Footer -->
    <section class="glass-card next-phase-card">
      <div class="next-phase-info">
        <b>Next: Intelligence &amp; Evidence</b>
        <span class="text-muted">Phase 2 analyzes entity graph expansion and threat context.</span>
      </div>
      <button class="primary-nav-btn" @click="emit('next-phase')">
        <span>Proceed to Phase 2</span>
        <ArrowRight class="icon-inline" />
      </button>
    </section>

    <!-- Evidence Modal Dialog (Centering + 760px desktop max-width + keyboard handling) -->
    <dialog
      ref="inspectorRef"
      class="inspector-dialog"
      id="inspector"
      aria-modal="true"
      :aria-label="inspectorTitle"
      @keydown.esc="closeInspector"
    >
      <div class="dialog-content">
        <div class="dialog-header">
          <h2>{{ inspectorTitle }}</h2>
          <button class="close-btn" id="close" @click="closeInspector" title="Close dialog">
            <X class="icon-inline" />
          </button>
        </div>
        <div v-if="isUnavailableEvidence" class="unavailable-notice">
          <small class="badge-unavailable">UNAVAILABLE</small>
          <p>Stage execution artifact is unavailable in persisted records for this run.</p>
        </div>
        <pre class="dialog-json" id="json">{{ inspectorJson }}</pre>
        <div class="dialog-footer">
          <button class="action-btn" @click="copyInspectorJson">
            <component :is="jsonCopied ? Check : Copy" class="icon-inline" />
            <span>{{ jsonCopied ? 'Copied' : 'Copy JSON' }}</span>
          </button>
          <button class="action-btn" @click="closeInspector">Close</button>
        </div>
      </div>
    </dialog>
  </div>
</template>

<style scoped>
/* ==========================================================================
   Phase 1 Intake (AW-03 V08 Final Polish & Semantic Correction)
   Light Glassmorphism Design System · Centered Modal · High Information Density
   ========================================================================== */

.phase1-container {
  display: flex;
  flex-direction: column;
  gap: 16px;
  width: 100%;
}

/* Phase Heading */
.phase-heading {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 16px;
  margin: 6px 0 12px;
}

.heading-meta .eyebrow {
  display: block;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 1.2px;
  color: #3269d2;
  margin-bottom: 4px;
}

.phase-title {
  font-size: 24px;
  font-weight: 700;
  color: #172e50;
  margin: 0 0 6px;
  line-height: 1.25;
}

.phase-desc {
  font-size: 13px;
  color: #607694;
  margin: 0;
}

/* Common Card Base */
.glass-card {
  background: #f9fbffed;
  border: 1px solid #ffffff;
  border-radius: 14px;
  padding: 20px;
  box-shadow: 0 4px 16px rgba(54, 91, 139, 0.05);
}

.card-header-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  margin-bottom: 12px;
}

.card-header-row h2 {
  font-size: 16px;
  font-weight: 700;
  color: #172e50;
  margin: 0;
}

.subtitle-text {
  display: block;
  font-size: 12px;
  color: #607694;
  margin-top: 2px;
}

.card-divider {
  border: 0;
  border-top: 1px solid #e0e7f1;
  margin: 16px 0;
}

/* Tags & Chips */
.tag {
  display: inline-flex;
  align-items: center;
  font-size: 11px;
  font-weight: 700;
  padding: 4px 10px;
  border-radius: 6px;
  background: #e7edf5;
  color: #526782;
  letter-spacing: 0.5px;
}

.tag-good,
.chip-green {
  background: #e0f2eb;
  color: #167c66;
}

.tag-warn,
.chip-warn {
  background: #fff0d4;
  color: #946019;
}

.tag-bad,
.chip-bad {
  background: #fbe5e8;
  color: #a33b45;
}

.tag-neutral {
  background: #edf2fa;
  color: #607694;
}

.tag-type {
  display: inline-block;
  font-size: 11px;
  font-family: monospace;
  font-weight: 600;
  padding: 3px 6px;
  border-radius: 4px;
  background: #edf2fa;
  color: #244c85;
}

/* Section A: Summary Strip */
.summary-strip {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 12px;
  background: #f9fbffed;
  border: 1px solid #ffffff;
  border-radius: 14px;
  padding: 16px 20px;
  box-shadow: 0 4px 16px rgba(54, 91, 139, 0.05);
}

.summary-card {
  border-right: 1px solid #dce5f1;
  padding-right: 12px;
}

.summary-card:last-child {
  border-right: none;
  padding-right: 0;
}

.summary-card small {
  display: block;
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  color: #607694;
  margin-bottom: 4px;
  letter-spacing: 0.5px;
}

.summary-card strong {
  display: block;
  font-size: 20px;
  font-weight: 700;
  color: #172e50;
}

/* Two-column grid */
.two-column-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 16px;
}

/* Section B: Narrative & Hash */
.narrative {
  white-space: pre-wrap;
  word-break: break-word;
  background: #edf2fa;
  border-radius: 9px;
  padding: 14px;
  font-size: 13px;
  line-height: 1.5;
  color: #172e50;
  max-height: 240px;
  overflow-y: auto;
  border: 1px solid #dce5f1;
}

.text-muted-offset-note {
  display: block;
  font-size: 11px;
  color: #607694;
  margin-top: 4px;
  margin-bottom: 8px;
}

.hash-box {
  word-break: break-all;
  font-family: monospace;
  font-size: 12px;
  background: #edf2fa;
  padding: 10px 12px;
  border-radius: 8px;
  border: 1px solid #dce5f1;
  color: #244c85;
  margin-bottom: 10px;
}

.meta-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
  margin: 8px 0;
  font-size: 13px;
}

.meta-row small {
  color: #607694;
}

.text-muted-label {
  display: block;
  font-size: 11px;
  color: #607694;
  margin-bottom: 4px;
  font-weight: 600;
}

.muted-note {
  font-size: 12px;
  color: #607694;
  font-style: italic;
  margin: 10px 0 0;
}

/* Section C: ST-1 Gauge */
.gauge-container {
  display: flex;
  justify-content: center;
  margin: 6px 0 16px;
}

.gauge-svg {
  width: 220px;
  height: 120px;
}

.component-scores {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.component-score-block {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.component-label-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  font-size: 13px;
}

.component-name {
  color: #172e50;
  font-weight: 600;
}

.weight-tag {
  color: #607694;
  font-weight: normal;
}

.bar-track {
  height: 8px;
  border-radius: 8px;
  background: #e0e7f1;
  overflow: hidden;
}

.bar-fill {
  display: block;
  height: 100%;
  background: linear-gradient(90deg, #6597e7, #a18be5);
  border-radius: 8px;
  transition: width 0.3s ease;
}

/* Methodology Details */
.methodology-details {
  margin-top: 14px;
  background: #edf2fa;
  border-radius: 8px;
  padding: 10px 14px;
  border: 1px solid #dce5f1;
}

.methodology-details summary {
  cursor: pointer;
  font-size: 13px;
  font-weight: 600;
  color: #244c85;
}

.details-body {
  margin-top: 8px;
  font-size: 12px;
  color: #172e50;
  line-height: 1.5;
}

.formula-line {
  font-family: monospace;
  font-weight: 600;
  color: #244c85;
  margin: 4px 0;
}

.formula-calc {
  margin: 4px 0;
}

.formula-note {
  display: block;
  font-size: 11px;
  color: #607694;
  margin-top: 4px;
}

/* Diagnostics: Refined with neutral empty styling */
.diagnostic-container {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-top: 14px;
}

.diagnostic-block {
  padding: 8px 12px;
  border-radius: 8px;
  font-size: 12px;
  transition: all 0.2s ease;
}

.diagnostic-block b {
  display: block;
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.5px;
  margin-bottom: 2px;
}

.neutral-diagnostic {
  background: #edf2fa;
  border: 1px solid #dce5f1;
  color: #526782;
}

.neutral-diagnostic b {
  color: #607694;
}

.warn-diagnostic {
  background: #fff8eb;
  border: 1px solid #ffe3b3;
  color: #946019;
}

.warn-diagnostic b {
  color: #b45309;
}

.err-diagnostic {
  background: #fff0f2;
  border: 1px solid #ffd0d6;
  color: #a33b45;
}

.err-diagnostic b {
  color: #be123c;
}

.diag-item {
  margin-bottom: 2px;
}

/* Section E: Observable Ledger */
.ledger-count-badge {
  font-size: 12px;
  font-weight: 600;
  color: #3269d2;
  background: #e0ebff;
  padding: 3px 8px;
  border-radius: 6px;
}

.counts-strip {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 12px;
  margin-bottom: 8px;
}

.count-box {
  background: #edf2fa;
  border-radius: 8px;
  padding: 10px 14px;
  border-right: 1px solid #dce5f1;
}

.count-box:last-child {
  border-right: none;
}

.count-box small {
  display: block;
  font-size: 11px;
  color: #607694;
  text-transform: uppercase;
  margin-bottom: 2px;
}

.count-box strong {
  font-size: 18px;
  color: #172e50;
}

.pre-extraction-note {
  margin: 6px 0 12px;
}

.tabs-nav {
  display: flex;
  gap: 8px;
  margin: 14px 0 12px;
}

.tab-btn {
  font: inherit;
  font-size: 13px;
  font-weight: 600;
  color: #536a88;
  background: white;
  border: 1px solid #cbd9ed;
  border-radius: 7px;
  padding: 8px 14px;
  cursor: pointer;
  transition: all 0.2s ease;
}

.tab-btn:hover {
  background: #e5edff;
}

.tab-btn.active {
  background: #e0ebff;
  border-color: #92afe3;
  color: #3269d2;
}

.table-container {
  overflow-x: auto;
  border: 1px solid #dce5f1;
  border-radius: 8px;
}

.data-table {
  width: 100%;
  border-collapse: collapse;
  text-align: left;
  font-size: 13px;
}

.data-table th,
.data-table td {
  padding: 10px 14px;
  border-bottom: 1px solid #dce5f1;
}

.data-table th {
  font-size: 12px;
  font-weight: 600;
  color: #607694;
  background: #edf2fa;
}

.data-table tbody tr:last-child td {
  border-bottom: none;
}

.mono-cell {
  font-family: monospace;
  font-size: 12px;
  color: #172e50;
  word-break: break-all;
}

.role-cell {
  font-size: 12px;
  color: #536a88;
}

.empty-table-cell {
  text-align: center;
  color: #607694;
  padding: 24px !important;
  font-style: italic;
}

/* Section F: Timeline */
.stages-grid {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 12px;
}

.stage-card {
  background: #edf2fa;
  padding: 14px;
  border-radius: 9px;
  border: 1px solid #dce5f1;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.stage-title-row b {
  font-size: 13px;
  color: #172e50;
}

.stage-sub {
  font-size: 12px;
  color: #607694;
  margin: 0;
}

.stage-duration {
  font-size: 16px;
  color: #244c85;
}

.stage-action {
  margin-top: 4px;
}

.trace-metrics-footer {
  margin-top: 14px;
  padding-top: 12px;
  border-top: 1px solid #dce5f1;
}

.grounded-counts {
  font-size: 13px;
  color: #172e50;
  margin: 0 0 4px;
}

.duration-gap-note {
  font-size: 11px;
  color: #607694;
}

/* Section G: Boundary */
.boundary-card {
  padding: 14px 20px;
}

/* Next Phase Navigation */
.next-phase-card {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 16px;
  padding: 16px 20px;
}

.next-phase-info b {
  display: block;
  font-size: 14px;
  color: #172e50;
  margin-bottom: 2px;
}

.next-phase-info span {
  font-size: 12px;
}

.primary-nav-btn {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font: inherit;
  font-size: 13px;
  font-weight: 600;
  color: #ffffff;
  background: #3269d2;
  border: none;
  border-radius: 8px;
  padding: 10px 18px;
  cursor: pointer;
  transition: background 0.2s ease;
}

.primary-nav-btn:hover {
  background: #2554b0;
}

/* Action Buttons */
.action-btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font: inherit;
  font-size: 12px;
  font-weight: 600;
  color: #244c85;
  background: white;
  border: 1px solid #cbd9ed;
  border-radius: 7px;
  padding: 6px 12px;
  cursor: pointer;
  transition: all 0.2s ease;
}

.action-btn:hover:not(:disabled) {
  background: #e5edff;
}

.action-btn:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}

.action-btn-sm {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font: inherit;
  font-size: 11px;
  font-weight: 600;
  color: #244c85;
  background: white;
  border: 1px solid #cbd9ed;
  border-radius: 6px;
  padding: 4px 8px;
  cursor: pointer;
}

.action-btn-sm:hover {
  background: #e5edff;
}

.close-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 28px;
  height: 28px;
  background: white;
  border: 1px solid #cbd9ed;
  border-radius: 6px;
  color: #607694;
  cursor: pointer;
}

.close-btn:hover {
  background: #fbe5e8;
  color: #a33b45;
}

.icon-inline {
  width: 14px;
  height: 14px;
}

.mono {
  font-family: monospace;
}

.text-right {
  text-align: right;
}

.text-good {
  color: #167c66;
}

.text-warn {
  color: #946019;
}

.text-bad {
  color: #a33b45;
}

.text-amber {
  color: #b45309;
}

.text-muted {
  color: #607694;
}

/* ==========================================================================
   Evidence Modal Dialog (P1: Centered Horizontally & Vertically, 760px desktop)
   ========================================================================== */
.inspector-dialog {
  position: fixed;
  top: 50%;
  left: 50%;
  transform: translate(-50%, -50%);
  margin: 0;
  width: min(760px, 92vw);
  max-height: 85vh;
  border: 1px solid #dce5f1;
  border-radius: 14px;
  padding: 0;
  background: #ffffff;
  color: #172e50;
  box-shadow: 0 16px 48px rgba(23, 46, 80, 0.28);
  overflow: hidden;
  z-index: 9999;
}

.inspector-dialog::backdrop {
  background: rgba(23, 46, 80, 0.45);
  backdrop-filter: blur(3px);
}

.dialog-content {
  padding: 20px 24px;
  display: flex;
  flex-direction: column;
  gap: 14px;
  max-height: 85vh;
  box-sizing: border-box;
}

.dialog-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
}

.dialog-header h2 {
  font-size: 17px;
  margin: 0;
  color: #172e50;
  font-weight: 700;
}

.unavailable-notice {
  background: #fff4e1;
  border: 1px solid #ffe3b3;
  padding: 8px 12px;
  border-radius: 8px;
  display: flex;
  align-items: center;
  gap: 10px;
}

.badge-unavailable {
  font-size: 10px;
  font-weight: 700;
  background: #946019;
  color: white;
  padding: 2px 6px;
  border-radius: 4px;
  letter-spacing: 0.5px;
}

.unavailable-notice p {
  margin: 0;
  font-size: 12px;
  color: #946019;
}

.dialog-json {
  white-space: pre-wrap;
  word-break: break-all;
  background: #edf2fa;
  border-radius: 8px;
  padding: 14px;
  font-family: monospace;
  font-size: 12px;
  line-height: 1.45;
  max-height: calc(85vh - 140px);
  overflow-y: auto;
  border: 1px solid #dce5f1;
  margin: 0;
  color: #172e50;
}

.dialog-footer {
  display: flex;
  justify-content: flex-end;
  gap: 10px;
}

/* Responsive Breakpoints */
@media (max-width: 1100px) {
  .two-column-grid {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 768px) {
  .summary-strip,
  .counts-strip {
    grid-template-columns: 1fr 1fr;
  }
  .summary-card:nth-child(2) {
    border-right: none;
  }
  .stages-grid {
    grid-template-columns: 1fr;
  }
  .next-phase-card {
    flex-direction: column;
    align-items: flex-start;
  }
}

@media (max-width: 600px) {
  .inspector-dialog {
    width: 95vw;
    max-height: 90vh;
  }
  .dialog-content {
    padding: 16px;
  }
  .dialog-json {
    max-height: calc(90vh - 130px);
  }
}
</style>
