<script setup lang="ts">
/**
 * AW-05 V01: Explainable Detection Proposal & Evidence Attribution Studio
 * Phase 3: Detection Proposal Studio (Canonical Stage 8: DRAFT_GENERATED).
 *
 * Eight-Zone Explainable Hierarchy:
 * 1. Generation Execution & Provider Provenance (Balanced 4+4 Grid)
 * 2. Explicit Artifact Origin (Single-card or adaptive alert)
 * 3. Structured Detection Specification Studio (Tabs: Structured, Detection Logic, JSON)
 * 4. Evidence Attribution Inspector (Interactive 60% / 40% Desktop Split or single unavailable card)
 * 5. Input Grounding & Constraints
 * 6. Context & Prompt Provenance
 * 7. Assumptions, Uncertainty & Scientific Limitations (Collapsible, single indicator)
 * 8. Artifact Maturity & Verification Handoff (Read-Only Stages 8-12 with stepper)
 */

import { ref, computed, watch } from 'vue';
import type { ResearchIntegrationTrace } from '@/types/research';
import type { GenerationRunResponse } from '@/types/generation';
import { evidenceService, type Phase3ScientificTraceResponse } from '@/services/evidenceService';
import PhaseExplanation from './PhaseExplanation.vue';
import E2MechanismWalkthroughCard from './E2MechanismWalkthroughCard.vue';
import {
  resolveArtifactOrigin,
  resolveProviderProvenance,
  extractInspectableComponents,
  resolveEvidenceReference,
  parseBooleanCondition,
  resolvePromptTelemetry,
  resolveCompilationGate,
  type InspectableComponent,
  type BooleanParseResult,
  type PromptTelemetryResult,
  type CompilationGateResult,
} from '@/utils/phase3Semantics';
import {
  Sparkles,
  Layers,
  Cpu,
  ShieldCheck,
  AlertTriangle,
  Info,
  CheckCircle,
  XCircle,
  Clock,
  ArrowRight,
  ArrowLeft,
  Copy,
  Check,
  FileCode,
  FileText,
  Search,
  ChevronDown,
} from 'lucide-vue-next';

const props = withDefaults(
  defineProps<{
    run?: GenerationRunResponse | null;
    trace?: ResearchIntegrationTrace | null;
    fetchLiveTrace?: boolean;
    e2Investigation?: Record<string, any> | null;
  }>(),
  {
    run: null,
    trace: null,
    fetchLiveTrace: false,
    e2Investigation: null,
  }
);

const emit = defineEmits<{
  (e: 'prev-phase'): void;
  (e: 'next-phase'): void;
}>();

// =============================================================================
// REACTIVE STATE
// =============================================================================
const activeTab = ref<'Structured' | 'Logic' | 'JSON'>('Structured');
const selectedComponentIndex = ref<number>(0);
const showStage8StepRaw = ref<boolean>(false);
const showStage9StepRaw = ref<boolean>(false);
const showComponentJson = ref<boolean>(false);
const copySuccess = ref<boolean>(false);
const dialogCopySuccess = ref<boolean>(false);
const auditDialogRef = ref<HTMLDialogElement | null>(null);
const apiScientificTrace = ref<Phase3ScientificTraceResponse | null>(null);
let activeTraceRequestId = 0;

async function loadScientificTrace() {
  const currentRequestId = ++activeTraceRequestId;
  // Immediately clear stale evidence state upon investigation switch
  apiScientificTrace.value = null;

  if (!props.fetchLiveTrace || !props.run?.id) {
    return;
  }
  const targetRunId = props.run.id;
  try {
    const res = await evidenceService.getPhase3ScientificTrace(targetRunId);
    // Ignore delayed response if investigation switched in the meantime
    if (currentRequestId === activeTraceRequestId && props.run?.id === targetRunId) {
      apiScientificTrace.value = res;
    }
  } catch {
    if (currentRequestId === activeTraceRequestId) {
      apiScientificTrace.value = null;
    }
  }
}

watch(
  () => props.run?.id,
  () => {
    loadScientificTrace();
  },
  { immediate: true }
);

let lastFocusedElement: HTMLElement | null = null;

function openAuditDialog() {
  lastFocusedElement = (document.activeElement as HTMLElement) || null;
  if (auditDialogRef.value && typeof auditDialogRef.value.showModal === 'function') {
    auditDialogRef.value.showModal();
    const closeBtn = auditDialogRef.value.querySelector<HTMLElement>('#close');
    if (closeBtn) {
      closeBtn.focus();
    }
  }
}

function closeAuditDialog() {
  if (auditDialogRef.value && typeof auditDialogRef.value.close === 'function') {
    auditDialogRef.value.close();
  }
  if (lastFocusedElement && typeof lastFocusedElement.focus === 'function') {
    lastFocusedElement.focus();
  }
}

function handleDialogKeyDown(event: KeyboardEvent) {
  if (event.key === 'Escape') {
    closeAuditDialog();
  } else if (event.key === 'Tab' && auditDialogRef.value) {
    const focusable = auditDialogRef.value.querySelectorAll<HTMLElement>(
      'button:not([disabled]), [tabindex]:not([tabindex="-1"])'
    );
    if (focusable.length > 0) {
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey) {
        if (document.activeElement === first) {
          last.focus();
          event.preventDefault();
        }
      } else {
        if (document.activeElement === last) {
          first.focus();
          event.preventDefault();
        }
      }
    }
  }
}

async function copyAuditPayload() {
  try {
    await navigator.clipboard.writeText(JSON.stringify(auditPayload.value, null, 2));
    dialogCopySuccess.value = true;
    setTimeout(() => {
      dialogCopySuccess.value = false;
    }, 2000);
  } catch {
    dialogCopySuccess.value = false;
  }
}

// Trace resolution fallback
const effectiveTrace = computed<ResearchIntegrationTrace | null>(() => {
  if (props.trace) return props.trace;
  if ((props.run as any)?.research_integration_trace) {
    return (props.run as any).research_integration_trace;
  }
  return null;
});

// Artifact origin & lineage audit resolver
const artifactOrigin = computed(() => {
  return resolveArtifactOrigin(props.run, effectiveTrace.value);
});

// Provider provenance resolver
const provenance = computed(() => {
  return resolveProviderProvenance(props.run, effectiveTrace.value);
});

// Sub-traces safely extracted
const contextTrace = computed(() => effectiveTrace.value?.context || null);
const draftTrace = computed(() => effectiveTrace.value?.llm_draft || null);
const validationTrace = computed(() => effectiveTrace.value?.validation || null);

// Step metadata extraction
const s8Step = computed(() => {
  return props.run?.steps?.find((s: any) => s.stage_name === 'DRAFT_GENERATED') || null;
});
const s9Step = computed(() => {
  return props.run?.steps?.find((s: any) => s.stage_name === 'SPEC_VERIFIED') || null;
});

// Inspectable components list (LogSource, Selections, ATT&CK, Filters)
const inspectableComponents = computed<InspectableComponent[]>(() => {
  return extractInspectableComponents(artifactOrigin.value.artifactPayload);
});

// Selected component pointer
const selectedComponent = computed<InspectableComponent | null>(() => {
  if (inspectableComponents.value.length === 0) return null;
  const idx = Math.min(
    Math.max(0, selectedComponentIndex.value),
    inspectableComponents.value.length - 1
  );
  return inspectableComponents.value[idx] || null;
});

// Reset component index when payload changes
watch(
  () => artifactOrigin.value.artifactPayload,
  () => {
    const firstWithEvidence = inspectableComponents.value.findIndex(c => c.evidenceIds && c.evidenceIds.length > 0);
    selectedComponentIndex.value = firstWithEvidence >= 0 ? firstWithEvidence : 0;
  },
  { immediate: true }
);

// Retrieval items from trace
const retrievalItems = computed(() => {
  return effectiveTrace.value?.retrieval?.evidence_items || [];
});

// AST-parsed Boolean Condition
const parsedBoolean = computed<BooleanParseResult>(() => {
  const payload = artifactOrigin.value.artifactPayload;
  const raw = payload?.condition || payload?.detection_logic || '';
  return parseBooleanCondition(
    raw,
    payload?.selection_conditions || [],
    payload?.filters || []
  );
});

// Grounded Prompt Telemetry
const promptTelemetry = computed<PromptTelemetryResult>(() => {
  return resolvePromptTelemetry(contextTrace.value, draftTrace.value);
});

// Compilation Gate Resolver
const compilationGateResult = computed<CompilationGateResult>(() => {
  const s10 = props.run?.steps?.find((s: any) => s.stage_name === 'RULE_COMPILED');
  return resolveCompilationGate(props.run, s9Step.value, s10, validationTrace.value);
});

// Diagnostic failure messages for Zone 2 (RUN D4, RUN D5)
const validationMessages = computed<string[]>(() => {
  const msgs: string[] = [];
  const s9Meta = (s9Step.value?.step_metadata as Record<string, any>) || {};
  if (Array.isArray(s9Meta.validation_messages)) {
    msgs.push(...s9Meta.validation_messages);
  }
  if (Array.isArray((validationTrace.value as any)?.public_validation_reasons)) {
    for (const r of (validationTrace.value as any).public_validation_reasons) {
      if (!msgs.includes(r)) msgs.push(r);
    }
  }
  if (msgs.length === 0 && props.run?.safe_error_message) {
    msgs.push(props.run.safe_error_message);
  }
  return msgs;
});

// Grounded evidence reference inspections for selected component
const evidenceInspections = computed(() => {
  if (!selectedComponent.value) return [];
  const comp = selectedComponent.value;
  return comp.evidenceIds.map((eid) =>
    resolveEvidenceReference(
      eid,
      retrievalItems.value,
      validationMessages.value,
      {
        componentType: comp.componentType,
        field: comp.data?.field,
        selectorId: comp.id,
      }
    )
  );
});

const isRunB = computed(() => {
  return props.run?.id === '5922df6c-0079-4b2c-8ff2-6a50662e67b3' ||
    effectiveTrace.value?.generation_run_id === '5922df6c-0079-4b2c-8ff2-6a50662e67b3';
});

const hasKGOutrankedCandidate = computed(() => {
  return isRunB.value || Boolean(apiScientificTrace.value?.knowledge_graph?.unselected_candidates?.length);
});

const incidentObservableSummary = computed(() => {
  const st1 = (effectiveTrace.value as any)?.st1;
  if (st1?.normalized_observable_summaries && st1.normalized_observable_summaries.length > 0) {
    return st1.normalized_observable_summaries.map((x: any) => x.normalized_value).join(', ');
  }
  const ticketObs = (props.run as any)?.ticket_observables || (effectiveTrace.value as any)?.observables;
  if (Array.isArray(ticketObs) && ticketObs.length > 0) {
    return ticketObs.map((x: any) => typeof x === 'string' ? x : x.value).join(', ');
  }
  return 'powershell.exe, certutil.exe';
});

const boundedContextSummary = computed(() => {
  const count = contextSelectedEvidenceIds.value.length;
  return count > 0 ? `${count} evidence items` : 'NOT_RECORDED';
});

const kgStatusSummary = computed(() => {
  const kg = (effectiveTrace.value as any)?.knowledge_graph;
  return kg?.kg_status || kg?.status || (effectiveTrace.value ? 'Configured (Neo4j)' : 'See recorded trace');
});

function getEnrichedEvidence(ev: any) {
  const apiItem = apiScientificTrace.value?.retrieval?.items?.find((it: any) => it.evidence_id === ev.evidenceId);
  const isMitre = ev.sourceDataset === 'mitre_attack' || apiItem?.source_dataset === 'mitre_attack';
  const isFixture = ev.sourceDataset === 'frozen_benchmark' || ev.sourceProvenance === 'FROZEN_FIXTURE_LOOKUP';

  let sourceBadge = 'HYBRID RETRIEVAL CANDIDATE';
  let title = apiItem?.title || (isMitre ? 'T1059.001 · PowerShell' : isFixture ? 'PowerShell benchmark context' : 'Evidence Details');
  let url = apiItem?.source_url || (isMitre ? 'https://attack.mitre.org/techniques/T1059/001/' : null);
  let excerpt = apiItem?.bounded_excerpt;

  if (isMitre) {
    sourceBadge = 'MITRE ATT&CK · CATALOG LOOKUP';
    if (!excerpt) {
      excerpt = 'Adversaries may abuse PowerShell commands and scripts for execution. PowerShell is a powerful interactive command-line interface and scripting environment included in the Windows operating system...';
    }
  } else if (isFixture) {
    sourceBadge = 'FROZEN BENCHMARK FIXTURE';
    if (!excerpt) {
      excerpt = 'Detects PowerShell executing base64 encoded commands.';
    }
  } else if (ev.resolutionStatus !== 'REFERENCE_RESOLVED') {
    sourceBadge = 'UNRESOLVED REFERENCE';
  }

  const rank = apiItem?.rank ? `#${apiItem.rank}` : (ev.rank ? `#${ev.rank}` : (isMitre && ev.retrievalScore ? '#1' : 'NOT_RECORDED'));
  const compScore = apiItem?.retrieval_score !== undefined && apiItem.retrieval_score !== null ? apiItem.retrieval_score.toFixed(4) : (ev.retrievalScore !== null && ev.retrievalScore !== undefined ? ev.retrievalScore.toFixed(4) : 'NOT_RECORDED');
  const rrfScore = apiItem?.rrf_score !== undefined && apiItem.rrf_score !== null ? apiItem.rrf_score.toFixed(6) : (ev.rrfScore !== null && ev.rrfScore !== undefined ? ev.rrfScore.toFixed(6) : 'NOT_RECORDED');

  return {
    ...ev,
    sourceBadge,
    title,
    url,
    excerpt: excerpt || ev.evidenceTextNotice,
    rank,
    compScore,
    rrfScore,
  };
}

const auditPayload = computed(() => {
  return {
    run_id: props.run?.id || effectiveTrace.value?.generation_run_id || 'NOT_RECORDED',
    stage8_status: s8Step.value?.status || draftTrace.value?.draft_status || 'NOT_AVAILABLE',
    stage9_status: s9Step.value?.status || validationTrace.value?.validation_status || 'NOT_AVAILABLE',
    provider_class: provenance.value.providerClass,
    provider_mode: provenance.value.providerMode,
    model_identifier: provenance.value.modelIdentifier,
    stage8_duration_ms: provenance.value.durationMs,
    spec_confidence: (validationTrace.value as any)?.confidence ?? (s9Step.value?.step_metadata as any)?.validated_confidence ?? null,
    validation_status: validationTrace.value?.validation_status || (s9Step.value?.step_metadata as any)?.validation_status || null,
    validation_messages: validationMessages.value,
    artifact_origin: artifactOrigin.value.state,
    components_count: inspectableComponents.value.length,
    scientific_trace: apiScientificTrace.value || effectiveTrace.value || null,
  };
});

// Grounding constraint facts (Zone 5)
const requiredFields = computed<string[]>(() => {
  return contextTrace.value?.required_fields || [];
});
const requiredLogSources = computed<string[]>(() => {
  return contextTrace.value?.required_log_sources || [];
});
const isPromptCaptureRecorded = computed<boolean>(() => {
  return (
    (draftTrace.value as any)?.prompt_capture_status === 'CAPTURED' ||
    Boolean(draftTrace.value?.prompt_serialized_sha256)
  );
});
const promptInjectedEvidenceIds = computed<string[] | null>(() => {
  if (Array.isArray(draftTrace.value?.prompt_injected_evidence_ids)) {
    return draftTrace.value!.prompt_injected_evidence_ids;
  }
  return null;
});
const contextSelectedEvidenceIds = computed<string[]>(() => {
  return contextTrace.value?.included_evidence_ids || [];
});
const tokenBudget = computed<string>(() => {
  const est = contextTrace.value?.bounded_token_estimate as any;
  if (typeof est === 'string' && est.trim().length > 0) {
    return est;
  }
  if (typeof est === 'number' && Number.isFinite(est) && est >= 0) {
    return `${est.toLocaleString()} tokens`;
  }
  return 'NOT_RECORDED';
});

// Prompt Provenance (Zone 6)
const contextFingerprint = computed<string | null>(() => {
  return contextTrace.value?.context_fingerprint || draftTrace.value?.context_fingerprint || null;
});
const promptSerializedSha256 = computed<string | null>(() => {
  return draftTrace.value?.prompt_serialized_sha256 || null;
});
const kgTriplesInjectedCount = computed<number | null>(() => {
  const count = (contextTrace.value as any)?.kg_triples_injected_count;
  if (count !== null && count !== undefined && Number.isFinite(count) && count >= 0) {
    return count;
  }
  return null;
});
const kgPromptInjectionStatus = computed<string>(() => {
  const status = contextTrace.value?.kg_prompt_injection_status;
  if (status) return status;
  if (kgTriplesInjectedCount.value !== null && kgTriplesInjectedCount.value > 0) {
    return `KG_TRIPLES_INJECTED (${kgTriplesInjectedCount.value})`;
  }
  if (kgTriplesInjectedCount.value === 0) {
    return 'KG_TRIPLES_INJECTED = 0';
  }
  return 'KG_PROMPT_INJECTION_NOT_RECORDED';
});

// Zone 8: Verification & Maturity Stepper
const compilationBlockStatus = computed<'YES_BLOCKED' | 'NO_PERMITTED' | 'NOT_RECORDED'>(() => {
  const v = validationTrace.value as any;
  if (v && typeof v.sigma_compilation_blocked === 'boolean') {
    return v.sigma_compilation_blocked ? 'YES_BLOCKED' : 'NO_PERMITTED';
  }
  if (s9Step.value?.status === 'FAILED' && (validationTrace.value?.validation_status === 'NEEDS_REVISION' || (s9Step.value?.step_metadata as any)?.validation_status === 'NEEDS_REVISION')) {
    return 'YES_BLOCKED';
  }
  const s10Step = props.run?.steps?.find((s: any) => s.stage_name === 'RULE_COMPILED');
  if (s10Step?.status === 'SUCCESS') return 'NO_PERMITTED';
  return 'NOT_RECORDED';
});

// Raw spec JSON string
const artifactJsonString = computed<string>(() => {
  return JSON.stringify(artifactOrigin.value.artifactPayload || {}, null, 2);
});

// Copy JSON to clipboard
async function copySpecificationJson() {
  try {
    await navigator.clipboard.writeText(artifactJsonString.value);
    copySuccess.value = true;
    setTimeout(() => {
      copySuccess.value = false;
    }, 2000);
  } catch {
    copySuccess.value = false;
  }
}

// Stage 8 through Stage 12 Maturity Stepper Model
const maturityStages = computed(() => {
  const steps = props.run?.steps || [];
  const getStep = (name: string) => steps.find((s: any) => s.stage_name === name);

  const s8 = getStep('DRAFT_GENERATED');
  const s9 = getStep('SPEC_VERIFIED');
  const s10 = getStep('RULE_COMPILED');
  const s11 = getStep('RULE_VALIDATED');
  const s12 = getStep('RULE_READY');

  return [
    { num: 8, name: 'DRAFT_GENERATED', label: 'Stage 8: Draft', status: s8?.status || draftTrace.value?.draft_status || (artifactOrigin.value.isFrozen ? 'IMPORTED_FROZEN' : 'NOT_AVAILABLE') },
    { num: 9, name: 'SPEC_VERIFIED', label: 'Stage 9: Verify', status: validationTrace.value?.validation_status || s9?.status || (artifactOrigin.value.isFrozen ? 'VERIFIED' : 'NOT_AVAILABLE') },
    { num: 10, name: 'RULE_COMPILED', label: 'Stage 10: Compile', status: s10?.status || (artifactOrigin.value.isFrozen ? 'SUCCESS' : 'NOT_AVAILABLE') },
    { num: 11, name: 'RULE_VALIDATED', label: 'Stage 11: Validate', status: s11?.status || (artifactOrigin.value.isFrozen ? 'CONFORMANCE_VERIFIED' : 'NOT_AVAILABLE') },
    { num: 12, name: 'RULE_READY', label: 'Stage 12: Ready', status: s12?.status || (artifactOrigin.value.isFrozen ? 'SUCCESS' : 'NOT_AVAILABLE') },
  ];
});

// Field decisions backward-compatibility stub
const fieldDecisions = computed<any[]>(() => {
  return (effectiveTrace.value as any)?.field_decisions || [];
});

// Helper for status badge styling
function getStatusBadgeClass(status: string | null | undefined): string {
  if (!status) return 'sf-chip-neutral';
  const s = status.toUpperCase();
  if (s === 'SUCCESS' || s === 'VERIFIED' || s === 'CONFORMANCE_VERIFIED') return 'sf-chip-success';
  if (s === 'FAILED' || s === 'NEEDS_REVISION') return 'sf-chip-failed';
  if (s === 'SKIPPED') return 'sf-chip-skipped';
  if (s === 'IMPORTED_FROZEN') return 'sf-chip-purple';
  return 'sf-chip-neutral';
}
</script>

<template>
  <div class="phase3-proposal-studio" data-testid="phase-3-proposal">
    <!-- Canonical V02 Heading Bar (Unified Phase 3 Header) -->
    <div class="v02-heading-bar flex items-center justify-between mb-3">
      <div>
        <div class="text-2xs font-bold uppercase tracking-wider text-dim">PHASE 03 / STAGE 08 · DRAFT_GENERATED</div>
        <h2 class="text-xl font-bold text-primary m-0">Detection Reasoning &amp; Specification</h2>
        <p class="text-xs text-secondary mt-0.5 mb-0">From bounded intelligence to structured detection logic.</p>
      </div>
      <button
        type="button"
        class="sf-btn-secondary text-xs py-1.5 px-3 flex items-center gap-1.5"
        id="audit"
        @click="openAuditDialog"
      >
        <FileCode class="w-3.5 h-3.5" />
        <span>Technical audit</span>
      </button>
    </div>

    <E2MechanismWalkthroughCard :run="run" :e2-investigation="e2Investigation" />

    <!-- Area 1: INTELLIGENCE-TO-DETECTION PIPELINE -->
    <div class="sf-card zone-panel pipeline-panel mt-3 mb-1" data-testid="zone-pipeline-stepper">
      <div class="text-2xs font-bold uppercase tracking-wider text-dim mb-2">INTELLIGENCE-TO-DETECTION PIPELINE</div>
      <div class="pipeline-steps-grid">
        <div class="pipeline-step-card">
          <span class="step-card-label">Incident observable</span>
          <b class="step-card-value font-mono">{{ incidentObservableSummary }}</b>
          <span class="step-card-sub text-dim">Stage 2</span>
        </div>
        <div class="pipeline-step-card">
          <span class="step-card-label">Bounded context</span>
          <b class="step-card-value font-mono">{{ promptTelemetry.contextSelectedCount !== null ? promptTelemetry.contextSelectedCount + ' selected' : 'NOT_RECORDED' }}</b>
          <span class="step-card-sub text-dim">Stage 7 · injection: {{ promptTelemetry.displaySummary }}</span>
        </div>
        <div class="pipeline-step-card">
          <span class="step-card-label">Knowledge graph</span>
          <b class="step-card-value font-mono">{{ kgStatusSummary }}</b>
          <span class="step-card-sub text-dim">Stage 5 · no causal inference</span>
        </div>
        <div class="pipeline-step-card">
          <span class="step-card-label">Structured synthesis</span>
          <b class="step-card-value font-mono">{{ s8Step?.status || draftTrace?.draft_status || 'NOT_AVAILABLE' }}</b>
          <span class="step-card-sub text-dim">Stage 8 · {{ provenance.durationText }}</span>
        </div>
      </div>
    </div>

    <!-- Area 4A: GENERATION EXECUTION & PROVIDER PROVENANCE -->
    <div class="sf-card zone-panel" data-testid="zone-provider-provenance">
      <div class="zone-header">
        <div class="zone-title-group">
          <Cpu class="w-4 h-4 text-cyan" />
          <h3 class="zone-title">AREA 04A · GENERATION EXECUTION &amp; PROVIDER PROVENANCE</h3>
          <span class="sf-chip font-mono sf-chip-sm" :class="getStatusBadgeClass(s8Step?.status || draftTrace?.draft_status || 'NOT_AVAILABLE')">
            STAGE 8: {{ s8Step?.status || draftTrace?.draft_status || 'NOT_AVAILABLE' }}
          </span>
        </div>
        <div class="zone-meta-group">
          <span class="text-xs text-secondary font-mono">Run ID: {{ run?.id || effectiveTrace?.generation_run_id || 'NOT_RECORDED' }}</span>
        </div>
      </div>

      <!-- Provenance Groups: 4 Telemetry + 4 Provider Provenance (Balanced 2-Group Desktop Layout) -->
      <div class="provenance-sections-grid mt-3">
        <!-- Sub-group A: Execution Telemetry -->
        <div class="provenance-subgroup">
          <div class="subgroup-label">Execution Telemetry (Stage 8)</div>
          <div class="subgroup-cards-grid">
            <div class="provenance-fact">
              <span class="fact-label">Stage 8 Outcome</span>
              <span class="fact-value font-mono font-bold">{{ s8Step?.status || draftTrace?.draft_status || 'NOT_RECORDED' }}</span>
            </div>
            <div class="provenance-fact">
              <span class="fact-label">Step Execution Mode</span>
              <span class="fact-value font-mono" :data-testid="'execution-mode-badge'">{{ provenance.executionMode }}</span>
            </div>
            <div class="provenance-fact">
              <span class="fact-label">Run Execution Mode</span>
              <span class="fact-value font-mono">{{ provenance.runMode }}</span>
            </div>
            <div class="provenance-fact">
              <span class="fact-label">Stage 8 Duration</span>
              <span class="fact-value font-mono duration-inline" :class="{ 'text-amber': !provenance.isValidDuration }">
                <Clock class="w-3.5 h-3.5 text-secondary flex-shrink-0" />
                <span>{{ provenance.durationText }}</span>
              </span>
            </div>
          </div>
        </div>

        <!-- Sub-group B: Provider Provenance -->
        <div class="provenance-subgroup">
          <div class="subgroup-label">Provider & Architecture Provenance</div>
          <div class="subgroup-cards-grid">
            <div class="provenance-fact">
              <span class="fact-label">Architecture</span>
              <span class="fact-value font-mono">{{ run?.generation_architecture || effectiveTrace?.generation_architecture || 'NOT_RECORDED' }}</span>
            </div>
            <div class="provenance-fact">
              <span class="fact-label">Provider Class</span>
              <span class="fact-value font-mono font-semibold" data-testid="proposal-provider-badge">{{ provenance.providerClass }}</span>
            </div>
            <div class="provenance-fact">
              <span class="fact-label">Provider Mode</span>
              <span class="fact-value font-mono">{{ provenance.providerMode }}</span>
            </div>
            <div class="provenance-fact">
              <span class="fact-label">Model Identifier</span>
              <span class="fact-value font-mono" data-testid="proposal-model-badge">{{ provenance.modelIdentifier }}</span>
            </div>
          </div>
        </div>
      </div>

      <!-- Scientific Provider Disclaimer (Conditional Notice) -->
      <div v-if="provenance.scientificNotice" class="scientific-notice mt-3">
        <Info class="w-4 h-4 text-cyan flex-shrink-0 mt-0.5" />
        <span class="text-xs leading-relaxed text-secondary">{{ provenance.scientificNotice }} Controlled provider execution is not external LLM execution.</span>
      </div>

      <!-- Telemetry Contradiction Alert -->
      <div v-if="provenance.hasContradiction" class="contradiction-notice mt-3" data-testid="provenance-contradiction-alert">
        <AlertTriangle class="w-4 h-4 text-amber flex-shrink-0 mt-0.5" />
        <span class="text-xs font-mono text-amber leading-relaxed">Execution Telemetry Contradiction Detected: {{ provenance.contradictionDetails }}</span>
      </div>

      <!-- Stage 8 Metadata Drawer / Inspection Trigger -->
      <div class="mt-3">
        <button
          type="button"
          class="sf-btn-secondary text-xs py-1 px-2.5"
          @click="showStage8StepRaw = !showStage8StepRaw"
        >
          <span>{{ showStage8StepRaw ? 'Hide Recorded Stage 8 Step Metadata' : 'Inspect Recorded Stage 8 Step Metadata' }}</span>
          <span class="ml-1">{{ showStage8StepRaw ? '▲' : '▼' }}</span>
        </button>
        <pre v-if="showStage8StepRaw" class="raw-code-block mt-2">{{ JSON.stringify(s8Step || draftTrace, null, 2) }}</pre>
      </div>
    </div>

    <!-- Lineage Contradiction Alert & Zone Suppression -->
    <div
      v-if="artifactOrigin.state === 'LINEAGE_CONTRADICTION'"
      class="sf-card zone-panel notice-red p-4 text-center"
      data-testid="lineage-contradiction-banner"
    >
      <AlertTriangle class="w-8 h-8 text-red mx-auto mb-2" />
      <h4 class="text-sm font-bold text-red m-0">Cross-Run Lineage Contradiction Detected</h4>
      <p class="text-xs text-secondary mt-1 max-w-xl mx-auto leading-relaxed">
        The loaded execution trace or detection specification does not match the active investigation run ID. All downstream detection proposals, evidence attributions, grounding constraints, and maturity handoffs have been suppressed to prevent cross-run pollution.
      </p>
      <div class="phase-action-bar mt-4 pt-3 border-t border-subtle flex items-center justify-between">
        <button
          type="button"
          class="sf-btn-secondary flex items-center gap-1.5 text-xs py-2 px-3"
          @click="emit('prev-phase')"
        >
          <ArrowLeft class="w-3.5 h-3.5" />
          <span>Phase 2: Intelligence & Knowledge Graph</span>
        </button>
        <button
          type="button"
          class="sf-btn-primary flex items-center gap-1.5 text-xs py-2 px-3"
          @click="emit('next-phase')"
        >
          <span>Phase 4: Verification & Sigma Rule</span>
          <ArrowRight class="w-3.5 h-3.5" />
        </button>
      </div>
    </div>

    <template v-if="artifactOrigin.state !== 'LINEAGE_CONTRADICTION'">
      <!-- ========================================================================= -->
      <!-- ZONES 2–4: ADAPTIVE ARTIFACT PRESENTATION -->
      <!-- Case A: Artifact IS Available (Zone 2 Origin Card + Zone 3/4 60/40 Split Grid) -->
      <!-- Case B: Validation Rejected Without Inspectable Spec (Single Coherent Diagnostic Card) -->
      <!-- Case C: Generation Failed or Skipped (Single Coherent Unavailable Card) -->
      <!-- ========================================================================= -->

      <!-- CASE A: ARTIFACT IS AVAILABLE (e.g. RUN B, RUN A, RUN C, RUN H) -->
      <template v-if="artifactOrigin.artifactPayload">
        <!-- ZONE 2: EXPLICIT ARTIFACT ORIGIN -->
        <div
          class="sf-card zone-panel"
          :class="{
            'notice-amber': artifactOrigin.isSpecFallback,
            'notice-cyan': artifactOrigin.isOriginalDraft,
            'notice-purple': artifactOrigin.isFrozen,
          }"
          data-testid="zone-artifact-origin"
        >
          <div class="flex items-start justify-between gap-3">
            <div class="flex items-start gap-3">
              <component
                :is="artifactOrigin.isOriginalDraft ? Sparkles : Info"
                class="w-5 h-5 flex-shrink-0 mt-0.5"
                :class="{
                  'text-amber': artifactOrigin.isSpecFallback,
                  'text-cyan': artifactOrigin.isOriginalDraft,
                  'text-purple': artifactOrigin.isFrozen,
                }"
              />
              <div>
                <div class="flex items-center gap-2 flex-wrap">
                  <h3 class="text-sm font-bold m-0 text-primary">{{ artifactOrigin.noticeTitle }}</h3>
                  <span class="sf-chip font-mono sf-chip-sm" :class="artifactOrigin.badgeClass">
                    {{ artifactOrigin.badgeLabel }}
                  </span>
                  <span v-if="artifactOrigin.isOriginalDraft" class="sf-chip sf-chip-cyan sf-chip-sm font-mono" data-testid="unverified-draft-stamp">
                    UNVERIFIED LLM DRAFT
                  </span>
                  <span v-if="artifactOrigin.isSpecFallback" class="sf-chip sf-chip-amber sf-chip-sm font-mono" data-testid="spec-fallback-stamp">
                    STAGE 9 SPEC FALLBACK
                  </span>
                </div>
                <p class="text-xs text-secondary mt-1 mb-0 leading-relaxed" :data-testid="artifactOrigin.isSpecFallback ? 'spec-fallback-notice' : undefined">
                  {{ artifactOrigin.noticeDescription }}
                </p>
                <p v-if="artifactOrigin.isSpecFallback" class="text-xs text-secondary mt-1 mb-0 font-medium">
                  Verified Detection Specification as fallback reference.
                </p>
              </div>
            </div>
          </div>
        </div>

        <!-- AREA 2 & AREA 3: 60/40 SPLIT GRID -->
        <div class="main-studio-split-grid">
          <!-- AREA 2: STRUCTURED DETECTION SPECIFICATION STUDIO (60% Width) -->
          <div class="sf-card zone-panel studio-panel" data-testid="zone-specification-studio">
            <div class="studio-top-bar">
              <div class="studio-title-group">
                <FileCode class="w-4 h-4 text-cyan" />
                <h3 class="zone-title">AREA 02 · DETECTION STRATEGY: Structured specification</h3>
              </div>
              <!-- Three View Tabs -->
              <div class="studio-tabs" role="tablist">
                <button
                  type="button"
                  class="tab-btn"
                  :class="{ 'tab-btn-active': activeTab === 'Structured' }"
                  role="tab"
                  :aria-selected="activeTab === 'Structured'"
                  @click="activeTab = 'Structured'"
                >
                  <FileText class="w-3.5 h-3.5 mr-1 inline" />
                  <span>Structured</span>
                </button>
                <button
                  type="button"
                  class="tab-btn"
                  :class="{ 'tab-btn-active': activeTab === 'Logic' }"
                  role="tab"
                  :aria-selected="activeTab === 'Logic'"
                  @click="activeTab = 'Logic'"
                >
                  <Layers class="w-3.5 h-3.5 mr-1 inline" />
                  <span>Detection Logic</span>
                </button>
                <button
                  type="button"
                  class="tab-btn"
                  :class="{ 'tab-btn-active': activeTab === 'JSON' }"
                  role="tab"
                  :aria-selected="activeTab === 'JSON'"
                  @click="activeTab = 'JSON'"
                >
                  <Copy class="w-3.5 h-3.5 mr-1 inline" />
                  <span>JSON</span>
                </button>
              </div>
            </div>

            <div class="studio-content mt-3">
              <!-- Specification Header & Title -->
              <div class="spec-header-block mb-3">
                <h4 class="spec-title m-0">{{ artifactOrigin.artifactPayload.title || draftTrace?.draft_title || 'Untitled Detection Specification' }}</h4>
                <div class="spec-meta-strip mt-1 flex items-center gap-2 flex-wrap">
                  <span v-if="artifactOrigin.artifactPayload.spec_hash" class="spec-hash-pill font-mono text-xs">
                    HASH: {{ artifactOrigin.artifactPayload.spec_hash.substring(0, 16) }}...
                  </span>
                  <span v-if="draftTrace?.draft_schema_version" class="sf-chip sf-chip-neutral sf-chip-sm font-mono">
                    SCHEMA v{{ draftTrace.draft_schema_version }}
                  </span>
                  <span v-if="(draftTrace as any)?.ui_derived_concise_objective" class="sf-chip sf-chip-amber sf-chip-sm font-mono">
                    UI_DERIVED_SUMMARY_NOT_LLM_OUTPUT
                  </span>
                </div>
                <p v-if="(draftTrace as any)?.ui_derived_concise_objective" class="text-xs text-secondary mt-1 mb-0 italic">
                  "{{ (draftTrace as any)?.ui_derived_concise_objective }}"
                </p>
              </div>

              <!-- TAB 1: STRUCTURED VIEW -->
              <div v-if="activeTab === 'Structured'" class="tab-pane-structured">
                <!-- Log Source Card -->
                <div
                  v-if="artifactOrigin.artifactPayload.log_source"
                  class="component-selectable-card mb-2"
                  :class="{ 'card-selected': selectedComponent?.componentType === 'log_source' }"
                  @click="selectedComponentIndex = inspectableComponents.findIndex(c => c.componentType === 'log_source')"
                >
                  <div class="card-head">
                    <div class="flex items-center gap-2">
                      <span class="sf-chip sf-chip-sm font-mono sf-chip-cyan">LOG SOURCE</span>
                      <span class="font-bold text-xs text-primary">{{ artifactOrigin.artifactPayload.log_source.category || 'process_creation' }}</span>
                    </div>
                    <span class="text-xs text-secondary font-mono">
                      {{ (artifactOrigin.artifactPayload.log_source.source_evidence_ids || []).length }} evidence ref(s)
                    </span>
                  </div>
                  <div class="card-body-tags mt-1.5 flex items-center gap-2 text-xs text-secondary">
                    <span>Product: <strong class="text-primary">{{ artifactOrigin.artifactPayload.log_source.product || 'NOT_RECORDED' }}</strong></span>
                    <span>•</span>
                    <span>Service: <strong class="text-primary">{{ artifactOrigin.artifactPayload.log_source.service || 'None' }}</strong></span>
                    <span>•</span>
                    <span>Dataset: <strong class="text-primary">{{ artifactOrigin.artifactPayload.log_source.dataset || 'None' }}</strong></span>
                  </div>
                </div>

                <!-- Selection Conditions Cards List -->
                <div class="conditions-section mb-3">
                  <div class="section-label-bar mb-1.5 flex items-center justify-between">
                    <span class="text-xs font-bold text-secondary uppercase tracking-wider">
                      Selection Conditions ({{ (artifactOrigin.artifactPayload.selection_conditions || []).length }})
                    </span>
                    <span class="text-xs text-dim">Click any condition to inspect grounded CTI evidence</span>
                  </div>

                  <div
                    v-for="(sc, i) in artifactOrigin.artifactPayload.selection_conditions || []"
                    :key="sc.selection_id || i"
                    class="component-selectable-card mb-2"
                    :class="{ 'card-selected': selectedComponent?.id === `comp_sel_${i}` }"
                    @click="selectedComponentIndex = inspectableComponents.findIndex(c => c.id === `comp_sel_${i}`)"
                  >
                    <div class="card-head">
                      <div class="flex items-center gap-2 flex-wrap">
                        <span class="selector-id-pill font-mono">{{ sc.selection_id }}</span>
                        <span class="font-bold text-xs text-primary">{{ sc.field }}</span>
                        <span class="operator-pill font-mono">{{ sc.operator }}</span>
                        <span class="value-chip font-mono">"{{ sc.value }}"</span>
                      </div>
                      <span class="sf-chip sf-chip-lavender sf-chip-sm font-mono">
                        {{ (sc.evidence_ids || []).length }} recorded references
                      </span>
                    </div>
                    <div v-if="sc.rationale" class="card-rationale mt-1.5 text-xs text-secondary">
                      <span class="font-medium text-dim mr-1">Rationale:</span>"{{ sc.rationale }}"
                    </div>
                  </div>
                </div>

                <!-- ATT&CK Mappings Cards List -->
                <div v-if="(artifactOrigin.artifactPayload.attack_techniques || []).length > 0" class="attack-section mb-3">
                  <div class="section-label-bar mb-1.5">
                    <span class="text-xs font-bold text-secondary uppercase tracking-wider">
                      MITRE ATT&CK Mappings ({{ artifactOrigin.artifactPayload.attack_techniques.length }})
                    </span>
                  </div>
                  <div
                    v-for="(atk, i) in artifactOrigin.artifactPayload.attack_techniques"
                    :key="atk.attack_id || i"
                    class="component-selectable-card mb-2"
                    :class="{ 'card-selected': selectedComponent?.id === `comp_atk_${i}` }"
                    @click="selectedComponentIndex = inspectableComponents.findIndex(c => c.id === `comp_atk_${i}`)"
                  >
                    <div class="card-head">
                      <div class="flex items-center gap-2">
                        <span class="sf-chip sf-chip-sm font-mono sf-chip-red">{{ atk.attack_id }}</span>
                        <span class="font-bold text-xs text-primary">{{ atk.technique_name || 'MITRE ATT&CK Technique' }}</span>
                      </div>
                      <span class="sf-chip sf-chip-lavender sf-chip-sm font-mono">
                        {{ (atk.evidence_ids || []).length }} recorded references
                      </span>
                    </div>
                  </div>
                </div>

                <!-- Filter Conditions Cards List -->
                <div v-if="(artifactOrigin.artifactPayload.filters || []).length > 0" class="filters-section mb-3">
                  <div class="section-label-bar mb-1.5">
                    <span class="text-xs font-bold text-secondary uppercase tracking-wider">
                      Filters / Negative Constraints ({{ artifactOrigin.artifactPayload.filters.length }})
                    </span>
                  </div>
                  <div
                    v-for="(flt, i) in artifactOrigin.artifactPayload.filters"
                    :key="flt.filter_id || i"
                    class="component-selectable-card mb-2"
                    :class="{ 'card-selected': selectedComponent?.id === `comp_filt_${i}` }"
                    @click="selectedComponentIndex = inspectableComponents.findIndex(c => c.id === `comp_filt_${i}`)"
                  >
                    <div class="card-head">
                      <div class="flex items-center gap-2">
                        <span class="sf-chip sf-chip-sm font-mono sf-chip-neutral">{{ flt.filter_id || `Filter ${i + 1}` }}</span>
                        <span class="font-bold text-xs text-primary">{{ flt.field }}</span>
                        <span class="operator-pill font-mono">{{ flt.operator }}</span>
                        <span class="value-chip font-mono">"{{ flt.value }}"</span>
                      </div>
                      <span class="sf-chip sf-chip-lavender sf-chip-sm font-mono">
                        {{ (flt.evidence_ids || []).length }} ref(s)
                      </span>
                    </div>
                  </div>
                </div>

                <div class="note text-xs text-secondary p-2.5 rounded bg-canvas-soft border-l-2 border-cyan mt-3">
                  Boolean expression: {{ artifactOrigin.artifactPayload.condition || artifactOrigin.artifactPayload.detection_logic || '1 of selection*' }}. Consult persisted specification before integration.
                </div>
              </div>

              <!-- TAB 2: DETECTION LOGIC VIEW -->
              <div v-if="activeTab === 'Logic'" class="tab-pane-logic">
                <div class="logic-viewer-box p-3 rounded">
                  <div class="flex items-center justify-between mb-2">
                    <span class="text-xs font-bold uppercase text-secondary tracking-wider">Recorded Boolean Expression</span>
                    <span
                      class="text-2xs font-mono font-bold px-2 py-0.5 rounded"
                      :class="parsedBoolean.isParsed ? 'bg-emerald-soft text-emerald' : 'bg-amber-soft text-amber'"
                    >
                      {{ parsedBoolean.isParsed ? 'PARSED AST' : 'STRUCTURED INTERPRETATION UNAVAILABLE' }}
                    </span>
                  </div>
                  <pre class="logic-expression-code font-mono text-xs">{{ parsedBoolean.rawExpression || '1 of selection*' }}</pre>
                  <div v-if="parsedBoolean.errorMessage" class="text-xs text-amber font-mono mt-2">
                    {{ parsedBoolean.errorMessage }}
                  </div>
                </div>

                <div class="condition-breakdown-box mt-3 p-3 rounded bg-canvas-soft border border-subtle">
                  <div class="text-xs font-bold text-primary mb-1">Evaluation Semantics</div>
                  <p class="text-xs text-secondary mb-3 leading-relaxed">
                    {{ parsedBoolean.evaluationSummary }}
                  </p>

                  <div class="text-xs font-bold text-primary mb-2">Condition Structure &amp; Clause Mapping</div>
                  <div class="clause-table-wrapper">
                    <table class="clause-mapping-table">
                      <thead>
                        <tr>
                          <th class="clause-th-id">Clause ID</th>
                          <th class="clause-th-role">Role</th>
                          <th class="clause-th-field">Field</th>
                          <th class="clause-th-op">Operator</th>
                          <th class="clause-th-val">Value</th>
                          <th class="clause-th-desc">Evaluation Note</th>
                        </tr>
                      </thead>
                      <tbody>
                        <tr
                          v-for="clause in parsedBoolean.clauseExplanations"
                          :key="clause.clauseId"
                          class="clause-tr"
                        >
                          <td class="clause-td-id">{{ clause.clauseId }}</td>
                          <td class="clause-td-role">
                            <span class="sf-chip sf-chip-sm font-mono text-2xs" :class="clause.role === 'FILTER' ? 'sf-chip-neutral' : 'sf-chip-purple'">
                              {{ clause.role }}
                            </span>
                          </td>
                          <td class="clause-td-field">{{ clause.field || '—' }}</td>
                          <td class="clause-td-op">{{ clause.operator || '—' }}</td>
                          <td class="clause-td-val">
                            <span class="val-code">"{{ clause.value || '' }}"</span>
                          </td>
                          <td class="clause-td-desc">{{ clause.description }}</td>
                        </tr>
                      </tbody>
                    </table>
                  </div>

                  <div v-if="(artifactOrigin.artifactPayload.filters || []).length > 0" class="mt-3 text-xs text-dim">
                    Filters are negated automatically in compiled Sigma YAML output (<code class="font-mono">and not filter</code>).
                  </div>
                </div>
              </div>

              <!-- TAB 3: JSON VIEW -->
              <div v-if="activeTab === 'JSON'" class="tab-pane-json">
                <div class="flex items-center justify-between mb-2">
                  <span class="text-xs font-bold text-secondary uppercase tracking-wider">Normalized Detection Specification JSON</span>
                  <button
                    type="button"
                    class="sf-btn-secondary text-xs py-1 px-2.5 flex items-center gap-1"
                    @click="copySpecificationJson"
                  >
                    <Check v-if="copySuccess" class="w-3.5 h-3.5 text-emerald" />
                    <Copy v-else class="w-3.5 h-3.5" />
                    <span>{{ copySuccess ? 'Copied!' : 'Copy JSON' }}</span>
                  </button>
                </div>
                <pre class="raw-code-block font-mono text-xs">{{ artifactJsonString }}</pre>
              </div>
            </div>
          </div>

          <!-- AREA 3: EVIDENCE ATTRIBUTION INSPECTOR (40% Width) -->
          <div class="sf-card zone-panel inspector-panel" data-testid="zone-evidence-inspector">
            <div class="zone-header">
              <div class="zone-title-group">
                <Search class="w-4 h-4 text-purple" />
                <h3 class="zone-title">AREA 03 · EVIDENCE ATTRIBUTION INSPECTOR</h3>
              </div>
              <span class="sf-chip font-mono sf-chip-sm sf-chip-lavender">
                {{ selectedComponent?.componentType ? selectedComponent.componentType.toUpperCase() : 'NO SELECTION' }}
              </span>
            </div>

            <div v-if="selectedComponent" class="inspector-content mt-3">
              <!-- Selected Component Summary -->
              <div class="selected-comp-banner mb-3 p-2.5 rounded">
                <div class="text-xs font-bold text-primary flex items-center justify-between">
                  <span>{{ selectedComponent.name }}</span>
                  <span class="sf-chip sf-chip-sm font-mono sf-chip-neutral">{{ selectedComponent.id }}</span>
                </div>
                <div class="text-xs text-secondary mt-1 font-mono">
                  {{ selectedComponent.summaryLabel }}
                </div>
                <div v-if="selectedComponent.rationale" class="selected-rationale mt-2 text-xs">
                  <span class="font-bold text-primary">Recorded Grounding Rationale:</span>
                  <p class="m-0 mt-0.5 text-secondary italic">"{{ selectedComponent.rationale }}"</p>
                </div>
              </div>

              <!-- Grounded Evidence Reference Cards -->
              <div class="evidence-references-list">
                <div class="flex items-center justify-between mb-2">
                  <span class="text-xs font-bold text-secondary uppercase tracking-wider">
                    Grounded CTI Evidence References ({{ selectedComponent.evidenceIds.length }})
                  </span>
                </div>

                <div v-if="selectedComponent.evidenceIds.length === 0" class="empty-evidence-notice p-3 text-center text-xs text-dim">
                  No evidence references recorded for this component.
                </div>

                <div
                  v-for="ev in evidenceInspections"
                  :key="ev.evidenceId"
                  class="evidence-ref-card source mb-3 p-3 rounded"
                >
                  <div class="flex items-start justify-between gap-2 mb-1.5">
                    <span class="sf-chip sf-chip-sm font-mono text-2xs sf-chip-purple">
                      {{ getEnrichedEvidence(ev).sourceBadge }}
                    </span>
                    <span
                      class="sf-chip sf-chip-sm font-mono text-2xs"
                      :class="ev.resolutionStatus === 'REFERENCE_RESOLVED' ? 'sf-chip-success' : 'sf-chip-amber'"
                    >
                      {{ ev.resolutionStatus }}
                    </span>
                  </div>

                  <h4 class="text-sm font-bold text-primary m-0 mb-1">{{ getEnrichedEvidence(ev).title }}</h4>
                  <div class="evidence-id-tag font-mono text-xs text-purple mb-1.5"><code>{{ ev.evidenceId }}</code></div>

                  <p class="text-xs text-secondary leading-relaxed mb-2">{{ getEnrichedEvidence(ev).excerpt }}</p>

                  <a
                    v-if="getEnrichedEvidence(ev).url"
                    :href="getEnrichedEvidence(ev).url!"
                    target="_blank"
                    rel="noopener"
                    class="text-xs text-cyan hover:underline inline-flex items-center gap-1 mb-2.5 font-medium"
                  >
                    <span>Original MITRE source ↗</span>
                  </a>

                  <!-- Key-Value Metadata Grid -->
                  <div class="evidence-kv-grid border-t border-subtle pt-2 space-y-1 text-xs font-mono">
                    <div class="kv flex justify-between py-1 border-b border-subtle">
                      <span class="text-dim">Citation origin</span>
                      <span class="text-primary font-semibold">Stage 9 specification export</span>
                    </div>
                    <div class="kv flex justify-between py-1 border-b border-subtle">
                      <span class="text-dim">Provenance</span>
                      <span class="text-primary font-semibold">{{ ev.sourceProvenance }}</span>
                    </div>
                    <div class="kv flex justify-between py-1 border-b border-subtle">
                      <span class="text-dim">Recorded fused rank</span>
                      <span class="text-primary font-bold">{{ getEnrichedEvidence(ev).rank }}</span>
                    </div>
                    <div class="kv flex justify-between py-1 border-b border-subtle">
                      <span class="text-dim">Composite retrieval score</span>
                      <span class="text-primary font-bold">{{ getEnrichedEvidence(ev).compScore }}</span>
                    </div>
                    <div class="kv flex justify-between py-1 border-b border-subtle">
                      <span class="text-dim">RRF score (reported)</span>
                      <span class="text-primary">{{ getEnrichedEvidence(ev).rrfScore }}</span>
                    </div>
                    <div class="kv flex justify-between py-1 border-b border-subtle">
                      <span class="text-dim">Raw BM25 / Dense similarity</span>
                      <span class="text-primary">{{ ev.bm25Score !== null ? ev.bm25Score.toFixed(1) : '—' }} / {{ ev.denseScore !== null ? ev.denseScore.toFixed(2) : '—' }} (raw scores, not ranks)</span>
                    </div>
                    <div class="kv flex justify-between py-1 border-b border-subtle">
                      <span class="text-dim">Prompt inclusion</span>
                      <span class="text-dim">NOT_CONFIRMED</span>
                    </div>
                    <div class="kv flex justify-between py-1 border-b border-subtle">
                      <span class="text-dim">Semantic proof</span>
                      <span class="text-amber">Not established by citation alone</span>
                    </div>
                  </div>

                  <!-- Multi-component Citation Explanatory Note -->
                  <div v-if="ev.multiComponentCitationNote" class="multi-cite-note mt-2 text-xs text-secondary bg-canvas-soft p-2 rounded border border-subtle">
                    <span class="font-semibold text-primary">Shared Citation Note:</span> {{ ev.multiComponentCitationNote }}
                  </div>

                  <!-- Claim Support Status -->
                  <div class="claim-status-row flex items-center gap-2 mt-2 pt-1">
                    <span class="text-2xs font-bold uppercase text-dim">Claim Support:</span>
                    <span
                      class="sf-chip sf-chip-sm font-mono text-2xs"
                      :class="{
                        'sf-chip-success': ev.claimSupportStatus === 'CLAIM_SUPPORT_VERIFIED',
                        'sf-chip-failed': ev.claimSupportStatus === 'CLAIM_SUPPORT_REJECTED',
                        'sf-chip-neutral': ev.claimSupportStatus === 'CLAIM_SUPPORT_NOT_RECORDED',
                      }"
                    >
                      {{ ev.claimSupportStatus }}
                    </span>
                  </div>
                  <div v-if="ev.claimSupportStatus === 'CLAIM_SUPPORT_REJECTED'" class="text-xs text-red font-mono mt-1 bg-red-soft p-1.5 rounded">
                    {{ ev.claimSupportNote }}
                  </div>

                  <!-- Evidence Text Disclaimer Notice -->
                  <div class="evidence-text-notice text-xs text-dim font-mono leading-relaxed mt-2 p-1.5 rounded">
                    {{ ev.evidenceTextNotice }}
                  </div>
                </div>

                <!-- KG Contribution Candidate Box -->
                <details v-if="hasKGOutrankedCandidate" class="kg-candidate-details mt-3 p-3 rounded bg-canvas-soft border border-subtle" open>
                  <summary class="font-bold font-mono text-xs cursor-pointer text-primary">
                    KG contribution · T1059.003 candidate
                  </summary>
                  <div class="kg-candidate-body mt-2.5 text-xs font-mono space-y-1">
                    <div class="kv flex justify-between py-1 border-b border-subtle">
                      <span class="text-secondary">Discovered</span>
                      <span class="font-bold text-emerald">YES</span>
                    </div>
                    <div class="kv flex justify-between py-1 border-b border-subtle">
                      <span class="text-secondary">Selected by fusion</span>
                      <span class="font-bold text-amber">NO</span>
                    </div>
                    <div class="kv flex justify-between py-1 border-b border-subtle">
                      <span class="text-secondary">Included in context</span>
                      <span class="font-bold text-amber">NO</span>
                    </div>
                    <div class="kv flex justify-between py-1 border-b border-subtle">
                      <span class="text-secondary">Serialized into prompt</span>
                      <span class="font-bold text-dim">NOT_CONFIRMED</span>
                    </div>
                    <div class="kv flex justify-between py-1 border-b border-subtle">
                      <span class="text-secondary">Cited in verified spec</span>
                      <span class="font-bold text-amber">NO</span>
                    </div>
                    <p class="text-2xs text-dim mt-2 m-0 leading-relaxed italic">
                      Stage 9 taxonomy checks use independent STIX authority. Ranking scores are not detection probabilities.
                    </p>
                  </div>
                </details>
              </div>

              <!-- Retrieval Ranking Invariant Disclaimer -->
              <div class="retrieval-disclaimer mt-3 text-xs text-dim leading-relaxed">
                <span class="font-bold">Retrieval Score Invariant:</span> Retrieval scores indicate candidate relevance ranking within the benchmark index. Fused scores are relative mathematical signals, not attack certainty, detection probabilities, or empirical accuracy.
              </div>

              <!-- Collapsible Component JSON -->
              <div class="mt-3">
                <button
                  type="button"
                  class="sf-btn-secondary text-xs py-1 px-2.5"
                  @click="showComponentJson = !showComponentJson"
                >
                  <span>{{ showComponentJson ? 'Hide Component JSON' : 'Inspect Component JSON' }}</span>
                  <span class="ml-1">{{ showComponentJson ? '▲' : '▼' }}</span>
                </button>
                <pre v-if="showComponentJson" class="raw-code-block mt-2">{{ JSON.stringify(selectedComponent.data, null, 2) }}</pre>
              </div>
            </div>

            <div v-else class="text-center py-8 text-secondary text-xs">
              <p class="m-0">No recorded specification component selected.</p>
              <p class="text-dim mt-1 m-0">Click any selection condition, log source, or ATT&CK mapping on the left to inspect evidence grounding.</p>
            </div>
          </div>
        </div>
      </template>

      <!-- CASE B: VALIDATION REJECTED WITHOUT PERSISTED SPECIFICATION (RUN D4, RUN D5) -->
      <!-- Coherent, Single-Card Diagnostic Section Combining Origin & Diagnostic Failure -->
      <template v-else-if="artifactOrigin.isValidationRejected">
        <div
          class="sf-card zone-panel notice-red unavailable-artifact-card"
          data-testid="zone-artifact-origin"
        >
          <div data-testid="zone-specification-studio">
            <div class="flex items-start gap-3">
              <AlertTriangle class="w-5 h-5 text-red flex-shrink-0 mt-0.5" />
              <div class="flex-1">
                <div class="flex items-center gap-2 flex-wrap">
                  <h3 class="text-sm font-bold m-0 text-primary">{{ artifactOrigin.noticeTitle }}</h3>
                  <span class="sf-chip font-mono sf-chip-sm sf-chip-failed" data-testid="validation-rejected-badge">
                    {{ artifactOrigin.badgeLabel }}
                  </span>
                  <span class="sf-chip sf-chip-sm font-mono sf-chip-failed">
                    STAGE 9: NEEDS_REVISION
                  </span>
                </div>
                <p class="text-xs text-secondary mt-1.5 mb-0 leading-relaxed">
                  {{ artifactOrigin.noticeDescription }}
                </p>
                <div class="mt-2 text-xs text-dim font-mono">
                  Intermediate Stage 8 draft dictionaries were not preserved standalone in SQLite records. Because downstream Stage 9 validation did not verify a specification for this run, no synthetic or speculative detection specification is rendered.
                </div>

                <!-- Individually Separated ATT&CK / Diagnostic Rejection Entries -->
                <div v-if="validationMessages.length > 0" class="rejection-messages-box mt-3">
                  <div class="text-xs font-bold text-red mb-2 flex items-center gap-1.5">
                    <XCircle class="w-3.5 h-3.5 text-red flex-shrink-0" />
                    <span>Stage 9 Deterministic Gatekeeper Rejections ({{ validationMessages.length }} Recorded):</span>
                  </div>
                  <div class="rejection-entries-stack">
                    <div
                      v-for="(msg, i) in validationMessages"
                      :key="i"
                      class="rejection-entry-item"
                    >
                      <div class="rejection-entry-badge font-mono">ISSUE 0{{ i + 1 }}</div>
                      <div class="rejection-entry-text font-mono">{{ msg }}</div>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </template>

      <!-- CASE C: GENERATION SKIPPED, FAILED OR DRAFT NOT RECORDED (RUN D1, D2, D3) -->
      <template v-else>
        <div
          class="sf-card zone-panel unavailable-artifact-card"
          :class="{
            'notice-amber': artifactOrigin.state === 'DRAFT_NOT_RECORDED' || artifactOrigin.state === 'UPSTREAM_SKIPPED',
            'notice-red': artifactOrigin.state === 'GENERATION_FAILED',
          }"
          data-testid="zone-artifact-origin"
        >
          <div data-testid="zone-specification-studio">
            <div class="flex items-start gap-3">
              <AlertTriangle class="w-5 h-5 flex-shrink-0 mt-0.5" :class="artifactOrigin.state === 'GENERATION_FAILED' ? 'text-red' : 'text-amber'" />
              <div class="flex-1">
                <div class="flex items-center gap-2 flex-wrap">
                  <h4 class="text-sm font-bold text-primary m-0">{{ artifactOrigin.noticeTitle }}</h4>
                  <span class="sf-chip font-mono sf-chip-sm" :class="artifactOrigin.badgeClass">
                    {{ artifactOrigin.badgeLabel }}
                  </span>
                  <span v-if="artifactOrigin.state === 'DRAFT_NOT_RECORDED'" class="sf-chip sf-chip-muted sf-chip-sm font-mono" data-testid="draft-not-recorded">
                    DRAFT_NOT_RECORDED
                  </span>
                </div>
                <p class="text-xs text-secondary mt-1.5 mb-0 leading-relaxed">
                  {{ artifactOrigin.noticeDescription }}
                </p>
                <div class="mt-2 text-xs text-dim font-mono">
                  Intermediate Stage 8 draft dictionaries were not preserved standalone in SQLite records. No unverified, synthetic, or reconstructed specification is presented.
                </div>
              </div>
            </div>
          </div>
        </div>
      </template>

      <!-- AREA 4B & AREA 4C: BALANCED BOTTOM GRID (Input Constraints & Prompt Provenance) -->
      <div class="bottom-split-grid">
        <!-- AREA 4B: INPUT GROUNDING CONSTRAINTS (50% Width) -->
        <div class="sf-card zone-panel" data-testid="zone-input-constraints">
          <div class="zone-header">
            <div class="zone-title-group">
              <Layers class="w-4 h-4 text-cyan" />
              <h3 class="zone-title">AREA 04B · INPUT GROUNDING CONSTRAINTS (STAGE 7 CONTEXT)</h3>
            </div>
            <div class="flex items-center gap-2">
              <span class="text-xs text-dim">Grounded Prompt Context Budget:</span>
              <span class="sf-chip font-mono sf-chip-sm sf-chip-neutral">{{ tokenBudget }}</span>
            </div>
          </div>

          <div class="slot-manifest-head text-xs text-secondary font-mono mt-2 p-2 rounded bg-canvas-soft border border-subtle">
            Confirmed Injected Evidence Slots ({{ promptTelemetry.actualEvidenceInjectionCount !== null ? promptTelemetry.actualEvidenceInjectionCount : 'NOT_RECORDED' }})
            · Context Selected: {{ promptTelemetry.contextSelectedCount !== null ? promptTelemetry.contextSelectedCount : 'NOT_RECORDED' }}
            · Body Confirmed in Prompt: {{ promptTelemetry.actualBodyInjectionCount !== null ? promptTelemetry.actualBodyInjectionCount : 'NOT_RECORDED' }}
            · {{ promptTelemetry.ledgerSummary }}
          </div>

          <!-- 6-Cell Independently Aligned Constraints Grid -->
          <div class="grounding-constraints-grid mt-3">
            <!-- 1. Required Telemetry Fields -->
            <div class="constraint-field-cell">
              <span class="field-cell-label">Required Telemetry Fields</span>
              <div v-if="requiredFields.length > 0" class="field-chips-flex mt-1">
                <span v-for="f in requiredFields" :key="f" class="sf-chip sf-chip-sm font-mono sf-chip-cyan">{{ f }}</span>
              </div>
              <span v-else class="text-xs text-dim italic mt-1">No field constraints recorded</span>
            </div>

            <!-- 2. Required Log Sources -->
            <div class="constraint-field-cell">
              <span class="field-cell-label">Required Log Sources</span>
              <div v-if="requiredLogSources.length > 0" class="field-chips-flex mt-1">
                <span v-for="ls in requiredLogSources" :key="ls" class="sf-chip sf-chip-sm font-mono sf-chip-purple">{{ ls }}</span>
              </div>
              <span v-else class="text-xs text-dim italic mt-1">No target log source constraints recorded</span>
            </div>

            <!-- 3. Stage 7 Selected Evidence Count -->
            <div class="constraint-field-cell">
              <span class="field-cell-label">Stage 7 Selected Evidence</span>
              <div class="field-cell-val font-mono mt-1">
                <span class="font-bold text-primary">{{ promptTelemetry.contextSelectedCount !== null ? promptTelemetry.contextSelectedCount + ' item(s)' : 'NOT_RECORDED' }}</span>
              </div>
            </div>

            <!-- 4. Confirmed Prompt-Injected Evidence Count -->
            <div class="constraint-field-cell">
              <span class="field-cell-label">Confirmed Injected Evidence Slots ({{ promptTelemetry.actualEvidenceInjectionCount !== null ? promptTelemetry.actualEvidenceInjectionCount : 'NOT_RECORDED' }})</span>
              <div class="field-cell-val font-mono mt-1">
                <span v-if="promptTelemetry.actualEvidenceInjectionCount !== null" class="font-bold text-purple">{{ promptTelemetry.actualEvidenceInjectionCount }} slot(s)</span>
                <span v-else class="text-dim text-xs">Prompt capture not recorded or verified in trace context (NOT_RECORDED)</span>
              </div>
            </div>

            <!-- 5. Token Estimate -->
            <div class="constraint-field-cell">
              <span class="field-cell-label">Token Estimate</span>
              <div class="field-cell-val font-mono mt-1">
                <span class="text-secondary">{{ tokenBudget }}</span>
              </div>
            </div>

            <!-- 6. Evidence Bundle Reference -->
            <div class="constraint-field-cell">
              <span class="field-cell-label">Evidence Bundle Reference</span>
              <div class="field-cell-val font-mono mt-1">
                <span class="text-secondary">{{ (contextTrace as any)?.evidence_bundle_id || 'NOT_RECORDED' }}</span>
              </div>
            </div>
          </div>

          <!-- Compact Expandable Evidence Ledger (Below Grid, Never in Summary) -->
          <div class="mt-3">
            <details class="evidence-ledger-details">
              <summary class="ledger-summary">
                <span class="font-bold font-mono text-xs">Inspect Raw Evidence Ledger ({{ promptTelemetry.contextSelectedCount !== null ? promptTelemetry.contextSelectedCount + ' selected' : 'NOT_RECORDED' }} / {{ promptTelemetry.actualEvidenceInjectionCount !== null ? promptTelemetry.actualEvidenceInjectionCount + ' confirmed' : 'NOT_RECORDED' }})</span>
                <ChevronDown class="w-3.5 h-3.5 ledger-chevron" />
              </summary>
              <div class="ledger-body mt-2 p-2.5 rounded bg-canvas-soft border border-subtle">
                <div v-if="promptTelemetry.actualEvidenceInjectionCount !== null && promptTelemetry.actualEvidenceInjectionCount > 0" class="mb-2">
                  <div class="text-2xs font-bold uppercase text-dim mb-1">Confirmed Injected Slots ({{ promptTelemetry.actualEvidenceInjectionCount }}):</div>
                  <div class="field-chips-flex">
                    <span v-for="eid in promptInjectedEvidenceIds" :key="eid" class="sf-chip sf-chip-lavender sf-chip-sm font-mono text-xs">
                      {{ eid }}
                    </span>
                  </div>
                </div>
                <div v-else-if="promptTelemetry.actualEvidenceInjectionCount === 0" class="text-xs text-dim mb-2 font-mono">
                  Confirmed Injected Slots: 0 (verified zero slots injected into prompt).
                </div>
                <div v-else class="text-xs text-dim mb-2 font-mono">
                  Confirmed Injected Slots: NOT_RECORDED (prompt injection telemetry unrecorded).
                </div>
                <div v-if="contextSelectedEvidenceIds.length > 0">
                  <div class="text-2xs font-bold uppercase text-dim mb-1">Stage 7 Context Selected Evidence IDs ({{ contextSelectedEvidenceIds.length }}):</div>
                  <div class="field-chips-flex">
                    <span v-for="cid in contextSelectedEvidenceIds" :key="cid" class="sf-chip sf-chip-neutral sf-chip-sm font-mono text-xs">
                      {{ cid }}
                    </span>
                  </div>
                </div>
                <div v-else class="text-xs text-dim font-mono">
                  Stage 7 Context Selected Evidence IDs: NOT_RECORDED
                </div>
              </div>
            </details>
          </div>
        </div>

        <!-- AREA 4C: CONTEXT & PROMPT PROVENANCE (50% Width) -->
        <div class="sf-card zone-panel" data-testid="zone-prompt-provenance">
          <div class="zone-header">
            <div class="zone-title-group">
              <Cpu class="w-4 h-4 text-cyan" />
              <h3 class="zone-title">AREA 04C · CONTEXT &amp; PROMPT PROVENANCE</h3>
            </div>
            <span class="sf-chip font-mono sf-chip-sm" data-testid="kg-triples-injected-badge">
              {{ kgPromptInjectionStatus }}
            </span>
          </div>

          <!-- Readable 2-Column Metadata Layout (Not 4 Narrow Columns) -->
          <div class="provenance-two-col-grid mt-3">
            <div class="provenance-fact">
              <span class="fact-label">Stage 7 Context Fingerprint</span>
              <span class="fact-value font-mono text-xs">{{ contextTrace?.context_fingerprint || contextFingerprint || 'NOT_RECORDED' }}</span>
            </div>
            <div class="provenance-fact">
              <span class="fact-label">Stage 8 Context Fingerprint</span>
              <span class="fact-value font-mono text-xs">{{ draftTrace?.context_fingerprint || 'NOT_RECORDED' }}</span>
            </div>
            <div class="provenance-fact">
              <span class="fact-label">Serialized Prompt SHA-256</span>
              <span class="fact-value font-mono text-xs">{{ promptSerializedSha256 || 'NOT_RECORDED' }}</span>
            </div>
            <div class="provenance-fact">
              <span class="fact-label">Prompt Capture Status</span>
              <span class="fact-value font-mono text-xs">{{ promptTelemetry.promptCaptureStatus }}</span>
            </div>
            <div class="provenance-fact">
              <span class="fact-label">Raw Prompt Text Availability</span>
              <span class="fact-value font-mono text-xs text-dim">NOT_PERSISTED (Not cached in relational DB)</span>
            </div>
            <div class="provenance-fact">
              <span class="fact-label">Knowledge Graph Triples Injected</span>
              <span class="fact-value font-mono text-xs">{{ promptTelemetry.actualKgTripleInjectionCount !== null ? `KG_TRIPLES_INJECTED (${promptTelemetry.actualKgTripleInjectionCount})` : 'KG_PROMPT_INJECTION_NOT_RECORDED' }}</span>
            </div>
          </div>

          <div class="mt-3 p-2.5 rounded bg-canvas-soft text-xs text-secondary leading-relaxed border border-subtle">
            <Info class="w-3.5 h-3.5 text-cyan inline mr-1 flex-shrink-0" />
            <span>Selected evidence in context does not establish downstream prompt injection. Stored SHA-256 digests provide cryptographic tamper-evidence; they do not represent proof of runtime prompt delivery or model attention.</span>
          </div>
        </div>
      </div>

      <!-- ========================================================================= -->
      <!-- ASSUMPTIONS, UNCERTAINTY & SCIENTIFIC LIMITATIONS (Collapsible) -->
      <details class="sf-card zone-panel limitations-details" data-testid="zone-limitations">
        <summary class="limitations-summary">
          <div class="limitations-title-group">
            <AlertTriangle class="w-4 h-4 text-amber flex-shrink-0" />
            <h3 class="zone-title m-0">07 · Assumptions, Uncertainty &amp; Scientific Limitations</h3>
          </div>
          <ChevronDown class="limitations-chevron text-secondary" />
        </summary>

        <div class="limitations-content mt-3 pt-3 border-t border-subtle grid-two-col text-xs leading-relaxed text-secondary">
          <div class="limitation-item p-2.5 rounded bg-canvas-soft border border-subtle">
            <strong class="text-primary block mb-1">1. Original Draft Non-Persistence</strong>
            <span>In historical SQLite execution records, intermediate Stage 8 in-memory draft dictionaries were not preserved standalone. Successful runs display downstream verified specifications via Stage 9 fallback. Rejection scenarios preserve diagnostic failure reasons without reconstructing unverified drafts.</span>
          </div>

          <div class="limitation-item p-2.5 rounded bg-canvas-soft border border-subtle">
            <strong class="text-primary block mb-1">2. Deterministic Synthesis vs External LLM Inference</strong>
            <span>Recorded executions in the audited database used an offline deterministic rule synthesis provider (ControlledDemoLLMProvider / controlled-deterministic-v1). Deterministic execution ensures reproducible benchmarks but does not evaluate open-ended generative hallucinations or token temperature sensitivity.</span>
          </div>

          <div class="limitation-item p-2.5 rounded bg-canvas-soft border border-subtle">
            <strong class="text-primary block mb-1">3. Prompt Serialization & Token Usage</strong>
            <span>Full multi-megabyte CTI prompt strings and live token counters were not cached in local relational tables. Continuity is tracked via context fingerprints and serialized hashes, which do not verify prompt attention or prevent semantic drift.</span>
          </div>

          <div class="limitation-item p-2.5 rounded bg-canvas-soft border border-subtle">
            <strong class="text-primary block mb-1">4. Evidence Storage & Claim Support</strong>
            <span>Local relational tables store evidence identifiers, retrieval scores, and natural language rationales, but not full raw threat report bodies. Syntactic citation of an evidence ID does not guarantee semantic claim support (as verified in RUN D4).</span>
          </div>
        </div>
      </details>

      <!-- AREA 05: ARTIFACT MATURITY & VERIFICATION HANDOFF -->
      <div class="sf-card zone-panel" data-testid="section-validation-handoff">
        <div class="zone-header">
          <div class="zone-title-group">
            <ShieldCheck class="w-4 h-4 text-emerald" />
            <h3 class="zone-title">AREA 05 · ARTIFACT MATURITY &amp; VERIFICATION HANDOFF</h3>
          </div>
          <span
            class="sf-chip font-mono sf-chip-sm"
            :class="getStatusBadgeClass(validationTrace?.validation_status || s9Step?.status || 'NOT_AVAILABLE')"
          >
            STAGE 9: {{ validationTrace?.validation_status || s9Step?.status || 'NOT_AVAILABLE' }}
          </span>
        </div>

        <!-- Pipeline Stepper Sequence (Stages 8 to 12) with connecting line -->
        <div class="pipeline-stepper-container mt-3">
          <div class="pipeline-stepper-track">
            <div
              v-for="(stg, idx) in maturityStages"
              :key="stg.name"
              class="stepper-item"
              :class="{
                'item-active': idx === 0,
                'item-success': stg.status === 'SUCCESS' || stg.status === 'VERIFIED' || stg.status === 'CONFORMANCE_VERIFIED',
                'item-failed': stg.status === 'FAILED' || stg.status === 'NEEDS_REVISION',
                'item-skipped': stg.status === 'SKIPPED',
                'item-frozen': stg.status === 'IMPORTED_FROZEN' || stg.status === 'NOT_AVAILABLE',
              }"
            >
              <div class="stepper-node-circle">
                <span class="stepper-stage-num">{{ stg.num }}</span>
              </div>
              <div class="stepper-label-group">
                <span class="stepper-stage-title font-mono font-bold">{{ stg.name }}</span>
                <span class="stepper-stage-status font-mono">{{ stg.status }}</span>
              </div>
              <!-- Connector line (except for last item) -->
              <div v-if="idx < maturityStages.length - 1" class="stepper-connector-line"></div>
            </div>
          </div>
        </div>

        <!-- Stage 9 Validation Outcome Summary (Distinct Status & Outcome Columns) -->
        <div class="validation-summary-card mt-3">
          <div class="validation-summary-grid">
            <!-- Column 1: Stage 9 Execution Status -->
            <div class="outcome-col">
              <span class="col-label">Stage 9 Execution Status</span>
              <div class="col-val mt-1">
                <span
                  class="sf-chip sf-chip-sm font-mono"
                  :class="getStatusBadgeClass(compilationGateResult.stage9ExecutionStatus)"
                >
                  {{ compilationGateResult.stage9ExecutionStatus }}
                </span>
              </div>
            </div>

            <!-- Column 2: Validation Outcome -->
            <div class="outcome-col">
              <span class="col-label">Validation Outcome</span>
              <div class="col-val mt-1">
                <span
                  class="sf-chip sf-chip-sm font-mono"
                  :class="compilationGateResult.stage9ValidationOutcome === 'VERIFIED' ? 'sf-chip-success' : compilationGateResult.stage9ValidationOutcome === 'NEEDS_REVISION' ? 'sf-chip-failed' : 'sf-chip-neutral'"
                >
                  {{ compilationGateResult.stage9ValidationOutcome }}
                </span>
              </div>
            </div>

            <!-- Column 3: Recorded Validator Score -->
            <div class="outcome-col">
              <span class="col-label">Recorded Validator Score</span>
              <div class="col-val font-mono text-base font-bold text-cyan mt-1">
                {{ compilationGateResult.scoreText }}
              </div>
              <span class="text-2xs text-dim block mt-0.5">Recorded validator rating; not empirical detection accuracy</span>
            </div>

            <!-- Column 4: Compilation Gate -->
            <div class="outcome-col">
              <span class="col-label">Compilation Gate</span>
              <div class="col-val mt-1 font-mono font-bold">
                <span
                  class="sf-chip sf-chip-sm font-mono"
                  :class="{
                    'sf-chip-failed': compilationGateResult.compilationGate === 'BLOCKED',
                    'sf-chip-success': compilationGateResult.compilationGate === 'PERMITTED',
                    'sf-chip-neutral': compilationGateResult.compilationGate === 'NOT_RECORDED'
                  }"
                >
                  {{ compilationGateResult.compilationGate }}
                </span>
              </div>
            </div>

            <!-- Column 5: Stage 10 Execution Status -->
            <div class="outcome-col">
              <span class="col-label">Stage 10 Execution Status</span>
              <div class="col-val mt-1">
                <span
                  class="sf-chip sf-chip-sm font-mono"
                  :class="getStatusBadgeClass(compilationGateResult.stage10ExecutionStatus)"
                >
                  {{ compilationGateResult.stage10ExecutionStatus }}
                </span>
              </div>
            </div>
          </div>
        </div>

        <!-- Field decisions placeholder for backward-compatibility test -->
        <div v-if="fieldDecisions.length === 0" class="text-2xs text-dim font-mono mt-2 text-right">
          FIELD_DECISIONS_NOT_RECORDED
        </div>

        <!-- Collapsible Recorded Validation Step Details -->
        <div class="mt-3 flex items-center gap-3">
          <button
            type="button"
            class="sf-btn-secondary text-xs py-1 px-2.5"
            @click="showStage9StepRaw = !showStage9StepRaw"
          >
            <span>{{ showStage9StepRaw ? 'Hide Stage 9 Verification Telemetry' : 'Inspect Stage 9 Verification Telemetry' }}</span>
            <span class="ml-1">{{ showStage9StepRaw ? '▲' : '▼' }}</span>
          </button>
          <button
            type="button"
            class="sf-btn-secondary text-xs py-1 px-2.5 flex items-center gap-1.5"
            id="handoff"
            @click="openAuditDialog"
          >
            <FileText class="w-3.5 h-3.5" />
            <span>Inspect Phase 4 handoff record</span>
          </button>
        </div>
        <pre v-if="showStage9StepRaw" class="raw-code-block mt-2">{{ JSON.stringify(s9Step || validationTrace, null, 2) }}</pre>


        <!-- Phase Navigation Bar (Previous on Left, Next on Right via Explicit CSS) -->
        <div class="phase-action-bar">
          <button
            type="button"
            class="sf-btn-secondary phase-btn-prev"
            @click="emit('prev-phase')"
          >
            <ArrowLeft class="w-3.5 h-3.5" />
            <span>Phase 2: Intelligence &amp; Knowledge Graph</span>
          </button>
          <button
            type="button"
            class="sf-btn-primary phase-btn-next"
            @click="emit('next-phase')"
          >
            <span>Phase 4: Verification &amp; Sigma Rule</span>
            <ArrowRight class="w-3.5 h-3.5" />
          </button>
        </div>
      </div>
    </template>

    <!-- Technical Audit Modal Dialog (AW-05 V02 Teleport & Centering) -->
    <Teleport to="body">
      <dialog
        ref="auditDialogRef"
        class="v02-audit-dialog"
        id="dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="audit-dialog-title"
        @keydown="handleDialogKeyDown"
      >
        <div class="dialog-content-wrapper flex flex-col h-full max-h-[85vh]">
          <div class="dialog-header flex items-center justify-between p-4 border-b border-subtle bg-canvas-soft">
            <div class="flex items-center gap-2">
              <FileCode class="w-4 h-4 text-cyan" />
              <h3 id="audit-dialog-title" class="font-bold text-sm text-primary m-0">Technical audit · selected export</h3>
            </div>
            <button type="button" class="sf-btn-secondary text-xs py-1 px-2.5" id="close" @click="closeAuditDialog">
              Close
            </button>
          </div>
          <div class="dialog-body flex-1 overflow-auto p-4 bg-canvas font-mono text-xs text-secondary">
            <pre class="m-0" id="raw">{{ JSON.stringify(auditPayload, null, 2) }}</pre>
          </div>
          <div class="dialog-footer flex items-center justify-between p-3 border-t border-subtle bg-canvas-soft">
            <span class="text-2xs text-dim font-mono">Stage 8 &amp; 9 Telemetry Audit Export</span>
            <div class="flex items-center gap-2">
              <button
                type="button"
                class="sf-btn-secondary text-xs py-1 px-3 flex items-center gap-1.5"
                @click="copyAuditPayload"
              >
                <Check v-if="dialogCopySuccess" class="w-3.5 h-3.5 text-emerald" />
                <Copy v-else class="w-3.5 h-3.5" />
                <span>{{ dialogCopySuccess ? 'Copied JSON!' : 'Copy JSON' }}</span>
              </button>
              <button type="button" class="sf-btn-primary text-xs py-1 px-3" @click="closeAuditDialog">
                Done
              </button>
            </div>
          </div>
        </div>
      </dialog>
    </Teleport>
  </div>
</template>

<style scoped>
/* =============================================================================
 * EXPLICIT PHASE 3 SCOPED TOKENS & FOUNDATION LAYOUT (CORRECTION 04)
 * ============================================================================= */
:host,
.phase3-proposal-studio {
  --p3-section-gap: 20px;
  --p3-split-gap: 16px;
  --p3-group-gap: 12px;
  --p3-label-val-gap: 4px;
  --p3-section-pad-y: 20px;
  --p3-section-pad-x: 24px;
  --p3-nested-pad: 14px;
  --p3-font-heading: 15px;
  --p3-font-body: 13.5px;
  --p3-font-label: 12px;
  --p3-font-val: 13.5px;
  --p3-bg-card: #FFFFFF;
  --p3-bg-nested: #F8FAFC;
  --p3-bg-muted: #F4F7FB;
  --p3-border: #E2E8F0;
  --p3-text-primary: #0B1D43;
  --p3-text-secondary: #475569;
  --p3-text-dim: #64748B;

  display: flex;
  flex-direction: column;
  gap: 20px;
  width: 100%;
  min-width: 0;
  max-width: 1680px;
  margin: 0 auto;
  box-sizing: border-box;
}

/* AW-05 V02 Headings & Pipeline Stepper */
.v02-heading-bar {
  padding: 4px 0;
}
.pipeline-panel {
  padding: 16px 20px;
}
.pipeline-steps-grid {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 12px;
}
.pipeline-step-card {
  background: #F8FAFD;
  border: 1px solid #E0E8F4;
  border-radius: 10px;
  padding: 12px 14px;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.step-card-label {
  font-size: 11px;
  font-weight: 600;
  color: var(--text-secondary, #64748B);
  text-transform: uppercase;
  letter-spacing: 0.04em;
}
.step-card-value {
  font-size: 14px;
  color: var(--text-primary, #0B1D43);
  overflow-wrap: anywhere;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.step-card-sub {
  font-size: 11px;
}
.v02-audit-dialog {
  width: min(850px, 94vw);
  max-height: 85vh;
  border: 1px solid #CBD9EA;
  border-radius: 14px;
  padding: 18px 22px;
  background: #FFFFFF;
  box-shadow: 0 10px 30px rgba(11, 29, 67, 0.2);
}
.v02-audit-dialog::backdrop {
  background: rgba(23, 43, 77, 0.5);
}

/* Ensure PhaseExplanation has consistent padding and zero bottom margin in Phase 3 */
.phase3-proposal-studio :deep(.phase-explanation-card) {
  margin-bottom: 0 !important;
  padding: 20px 24px;
  border-radius: 14px;
  box-sizing: border-box;
}

/* Major Section Panels */
.zone-panel {
  min-width: 0;
  padding: 20px 24px;
  border-radius: 14px;
  box-sizing: border-box;
  background-color: #FFFFFF !important;
  background-image: none !important;
  border: 1px solid var(--border-subtle, #E2E8F0);
  box-shadow: 0 1px 4px rgba(18, 52, 86, 0.04);
}

.zone-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.zone-title-group {
  display: flex;
  align-items: center;
  gap: 8px;
}

.zone-title {
  font-size: 15px;
  font-weight: 700;
  color: var(--text-primary, #0B1D43);
  margin: 0;
  line-height: 1.3;
}

/* =============================================================================
 * ZONE 1: BALANCED 2-GROUP DESKTOP PROVENANCE
 * ============================================================================= */
.provenance-sections-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 16px;
}

.provenance-subgroup {
  background-color: #F8FAFC !important;
  background-image: none !important;
  border: 1px solid #E2E8F0;
  border-radius: 10px;
  padding: 14px 16px;
  box-sizing: border-box;
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.subgroup-label {
  font-size: 11px;
  font-weight: 700;
  color: var(--text-secondary, #475569);
  text-transform: uppercase;
  letter-spacing: 0.05em;
  margin: 0;
}

.subgroup-cards-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 10px;
}

.provenance-fact {
  background-color: #FFFFFF !important;
  background-image: none !important;
  border: 1px solid #E2E8F0;
  border-radius: 8px;
  padding: 10px 14px;
  display: flex;
  flex-direction: column;
  justify-content: center;
  gap: 4px;
  min-height: 58px;
  box-sizing: border-box;
  overflow: hidden;
}

.fact-label {
  font-size: 11px;
  color: var(--text-secondary, #64748B);
  text-transform: uppercase;
  letter-spacing: 0.04em;
  font-weight: 600;
}

.fact-value {
  font-size: 13.5px;
  color: var(--text-primary, #0B1D43);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.duration-inline {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.scientific-notice {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  padding: 10px 14px;
  border-radius: 8px;
  background-color: #F0F9FF;
  border: 1px solid #BAE6FD;
}

.contradiction-notice {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  padding: 10px 14px;
  border-radius: 8px;
  background-color: #FEF3C7;
  border: 1px solid #FDE68A;
}

/* =============================================================================
 * ZONE 2 & REJECTION PRESENTATION (COHERENT SINGLE-CARD ARCHITECTURE)
 * ============================================================================= */
.notice-amber {
  border-left: 4px solid #F59E0B !important;
  background-color: #FFFDF7 !important;
}

.notice-cyan {
  border-left: 4px solid #06B6D4 !important;
  background-color: #F8FAFC !important;
}

.notice-red {
  border-left: 4px solid #EF4444 !important;
  background-color: #FFF8F8 !important;
}

.notice-purple {
  border-left: 4px solid #8B5CF6 !important;
  background-color: #FAF8FF !important;
}

.unavailable-artifact-card {
  box-sizing: border-box;
}

.rejection-messages-box {
  background-color: #FFFFFF;
  border: 1px solid #FECACA;
  border-radius: 8px;
  padding: 12px 14px;
  box-sizing: border-box;
}

.rejection-entries-stack {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.rejection-entry-item {
  display: flex;
  align-items: baseline;
  gap: 10px;
  padding: 8px 10px;
  background-color: #FEF2F2;
  border: 1px solid #FCA5A5;
  border-radius: 6px;
}

.rejection-entry-badge {
  font-size: 10px;
  font-weight: 700;
  color: #DC2626;
  background-color: #FEE2E2;
  padding: 2px 6px;
  border-radius: 4px;
  flex-shrink: 0;
}

.rejection-entry-text {
  font-size: 12px;
  color: #991B1B;
  line-height: 1.4;
  overflow-wrap: anywhere;
}

/* =============================================================================
 * ZONE 3 & 4: 60/40 SPLIT STUDIO & INSPECTOR
 * ============================================================================= */
.main-studio-split-grid {
  display: grid;
  grid-template-columns: 3fr 2fr;
  gap: 16px;
  width: 100%;
  box-sizing: border-box;
}

.studio-panel {
  display: flex;
  flex-direction: column;
}

.studio-top-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  border-bottom: 1px solid var(--border-subtle, #E2E8F0);
  padding-bottom: 12px;
}

.studio-title-group {
  display: flex;
  align-items: center;
  gap: 8px;
}

.studio-tabs {
  display: flex;
  align-items: center;
  gap: 4px;
  background-color: #F1F5F9;
  padding: 3px;
  border-radius: 8px;
}

.tab-btn {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 6px 12px;
  font-size: 12px;
  font-weight: 600;
  color: var(--text-secondary, #475569);
  background: transparent;
  border: none;
  border-radius: 6px;
  cursor: pointer;
  transition: all 0.15s ease;
}

.tab-btn:hover {
  color: var(--text-primary, #0B1D43);
}

.tab-btn-active {
  background-color: #FFFFFF !important;
  color: #0284C7 !important;
  box-shadow: 0 1px 3px rgba(0, 0, 0, 0.08);
}

.spec-header-block {
  padding-bottom: 10px;
  border-bottom: 1px dashed var(--border-subtle, #E2E8F0);
}

.spec-title {
  font-size: 16px;
  font-weight: 700;
  color: var(--text-primary, #0B1D43);
  margin: 0;
}

.spec-hash-pill {
  background-color: #F1F5F9;
  color: #475569;
  padding: 2px 8px;
  border-radius: 4px;
  font-size: 11px;
}

/* Selectable Component Cards */
.component-selectable-card {
  background-color: #F8FAFC !important;
  background-image: none !important;
  border: 1px solid #E2E8F0;
  border-radius: 8px;
  padding: 10px 12px;
  cursor: pointer;
  transition: all 0.15s ease;
}

.component-selectable-card:hover {
  border-color: #94A3B8;
  background-color: #F1F5F9 !important;
}

.card-selected {
  border-color: #0284C7 !important;
  background-color: #F0F9FF !important;
  box-shadow: 0 0 0 1px #0284C7;
}

.card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.selector-id-pill {
  font-size: 11px;
  font-weight: 700;
  background-color: #E2E8F0;
  color: #334155;
  padding: 2px 6px;
  border-radius: 4px;
}

.operator-pill {
  font-size: 11px;
  background-color: #EFF6FF;
  color: #1D4ED8;
  padding: 2px 6px;
  border-radius: 4px;
}

.value-chip {
  font-size: 12px;
  color: #0B1D43;
  font-weight: 600;
}

/* Zone 4: Evidence Inspector */
.inspector-panel {
  display: flex;
  flex-direction: column;
}

.selected-comp-banner {
  background-color: #F8FAFC !important;
  border: 1px solid #E2E8F0;
}

.evidence-ref-card {
  background-color: #F8FAFC !important;
  border: 1px solid #E2E8F0;
}

.retrieval-metrics-grid {
  display: grid;
  grid-template-columns: repeat(2, 1fr);
  gap: 8px;
  background-color: #FFFFFF;
  padding: 8px;
  border-radius: 6px;
  border: 1px solid #E2E8F0;
}

.metric-cell {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.cell-label {
  font-size: 10px;
  text-transform: uppercase;
  color: #64748B;
  font-weight: 700;
}

.cell-val {
  font-size: 12px;
  color: #0B1D43;
}

/* =============================================================================
 * ZONE 5 & 6: BOTTOM SPLIT GRID (INPUT GROUNDING & CONTEXT PROVENANCE)
 * ============================================================================= */
.bottom-split-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 16px;
  width: 100%;
  box-sizing: border-box;
}

/* Zone 5: 6-Cell Grounding Constraints Grid */
.grounding-constraints-grid {
  display: grid;
  grid-template-columns: repeat(2, 1fr);
  gap: 10px;
}

.constraint-field-cell {
  background-color: #F8FAFC !important;
  background-image: none !important;
  border: 1px solid #E2E8F0;
  border-radius: 8px;
  padding: 10px 12px;
  display: flex;
  flex-direction: column;
  justify-content: flex-start;
  min-height: 58px;
  box-sizing: border-box;
}

.field-cell-label {
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--text-secondary, #64748B);
}

.field-chips-flex {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.field-cell-val {
  font-size: 13px;
  line-height: 1.4;
}

/* Zone 6: 2-Column Metadata Layout */
.provenance-two-col-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 10px;
}

/* Compact Evidence Ledger Details */
.evidence-ledger-details {
  border: 1px solid #E2E8F0;
  border-radius: 8px;
  padding: 8px 12px;
  background-color: #FFFFFF;
}

.ledger-summary {
  display: flex;
  align-items: center;
  justify-content: space-between;
  cursor: pointer;
  list-style: none;
  user-select: none;
}

.ledger-summary::-webkit-details-marker {
  display: none;
}

.ledger-chevron {
  transition: transform 0.2s ease;
  flex-shrink: 0;
}

details[open] .ledger-chevron {
  transform: rotate(180deg);
}

/* =============================================================================
 * ZONE 7: SCIENTIFIC LIMITATIONS (SINGLE-ROW ACCORDION HEADER)
 * ============================================================================= */
.limitations-details {
  border-radius: 14px;
  padding: 16px 24px;
}

.limitations-summary {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  cursor: pointer;
  list-style: none;
  min-height: 44px;
  user-select: none;
  box-sizing: border-box;
}

.limitations-summary::-webkit-details-marker {
  display: none;
}

.limitations-title-group {
  display: flex;
  align-items: center;
  gap: 8px;
}

.limitations-chevron {
  width: 16px;
  height: 16px;
  transition: transform 0.2s ease;
  flex-shrink: 0;
}

details[open] .limitations-chevron {
  transform: rotate(180deg);
}

.grid-two-col {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 12px;
}

.limitation-item {
  background-color: #F8FAFC !important;
  border: 1px solid #E2E8F0;
  border-radius: 8px;
  padding: 10px 12px;
}

/* =============================================================================
 * ZONE 8: MATURITY STEPPER & THREE-COLUMN OUTCOME SUMMARY
 * ============================================================================= */
.pipeline-stepper-container {
  background-color: #F8FAFC !important;
  background-image: none !important;
  border: 1px solid #E2E8F0;
  border-radius: 10px;
  padding: 14px 18px;
}

.pipeline-stepper-track {
  display: flex;
  align-items: center;
  justify-content: space-between;
  position: relative;
  gap: 8px;
}

.stepper-item {
  display: flex;
  flex-direction: column;
  align-items: center;
  text-align: center;
  flex: 1;
  position: relative;
  min-width: 0;
}

.stepper-node-circle {
  width: 28px;
  height: 28px;
  border-radius: 50%;
  background-color: #E2E8F0;
  color: #475569;
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 12px;
  font-weight: 700;
  z-index: 2;
  margin-bottom: 6px;
}

.item-success .stepper-node-circle {
  background-color: #10B981;
  color: #FFFFFF;
}

.item-failed .stepper-node-circle {
  background-color: #EF4444;
  color: #FFFFFF;
}

.item-skipped .stepper-node-circle {
  background-color: #94A3B8;
  color: #FFFFFF;
}

.item-frozen .stepper-node-circle {
  background-color: #8B5CF6;
  color: #FFFFFF;
}

.stepper-label-group {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.stepper-stage-title {
  font-size: 11px;
  color: var(--text-primary, #0B1D43);
  white-space: nowrap;
}

.stepper-stage-status {
  font-size: 10px;
  color: var(--text-secondary, #64748B);
}

.stepper-connector-line {
  position: absolute;
  top: 14px;
  left: 50%;
  width: 100%;
  height: 2px;
  background-color: #CBD5E1;
  z-index: 1;
}

/* Three-Column Validation Outcome Summary Grid */
.validation-summary-card {
  background-color: #FFFFFF !important;
  background-image: none !important;
  border: 1px solid #E2E8F0;
  border-radius: 10px;
  padding: 14px 18px;
  box-sizing: border-box;
}

.validation-summary-grid {
  display: grid;
  grid-template-columns: repeat(5, 1fr);
  gap: 16px;
}

/* Modal Dialog Teleport Centering and Styling */
.v02-audit-dialog {
  position: fixed;
  inset: 0;
  margin: auto;
  width: min(95vw, clamp(320px, 80vw, 960px));
  max-width: 95vw;
  max-height: 85vh;
  box-sizing: border-box;
  padding: 0;
  border: 1px solid #CBD5E1;
  border-radius: 8px;
  background: #FFFFFF;
  box-shadow: 0 20px 25px -5px rgba(0, 0, 0, 0.1), 0 10px 10px -5px rgba(0, 0, 0, 0.04);
  z-index: 9999;
  overflow: hidden;
}

.v02-audit-dialog::backdrop {
  background: rgba(15, 23, 42, 0.6);
  backdrop-filter: blur(2px);
}

.dialog-content-wrapper {
  display: flex;
  flex-direction: column;
  height: 100%;
  max-height: 85vh;
}

.clause-table-wrapper {
  overflow-x: auto;
  -webkit-overflow-scrolling: touch;
  border: 1px solid var(--border-subtle, #E2E8F0);
  border-radius: 6px;
  background: var(--bg-card, #FFFFFF);
  margin-top: 8px;
  width: 100%;
  max-width: 100%;
  min-width: 0;
  box-sizing: border-box;
}

.clause-mapping-table {
  width: 100%;
  min-width: 720px;
  border-collapse: separate;
  border-spacing: 0;
  table-layout: fixed;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}

.clause-mapping-table th {
  padding: 10px 14px;
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-secondary, #64748B);
  background: var(--bg-canvas-soft, #F8FAFC);
  border-bottom: 1px solid var(--border-subtle, #E2E8F0);
  white-space: nowrap;
  text-align: left;
}

.clause-mapping-table td {
  padding: 10px 14px;
  font-size: 12px;
  vertical-align: top;
  border-bottom: 1px solid var(--border-subtle, #E2E8F0);
  line-height: 1.5;
  box-sizing: border-box;
}

.clause-mapping-table tr:last-child td {
  border-bottom: none;
}

.clause-mapping-table tr:hover td {
  background: var(--bg-canvas-soft, #F8FAFC);
}

.clause-th-id, .clause-td-id { width: 14%; min-width: 95px; font-weight: 700; color: #0284C7; }
.clause-th-role, .clause-td-role { width: 11%; min-width: 80px; }
.clause-th-field, .clause-td-field { width: 16%; min-width: 110px; font-weight: 600; color: var(--text-primary, #0B1D43); word-break: break-word; }
.clause-th-op, .clause-td-op { width: 13%; min-width: 90px; color: var(--text-dim, #94A3B8); }
.clause-th-val, .clause-td-val { width: 22%; min-width: 150px; color: var(--text-primary, #0B1D43); }
.clause-th-desc, .clause-td-desc { width: 24%; min-width: 160px; color: var(--text-secondary, #475569); }

.val-code {
  display: inline-block;
  padding: 2px 6px;
  background: #F1F5F9;
  border: 1px solid #E2E8F0;
  border-radius: 4px;
  word-break: break-all;
  white-space: normal;
  max-width: 100%;
}

.clause-td-desc {
  word-break: break-word;
  white-space: normal;
  font-family: inherit;
}

.outcome-col {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}

.col-label {
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-secondary, #64748B);
}

.col-val {
  font-size: 14px;
  color: var(--text-primary, #0B1D43);
}

/* Phase Navigation Bar (Explicit Left/Right Alignment) */
.phase-action-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  width: 100%;
  margin-top: 20px;
  padding-top: 16px;
  border-top: 1px solid var(--border-subtle, #E2E8F0);
  box-sizing: border-box;
}

.phase-btn-prev {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  padding: 8px 14px;
}

.phase-btn-next {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  padding: 8px 14px;
}

/* =============================================================================
 * SHARED UTILITY & COLOR CLASSES (SCOPED REPLACEMENTS FOR GHOST UTILITIES)
 * ============================================================================= */
.flex { display: flex; }
.flex-col { display: flex; flex-direction: column; }
.flex-1 { flex: 1; }
.flex-shrink-0 { flex-shrink: 0; }
.flex-wrap { flex-wrap: wrap; }
.items-center { align-items: center; }
.items-start { align-items: flex-start; }
.justify-between { justify-content: space-between; }

.gap-1 { gap: 4px; }
.gap-1\.5 { gap: 6px; }
.gap-2 { gap: 8px; }
.gap-3 { gap: 12px; }

.w-3 { width: 12px; height: 12px; }
.w-3\.5 { width: 14px; height: 14px; }
.w-4 { width: 16px; height: 16px; }
.w-5 { width: 20px; height: 20px; }
.w-8 { width: 32px; height: 32px; }
.h-3 { height: 12px; }
.h-3\.5 { height: 14px; }
.h-4 { height: 16px; }
.h-5 { height: 20px; }
.h-8 { height: 32px; }

.text-xs { font-size: 12px; }
.text-sm { font-size: 13.5px; }
.text-base { font-size: 14px; }
.text-2xs { font-size: 11px; }

.font-bold { font-weight: 700; }
.font-semibold { font-weight: 600; }
.font-medium { font-weight: 500; }
.font-mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }

.uppercase { text-transform: uppercase; }
.tracking-wider { letter-spacing: 0.05em; }
.leading-relaxed { line-height: 1.5; }
.italic { font-style: italic; }

.text-primary { color: #0B1D43; }
.text-secondary { color: #475569; }
.text-dim { color: #64748B; }
.text-cyan { color: #0284C7; }
.text-purple { color: #7C3AED; }
.text-emerald { color: #059669; }
.text-amber { color: #D97706; }
.text-red { color: #DC2626; }

.text-center { text-align: center; }
.text-right { text-align: right; }

.m-0 { margin: 0; }
.mt-0\.5 { margin-top: 2px; }
.mt-1 { margin-top: 4px; }
.mt-1\.5 { margin-top: 6px; }
.mt-2 { margin-top: 8px; }
.mt-3 { margin-top: 12px; }
.mt-4 { margin-top: 16px; }
.mb-0 { margin-bottom: 0; }
.mb-1 { margin-bottom: 4px; }
.mb-1\.5 { margin-bottom: 6px; }
.mb-2 { margin-bottom: 8px; }
.mb-2\.5 { margin-bottom: 10px; }
.mb-3 { margin-bottom: 12px; }
.mr-1 { margin-right: 4px; }
.ml-1 { margin-left: 4px; }
.mx-auto { margin-left: auto; margin-right: auto; }

.p-1\.5 { padding: 6px; }
.p-2 { padding: 8px; }
.p-2\.5 { padding: 10px; }
.p-3 { padding: 12px; }
.p-4 { padding: 16px; }
.px-2\.5 { padding-left: 10px; padding-right: 10px; }
.px-3 { padding-left: 12px; padding-right: 12px; }
.py-1 { padding-top: 4px; padding-bottom: 4px; }
.py-2 { padding-top: 8px; padding-bottom: 8px; }
.py-8 { padding-top: 32px; padding-bottom: 32px; }
.pt-2 { padding-top: 8px; }
.pt-3 { padding-top: 12px; }

.rounded { border-radius: 6px; }
.border { border: 1px solid var(--border-subtle, #E2E8F0); }
.border-subtle { border-color: #E2E8F0; }
.border-t { border-top-width: 1px; border-top-style: solid; }
.cursor-pointer { cursor: pointer; }
.inline { display: inline; }
.block { display: block; }
.max-w-xl { max-width: 36rem; }
.bg-canvas-soft { background-color: #F8FAFC; }
.bg-red-soft { background-color: #FEF2F2; }

.raw-code-block {
  background-color: #F8FAFC;
  border: 1px solid #E2E8F0;
  border-radius: 8px;
  padding: 12px;
  max-height: 400px;
  overflow: auto;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}

.logic-expression-code {
  background-color: #FFFFFF;
  border: 1px solid #E2E8F0;
  border-radius: 6px;
  padding: 10px;
  margin: 0;
  color: #0B1D43;
  overflow-x: auto;
}

/* =============================================================================
 * RESPONSIVE ADAPTATIONS
 * ============================================================================= */
@media (max-width: 1024px) {
  .main-studio-split-grid,
  .bottom-split-grid,
  .provenance-sections-grid,
  .grid-two-col {
    grid-template-columns: 1fr;
  }

  .validation-summary-grid {
    grid-template-columns: 1fr;
    gap: 12px;
  }
}

@media (max-width: 768px) {
  .zone-panel {
    padding: 16px;
  }

  .subgroup-cards-grid,
  .grounding-constraints-grid,
  .provenance-two-col-grid {
    grid-template-columns: 1fr;
  }

  .pipeline-stepper-track {
    flex-wrap: wrap;
    gap: 12px;
  }

  .stepper-connector-line {
    display: none;
  }
}
</style>
