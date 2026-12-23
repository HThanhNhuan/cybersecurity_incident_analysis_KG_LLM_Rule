<script setup lang="ts">
/**
 * Phase 4: Detection Verification & Sigma Rule Engineering (Canonical Stages 9–12).
 * Integrates the accepted AW-06 V02 7-Zone Scientific Information Architecture into
 * the production Vue demonstrator workspace.
 *
 * Scientific Contract Enforcement (C1–C8):
 * - C1: Canonical stage identity (Stage 9: SPEC_VERIFIED, Stage 10: RULE_COMPILED,
 *       Stage 11: RULE_VALIDATED, Stage 12: RULE_READY). Explicit alias mapping with conflict detection.
 *       Preserves legitimate 0 ms durations; rejects negative/malformed durations.
 * - C2: Confidence provenance & constraint identity. Separate recorded aggregate, factor telemetry,
 *       derived confidence, and static scoring methodology. Does NOT derive 0.0000 from FAILED stages.
 *       C1–C10 constraint statuses bound to authoritative criterion traces or derived failure diagnostics;
 *       never infers PASS merely because a violation is absent.
 * - C3: Transformation Explorer binds to actual investigation specification, AST alignments, and compiled YAML.
 *       Supports arbitrary selections/filters/operators. Explicit missing-data state when trace is absent.
 * - C4: Sourced directly from backend 5 conformance dimensions. Checks for partial/duplicate dimensions.
 *       Explicit distinction between offline AST validation and live SIEM query execution.
 * - C5: Artifact Integrity independently displays stored SHA-256, recomputed inline SHA-256, and physical
 *       file SHA-256. Valid 64-char hex validation; contradictory flag overrides blocked.
 * - C6: Zone 5 compact system-level methodology summary with expandable modal (bounded scrolling).
 * - C7: Stage 12 Rule Readiness gates Phase 5 handoff; displays 7 independent governance dimensions;
 *       permits read-only inspection of Phase 5 for blocked/ineligible runs while disabling execution.
 * - C8 & Sec 4: Monotonic request sequence guard with response-to-run ownership verification.
 */

import { ref, computed, watch } from 'vue';
import type { GenerationRunResponse } from '@/types/generation';
import type { RuleDetailResponse, ValidationRunResponse, TranslationRunResponse } from '@/types/rules';
import type {
  Stage9DiagnosticsResponse,
  SpecificationToSigmaTraceResponse,
  RuleConformanceEvidenceResponse,
  ArtifactIntegrityResponse,
  ScientificExperiment
} from '@/types/phase4';
import { phase4Service } from '@/services/phase4Service';
import canonicalConstraintsCatalog from '@/data/canonicalConstraints.json';
import scientificExperimentsCatalog from '@/data/scientificExperiments.json';

const props = defineProps<{
  run: GenerationRunResponse | null;
  rule: RuleDetailResponse | null;
  validations: ValidationRunResponse[] | null;
  translations: TranslationRunResponse[] | null;
  researchTrace?: Record<string, any> | null;
  e2Investigation?: Record<string, any> | null;
}>();

const emit = defineEmits<{
  (e: 'navigate-phase', phase: number): void;
  (e: 'toggle-audit'): void;
}>();

// ---------------------------------------------------------------------------
// Component State & Monotonic Request Sequence Guard (P0-C5 / Sec 4)
// ---------------------------------------------------------------------------
let currentRequestSeq = 0;

const loadingEvidence = ref(false);
const evidenceError = ref<string | null>(null);

// Live API evidence states (strictly cleared on run switch)
const stage9Diagnostics = ref<Stage9DiagnosticsResponse | null>(null);
const transformationTrace = ref<SpecificationToSigmaTraceResponse | null>(null);
const conformanceEvidence = ref<RuleConformanceEvidenceResponse | null>(null);
const artifactIntegrity = ref<ArtifactIntegrityResponse | null>(null);

// Interactive UI state
const selectedConstraintId = ref<string>('C1_ANTI_LEAKAGE');
const activePredicateId = ref<string | null>(null);
const copiedSpec = ref(false);
const copiedYaml = ref(false);
const copiedSpl = ref(false);
const copiedStoredHash = ref(false);
let copyTimeoutId: ReturnType<typeof setTimeout> | null = null;

function clearAllCopyFeedback() {
  if (copyTimeoutId) {
    clearTimeout(copyTimeoutId);
    copyTimeoutId = null;
  }
  copiedSpec.value = false;
  copiedYaml.value = false;
  copiedSpl.value = false;
  copiedStoredHash.value = false;
}

// Scoped DOM Element Refs for Code Panels
const specCodeContainerRef = ref<HTMLElement | null>(null);
const yamlCodeContainerRef = ref<HTMLElement | null>(null);
const splCodeContainerRef = ref<HTMLElement | null>(null);

// Invariant: when props.run and props.rule are both present, ownership must match (Sec 4)
const isOwnershipMismatch = computed(() => {
  if (props.run?.id && props.rule?.generation_run_id) {
    return props.run.id !== props.rule.generation_run_id;
  }
  return false;
});

// Dialog Modal State
const activeExperimentModal = ref<ScientificExperiment | null>(null);
const evalGateModalOpen = ref(false);

// ---------------------------------------------------------------------------
// Investigation Isolation Watcher (Sec 4)
// ---------------------------------------------------------------------------
watch(
  () => props.run?.id,
  (newRunId) => {
    resetStateAndFetch(newRunId);
  },
  { immediate: true }
);

function resetStateAndFetch(runId?: string | null) {
  const seq = ++currentRequestSeq;

  // Immediately clear all evidence states
  stage9Diagnostics.value = null;
  transformationTrace.value = null;
  conformanceEvidence.value = null;
  artifactIntegrity.value = null;

  // Reset interactive selections and UI dialogs
  activePredicateId.value = null;
  selectedConstraintId.value = 'C1_ANTI_LEAKAGE';
  evidenceError.value = null;
  clearAllCopyFeedback();
  activeExperimentModal.value = null;
  evalGateModalOpen.value = false;

  if (!runId) {
    loadingEvidence.value = false;
    return;
  }

  fetchPhase4Evidence(runId, seq);
}

async function fetchPhase4Evidence(runId: string, seq: number) {
  loadingEvidence.value = true;
  evidenceError.value = null;

  try {
    const [st9Res, traceRes, confRes, integRes] = await Promise.allSettled([
      phase4Service.getStage9Diagnostics(runId),
      phase4Service.getRunTransformationTrace(runId),
      phase4Service.getRunConformanceEvidence(runId),
      phase4Service.getRunRuleIntegrity(runId),
    ]);

    // Discard stale responses if newer investigation was loaded in the meantime
    if (seq !== currentRequestSeq) {
      return;
    }

    // Response ownership verification: ensure payloads match active run ID (Sec 4)
    if (st9Res.status === 'fulfilled' && st9Res.value) {
      const val = st9Res.value;
      if (!val.generation_run_id || val.generation_run_id === runId) {
        stage9Diagnostics.value = val;
      }
    }
    if (traceRes.status === 'fulfilled' && traceRes.value) {
      const val = traceRes.value;
      if (!val.generation_run_id || val.generation_run_id === runId) {
        transformationTrace.value = val;
      }
    }
    if (confRes.status === 'fulfilled' && confRes.value) {
      const val = confRes.value;
      if (!val.generation_run_id || val.generation_run_id === runId) {
        conformanceEvidence.value = val;
      }
    }
    if (integRes.status === 'fulfilled' && integRes.value) {
      const val = integRes.value;
      if (!val.generation_run_id || val.generation_run_id === runId) {
        artifactIntegrity.value = val;
      }
    }

    // Report partial endpoint errors if any occurred
    const failedEndpoints: string[] = [];
    if (st9Res.status === 'rejected') failedEndpoints.push('Stage 9 Diagnostics');
    if (traceRes.status === 'rejected') failedEndpoints.push('Transformation Trace');
    if (confRes.status === 'rejected') failedEndpoints.push('Conformance Evidence');
    if (integRes.status === 'rejected') failedEndpoints.push('Rule Integrity');

    if (failedEndpoints.length > 0) {
      evidenceError.value = `Partial endpoint unavailable: ${failedEndpoints.join(', ')}`;
    }

    // Select first failed constraint if present
    if (stage9Diagnostics.value?.derived_constraint_diagnostics?.length) {
      const firstFailed = stage9Diagnostics.value.derived_constraint_diagnostics[0].constraint_id;
      if (firstFailed) {
        selectedConstraintId.value = firstFailed;
      }
    }
  } catch (err: any) {
    if (seq === currentRequestSeq) {
      evidenceError.value = err?.message || 'Failed to load Phase 4 evidence endpoints.';
    }
  } finally {
    if (seq === currentRequestSeq) {
      loadingEvidence.value = false;
    }
  }
}

// ---------------------------------------------------------------------------
// Zone 0: Deterministic Stage Progression & Canonical Lifecycle (C1)
// ---------------------------------------------------------------------------
interface PipelineStageNode {
  number: number;
  id: string;
  name: string;
  canonical_name: string;
  matched_step_name: string | null;
  status: 'SUCCESS' | 'FAILED' | 'SKIPPED' | 'NOT_RECORDED';
  duration_ms: number | null;
  error?: string | null;
  alias_conflict: boolean;
}

const pipelineStages = computed<PipelineStageNode[]>(() => {
  const steps = props.run?.steps || [];

  // Canonical stage resolver with explicit alias mapping and conflict detection (C1)
  const getStepData = (stepNumber: number, canonicalName: string, aliases: string[] = []) => {
    // 1. Exact canonical name match
    const exactNameMatch = steps.find((s: any) => {
      const n = s.stage_name || s.step_name;
      return n && String(n).trim().toUpperCase() === canonicalName;
    });

    // 2. Alias match
    const aliasMatches = steps.filter((s: any) => {
      const n = s.stage_name || s.step_name;
      return n && aliases.includes(String(n).trim().toUpperCase());
    });

    // 3. Step order match
    const orderMatch = steps.find((s: any) => s.step_order === stepNumber);

    let matchedStep: any = exactNameMatch;
    let aliasConflict = false;

    if (!matchedStep) {
      if (aliasMatches.length > 0) {
        matchedStep = aliasMatches[0];
        if (orderMatch && orderMatch !== matchedStep) {
          aliasConflict = true;
        }
      } else if (orderMatch) {
        matchedStep = orderMatch;
      }
    } else {
      if (orderMatch && orderMatch !== exactNameMatch) {
        aliasConflict = true;
      }
    }

    if (!matchedStep) {
      return { status: 'NOT_RECORDED' as const, duration_ms: null, error: null, matched_step_name: null, alias_conflict: false };
    }

    const rawStatus = String(matchedStep.status || '').toUpperCase();
    let normStatus: 'SUCCESS' | 'FAILED' | 'SKIPPED' | 'NOT_RECORDED' = 'NOT_RECORDED';
    if (rawStatus === 'SUCCESS' || rawStatus === 'COMPLETED' || rawStatus === 'PASSED') normStatus = 'SUCCESS';
    else if (rawStatus === 'FAILED' || rawStatus === 'ERROR') normStatus = 'FAILED';
    else if (rawStatus === 'SKIPPED') normStatus = 'SKIPPED';

    // Validate finite non-negative duration and preserve legitimate 0 ms
    let duration: number | null = null;
    if (typeof matchedStep.duration_ms === 'number' && Number.isFinite(matchedStep.duration_ms) && matchedStep.duration_ms >= 0) {
      duration = matchedStep.duration_ms;
    }

    return {
      status: normStatus,
      duration_ms: duration,
      error: matchedStep.error_message || null,
      matched_step_name: matchedStep.step_name || null,
      alias_conflict: aliasConflict,
    };
  };

  let st9 = getStepData(9, 'SPEC_VERIFIED', ['SPECIFICATION_VERIFIED']);
  let st10 = getStepData(10, 'RULE_COMPILED', ['SIGMA_RULE_GENERATED', 'COMPILATION_COMPLETED']);
  let st11 = getStepData(11, 'RULE_VALIDATED', ['VALIDATED', 'RULE_VALIDATION_COMPLETED']);
  let st12 = getStepData(12, 'RULE_READY', ['PROMOTED', 'RULE_PROMOTED']);

  // Downstream failure cascade: if an upstream stage failed, unrecorded downstream stages must be SKIPPED (C1)
  if (st9.status === 'FAILED') {
    if (st10.status === 'NOT_RECORDED') st10.status = 'SKIPPED';
    if (st11.status === 'NOT_RECORDED') st11.status = 'SKIPPED';
    if (st12.status === 'NOT_RECORDED') st12.status = 'SKIPPED';
  }
  if (st10.status === 'FAILED') {
    if (st11.status === 'NOT_RECORDED') st11.status = 'SKIPPED';
    if (st12.status === 'NOT_RECORDED') st12.status = 'SKIPPED';
  }
  if (st11.status === 'FAILED') {
    if (st12.status === 'NOT_RECORDED') st12.status = 'SKIPPED';
  }

  return [
    { number: 9, id: 'st9', name: 'Stage 9 · Spec Verification', canonical_name: 'SPEC_VERIFIED', ...st9 },
    { number: 10, id: 'st10', name: 'Stage 10 · Rule Compilation', canonical_name: 'RULE_COMPILED', ...st10 },
    { number: 11, id: 'st11', name: 'Stage 11 · Rule Validation', canonical_name: 'RULE_VALIDATED', ...st11 },
    { number: 12, id: 'st12', name: 'Stage 12 · Rule Ready', canonical_name: 'RULE_READY', ...st12 },
  ];
});

// ---------------------------------------------------------------------------
// Zone 1: Constraint Verification Studio & Confidence Provenance (C2)
// ---------------------------------------------------------------------------
const canonicalConstraints = computed(() => {
  return canonicalConstraintsCatalog;
});

const activeConstraint = computed(() => {
  return canonicalConstraints.value.find(c => c.constraint_id === selectedConstraintId.value) || canonicalConstraints.value[0];
});

const isStage9Failed = computed(() => {
  const st9 = pipelineStages.value.find(s => s.number === 9);
  return st9?.status === 'FAILED';
});

// Distinguish recorded gate decision from derived policy decision (C2)
const gateDecisionBadge = computed(() => {
  if (stage9Diagnostics.value?.compilation_gate_decision) {
    const dec = stage9Diagnostics.value.compilation_gate_decision.toUpperCase();
    if (dec === 'PERMITTED') return { text: 'RECORDED GATE: PERMITTED', class: 'badge-pass' };
    if (dec === 'BLOCKED') return { text: 'RECORDED GATE: BLOCKED', class: 'badge-fail' };
    if (dec === 'SKIPPED') return { text: 'GATE SKIPPED', class: 'badge-neutral' };
  }
  const st9 = pipelineStages.value.find(s => s.number === 9);
  if (st9?.status === 'SKIPPED') {
    return { text: 'GATE SKIPPED', class: 'badge-neutral' };
  }
  if (isStage9Failed.value) {
    return { text: 'DERIVED GATE: BLOCKED', class: 'badge-fail' };
  }
  if (st9?.status === 'SUCCESS') {
    return { text: 'DERIVED GATE: PERMITTED', class: 'badge-pass' };
  }
  return { text: 'GATE NOT_RECORDED', class: 'badge-neutral' };
});

const confidenceBranchBadge = computed(() => {
  const st9 = pipelineStages.value.find(s => s.number === 9);
  if (st9?.status === 'SKIPPED') {
    return { text: 'SKIPPED', class: 'badge-neutral' };
  }
  // Source-authoritative exact enum handling (P1: no substring matching, no numeric threshold inference)
  const rawBranch = stage9Diagnostics.value?.confidence_formula_branch;
  if (typeof rawBranch === 'string') {
    const b = rawBranch.trim().toUpperCase();
    if (b === 'VERIFIED') return { text: 'VERIFIED BRANCH', class: 'badge-pass' };
    if (b === 'REJECTED') return { text: 'REJECTED BRANCH', class: 'badge-fail' };
    if (b === 'NEEDS_REVISION') return { text: 'NEEDS_REVISION BRANCH', class: 'badge-warn' };
    if (b === 'SKIPPED') return { text: 'SKIPPED', class: 'badge-neutral' };
  }
  return { text: 'BRANCH NOT_RECORDED', class: 'badge-neutral' };
});

// Never derive 0.0000 from FAILED stage unless explicitly recorded as 0.0000 (C2)
const recordedConfidenceDisplay = computed(() => {
  const conf = stage9Diagnostics.value?.recorded_validated_confidence;
  if (typeof conf === 'number' && Number.isFinite(conf) && conf >= 0.0 && conf <= 1.0) {
    return conf.toFixed(4);
  }
  const st9 = pipelineStages.value.find(s => s.number === 9);
  if (st9?.status === 'SKIPPED') return 'SKIPPED';
  if (st9?.status === 'FAILED') return 'NOT_RECORDED (FAILED)';
  return 'NOT_RECORDED';
});

// Derived confidence renders N/A when telemetry is missing
const derivedConfidenceDisplay = computed(() => {
  const conf = stage9Diagnostics.value?.recalculated_validated_confidence;
  if (typeof conf === 'number' && Number.isFinite(conf) && conf >= 0.0 && conf <= 1.0) {
    return conf.toFixed(4);
  }
  return 'N/A';
});

// Factor Telemetry Decomposition (C2): Selection (0.40), Technique (0.30), Logsource (0.20), Evidence (0.10)
const factorTelemetry = computed(() => {
  const trace = stage9Diagnostics.value?.confidence_trace;
  if (trace && typeof trace === 'object' && trace.formula_branch && typeof trace.sel_score === 'number') {
    return {
      available: true,
      branch: trace.formula_branch,
      sel_score: trace.sel_score.toFixed(4),
      tech_score: typeof trace.tech_score === 'number' ? trace.tech_score.toFixed(4) : (trace.tech_score ?? 'null'),
      log_score: typeof trace.log_score === 'number' ? trace.log_score.toFixed(4) : (trace.log_score ?? 'null'),
      ev_score: typeof trace.ev_score === 'number' ? trace.ev_score.toFixed(4) : (trace.ev_score ?? 'null'),
      raw_score: typeof trace.raw_score === 'number' ? trace.raw_score.toFixed(4) : (trace.raw_score ?? 'null'),
      clamped_score: typeof trace.clamped_score === 'number' ? trace.clamped_score.toFixed(4) : (trace.clamped_score ?? 'null'),
    };
  }
  return {
    available: false,
    branch: stage9Diagnostics.value?.confidence_formula_branch || null,
    sel_score: null,
    tech_score: null,
    log_score: null,
    ev_score: null,
    raw_score: null,
    clamped_score: null,
  };
});

function getConstraintExecutionStatus(cid: string): {
  status: 'PASS' | 'FAIL' | 'NOT_RECORDED' | 'NOT_EXECUTED';
  class: string;
  provenance: string;
  reason: string;
  failure_type?: string | null;
} {
  // 1. Authoritative criterion traces
  const traces = stage9Diagnostics.value?.criterion_traces;
  if (Array.isArray(traces) && traces.length > 0) {
    const trace = traces.find((t: any) => t.constraint_id === cid);
    if (trace) {
      const st = String(trace.status || '').toUpperCase();
      if (st === 'PASS') {
        return { status: 'PASS', class: 'badge-pass', provenance: 'AUTHORITATIVE_CRITERION_TRACE', reason: trace.reason || 'Constraint requirement satisfied.' };
      }
      if (st === 'FAIL') {
        return { status: 'FAIL', class: 'badge-fail', provenance: 'AUTHORITATIVE_CRITERION_TRACE', reason: trace.reason || 'Constraint violation detected.', failure_type: trace.failure_type };
      }
      if (st === 'NOT_EXECUTED') {
        return { status: 'NOT_EXECUTED', class: 'badge-neutral', provenance: 'AUTHORITATIVE_CRITERION_TRACE', reason: trace.reason || 'Check not executed.' };
      }
    }
  }

  // 2. Derived failure diagnostics
  if (stage9Diagnostics.value?.derived_constraint_diagnostics?.length) {
    const failure = stage9Diagnostics.value.derived_constraint_diagnostics.find(d => d.constraint_id === cid);
    if (failure) {
      return {
        status: 'FAIL',
        class: 'badge-fail',
        provenance: 'DERIVED_DIAGNOSTIC',
        reason: failure.extracted_message || failure.decision || 'Constraint violation detected.',
        failure_type: failure.evidence_tag || null,
      };
    }
  }

  // 3. Stage 9 skipped upstream
  const st9 = pipelineStages.value.find(s => s.number === 9);
  if (st9?.status === 'SKIPPED') {
    return { status: 'NOT_EXECUTED', class: 'badge-neutral', provenance: 'STAGE_SKIPPED', reason: 'Stage 9 verification was skipped upstream.' };
  }

  // 4. Never infer PASS merely because violation is absent! (C2)
  return {
    status: 'NOT_RECORDED',
    class: 'badge-neutral',
    provenance: 'HISTORICAL_AGGREGATE_UNRECORDED',
    reason: 'Individual constraint outcome was not recorded in historical telemetry.'
  };
}

// ---------------------------------------------------------------------------
// Zone 2: Interactive Transformation Explorer (C3)
// ---------------------------------------------------------------------------
const predicateAlignments = computed<any[]>(() => {
  if (transformationTrace.value?.predicate_alignments) {
    return transformationTrace.value.predicate_alignments;
  }
  return [];
});

const isTraceAvailable = computed(() => {
  return Boolean(
    transformationTrace.value &&
    (transformationTrace.value.predicate_alignments?.length ||
     transformationTrace.value.sigma_yaml ||
     transformationTrace.value.specification_title ||
     transformationTrace.value.boolean_condition_comparison?.raw_specification_condition ||
     transformationTrace.value.boolean_condition_comparison?.sigma_rule_condition)
  );
});

const booleanConditionDisplay = computed(() => {
  const comp = transformationTrace.value?.boolean_condition_comparison;
  if (comp?.raw_specification_condition || comp?.sigma_rule_condition) {
    return comp.raw_specification_condition || comp.sigma_rule_condition;
  }
  return 'NOT_RECORDED';
});

const isConditionPreserved = computed(() => {
  return Boolean(transformationTrace.value?.boolean_condition_comparison?.condition_preserved);
});

const specificationTitle = computed(() => {
  return (
    transformationTrace.value?.specification_title ||
    props.run?.detection_specification?.title ||
    'Untitled Specification'
  );
});

const rawSpecJson = computed(() => {
  if (props.run?.detection_specification) {
    return JSON.stringify(props.run.detection_specification, null, 2);
  }
  return '// Specification unpersisted or unavailable for this run';
});

const rawSigmaYaml = computed(() => {
  if (props.rule?.sigma_yaml) {
    return props.rule.sigma_yaml;
  }
  if (transformationTrace.value?.sigma_yaml) {
    return transformationTrace.value.sigma_yaml;
  }
  return '# No rule generated for this run';
});

const rawSplQuery = computed(() => {
  if (props.translations && props.translations.length > 0) {
    const splTrans = props.translations.find((t: any) => (t.target_backend || '').toLowerCase().includes('splunk'));
    if (splTrans?.query_text) return splTrans.query_text;
  }
  if (conformanceEvidence.value?.translated_query) {
    return conformanceEvidence.value.translated_query;
  }
  if (transformationTrace.value?.translated_spl) {
    return transformationTrace.value.translated_spl;
  }
  return '# No Splunk SPL translation recorded for this rule';
});

function escapeRegExp(string: string): string {
  return string.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function escapeHtml(str: string): string {
  return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function selectPredicate(pid: string) {
  if (activePredicateId.value === pid) {
    activePredicateId.value = null;
  } else {
    activePredicateId.value = pid;
    setTimeout(() => {
      [specCodeContainerRef.value, yamlCodeContainerRef.value, splCodeContainerRef.value].forEach(container => {
        if (!container) return;
        const mark = container.querySelector('.code-mark.active') as HTMLElement | null;
        if (mark) {
          mark.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        }
      });
    }, 50);
  }
}

function clearPredicateHighlight() {
  activePredicateId.value = null;
}

// Highlight both selection_id and filter_id without substring collision (C3)
const renderedSpecHtml = computed(() => {
  const jsonStr = rawSpecJson.value;
  let escaped = escapeHtml(jsonStr);

  if (!activePredicateId.value) return escaped;

  const selId = activePredicateId.value;
  const targetSelStr = `&quot;selection_id&quot;: &quot;${escapeHtml(selId)}&quot;`;
  const targetFltStr = `&quot;filter_id&quot;: &quot;${escapeHtml(selId)}&quot;`;

  if (escaped.includes(targetSelStr)) {
    escaped = escaped.replace(targetSelStr, `<mark class="code-mark active">${targetSelStr}</mark>`);
  } else if (escaped.includes(targetFltStr)) {
    escaped = escaped.replace(targetFltStr, `<mark class="code-mark active">${targetFltStr}</mark>`);
  }
  return escaped;
});

const renderedYamlHtml = computed(() => {
  const yamlStr = rawSigmaYaml.value;
  let escaped = escapeHtml(yamlStr);

  if (!activePredicateId.value) return escaped;

  const selId = activePredicateId.value;
  const escapedTarget = escapeHtml(`${selId}:`);
  const safeRegexStr = `(^|\\n)([ \\t]*)(${escapeRegExp(escapedTarget)})`;
  const regex = new RegExp(safeRegexStr, 'g');
  escaped = escaped.replace(regex, `$1$2<mark class="code-mark active">$3</mark>`);
  return escaped;
});

const renderedSplHtml = computed(() => {
  const splStr = rawSplQuery.value;
  let escaped = escapeHtml(splStr);

  if (!activePredicateId.value) return escaped;

  const alignment = predicateAlignments.value.find(p => p.component_id === activePredicateId.value);
  if (alignment?.aligned_spl_token) {
    const rawToken = alignment.aligned_spl_token;
    const escToken = escapeHtml(rawToken);
    if (escaped.includes(escToken)) {
      escaped = escaped.replace(escToken, `<mark class="code-mark active">${escToken}</mark>`);
    }
  }
  return escaped;
});

// ---------------------------------------------------------------------------
// Zone 3: External Conformance Suite (C4)
// ---------------------------------------------------------------------------
const conformanceDimensions = computed<any[]>(() => {
  if (conformanceEvidence.value?.dimensions?.length) {
    return conformanceEvidence.value.dimensions;
  }
  return [];
});

const conformanceOverallBadge = computed(() => {
  if (conformanceEvidence.value?.conformance_status) {
    const s = conformanceEvidence.value.conformance_status.toUpperCase();
    const dims = conformanceDimensions.value;

    const dimNums = dims.map(d => d.dimension_number);
    const hasDuplicates = new Set(dimNums).size !== dimNums.length;
    const passedCount = dims.filter(d => d.status === 'PASS').length;

    if (s === 'PASS' || s === 'VERIFIED') {
      if (hasDuplicates || dims.length < 5) {
        return { text: `${passedCount} / ${dims.length} EVALUATED (PARTIAL/DUPLICATE)`, class: 'badge-warn' };
      }
      if (passedCount === 5 && dims.length === 5) {
        return { text: '5 / 5 DIMENSIONS VERIFIED', class: 'badge-pass' };
      }
      return { text: `${passedCount} / ${dims.length} DIMENSIONS PASSED`, class: 'badge-warn' };
    }
    if (s === 'FAIL' || s === 'FAILED') return { text: 'CONFORMANCE FAILED', class: 'badge-fail' };
    return { text: s, class: 'badge-neutral' };
  }

  const st11 = pipelineStages.value.find(s => s.number === 11);
  if (st11?.status === 'SUCCESS') return { text: 'STAGE 11 SUCCESS (DIMENSIONS PENDING)', class: 'badge-neutral' };
  if (st11?.status === 'FAILED') return { text: 'STAGE 11 FAILED', class: 'badge-fail' };
  if (st11?.status === 'SKIPPED') return { text: 'CONFORMANCE SKIPPED', class: 'badge-neutral' };
  return { text: 'NOT_RECORDED', class: 'badge-neutral' };
});

const recordedStage11Duration = computed(() => {
  const st11 = pipelineStages.value.find(s => s.number === 11);
  if (st11?.duration_ms != null) {
    return `${st11.duration_ms} ms (Recorded Runtime)`;
  }
  return 'NOT_RECORDED';
});

// ---------------------------------------------------------------------------
// Zone 4: Cryptographic Provenance & Artifact Integrity (C5)
// ---------------------------------------------------------------------------
const storedSha256 = computed(() => {
  const hash = artifactIntegrity.value?.stored_sha256 || props.rule?.artifact_sha256;
  if (!hash) return 'NOT_RECORDED';
  if (!isValidSha256(hash)) return 'MALFORMED (NON-SHA256)';
  return hash;
});

const recomputedSha256 = computed(() => {
  const hash = artifactIntegrity.value?.inline_yaml_integrity?.recomputed_sha256;
  if (!hash) return 'NOT_RECORDED';
  if (!isValidSha256(hash)) return 'MALFORMED (NON-SHA256)';
  return hash;
});

const isValidSha256 = (hash?: string | null): hash is string => {
  return typeof hash === 'string' && /^[a-f0-9]{64}$/i.test(hash.trim());
};

const isInlineIntegrityVerified = computed(() => {
  const stored = storedSha256.value;
  const recomputed = recomputedSha256.value;

  if (!isValidSha256(stored) || !isValidSha256(recomputed)) {
    return false;
  }

  // Strict digest equality: hash_match flag MUST NOT silently override contradictory values! (C5)
  if (stored.toLowerCase() !== recomputed.toLowerCase()) {
    return false;
  }

  return true;
});

const isPhysicalFileVerified = computed(() => {
  const phys = artifactIntegrity.value?.physical_artifact_integrity;
  if (!phys || !phys.physical_file_exists) return false;
  const stored = storedSha256.value;
  const physHash = phys.recomputed_sha256;
  if (!isValidSha256(stored) || !isValidSha256(physHash)) return false;
  return stored.toLowerCase() === physHash.toLowerCase();
});

const integrityOverallBadge = computed(() => {
  const stored = storedSha256.value;
  const recomputed = recomputedSha256.value;
  const hasValidStored = isValidSha256(stored);
  const hasValidRecomputed = isValidSha256(recomputed);

  if (stored === 'MALFORMED (NON-SHA256)' || recomputed === 'MALFORMED (NON-SHA256)') {
    return { text: 'DIGEST UNVERIFIED', class: 'badge-warn' };
  }

  // If both digests are present and differ -> STRICT MISMATCH
  if (hasValidStored && hasValidRecomputed && stored.toLowerCase() !== recomputed.toLowerCase()) {
    return { text: 'DIGEST MISMATCH', class: 'badge-fail' };
  }

  // Check physical error or root violation
  const phys = artifactIntegrity.value?.physical_artifact_integrity;
  if (phys?.error && phys.error.includes('Disallowed path')) {
    return { text: 'DISALLOWED_STORAGE_ROOT', class: 'badge-fail' };
  }

  if (artifactIntegrity.value?.overall_integrity_status) {
    const s = artifactIntegrity.value.overall_integrity_status;
    if (s === 'VERIFIED_MATCH' && isInlineIntegrityVerified.value) {
      return { text: 'INTEGRITY VERIFIED', class: 'badge-pass' };
    }
    if (s === 'MISMATCH') return { text: 'DIGEST MISMATCH', class: 'badge-fail' };
    if (s === 'MISSING_STORED_HASH') return { text: 'MISSING STORED HASH', class: 'badge-warn' };
    if (s === 'MISSING_ARTIFACT') return { text: 'MISSING ARTIFACT', class: 'badge-warn' };
    if (s === 'NOT_APPLICABLE') return { text: 'NOT_APPLICABLE', class: 'badge-neutral' };
    return { text: s, class: 'badge-neutral' };
  }

  if (!props.rule) return { text: 'UNPERSISTED DRAFT', class: 'badge-neutral' };
  if (isInlineIntegrityVerified.value) return { text: 'INTEGRITY VERIFIED', class: 'badge-pass' };
  return { text: 'INTEGRITY UNVERIFIED', class: 'badge-warn' };
});

const ruleVersionDisplay = computed(() => {
  if (props.rule?.version) return `v${props.rule.version}`;
  return 'N/A (No rule generated)';
});

// ---------------------------------------------------------------------------
// Zone 5: Controlled Scientific Experiments & Research Methodology (C6)
// ---------------------------------------------------------------------------
const scientificExperiments = computed<ScientificExperiment[]>(() => {
  return scientificExperimentsCatalog;
});

function openExperimentModal(exp: ScientificExperiment) {
  activeExperimentModal.value = exp;
}

function closeExperimentModal() {
  activeExperimentModal.value = null;
}

// ---------------------------------------------------------------------------
// Zone 6: Stage 12 Rule Readiness & Governance Handoff (C7)
// ---------------------------------------------------------------------------
const isRuleReady = computed(() => {
  const st9 = pipelineStages.value.find(s => s.number === 9);
  const st10 = pipelineStages.value.find(s => s.number === 10);
  const st11 = pipelineStages.value.find(s => s.number === 11);
  const st12 = pipelineStages.value.find(s => s.number === 12);

  // Exact stage-driven evaluation: Stages 9-12 must be recorded and SUCCESS, rule must exist and hash match
  return (
    st9?.status === 'SUCCESS' &&
    st10?.status === 'SUCCESS' &&
    st11?.status === 'SUCCESS' &&
    st12?.status === 'SUCCESS' &&
    Boolean(props.rule) &&
    isInlineIntegrityVerified.value
  );
});

// 7 Independent Governance Dimensions (C7)
const ruleReadyLifecycleBadge = computed(() => {
  const st12 = pipelineStages.value.find(s => s.number === 12);
  if (st12?.status === 'SUCCESS') return { text: 'STAGE 12: RULE_READY', class: 'badge-pass' };
  if (st12?.status === 'FAILED') return { text: 'STAGE 12: FAILED', class: 'badge-fail' };
  if (st12?.status === 'SKIPPED') return { text: 'STAGE 12: SKIPPED', class: 'badge-neutral' };
  return { text: 'STAGE 12: NOT_RECORDED', class: 'badge-neutral' };
});

const ruleLineageBadge = computed(() => {
  if (props.rule?.logical_rule_id) {
    return { text: `${props.rule.logical_rule_id} (PERSISTED)`, class: 'badge-pass' };
  }
  return { text: 'UNPERSISTED DRAFT', class: 'badge-warn' };
});

const inlineFidelityBadge = computed(() => {
  if (isInlineIntegrityVerified.value) return { text: 'INLINE_HASH_VERIFIED', class: 'badge-pass' };
  const stored = storedSha256.value;
  const recomputed = recomputedSha256.value;
  if (isValidSha256(stored) && isValidSha256(recomputed) && stored.toLowerCase() !== recomputed.toLowerCase()) {
    return { text: 'DIGEST_MISMATCH', class: 'badge-fail' };
  }
  return { text: 'INTEGRITY_UNVERIFIED', class: 'badge-warn' };
});

const physicalStorageBadge = computed(() => {
  const phys = artifactIntegrity.value?.physical_artifact_integrity;
  if (
    phys?.storage_kind === 'FROZEN_RESEARCH_CHECKPOINT_JSON' ||
    (phys?.is_allowed_root === true &&
      typeof phys?.path_configured === 'string' &&
      phys.path_configured.includes('task03j_e2_closure_runs/') &&
      phys.path_configured.endsWith('__M3.json'))
  ) {
    return { text: 'FROZEN_RESEARCH_CHECKPOINT', class: 'badge-neutral' };
  }
  if (phys?.error && (phys.error.includes('Disallowed') || phys.error.includes('outside authorized repository roots') || phys.is_allowed_root === false)) {
    return { text: 'DISALLOWED_STORAGE_ROOT', class: 'badge-fail' };
  }
  if (!phys || !phys.path_configured) return { text: 'NOT_PERSISTED_ON_FILESYSTEM', class: 'badge-neutral' };
  if (!phys.physical_file_exists) return { text: 'PHYSICAL_FILE_ABSENT', class: 'badge-warn' };
  if (isPhysicalFileVerified.value) return { text: 'FILESYSTEM_VERIFIED', class: 'badge-pass' };
  return { text: 'FILESYSTEM_MISMATCH', class: 'badge-fail' };
});

const replayEligibilityBadge = computed(() => {
  if (isRuleReady.value) return { text: 'REPLAY_ELIGIBLE', class: 'badge-pass' };
  return { text: 'REPLAY_INELIGIBLE', class: 'badge-warn' };
});

const deploymentReadinessBadge = computed(() => {
  if (isRuleReady.value) return { text: 'DEPLOYMENT_CANDIDATE', class: 'badge-pass' };
  return { text: 'INELIGIBLE', class: 'badge-fail' };
});

const phase5GateBadge = computed(() => {
  if (!isRuleReady.value) return { text: 'REPLAY_BLOCKED (RULE_NOT_READY)', class: 'badge-fail' };
  return { text: 'PENDING_PHASE5_REPLAY', class: 'badge-warn' };
});

const handoffChecklist = computed(() => {
  const st9 = pipelineStages.value.find(s => s.number === 9)?.status === 'SUCCESS';
  const st10 = pipelineStages.value.find(s => s.number === 10)?.status === 'SUCCESS';
  const st11 = pipelineStages.value.find(s => s.number === 11)?.status === 'SUCCESS';
  const st12 = pipelineStages.value.find(s => s.number === 12)?.status === 'SUCCESS';
  const hasRule = Boolean(props.rule);
  const cryptoMatch = isInlineIntegrityVerified.value;

  return [
    { label: 'Stage 9 Preflight Formal Constraints Verified', passed: st9 },
    { label: 'Stage 10 Deterministic pySigma AST Compilation', passed: st10 },
    { label: 'Stage 11 External Conformance Suite Passed', passed: st11 },
    { label: 'Stage 12 Rule Readiness Lifecycle Transition Recorded', passed: st12 },
    { label: 'Compiled Rule Artifact Persisted in Lineage', passed: hasRule },
    { label: 'Cryptographic SHA-256 Storage Fidelity Proved', passed: cryptoMatch },
    { label: 'Ground-Truth Labeled Event Replay (Phase 5 Required)', passed: false, pending: true },
  ];
});

function handleViewEvaluationClick() {
  evalGateModalOpen.value = true;
}

function proceedToPhase5() {
  evalGateModalOpen.value = false;
  emit('navigate-phase', 5);
}

// ---------------------------------------------------------------------------
// Copy Helpers & State Management (M2)
// ---------------------------------------------------------------------------
function copyWithFeedback(text: string, flagRef: { value: boolean }) {
  copyToClipboard(text, () => {
    clearAllCopyFeedback();
    flagRef.value = true;
    copyTimeoutId = setTimeout(() => {
      flagRef.value = false;
      copyTimeoutId = null;
    }, 2000);
  });
}

function copySpec() {
  copyWithFeedback(rawSpecJson.value, copiedSpec);
}

function copyYaml() {
  copyWithFeedback(rawSigmaYaml.value, copiedYaml);
}

function copySpl() {
  copyWithFeedback(rawSplQuery.value, copiedSpl);
}

function copyStoredHash() {
  copyWithFeedback(storedSha256.value, copiedStoredHash);
}

function copyToClipboard(text: string, onSuccess: () => void) {
  if (!text || text === 'NOT_RECORDED') return;

  const fallbackCopy = () => {
    let textarea: HTMLTextAreaElement | null = null;
    try {
      textarea = document.createElement('textarea');
      textarea.value = text;
      textarea.style.position = 'fixed';
      textarea.style.opacity = '0';
      textarea.setAttribute('aria-hidden', 'true');
      document.body.appendChild(textarea);
      textarea.focus();
      textarea.select();
      const successful = document.execCommand('copy');
      if (successful) {
        onSuccess();
      } else {
        console.warn('[Phase4Verification] document.execCommand("copy") returned false.');
      }
    } catch (err) {
      console.warn('[Phase4Verification] Fallback clipboard copy failed:', err);
    } finally {
      if (textarea && textarea.parentNode) {
        textarea.parentNode.removeChild(textarea);
      }
    }
  };

  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    navigator.clipboard
      .writeText(text)
      .then(() => {
        onSuccess();
      })
      .catch((err) => {
        console.warn('[Phase4Verification] navigator.clipboard.writeText failed, trying fallback:', err);
        fallbackCopy();
      });
  } else {
    fallbackCopy();
  }
}
</script>

<template>
  <div class="phase4-container" role="region" aria-label="Phase 4: Detection Verification & Sigma Rule Engineering">
    <!-- Loading / Notice States -->
    <div v-if="loadingEvidence" class="notice-box notice-info" id="loading-indicator">
      ⏳ Synchronizing Phase 4 scientific evidence & telemetry contracts...
    </div>
    <div v-if="evidenceError" class="notice-box notice-warn" style="margin-bottom: 16px;">
      ⚠ Notice: {{ evidenceError }}
    </div>
    <div v-if="isOwnershipMismatch" class="notice-box notice-danger" id="ownership-mismatch-banner" style="margin-bottom: 16px;">
      ⛔ <strong>Artifact Ownership Mismatch:</strong> Rule artifact generation_run_id (<code>{{ props.rule?.generation_run_id }}</code>) does not match active investigation run (<code>{{ props.run?.id }}</code>). Artifact binding is quarantined.
    </div>

    <!-- Zone 0: Deterministic Stage Progression & Canonical Lifecycle (C1) -->
    <section class="panel" id="pipeline-lifecycle-panel" aria-label="Zone 0: Verification Pipeline">
      <div class="panel-title-row">
        <div>
          <div class="eyebrow">Zone 0 · Verification Pipeline</div>
          <h3 class="panel-heading">Deterministic Stage Progression & Execution Lifecycle</h3>
        </div>
        <div class="header-action-row">
          <button class="btn btn-outline" @click="emit('toggle-audit')" aria-label="Toggle Workspace Technical Audit Drawer">
            🔍 Technical Audit Drawer
          </button>
        </div>
      </div>

      <div class="pipeline-progression" id="pipeline-stages">
        <div 
          v-for="st in pipelineStages" 
          :key="st.id" 
          :class="['stage-node', `status-${st.status.toLowerCase()}`]"
        >
          <div class="stage-node-header">
            <span class="stage-num">0{{ st.number }}</span>
            <span :class="['stage-status-badge', `badge-${st.status.toLowerCase()}`]">
              {{ st.status }}
            </span>
          </div>
          <div class="stage-node-title">{{ st.name }} ({{ st.canonical_name }})</div>
          <div class="stage-node-timing">
            {{ st.duration_ms != null ? `${st.duration_ms} ms` : 'Duration unrecorded' }}
          </div>
          <div v-if="st.alias_conflict" class="subtext-warn text-xs" style="margin-top: 2px;">
            ⚠ Alias conflict detected
          </div>
        </div>
      </div>
    </section>

    <!-- E2 Verification & Compilation Summary (R4 Phase 4) -->
    <section
      v-if="e2Investigation"
      class="panel"
      aria-label="E2 Verification and Compilation Summary"
      style="border: 1px solid #DCE3F5; background: #FFFFFF; border-radius: 12px; padding: 16px; margin-bottom: 16px;"
    >
      <div class="panel-title-row" style="margin-bottom: 12px;">
        <div>
          <div class="eyebrow">Retained E2 Methodology · Verification &amp; Compilation</div>
          <h3 class="panel-heading">E2 Verification Summary (C0 · Behavioral · Sigma Compilation)</h3>
        </div>
        <span class="badge font-mono">{{ e2Investigation.run_status || 'UNKNOWN' }}</span>
      </div>
      <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px;">
        <div style="padding: 10px; border-radius: 8px; background: #F5F7FD; border: 1px solid #DCE3F5;">
          <div style="font-size: 11px; color: #64748B;">C0 Structural Gate</div>
          <div class="font-mono" style="font-size: 13px; font-weight: 700; color: #303F69; margin-top: 2px;">
            {{ e2Investigation.c0_verification?.status ?? (e2Investigation.c0_verification?.passed === true ? 'PASSED' : e2Investigation.c0_verification?.passed === false ? 'REJECTED' : 'NOT_EXECUTED') }}
          </div>
        </div>
        <div style="padding: 10px; border-radius: 8px; background: #F5F7FD; border: 1px solid #DCE3F5;">
          <div style="font-size: 11px; color: #64748B;">Behavioral Verification</div>
          <div class="font-mono" style="font-size: 13px; font-weight: 700; color: #303F69; margin-top: 2px;">
            {{ e2Investigation.behavioral_verification?.status ?? (e2Investigation.behavioral_verification?.passed === true ? 'PASSED' : e2Investigation.behavioral_verification?.passed === false ? 'REJECTED' : 'NOT_EXECUTED') }}
          </div>
        </div>
        <div style="padding: 10px; border-radius: 8px; background: #F5F7FD; border: 1px solid #DCE3F5;">
          <div style="font-size: 11px; color: #64748B;">Compilation Eligibility</div>
          <div class="font-mono" style="font-size: 13px; font-weight: 700; color: #303F69; margin-top: 2px;">
            {{ e2Investigation.compilation_eligibility?.eligible === true ? 'ELIGIBLE' : e2Investigation.compilation_eligibility?.eligible === false ? 'INELIGIBLE' : 'NOT_EXECUTED' }}
          </div>
        </div>
        <div style="padding: 10px; border-radius: 8px; background: #F5F7FD; border: 1px solid #DCE3F5;">
          <div style="font-size: 11px; color: #64748B;">Persisted Sigma Rule</div>
          <div class="font-mono" style="font-size: 13px; font-weight: 700; color: #303F69; margin-top: 2px;">
            {{ e2Investigation.rule_id ? 'COMPILED' : 'NO_RULE_GENERATED' }}
          </div>
        </div>
      </div>
      <div
        v-if="!e2Investigation.rule_id"
        style="margin-top: 10px; padding: 10px 12px; border-radius: 8px; background: #FFFBEB; border: 1px solid #FDE68A; font-size: 12px; color: #92400E;"
      >
        No Sigma rule was compiled for this run (status: {{ e2Investigation.run_status || 'UNKNOWN' }}). Legacy C1–C10 rows below reflect downstream stage skips rather than a compiled rule failure.
      </div>
    </section>

    <!-- Zone 1: Constraint Verification Studio & Gating Logic (C2) -->
    <section class="panel" aria-label="Zone 1: Constraint Verification Studio">
      <div class="panel-title-row">
        <div>
          <div class="eyebrow">Zone 1 · Preflight Formal Specification Verification</div>
          <h3 class="panel-heading">Constraint Verification Studio & Gating Logic</h3>
        </div>
        <span :class="['badge', gateDecisionBadge.class]" id="gate-decision-badge">
          {{ gateDecisionBadge.text }}
        </span>
      </div>

      <div class="studio-grid">
        <!-- Left: Compact C1–C10 Ledger -->
        <div>
          <div class="ledger-header">
            <strong class="section-title">Canonical Constraints Ledger (C1–C10)</strong>
            <span class="subtext">Select row to inspect formal requirement & diagnostic trace</span>
          </div>
          <div class="constraints-table-container">
            <table class="data-table" id="constraints-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Canonical Constraint Name</th>
                  <th>Execution Status</th>
                  <th>Provenance</th>
                </tr>
              </thead>
              <tbody>
                <tr 
                  v-for="c in canonicalConstraints" 
                  :key="c.constraint_id"
                  :class="['constraint-row', { active: c.constraint_id === selectedConstraintId }]"
                  @click="selectedConstraintId = c.constraint_id"
                >
                  <td class="mono-text bold">{{ c.constraint_id.split('_')[0] }}</td>
                  <td>{{ c.canonical_name }}</td>
                  <td>
                    <span :class="['badge', getConstraintExecutionStatus(c.constraint_id).class]">
                      {{ getConstraintExecutionStatus(c.constraint_id).status }}
                    </span>
                  </td>
                  <td class="subtext-muted">
                    {{ getConstraintExecutionStatus(c.constraint_id).provenance }}
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <div class="notice-box notice-info" style="margin-top: 10px;">
            ℹ <strong>Telemetry Provenance Integrity:</strong> When criterion-level telemetry was not captured in historical records, individual constraints are explicitly tagged <code>NOT_RECORDED</code>. Aggregate stage status is never used to fabricate individual constraint execution.
          </div>
        </div>

        <!-- Right: Gate & Formula Decomposition + Inspector -->
        <div>
          <!-- Confidence Decomposition Box -->
          <div class="summary-card">
            <div class="summary-card-header">
              <span class="card-eyebrow">Confidence Evaluation Summary</span>
              <span :class="['badge', confidenceBranchBadge.class]" id="confidence-branch-badge">
                {{ confidenceBranchBadge.text }}
              </span>
            </div>
            <div class="stat-box-row">
              <div class="stat-box">
                <div class="stat-label">Recorded Conf.</div>
                <div class="stat-val" id="stat-recorded-conf">{{ recordedConfidenceDisplay }}</div>
              </div>
              <div class="stat-box">
                <div class="stat-label">Derived Conf.</div>
                <div class="stat-val" id="stat-recalc-conf">{{ derivedConfidenceDisplay }}</div>
              </div>
              <div class="stat-box">
                <div class="stat-label">Formula State</div>
                <div class="stat-val text-sm" id="stat-formula-state">WEIGHTED_SUM</div>
              </div>
              <div class="stat-box">
                <div class="stat-label">Telemetry</div>
                <div class="stat-val text-xs" id="stat-telemetry-status">
                  {{ stage9Diagnostics?.criterion_telemetry_availability || 'NOT_RECORDED' }}
                </div>
              </div>
            </div>

            <!-- Visual Formula Decomposition (C2) -->
            <div class="formula-compact-box">
              <strong class="primary-text">Validated-Confidence Telemetry & Weights:</strong>
              <div v-if="factorTelemetry.available" class="tag-row" style="margin-top: 6px;">
                <span class="coeff-tag">Selection: 0.40 × {{ factorTelemetry.sel_score }}</span>
                <span class="coeff-tag">Technique: 0.30 × {{ factorTelemetry.tech_score }}</span>
                <span class="coeff-tag">Logsource: 0.20 × {{ factorTelemetry.log_score }}</span>
                <span class="coeff-tag">Evidence: 0.10 × {{ factorTelemetry.ev_score }}</span>
              </div>
              <div v-else class="tag-row" style="margin-top: 6px;">
                <span class="coeff-tag">Selection: 0.40</span>
                <span class="coeff-tag">Technique: 0.30</span>
                <span class="coeff-tag">Logsource: 0.20</span>
                <span class="coeff-tag">Evidence: 0.10</span>
              </div>
              <div class="subtext-muted" style="margin-top: 4px;" id="formula-coeff-note">
                {{ factorTelemetry.available ? `Branch: ${factorTelemetry.branch}; Raw: ${factorTelemetry.raw_score}; Clamped: ${factorTelemetry.clamped_score}` : 'Coefficients define mathematical weighting; factor decomposition values remain unrecorded for historical runs.' }}
              </div>
            </div>
          </div>

          <!-- Constraint Inspector Box -->
          <div class="inspector-card" id="inspector-card">
            <div class="eyebrow" id="inspector-cid">{{ activeConstraint.constraint_id }}</div>
            <h4 class="inspector-title" id="inspector-name">{{ activeConstraint.canonical_name }}</h4>
            <div class="inspector-body" id="inspector-content">
              <p><strong>Observed Status:</strong> 
                <span :class="['badge', getConstraintExecutionStatus(activeConstraint.constraint_id).class]" style="margin-left: 6px;">
                  {{ getConstraintExecutionStatus(activeConstraint.constraint_id).status }}
                </span>
                <span class="subtext-muted text-xs" style="margin-left: 8px;">({{ getConstraintExecutionStatus(activeConstraint.constraint_id).provenance }})</span>
              </p>
              <p v-if="getConstraintExecutionStatus(activeConstraint.constraint_id).failure_type">
                <strong>Failure Type:</strong> <code>{{ getConstraintExecutionStatus(activeConstraint.constraint_id).failure_type }}</code>
              </p>
              <p><strong>Diagnostic Message / Reason:</strong> {{ getConstraintExecutionStatus(activeConstraint.constraint_id).reason }}</p>
              <p><strong>Formal Requirement:</strong> {{ activeConstraint.formal_requirement }}</p>
              <p><strong>Functional Scope:</strong> {{ activeConstraint.functional_category }}</p>
              <p><strong>Authoritative Code Reference:</strong> <code>{{ activeConstraint.source_code_reference }}</code></p>
              <p><strong>Catalog Weight:</strong> {{ activeConstraint.catalog_weight }} <em>({{ activeConstraint.weight_semantics }})</em></p>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- Zone 2: Interactive Transformation Explorer (C3) -->
    <section class="panel" aria-label="Zone 2: Interactive Transformation Explorer">
      <div class="panel-title-row">
        <div>
          <div class="eyebrow">Zone 2 · Specification-to-Sigma Transformation</div>
          <h3 class="panel-heading">Interactive Transformation Explorer</h3>
        </div>
        <div class="header-action-row">
          <span v-if="activePredicateId" class="badge badge-info" id="active-predicate-indicator">
            Highlighting: {{ activePredicateId }}
            <button class="badge-close-btn" @click="clearPredicateHighlight" aria-label="Clear active predicate highlight">✕</button>
          </span>
          <span v-else class="subtext">Click any predicate row below to highlight corresponding AST lines</span>
        </div>
      </div>

      <!-- Explicit Empty State when trace is absent (C3) -->
      <div v-if="!isTraceAvailable" class="empty-state-card" id="empty-transformation-state">
        <div class="empty-icon">ℹ</div>
        <h4>No Transformation Trace Recorded</h4>
        <p class="subtext">
          A specification-to-Sigma transformation trace is not available for this run (e.g., preflight validation failed at Stage 9, compilation was skipped, or run was imported without trace artifacts).
        </p>
      </div>

      <div v-else class="transformation-layout">
        <!-- Boolean Condition AST Alignment -->
        <div class="boolean-condition-box" style="margin-bottom: 12px; padding: 12px; background: #f8fafc; border-radius: 8px; border: 1px solid #e2e8f0;">
          <div style="display: flex; justify-content: space-between; align-items: center;">
            <strong class="text-xs primary-text">Boolean Condition AST Preservation:</strong>
            <span :class="['badge', isConditionPreserved ? 'badge-pass' : 'badge-neutral']" id="boolean-condition-badge">
              {{ isConditionPreserved ? 'CONDITION PRESERVED' : 'NOT_RECORDED' }}
            </span>
          </div>
          <div class="mono-text text-xs" id="boolean-condition-display" style="margin-top: 6px; color: #334155;">
            {{ booleanConditionDisplay }}
          </div>
        </div>

        <!-- Top: Predicate Alignment Matrix -->
        <div class="predicate-matrix-container">
          <strong class="section-title">Specification Predicates to Compiled Sigma Mappings</strong>
          <table class="data-table" id="predicate-matrix">
            <thead>
              <tr>
                <th>ID</th>
                <th>Field</th>
                <th>Spec Operator</th>
                <th>Sigma Modifier</th>
                <th>Spec Value</th>
                <th>Target Backend Alignment</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              <tr 
                v-for="p in predicateAlignments" 
                :key="p.component_id"
                :class="['predicate-row', { active: p.component_id === activePredicateId }]"
                @click="selectPredicate(p.component_id)"
              >
                <td class="mono-text bold">{{ p.component_id }}</td>
                <td class="mono-text">{{ p.field }}</td>
                <td class="mono-text text-xs">{{ p.spec_operator }}</td>
                <td class="mono-text text-xs">{{ p.sigma_modifier || 'none' }}</td>
                <td class="mono-text text-xs truncate">{{ JSON.stringify(p.spec_value) }}</td>
                <td class="mono-text text-xs">{{ p.aligned_spl_token || 'unresolved' }}</td>
                <td>
                  <span :class="['badge', p.spl_alignment_status === 'UNRESOLVED' ? 'badge-neutral' : 'badge-pass']">
                    {{ p.spl_alignment_status }}
                  </span>
                </td>
              </tr>
            </tbody>
          </table>
          <div class="subtext-muted text-xs" style="margin-top: 6px;">
            * Note: Structural predicate alignment represents derived AST mapping. It does not guarantee universal runtime semantic equivalence across diverse SIEM log normalization pipelines.
          </div>
        </div>

        <!-- Bottom: Tri-Pane Code Viewers -->
        <div class="code-tri-pane">
          <!-- Pane 1: Specification JSON -->
          <div class="code-pane">
            <div class="code-pane-header">
              <span class="pane-title">Input Specification JSON</span>
              <button class="btn btn-xs" @click="copySpec" aria-label="Copy input specification JSON">{{ copiedSpec ? '✔ Copied' : 'Copy' }}</button>
            </div>
            <div class="code-container" ref="specCodeContainerRef">
              <pre class="code-view" id="spec-code-view" v-html="renderedSpecHtml"></pre>
            </div>
          </div>

          <!-- Pane 2: Sigma YAML -->
          <div class="code-pane">
            <div class="code-pane-header">
              <span class="pane-title">Compiled Sigma YAML</span>
              <button class="btn btn-xs" id="copy-yaml-btn" @click="copyYaml" aria-label="Copy compiled Sigma YAML">{{ copiedYaml ? '✔ Copied' : 'Copy' }}</button>
            </div>
            <div class="code-container" ref="yamlCodeContainerRef">
              <pre class="code-view" id="yaml-code-view" v-html="renderedYamlHtml"></pre>
            </div>
          </div>

          <!-- Pane 3: Splunk SPL -->
          <div class="code-pane">
            <div class="code-pane-header">
              <span class="pane-title">Translated Splunk SPL</span>
              <button class="btn btn-xs" @click="copySpl" aria-label="Copy translated Splunk SPL query">{{ copiedSpl ? '✔ Copied' : 'Copy' }}</button>
            </div>
            <div class="code-container" ref="splCodeContainerRef">
              <pre class="code-view" id="spl-code-view" v-html="renderedSplHtml"></pre>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- Zone 3 & Zone 4 Side-by-Side (C4 & C5) -->
    <div class="grid-2">
      <!-- Zone 3: External Conformance Matrix (C4) -->
      <section class="panel" aria-label="Zone 3: External Conformance Matrix">
        <div class="panel-title-row">
          <div>
            <div class="eyebrow">Zone 3 · External Conformance Matrix</div>
            <h3 class="panel-heading">5-Dimensional Conformance Suite</h3>
          </div>
          <span :class="['badge', conformanceOverallBadge.class]" id="conformance-overall-badge">
            {{ conformanceOverallBadge.text }}
          </span>
        </div>

        <div class="conformance-body">
          <div v-if="conformanceDimensions.length === 0" class="subtext-muted" id="conformance-empty">
            No conformance dimension evidence recorded for this rule.
          </div>
          <div v-else class="conformance-list">
            <div 
              v-for="dim in conformanceDimensions" 
              :key="dim.dimension_number"
              class="conformance-item"
            >
              <div class="dim-num">0{{ dim.dimension_number }}</div>
              <div class="dim-content">
                <div class="dim-header">
                  <strong class="dim-name">{{ dim.dimension_name }}</strong>
                  <span :class="['badge', dim.status === 'PASS' ? 'badge-pass' : (dim.status === 'FAIL' ? 'badge-fail' : 'badge-neutral')]">
                    {{ dim.status }}
                  </span>
                </div>
                <div class="subtext-muted text-xs">
                  Tool: <code>{{ dim.tool_invoked }}</code> · Scope: <em>{{ dim.evaluation_scope }}</em>
                </div>
                <div v-if="dim.provenance_reference" class="subtext-muted text-xs">
                  Ref: {{ dim.provenance_reference }}
                </div>
              </div>
            </div>
          </div>

          <div class="notice-box notice-info" style="margin-top: 14px;">
            ℹ <strong>Verification Boundary:</strong> Evaluates offline schema conformance, pySigma AST validity, and backend translatability. Does not constitute live SIEM cluster execution or Phase 5 detection effectiveness replay.
          </div>
        </div>
      </section>

      <!-- Zone 4: Artifact Integrity & Cryptographic Provenance (C5) -->
      <section class="panel" aria-label="Zone 4: Artifact Integrity">
        <div class="panel-title-row">
          <div>
            <div class="eyebrow">Zone 4 · Cryptographic Integrity</div>
            <h3 class="panel-heading">Artifact Digest & Immutability Verification</h3>
          </div>
          <span :class="['badge', integrityOverallBadge.class]" id="integrity-overall-badge">
            {{ integrityOverallBadge.text }}
          </span>
        </div>

        <div class="integrity-body">
          <div class="hash-inspect-box">
            <div class="hash-field-label">Stored SHA-256 Digest (Database Record):</div>
            <div class="hash-row">
              <code class="mono-text hash-code" id="integ-stored-sha256">{{ storedSha256 }}</code>
              <button class="btn btn-xs" id="copy-stored-hash-btn" @click="copyStoredHash" aria-label="Copy stored SHA-256 hash">{{ copiedStoredHash ? '✔' : 'Copy' }}</button>
            </div>
          </div>

          <div class="hash-inspect-box" style="margin-top: 10px;">
            <div class="hash-field-label">Recomputed Inline YAML SHA-256 Digest:</div>
            <div class="hash-row">
              <code class="mono-text hash-code" id="integ-recomputed-sha256">{{ recomputedSha256 }}</code>
            </div>
          </div>

          <div class="integrity-metrics-grid" style="margin-top: 14px;">
            <div class="metric-item">
              <span class="subtext">Inline Match:</span>
              <span :class="['badge', isInlineIntegrityVerified ? 'badge-pass' : 'badge-fail']" id="inline-match-badge">
                {{ isInlineIntegrityVerified ? 'MATCH' : 'MISMATCH / UNVERIFIED' }}
              </span>
            </div>
            <div class="metric-item">
              <span class="subtext">Physical Storage:</span>
              <span :class="['badge', physicalStorageBadge.class]" id="zone4-physical-storage-badge">
                {{ physicalStorageBadge.text }}
              </span>
            </div>
            <div class="metric-item">
              <span class="subtext">Encoding:</span>
              <span class="mono-text text-xs">{{ artifactIntegrity?.inline_yaml_integrity?.encoding || 'UTF-8' }}</span>
            </div>
            <div class="metric-item">
              <span class="subtext">Rule Version:</span>
              <span class="mono-text text-xs">{{ ruleVersionDisplay }}</span>
            </div>
          </div>

          <div class="subtext-muted text-xs" style="margin-top: 14px;">
            Fidelity guarantee: Stored and recomputed digests are evaluated independently. Cryptographic verification requires exact 64-character hexadecimal SHA-256 equality.
          </div>
        </div>
      </section>
    </div>

    <!-- Zone 5: Compact Scientific Research Methodology Summary (C6) -->
    <section class="panel" aria-label="Zone 5: Scientific Research Methodology">
      <div class="panel-title-row">
        <div>
          <div class="eyebrow">Zone 5 · Scientific Research Methodology</div>
          <h3 class="panel-heading">Platform-Level Verification Benchmarks (EXP-01 – EXP-06)</h3>
        </div>
        <span class="subtext">System-level verification methodology; strictly isolated from investigation run measurements</span>
      </div>

      <div class="methodology-summary-card">
        <div class="methodology-header">
          <p class="methodology-note">
            The SigmaGen detection compiler, preflight formal validator, failure propagation boundaries, and cryptographic fidelity have been empirically benchmarked across six internally reviewed experimental protocols. Click any protocol below to inspect methodology, parameters, and limitations.
          </p>
        </div>

        <div class="methodology-table-container">
          <table class="data-table" id="experiments-summary-table">
            <thead>
              <tr>
                <th style="width: 90px;">Protocol</th>
                <th>Objective & Scope</th>
                <th>Benchmark Fixture & Denominator</th>
                <th>Verified Control Outcome</th>
                <th style="width: 140px;">Action</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="exp in scientificExperiments" :key="exp.id" class="exp-summary-row">
                <td class="mono-text bold">
                  <span class="badge badge-neutral">{{ exp.id }}</span>
                </td>
                <td>
                  <strong>{{ exp.title }}</strong>
                  <div class="subtext-muted text-xs">{{ exp.objective }}</div>
                </td>
                <td class="mono-text text-xs">
                  <div>{{ exp.sample_size }}</div>
                  <div class="subtext-muted"><code>{{ exp.fixture }}</code></div>
                </td>
                <td>
                  <span class="badge badge-pass text-xs">VERIFIED</span>
                  <div class="subtext-muted text-xs" style="margin-top: 2px;">{{ exp.headline_result }}</div>
                </td>
                <td>
                  <button class="btn btn-sm btn-outline" @click="openExperimentModal(exp)" :id="`inspect-${exp.id.toLowerCase()}-btn`">
                    🔍 Inspect Protocol
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- Zone 6: Rule Readiness and Evaluation Handoff (C7) -->
    <section class="panel" aria-label="Zone 6: Readiness & Evaluation Gate">
      <div class="panel-title-row">
        <div>
          <div class="eyebrow">Zone 6 · Downstream Handoff & Governance</div>
          <h3 class="panel-heading">Stage 12 Rule Readiness & Phase 5 Evaluation Gate</h3>
        </div>
        <button class="btn btn-primary" id="view-eval-btn" @click="handleViewEvaluationClick">
          View Detection Evaluation ➔
        </button>
      </div>

      <div class="grid-2">
        <div>
          <p class="readiness-text">
            A Sigma rule achieves <strong>RULE_READY</strong> status when all preflight formal constraints, deterministic compilation, external schema validation, and cryptographic checks succeed.
          </p>
          <div class="governance-grid">
            <div class="gov-item">
              <span class="subtext">Stage 12 Lifecycle:</span>
              <span :class="['badge', ruleReadyLifecycleBadge.class]" id="rule-ready-lifecycle-badge">{{ ruleReadyLifecycleBadge.text }}</span>
            </div>
            <div class="gov-item">
              <span class="subtext">Rule Artifact Lineage:</span>
              <span :class="['badge', ruleLineageBadge.class]" id="rule-lineage-badge">{{ ruleLineageBadge.text }}</span>
            </div>
            <div class="gov-item">
              <span class="subtext">Inline Storage Fidelity:</span>
              <span :class="['badge', inlineFidelityBadge.class]" id="inline-fidelity-badge">{{ inlineFidelityBadge.text }}</span>
            </div>
            <div class="gov-item">
              <span class="subtext">Physical Storage Status:</span>
              <span :class="['badge', physicalStorageBadge.class]" id="physical-storage-badge">{{ physicalStorageBadge.text }}</span>
            </div>
            <div class="gov-item">
              <span class="subtext">Replay Eligibility:</span>
              <span :class="['badge', replayEligibilityBadge.class]" id="replay-eligibility-badge">{{ replayEligibilityBadge.text }}</span>
            </div>
            <div class="gov-item">
              <span class="subtext">Deployment State:</span>
              <span :class="['badge', deploymentReadinessBadge.class]" id="rule-ready-badge">{{ deploymentReadinessBadge.text }}</span>
            </div>
            <div class="gov-item">
              <span class="subtext">Phase 5 Gate Status:</span>
              <span :class="['badge', phase5GateBadge.class]" id="phase5-gate-badge">{{ phase5GateBadge.text }}</span>
            </div>
          </div>
          <div class="notice-box notice-danger" id="ground-truth-isolation-notice" style="margin-top: 14px;">
            ⛔ <strong>Ground-Truth Isolation Gate:</strong> Operational metrics (Precision, Recall, F1, FPR) cannot be computed or displayed in Phase 4. They are strictly gated behind Phase 5 labeled test event replay. A completed generation workflow does not prove detection effectiveness.
          </div>
        </div>

        <div class="handoff-card">
          <h4 class="subheading">Phase 5 Ground-Truth Gate Checklist</h4>
          <ul class="checklist" id="handoff-checklist">
            <li v-for="(item, idx) in handoffChecklist" :key="idx" class="checklist-item">
              <span v-if="item.passed" class="check-icon pass">✔</span>
              <span v-else-if="item.pending" class="check-icon pending">⏳</span>
              <span v-else class="check-icon fail">✘</span>
              <span :class="{ 'strike-text': !item.passed && !item.pending }">{{ item.label }}</span>
            </li>
          </ul>
        </div>
      </div>
    </section>

    <!-- Accessible Modal Dialogs -->
    <!-- 1. Controlled Experiment Detail Modal (C6) -->
    <dialog v-if="activeExperimentModal" class="app-dialog" open aria-labelledby="exp-modal-title">
      <div class="modal-head">
        <h3 id="exp-modal-title">{{ activeExperimentModal.id }} · {{ activeExperimentModal.title }}</h3>
        <button class="btn btn-sm" id="close-exp-btn" @click="closeExperimentModal" aria-label="Close dialog">✕ Close</button>
      </div>
      <div class="modal-body">
        <p><strong>Objective:</strong> {{ activeExperimentModal.objective }}</p>
        <p><strong>Protocol:</strong> {{ activeExperimentModal.protocol }}</p>
        <p><strong>Fixture:</strong> <code>{{ activeExperimentModal.fixture }}</code></p>
        <p><strong>Sample Size / Denominator:</strong> {{ activeExperimentModal.sample_size }}</p>
        <p><strong>Headline Result:</strong> {{ activeExperimentModal.headline_result }}</p>
        <div style="margin: 12px 0;">
          <strong>Raw Empirical Evidence:</strong>
          <pre class="code-view" style="font-size: 11px; margin-top: 6px; max-height: 250px; overflow-y: auto;">{{ JSON.stringify(activeExperimentModal.raw_evidence, null, 2) }}</pre>
        </div>
        <p><strong>Source Artifact:</strong> <code>{{ activeExperimentModal.source_artifact }}</code></p>
        <p><strong>Scope & Limitations:</strong> {{ activeExperimentModal.limitations }}</p>
      </div>
    </dialog>

    <!-- 2. Evaluation Gate Modal (C7) -->
    <dialog v-if="evalGateModalOpen" class="app-dialog" open aria-labelledby="eval-gate-modal-title">
      <div class="modal-head">
        <h3 id="eval-gate-modal-title">⛔ Phase 5 Ground-Truth Evaluation Gate</h3>
        <button class="btn btn-sm" id="close-eval-gate-btn" @click="evalGateModalOpen = false" aria-label="Close dialog">✕ Close</button>
      </div>
      <div class="modal-body">
        <div v-if="isRuleReady">
          <p class="primary-text bold">
            Stage 12 Rule Readiness verified. This rule is eligible for downstream evaluation against ground-truth labeled replay datasets.
          </p>
          <p class="subtext">
            Proceeding to Phase 5 will initialize the sandboxed event replay environment and compute true positive, false positive, and false negative detection outcomes.
          </p>
          <div style="margin-top: 18px; display: flex; justify-content: flex-end; gap: 10px;">
            <button class="btn" @click="evalGateModalOpen = false">Cancel</button>
            <button class="btn btn-primary" id="confirm-eval-gate-btn" @click="proceedToPhase5">
              Proceed to Phase 5 Evaluation ➔
            </button>
          </div>
        </div>
        <div v-else>
          <p class="danger-text bold">
            Evaluation Execution Ineligible: Active run has not achieved verified RULE_READY status.
          </p>
          <p class="subtext">
            Evaluation replay requires a fully verified Sigma rule artifact. However, read-only navigation to Phase 5 is permitted to inspect historical evaluation telemetry, benchmark suites, and Ground-Truth Gate status.
          </p>
          <div style="margin-top: 18px; display: flex; justify-content: flex-end; gap: 10px;">
            <button class="btn" @click="evalGateModalOpen = false">Close</button>
            <button class="btn btn-outline" id="inspect-phase5-readonly-btn" @click="proceedToPhase5">
              Inspect Phase 5 (Read-Only Mode) ➔
            </button>
          </div>
        </div>
      </div>
    </dialog>
  </div>
</template>

<style scoped>
.phase4-container {
  display: flex;
  flex-direction: column;
  gap: 20px;
}

.panel {
  background: #ffffff;
  border: 1px solid #e2e8f0;
  border-radius: 12px;
  padding: 20px;
  box-shadow: 0 1px 3px rgba(0, 0, 0, 0.04);
}

.panel-title-row {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  margin-bottom: 16px;
}

.eyebrow {
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: #64748b;
  margin-bottom: 4px;
}

.panel-heading {
  font-size: 18px;
  font-weight: 700;
  color: #0f172a;
  margin: 0;
}

.subtext {
  font-size: 13px;
  color: #64748b;
}

.subtext-muted {
  font-size: 12px;
  color: #94a3b8;
}

.subtext-warn {
  color: #d97706;
}

.primary-text {
  color: #0f172a;
}

.bold {
  font-weight: 600;
}

.mono-text {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace;
}

/* Badges */
.badge {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 3px 8px;
  border-radius: 9999px;
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.03em;
}

.badge-pass {
  background: #ecfdf5;
  color: #059669;
  border: 1px solid #a7f3d0;
}

.badge-fail {
  background: #fef2f2;
  color: #dc2626;
  border: 1px solid #fecaca;
}

.badge-warn {
  background: #fffbeb;
  color: #d97706;
  border: 1px solid #fde68a;
}

.badge-info {
  background: #eff6ff;
  color: #2563eb;
  border: 1px solid #bfdbfe;
}

.badge-neutral {
  background: #f1f5f9;
  color: #475569;
  border: 1px solid #cbd5e1;
}

.badge-close-btn {
  background: transparent;
  border: none;
  cursor: pointer;
  padding: 0 2px;
  color: inherit;
  font-weight: bold;
}

/* Buttons */
.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 8px 14px;
  border-radius: 8px;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
  transition: all 0.15s ease;
  border: 1px solid transparent;
}

.btn-primary {
  background: #2563eb;
  color: #ffffff;
}

.btn-primary:hover {
  background: #1d4ed8;
}

.btn-outline {
  background: #ffffff;
  border-color: #cbd5e1;
  color: #334155;
}

.btn-outline:hover {
  background: #f8fafc;
  border-color: #94a3b8;
}

.btn-sm {
  padding: 4px 10px;
  font-size: 12px;
}

.btn-xs {
  padding: 2px 6px;
  font-size: 11px;
  border-radius: 4px;
  background: #f1f5f9;
  border: 1px solid #cbd5e1;
  color: #475569;
  cursor: pointer;
}

.btn-xs:hover {
  background: #e2e8f0;
}

/* Grids */
.grid-2 {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 20px;
}

@media (max-width: 1024px) {
  .grid-2 {
    grid-template-columns: 1fr;
  }
}

/* Notice Box */
.notice-box {
  padding: 10px 14px;
  border-radius: 8px;
  font-size: 12px;
  line-height: 1.5;
}

.notice-info {
  background: #eff6ff;
  border: 1px solid #bfdbfe;
  color: #1e40af;
}

.notice-warn {
  background: #fffbeb;
  border: 1px solid #fde68a;
  color: #92400e;
}

.notice-danger {
  background: #fef2f2;
  border: 1px solid #fecaca;
  color: #991b1b;
}

/* Pipeline Progression (Zone 0) */
.pipeline-progression {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 12px;
}

@media (max-width: 768px) {
  .pipeline-progression {
    grid-template-columns: 1fr 1fr;
  }
}

.stage-node {
  background: #f8fafc;
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  padding: 12px;
  transition: all 0.2s ease;
}

.stage-node.status-success {
  border-left: 4px solid #10b981;
  background: #f0fdf4;
}

.stage-node.status-failed {
  border-left: 4px solid #ef4444;
  background: #fef2f2;
}

.stage-node.status-skipped {
  border-left: 4px solid #94a3b8;
  background: #f8fafc;
  opacity: 0.8;
}

.stage-node-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 6px;
}

.stage-num {
  font-size: 11px;
  font-weight: 700;
  color: #64748b;
}

.stage-node-title {
  font-size: 13px;
  font-weight: 600;
  color: #0f172a;
}

.stage-node-timing {
  font-size: 11px;
  color: #64748b;
  margin-top: 4px;
}

/* Studio Layout (Zone 1) */
.studio-grid {
  display: grid;
  grid-template-columns: 3fr 2fr;
  gap: 20px;
}

@media (max-width: 1024px) {
  .studio-grid {
    grid-template-columns: 1fr;
  }
}

.ledger-header {
  margin-bottom: 8px;
}

.section-title {
  display: block;
  font-size: 14px;
  font-weight: 700;
  color: #0f172a;
}

.constraints-table-container {
  max-height: 380px;
  overflow-y: auto;
  border: 1px solid #e2e8f0;
  border-radius: 8px;
}

.data-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
}

.data-table th {
  background: #f8fafc;
  padding: 8px 12px;
  text-align: left;
  font-weight: 600;
  color: #475569;
  border-bottom: 1px solid #e2e8f0;
  position: sticky;
  top: 0;
  z-index: 1;
}

.data-table td {
  padding: 8px 12px;
  border-bottom: 1px solid #f1f5f9;
  color: #1e293b;
}

.constraint-row {
  cursor: pointer;
  transition: background 0.15s ease;
}

.constraint-row:hover {
  background: #f1f5f9;
}

.constraint-row.active {
  background: #e0f2fe;
}

/* Summary Card & Inspector Card */
.summary-card {
  background: #f8fafc;
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  padding: 14px;
  margin-bottom: 14px;
}

.summary-card-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 10px;
}

.card-eyebrow {
  font-size: 11px;
  font-weight: 700;
  color: #475569;
  text-transform: uppercase;
}

.stat-box-row {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 8px;
}

.stat-box {
  background: #ffffff;
  border: 1px solid #e2e8f0;
  border-radius: 6px;
  padding: 8px;
  text-align: center;
}

.stat-label {
  font-size: 10px;
  color: #64748b;
  text-transform: uppercase;
  margin-bottom: 2px;
}

.stat-val {
  font-size: 14px;
  font-weight: 700;
  color: #0f172a;
}

.formula-compact-box {
  margin-top: 10px;
  padding-top: 10px;
  border-top: 1px dashed #cbd5e1;
  font-size: 11px;
}

.tag-row {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 4px;
}

.coeff-tag {
  background: #ffffff;
  border: 1px solid #cbd5e1;
  border-radius: 4px;
  padding: 2px 6px;
  font-family: monospace;
  font-size: 10px;
  color: #334155;
}

.inspector-card {
  background: #ffffff;
  border: 1px solid #cbd5e1;
  border-radius: 8px;
  padding: 14px;
}

.inspector-title {
  font-size: 14px;
  font-weight: 700;
  color: #0f172a;
  margin: 0 0 10px 0;
}

.inspector-body {
  font-size: 12px;
  line-height: 1.6;
  color: #334155;
}

.inspector-body p {
  margin: 0 0 6px 0;
}

/* Zone 2 Transformation Explorer */
.transformation-layout {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.predicate-matrix-container {
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  padding: 12px;
  background: #f8fafc;
}

.predicate-row {
  cursor: pointer;
  transition: background 0.15s ease;
}

.predicate-row:hover {
  background: #f1f5f9;
}

.predicate-row.active {
  background: #dbeafe;
}

.code-tri-pane {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 14px;
}

@media (max-width: 1024px) {
  .code-tri-pane {
    grid-template-columns: 1fr;
  }
}

.code-pane {
  border: 1px solid #cbd5e1;
  border-radius: 8px;
  overflow: hidden;
  display: flex;
  flex-direction: column;
}

.code-pane-header {
  background: #f1f5f9;
  padding: 8px 12px;
  display: flex;
  justify-content: space-between;
  align-items: center;
  border-bottom: 1px solid #cbd5e1;
}

.pane-title {
  font-size: 11px;
  font-weight: 700;
  color: #334155;
  text-transform: uppercase;
}

.code-container {
  height: 280px;
  overflow: auto;
  background: #ffffff;
}

.code-view {
  margin: 0;
  padding: 12px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 11px;
  line-height: 1.5;
  color: #1e293b;
  white-space: pre-wrap;
  word-break: break-all;
}

:deep(.code-mark.active) {
  background: #fef08a;
  color: #854d0e;
  padding: 1px 3px;
  border-radius: 3px;
  font-weight: 700;
}

.empty-state-card {
  background: #f8fafc;
  border: 1px dashed #cbd5e1;
  border-radius: 8px;
  padding: 30px;
  text-align: center;
}

.empty-icon {
  font-size: 24px;
  margin-bottom: 8px;
}

/* Zone 3 & 4 */
.conformance-body, .integrity-body {
  padding-top: 4px;
}

.conformance-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.conformance-item {
  display: flex;
  gap: 12px;
  padding: 8px 10px;
  border-radius: 6px;
  background: #f8fafc;
  border: 1px solid #e2e8f0;
}

.dim-num {
  font-size: 14px;
  font-weight: 700;
  color: #64748b;
  padding-top: 2px;
}

.dim-content {
  flex: 1;
}

.dim-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 2px;
}

.dim-name {
  font-size: 12px;
  color: #0f172a;
}

.hash-inspect-box {
  background: #f8fafc;
  border: 1px solid #e2e8f0;
  border-radius: 6px;
  padding: 8px 10px;
}

.hash-field-label {
  font-size: 10px;
  font-weight: 700;
  color: #64748b;
  text-transform: uppercase;
  margin-bottom: 4px;
}

.hash-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
}

.hash-code {
  font-size: 11px;
  word-break: break-all;
  color: #0f172a;
}

.integrity-metrics-grid {
  display: grid;
  grid-template-columns: repeat(2, 1fr);
  gap: 8px;
}

.metric-item {
  background: #f8fafc;
  border: 1px solid #e2e8f0;
  border-radius: 6px;
  padding: 8px;
  display: flex;
  justify-content: space-between;
  align-items: center;
}

/* Zone 5 Scientific Experiments (Compact Methodology Summary Table) */
.methodology-summary-card {
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  overflow: hidden;
  background: #ffffff;
}

.methodology-header {
  padding: 12px 14px;
  background: #f8fafc;
  border-bottom: 1px solid #e2e8f0;
}

.methodology-note {
  margin: 0;
  font-size: 12px;
  color: #334155;
  line-height: 1.5;
}

.methodology-table-container {
  overflow-x: auto;
}

.exp-summary-row {
  transition: background 0.15s ease;
}

.exp-summary-row:hover {
  background: #f8fafc;
}

/* Zone 6 Readiness & Governance */
.readiness-text {
  font-size: 13px;
  color: #334155;
  margin: 0 0 12px 0;
  line-height: 1.5;
}

.governance-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 8px;
}

@media (max-width: 640px) {
  .governance-grid {
    grid-template-columns: 1fr;
  }
}

.gov-item {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 6px 10px;
  background: #f8fafc;
  border: 1px solid #e2e8f0;
  border-radius: 6px;
  font-size: 12px;
}

.handoff-card {
  background: #f8fafc;
  border: 1px solid #cbd5e1;
  border-radius: 8px;
  padding: 14px;
}

.subheading {
  font-size: 13px;
  font-weight: 700;
  color: #0f172a;
  margin: 0 0 10px 0;
}

.checklist {
  list-style: none;
  padding: 0;
  margin: 0;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.checklist-item {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 12px;
  color: #334155;
}

.check-icon.pass {
  color: #10b981;
}

.check-icon.pending {
  color: #f59e0b;
}

.check-icon.fail {
  color: #ef4444;
}

.strike-text {
  color: #94a3b8;
  text-decoration: line-through;
}

/* Accessible Dialog Modal */
.app-dialog {
  border: 1px solid #cbd5e1;
  border-radius: 12px;
  padding: 20px;
  max-width: 750px;
  max-height: 85vh;
  width: 90vw;
  box-shadow: 0 20px 25px -5px rgba(0, 0, 0, 0.1), 0 10px 10px -5px rgba(0, 0, 0, 0.04);
  position: fixed;
  top: 50%;
  left: 50%;
  transform: translate(-50%, -50%);
  z-index: 1000;
  background: #ffffff;
  overflow-y: auto;
  box-sizing: border-box;
}

.modal-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding-bottom: 12px;
  border-bottom: 1px solid #e2e8f0;
  margin-bottom: 14px;
}

.modal-head h3 {
  margin: 0;
  font-size: 16px;
  color: #0f172a;
}

.modal-body {
  font-size: 13px;
  line-height: 1.6;
  color: #334155;
}

.modal-body p {
  margin: 0 0 8px 0;
}
</style>
