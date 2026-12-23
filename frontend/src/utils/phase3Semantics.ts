/**
 * Authoritative Phase 3 (Detection Proposal Studio - Stage 8: DRAFT_GENERATED)
 * scientific semantics, provenance resolvers, and artifact lineage validators.
 *
 * Grounded in the CTI Detection Engineering Demonstrator research methodology.
 */

import type { ResearchIntegrationTrace, LLMDraftTrace, ValidationTrace, ContextTrace } from '@/types/research';
import type { GenerationRunResponse, DetectionSpecificationResponse } from '@/types/generation';

export type ArtifactOriginState =
  | 'ORIGINAL_DRAFT_RECORDED'
  | 'SPEC_FALLBACK_STAGE_9'
  | 'VALIDATION_FAILED_NEEDS_REVISION'
  | 'GENERATION_FAILED'
  | 'UPSTREAM_SKIPPED'
  | 'IMPORTED_FROZEN_REFERENCE'
  | 'FROZEN_REFERENCE_MISSING'
  | 'INCOMPLETE_RECORD'
  | 'LINEAGE_CONTRADICTION'
  | 'UNVERIFIED_SPECIFICATION'
  | 'DRAFT_NOT_RECORDED';

export interface ArtifactOriginResult {
  state: ArtifactOriginState;
  badgeLabel: string;
  badgeClass: string;
  noticeTitle: string;
  noticeDescription: string;
  isOriginalDraft: boolean;
  isSpecFallback: boolean;
  isValidationRejected: boolean;
  isFrozen: boolean;
  artifactPayload: Record<string, any> | null;
}

export interface ProviderProvenanceResult {
  providerClass: string;
  providerMode: string;
  modelIdentifier: string;
  executionMode: string;
  runMode: string;
  durationText: string;
  durationMs: number | null;
  isValidDuration: boolean;
  isControlledTest: boolean;
  scientificNotice: string | null;
  hasContradiction: boolean;
  contradictionDetails: string | null;
}

export interface InspectableComponent {
  id: string; // Internal UI rendering key ONLY (e.g. comp_sel_0)
  displayIdentifier: string; // Actual recorded scientific identifier (or 'NOT_RECORDED')
  name: string; // User-facing title
  componentType: 'selection_condition' | 'log_source' | 'attack_technique' | 'filter';
  summaryLabel: string;
  detailLabel: string;
  data: Record<string, any>;
  evidenceIds: string[];
  rationale?: string | null;
}

export type EvidenceResolutionStatus =
  | 'REFERENCE_RESOLVED'
  | 'REFERENCE_UNRESOLVED_IN_EXPOSED_TRACE'
  | 'NO_REFERENCES_RECORDED';

export type ClaimSupportStatus =
  | 'CLAIM_SUPPORT_VERIFIED'
  | 'CLAIM_SUPPORT_REJECTED'
  | 'CLAIM_SUPPORT_NOT_RECORDED';

export interface EvidenceInspectionResult {
  evidenceId: string;
  resolutionStatus: EvidenceResolutionStatus;
  claimSupportStatus: ClaimSupportStatus;
  claimSupportNote: string;
  sourceDataset: string | null;
  sourceUri: string | null;
  canonicalEntityId: string | null;
  retrievalScore: number | null;
  bm25Score: number | null;
  denseScore: number | null;
  rrfScore: number | null;
  evidenceTextNotice: string;
  sourceProvenance?: string;
  multiComponentCitationNote?: string;
}

/**
 * Resolves the explicit artifact origin state adhering to P0 audit corrections.
 */
export function resolveArtifactOrigin(
  run: GenerationRunResponse | null | undefined,
  trace: ResearchIntegrationTrace | null | undefined
): ArtifactOriginResult {
  // 1. Lineage Contradiction Check: trace ID mismatches run ID
  if (run?.id && trace?.generation_run_id && run.id !== trace.generation_run_id) {
    return {
      state: 'LINEAGE_CONTRADICTION',
      badgeLabel: 'LINEAGE_CONTRADICTION',
      badgeClass: 'sf-chip-failed',
      noticeTitle: 'Lineage Contradiction Detected',
      noticeDescription: `Trace generation_run_id (${trace.generation_run_id}) contradicts active run ID (${run.id}). Cross-run artifact presentation is rejected.`,
      isOriginalDraft: false,
      isSpecFallback: false,
      isValidationRejected: false,
      isFrozen: false,
      artifactPayload: null,
    };
  }

  // Specification ownership check: if spec contains generation_run_id, must match run.id
  if (
    run?.id &&
    (run?.detection_specification as any)?.generation_run_id &&
    (run.detection_specification as any).generation_run_id !== run.id
  ) {
    return {
      state: 'LINEAGE_CONTRADICTION',
      badgeLabel: 'LINEAGE_CONTRADICTION',
      badgeClass: 'sf-chip-failed',
      noticeTitle: 'Specification Ownership Contradiction',
      noticeDescription: `Detection specification generation_run_id (${(run.detection_specification as any).generation_run_id}) contradicts active run ID (${run.id}). Cross-run artifact presentation is rejected.`,
      isOriginalDraft: false,
      isSpecFallback: false,
      isValidationRejected: false,
      isFrozen: false,
      artifactPayload: null,
    };
  }

  const d = trace?.llm_draft;
  const v = trace?.validation;
  const s8Step = run?.steps?.find((s: any) => s.stage_name === 'DRAFT_GENERATED');
  const s9Step = run?.steps?.find((s: any) => s.stage_name === 'SPEC_VERIFIED');
  const s8Meta = (s8Step?.step_metadata as Record<string, any>) || {};
  const s9Meta = (s9Step?.step_metadata as Record<string, any>) || {};

  // Validate original draft structure: must be a non-empty object
  const hasOriginalDraft = Boolean(
    d?.draft &&
    typeof d.draft === 'object' &&
    !Array.isArray(d.draft) &&
    Object.keys(d.draft).length > 0
  );

  // Validate verified specification structure: must be a non-empty object
  const rawSpec = run?.detection_specification || (v as any)?.verified_specification || null;
  const hasVerifiedSpec = Boolean(
    rawSpec &&
    typeof rawSpec === 'object' &&
    !Array.isArray(rawSpec) &&
    Object.keys(rawSpec).length > 0
  );

  const isFrozen = run?.mode === 'FROZEN_DEMO' || trace?.mode === 'FROZEN_DEMO';

  // 1. Frozen Benchmark Cases
  if (isFrozen) {
    if (hasVerifiedSpec) {
      const checkpoint = run?.research_checkpoint || s9Meta.research_checkpoint || 'NOT_RECORDED';
      return {
        state: 'IMPORTED_FROZEN_REFERENCE',
        badgeLabel: 'IMPORTED_FROZEN_REFERENCE',
        badgeClass: 'sf-chip-purple',
        noticeTitle: 'Authoritative Frozen Benchmark Reference',
        noticeDescription: `Authoritative benchmark specification imported from research checkpoint ${checkpoint}. Stage 8 execution is NOT_AVAILABLE; specification was verified in canonical frozen freeze suite.`,
        isOriginalDraft: false,
        isSpecFallback: false,
        isValidationRejected: false,
        isFrozen: true,
        artifactPayload: rawSpec as Record<string, any>,
      };
    } else {
      return {
        state: 'FROZEN_REFERENCE_MISSING',
        badgeLabel: 'FROZEN_SPEC_NOT_AVAILABLE',
        badgeClass: 'sf-chip-muted',
        noticeTitle: 'Frozen Benchmark Reference Not Found',
        noticeDescription: 'Investigation is designated as FROZEN_DEMO, but no authoritative verified detection specification is recorded.',
        isOriginalDraft: false,
        isSpecFallback: false,
        isValidationRejected: false,
        isFrozen: true,
        artifactPayload: null,
      };
    }
  }

  const s8Status = s8Step?.status || d?.draft_status || null;
  const s9Status = s9Step?.status || (v as any)?.validation_status || null;

  // 2. Upstream Skipped
  if (s8Status === 'SKIPPED') {
    const recordedReason = s8Meta.skipped_due_to || s8Meta.reason || null;
    const desc = recordedReason
      ? `Detection specification drafting was skipped due to: ${recordedReason}`
      : 'Stage 8 execution status recorded as SKIPPED (specific reason not recorded in step metadata).';
    return {
      state: 'UPSTREAM_SKIPPED',
      badgeLabel: 'STAGE_8_SKIPPED',
      badgeClass: 'sf-chip-skipped',
      noticeTitle: 'Stage 8 Drafting Skipped',
      noticeDescription: desc,
      isOriginalDraft: false,
      isSpecFallback: false,
      isValidationRejected: false,
      isFrozen: false,
      artifactPayload: null,
    };
  }

  // 3. Generation Failed
  if (s8Status === 'FAILED') {
    const errCode = s8Meta.error_code || run?.error_code || null;
    const errMsg = s8Meta.reason || s8Meta.error || run?.safe_error_message || 'Stage 8 execution status recorded as FAILED.';
    const badge = errCode ? `GENERATION_FAILED (${errCode})` : 'GENERATION_FAILED';
    return {
      state: 'GENERATION_FAILED',
      badgeLabel: badge,
      badgeClass: 'sf-chip-failed',
      noticeTitle: errCode ? `Stage 8 Draft Generation Failed: ${errCode}` : 'Stage 8 Draft Generation Failed',
      noticeDescription: errMsg,
      isOriginalDraft: false,
      isSpecFallback: false,
      isValidationRejected: false,
      isFrozen: false,
      artifactPayload: null,
    };
  }

  // Validation Outcome inspection (ONLY when explicitly recorded):
  const explicitValidationStatus = s9Meta.validation_status || (v as any)?.validation_status || null;
  const isExplicitNeedsRevision = explicitValidationStatus === 'NEEDS_REVISION';
  const validationReasons = (Array.isArray(s9Meta.validation_messages) && s9Meta.validation_messages.length > 0)
    ? s9Meta.validation_messages
    : (Array.isArray((v as any)?.public_validation_reasons) ? (v as any).public_validation_reasons : []);

  // 4. Preserve an independently recorded original draft even if downstream validation rejects it!
  if (hasOriginalDraft) {
    return {
      state: 'ORIGINAL_DRAFT_RECORDED',
      badgeLabel: 'ORIGINAL_DRAFT_RECORDED',
      badgeClass: 'sf-chip-cyan',
      noticeTitle: 'Original Unverified Stage 8 Draft',
      noticeDescription: 'Independently recorded Stage 8 draft proposal synthesized prior to deterministic Stage 9 validation.',
      isOriginalDraft: true,
      isSpecFallback: false,
      isValidationRejected: isExplicitNeedsRevision,
      isFrozen: false,
      artifactPayload: d!.draft as Record<string, any>,
    };
  }

  // 5. Downstream Validation Rejection with Missing Original Draft (RUN D4, RUN D5)
  if (isExplicitNeedsRevision && (s8Status === 'SUCCESS' || d?.draft_generated)) {
    return {
      state: 'VALIDATION_FAILED_NEEDS_REVISION',
      badgeLabel: 'VALIDATION_REJECTED (NEEDS_REVISION)',
      badgeClass: 'sf-chip-failed',
      noticeTitle: 'Downstream Stage 9 Validation Rejected',
      noticeDescription: `Stage 8 execution completed, but Stage 9 deterministic validation explicitly rejected the specification proposal (${validationReasons.length} issue(s) recorded). The original intermediate draft was not persisted in database records.`,
      isOriginalDraft: false,
      isSpecFallback: false,
      isValidationRejected: true,
      isFrozen: false,
      artifactPayload: null,
    };
  }

  // 6. Specification Fallback (Stage 9)
  // Require sufficient specification structure and validation provenance before presenting as verified!
  if (hasVerifiedSpec) {
    const isExplicitlyVerified =
      s9Step?.status === 'SUCCESS' ||
      s9Meta.validation_status === 'VERIFIED' ||
      (v as any)?.validation_status === 'VERIFIED' ||
      (rawSpec as any).validation_status === 'VERIFIED';

    if (isExplicitlyVerified) {
      return {
        state: 'SPEC_FALLBACK_STAGE_9',
        badgeLabel: 'SPEC_FALLBACK (STAGE 9)',
        badgeClass: 'sf-chip-amber',
        noticeTitle: 'Stage 9 Verified Specification Reference',
        noticeDescription: 'The original Stage 8 draft was not independently recorded. This view presents the downstream verified specification, not the original generated draft.',
        isOriginalDraft: false,
        isSpecFallback: true,
        isValidationRejected: false,
        isFrozen: false,
        artifactPayload: rawSpec as Record<string, any>,
      };
    }

    return {
      state: 'UNVERIFIED_SPECIFICATION',
      badgeLabel: 'UNVERIFIED_SPECIFICATION',
      badgeClass: 'sf-chip-muted',
      noticeTitle: 'Unverified Detection Specification',
      noticeDescription: 'A detection specification object exists, but lacks deterministic Stage 9 validation provenance.',
      isOriginalDraft: false,
      isSpecFallback: false,
      isValidationRejected: false,
      isFrozen: false,
      artifactPayload: rawSpec as Record<string, any>,
    };
  }

  // 7. Stage 8 succeeded, but neither draft nor spec nor explicit rejection exists: INCOMPLETE_RECORD
  if (s8Status === 'SUCCESS') {
    return {
      state: 'INCOMPLETE_RECORD',
      badgeLabel: 'DRAFT_NOT_RECORDED (INCOMPLETE)',
      badgeClass: 'sf-chip-muted',
      noticeTitle: 'Draft Not Persisted in Execution Record',
      noticeDescription: 'Stage 8 execution was recorded as SUCCESS, but intermediate draft dictionaries were not preserved in SQLite records and no downstream specification was stored.',
      isOriginalDraft: false,
      isSpecFallback: false,
      isValidationRejected: false,
      isFrozen: false,
      artifactPayload: null,
    };
  }

  // 8. Default Draft Not Recorded
  return {
    state: 'DRAFT_NOT_RECORDED',
    badgeLabel: 'DRAFT_NOT_RECORDED',
    badgeClass: 'sf-chip-muted',
    noticeTitle: 'Detection Draft Not Available',
    noticeDescription: 'No draft object or verified detection specification is recorded for this investigation.',
    isOriginalDraft: false,
    isSpecFallback: false,
    isValidationRejected: false,
    isFrozen: false,
    artifactPayload: null,
  };
}

/**
 * Resolves authoritative model, provider class, mode, and duration without unjustified inference.
 * Each field is resolved independently from authoritative recorded execution metadata.
 */
export function resolveProviderProvenance(
  run: GenerationRunResponse | null | undefined,
  trace: ResearchIntegrationTrace | null | undefined
): ProviderProvenanceResult {
  const d = trace?.llm_draft;
  const s8Step = run?.steps?.find((s: any) => s.stage_name === 'DRAFT_GENERATED');
  const s8Meta = (s8Step?.step_metadata as Record<string, any>) || {};
  const isFrozen = run?.mode === 'FROZEN_DEMO' || trace?.mode === 'FROZEN_DEMO';

  // Run execution mode
  const runMode = (run?.mode || trace?.mode || 'NOT_RECORDED').toUpperCase();

  // Duration validation: preserve valid 0 ms, reject negative/non-finite
  const rawDuration = s8Step?.duration_ms;
  let durationMs: number | null = null;
  let durationText = 'NOT_RECORDED';
  let isValidDuration = false;

  if (rawDuration !== null && rawDuration !== undefined) {
    if (typeof rawDuration === 'number' && Number.isFinite(rawDuration)) {
      if (rawDuration >= 0) {
        durationMs = rawDuration;
        durationText = `${rawDuration} ms`;
        isValidDuration = true;
      } else {
        durationText = 'INVALID_DURATION';
      }
    } else {
      durationText = 'INVALID_DURATION';
    }
  } else if (isFrozen) {
    durationText = 'NOT_APPLICABLE';
  }

  // Provider sources
  const stepProvCls = s8Meta.provider_class || (run as any)?.provider || null;
  const traceProvCls = d?.provider_class || null;

  const stepProvMode = s8Meta.provider_mode || (run as any)?.provider_mode || null;
  const traceProvMode = d?.provider_mode || null;

  const stepModelId = s8Meta.model_identifier || (run as any)?.model || null;
  const traceModelId = d?.model_identifier || null;

  // Check contradictions between step metadata and trace projections
  const contradictions: string[] = [];
  if (stepProvCls && traceProvCls && stepProvCls !== traceProvCls && stepProvCls !== 'None' && traceProvCls !== 'None') {
    contradictions.push(`Provider class mismatch: step '${stepProvCls}' vs trace '${traceProvCls}'`);
  }
  if (stepModelId && traceModelId && stepModelId !== traceModelId && stepModelId !== 'None' && traceModelId !== 'None') {
    contradictions.push(`Model identifier mismatch: step '${stepModelId}' vs trace '${traceModelId}'`);
  }
  if (stepProvMode && traceProvMode && stepProvMode !== traceProvMode && stepProvMode !== 'None' && traceProvMode !== 'None') {
    contradictions.push(`Provider mode mismatch: step '${stepProvMode}' vs trace '${traceProvMode}'`);
  }

  const hasContradiction = contradictions.length > 0;
  const contradictionDetails = hasContradiction ? contradictions.join('; ') : null;

  // Resolve providerClass independently:
  let providerClass = 'PROVIDER_NOT_RECORDED';
  if (stepProvCls && stepProvCls !== 'None' && stepProvCls !== 'PROVIDER_NOT_RECORDED') {
    providerClass = stepProvCls;
  } else if (traceProvCls && traceProvCls !== 'None' && traceProvCls !== 'PROVIDER_NOT_RECORDED') {
    providerClass = traceProvCls;
  } else if (isFrozen && run?.generation_architecture === 'FROZEN_DEMO') {
    providerClass = 'NOT_APPLICABLE';
  }

  // Resolve modelIdentifier independently:
  let modelIdentifier = 'NOT_RECORDED';
  if (stepModelId && stepModelId !== 'None' && stepModelId !== 'NOT_RECORDED') {
    modelIdentifier = stepModelId;
  } else if (traceModelId && traceModelId !== 'None' && traceModelId !== 'NOT_RECORDED') {
    modelIdentifier = traceModelId;
  } else if (isFrozen && run?.generation_architecture === 'FROZEN_DEMO') {
    modelIdentifier = 'NOT_APPLICABLE';
  }

  // Resolve providerMode independently:
  let providerMode = 'NOT_RECORDED';
  if (stepProvMode && stepProvMode !== 'None' && stepProvMode !== 'NOT_RECORDED' && stepProvMode !== 'PROVIDER_NOT_RECORDED') {
    providerMode = stepProvMode;
  } else if (traceProvMode && traceProvMode !== 'None' && traceProvMode !== 'NOT_RECORDED' && traceProvMode !== 'PROVIDER_NOT_RECORDED') {
    providerMode = traceProvMode;
  } else if (isFrozen && run?.generation_architecture === 'FROZEN_DEMO') {
    providerMode = 'NOT_APPLICABLE';
  } else if (run?.mode === 'LIVE_GENERATION' && providerClass === 'PROVIDER_NOT_RECORDED') {
    providerMode = 'PROVIDER_NOT_RECORDED';
  }

  // Step execution mode:
  // If explicitly recorded in step metadata or trace, use it.
  // In LIVE_GENERATION without explicit step execution_mode, fallback to providerMode (e.g. CONTROLLED_TEST_PROVIDER, EXTERNAL_LIVE_PROVIDER, or PROVIDER_NOT_RECORDED).
  // In FROZEN_DEMO benchmark runs, resolve as NOT_APPLICABLE if architecture is FROZEN_DEMO.
  let executionMode = 'NOT_RECORDED';
  if (s8Step?.execution_mode && s8Step.execution_mode !== 'NOT_RECORDED') {
    executionMode = s8Step.execution_mode;
  } else if ((d as any)?.execution_mode && (d as any).execution_mode !== 'NOT_RECORDED') {
    executionMode = (d as any).execution_mode;
  } else if (isFrozen && run?.generation_architecture === 'FROZEN_DEMO') {
    executionMode = 'NOT_APPLICABLE';
  } else if (providerMode !== 'NOT_RECORDED') {
    executionMode = providerMode;
  } else if (run?.mode === 'LIVE_GENERATION') {
    executionMode = 'PROVIDER_NOT_RECORDED';
  }

  // Determine controlled test provider nature
  const isControlledTest = providerMode === 'CONTROLLED_TEST_PROVIDER' || /Controlled|Deterministic/i.test(providerClass);

  let scientificNotice: string | null = null;
  if (hasContradiction) {
    scientificNotice = `METADATA CONTRADICTION: ${contradictionDetails}`;
  } else if (isFrozen) {
    scientificNotice = 'Authoritative frozen benchmark case: Stage 8 drafting was not executed live; rule imported from verified checkpoint.';
  } else if (isControlledTest) {
    scientificNotice = 'Execution used deterministic offline rule synthesis provider (ControlledDemoLLMProvider / controlled-deterministic-v1). Does not reflect open-ended LLM non-determinism.';
  }

  return {
    providerClass,
    providerMode,
    modelIdentifier,
    executionMode,
    runMode,
    durationText,
    durationMs,
    isValidDuration,
    isControlledTest,
    scientificNotice,
    hasContradiction,
    contradictionDetails,
  };
}

/**
 * Extracts selectable inspection components from an artifact.
 * Does NOT invent ATT&CK IDs, operators, selection IDs, or filter IDs.
 */
export function extractInspectableComponents(artifact: Record<string, any> | null | undefined): InspectableComponent[] {
  if (!artifact || typeof artifact !== 'object') return [];
  const components: InspectableComponent[] = [];

  // 1. Log Source
  const rawLs = artifact.logsource || artifact.log_source;
  if (rawLs && typeof rawLs === 'object' && !Array.isArray(rawLs)) {
    const cat = rawLs.category !== undefined && rawLs.category !== null ? String(rawLs.category) : 'CATEGORY_NOT_RECORDED';
    const prod = rawLs.product !== undefined && rawLs.product !== null ? String(rawLs.product) : null;
    const serv = rawLs.service !== undefined && rawLs.service !== null ? String(rawLs.service) : null;

    const prodPart = prod ? ` (${prod})` : '';
    const servPart = serv ? ` [${serv}]` : '';

    components.push({
      id: 'comp_log_source',
      displayIdentifier: 'logsource',
      name: `Log Source: ${cat}${prodPart}${servPart}`,
      componentType: 'log_source',
      summaryLabel: `${cat}${prod ? ` (${prod})` : ''}`,
      detailLabel: `Product: ${prod || 'NOT_RECORDED'} | Category: ${cat} | Service: ${serv || 'NOT_RECORDED'}`,
      data: rawLs,
      evidenceIds: Array.isArray(rawLs.source_evidence_ids) ? rawLs.source_evidence_ids : [],
      rationale: null,
    });
  }

  // 2. Selection Conditions
  if (Array.isArray(artifact.selection_conditions)) {
    artifact.selection_conditions.forEach((sc: any, idx: number) => {
      if (!sc || typeof sc !== 'object') return;
      const internalId = `comp_sel_${idx}`;
      const recordedId = sc.selection_id !== undefined && sc.selection_id !== null && String(sc.selection_id).trim() !== ''
        ? String(sc.selection_id)
        : 'NOT_RECORDED';

      const field = sc.field !== undefined && sc.field !== null ? String(sc.field) : 'FIELD_NOT_RECORDED';
      const op = sc.operator !== undefined && sc.operator !== null ? String(sc.operator) : 'OPERATOR_NOT_RECORDED';
      const val = sc.value !== undefined ? (typeof sc.value === 'object' ? JSON.stringify(sc.value) : String(sc.value)) : 'VALUE_NOT_RECORDED';

      components.push({
        id: internalId,
        displayIdentifier: recordedId,
        name: recordedId !== 'NOT_RECORDED' ? `Condition: ${recordedId}` : `Condition (Field: ${field})`,
        componentType: 'selection_condition',
        summaryLabel: `${field} ${op} ${val}`,
        detailLabel: recordedId !== 'NOT_RECORDED' ? `${recordedId} (${field} ${op} "${val}")` : `${field} ${op} "${val}"`,
        data: sc,
        evidenceIds: Array.isArray(sc.evidence_ids) ? sc.evidence_ids : [],
        rationale: sc.rationale || null,
      });
    });
  }

  // 3. ATT&CK Techniques
  if (Array.isArray(artifact.attack_techniques)) {
    artifact.attack_techniques.forEach((atk: any, idx: number) => {
      if (!atk) return;
      const internalId = `comp_atk_${idx}`;
      if (typeof atk === 'string') {
        components.push({
          id: internalId,
          displayIdentifier: atk,
          name: `ATT&CK: ${atk}`,
          componentType: 'attack_technique',
          summaryLabel: atk,
          detailLabel: `Technique ID: ${atk}`,
          data: { attack_id: atk },
          evidenceIds: [],
          rationale: null,
        });
      } else if (typeof atk === 'object') {
        const recordedTechId = atk.attack_id !== undefined && atk.attack_id !== null && String(atk.attack_id).trim() !== ''
          ? String(atk.attack_id)
          : 'TECHNIQUE_ID_NOT_RECORDED';
        const name = atk.technique_name ? `: ${atk.technique_name}` : '';

        // Preserve Boolean without defaulting to false:
        const subtechStr = typeof atk.subtechnique === 'boolean'
          ? (atk.subtechnique ? 'true' : 'false')
          : 'NOT_RECORDED';

        // Preserve parent technique without defaulting to None:
        const parentStr = atk.parent_technique_id !== undefined && atk.parent_technique_id !== null && String(atk.parent_technique_id).trim() !== ''
          ? String(atk.parent_technique_id)
          : 'NOT_RECORDED';

        components.push({
          id: internalId,
          displayIdentifier: recordedTechId,
          name: `ATT&CK: ${recordedTechId}${name}`,
          componentType: 'attack_technique',
          summaryLabel: `${recordedTechId}${name}`,
          detailLabel: `${recordedTechId} (Subtechnique: ${subtechStr}, Parent: ${parentStr})`,
          data: atk,
          evidenceIds: Array.isArray(atk.evidence_ids) ? atk.evidence_ids : [],
          rationale: null,
        });
      }
    });
  } else if (Array.isArray(artifact.attack_technique_ids)) {
    artifact.attack_technique_ids.forEach((techId: string, idx: number) => {
      if (typeof techId !== 'string') return;
      components.push({
        id: `comp_atk_${idx}`,
        displayIdentifier: techId,
        name: `ATT&CK: ${techId}`,
        componentType: 'attack_technique',
        summaryLabel: techId,
        detailLabel: `Technique ID: ${techId}`,
        data: { attack_id: techId },
        evidenceIds: [],
        rationale: null,
      });
    });
  }

  // 4. Filters
  if (Array.isArray(artifact.filters)) {
    artifact.filters.forEach((filt: any, idx: number) => {
      if (!filt || typeof filt !== 'object') return;
      const internalId = `comp_filt_${idx}`;
      const recordedId = filt.filter_id !== undefined && filt.filter_id !== null && String(filt.filter_id).trim() !== ''
        ? String(filt.filter_id)
        : 'NOT_RECORDED';
      const field = filt.field !== undefined && filt.field !== null ? String(filt.field) : 'FIELD_NOT_RECORDED';
      const op = filt.operator !== undefined && filt.operator !== null ? String(filt.operator) : 'OPERATOR_NOT_RECORDED';
      const val = filt.value !== undefined ? (typeof filt.value === 'object' ? JSON.stringify(filt.value) : String(filt.value)) : 'VALUE_NOT_RECORDED';

      components.push({
        id: internalId,
        displayIdentifier: recordedId,
        name: recordedId !== 'NOT_RECORDED' ? `Filter: ${recordedId}` : `Filter (Field: ${field})`,
        componentType: 'filter',
        summaryLabel: `${field} ${op} ${val}`,
        detailLabel: recordedId !== 'NOT_RECORDED' ? `${recordedId} (${field} ${op} "${val}")` : `${field} ${op} "${val}"`,
        data: filt,
        evidenceIds: Array.isArray(filt.evidence_ids) ? filt.evidence_ids : [],
        rationale: null,
      });
    });
  }

  return components;
}

/**
 * Resolves evidence item details against exposed retrieval trace items.
 * Scoped strictly to the selected investigation run and exact component context.
 */
export function resolveEvidenceReference(
  evidenceId: string,
  retrievalItems: any[] | null | undefined,
  validationMessages?: string[] | null,
  componentContext?: { componentType?: string; field?: string; selectorId?: string } | null
): EvidenceInspectionResult {
  const match = Array.isArray(retrievalItems)
    ? retrievalItems.find((it: any) => it && it.evidence_id === evidenceId)
    : null;

  const resolutionStatus: EvidenceResolutionStatus = match
    ? 'REFERENCE_RESOLVED'
    : 'REFERENCE_UNRESOLVED_IN_EXPOSED_TRACE';

  let claimSupportStatus: ClaimSupportStatus = 'CLAIM_SUPPORT_NOT_RECORDED';
  let claimSupportNote = 'Component-level claim verification was not independently recorded in database records for this item.';

  if (validationMessages && validationMessages.length > 0) {
    const matchingMsg = validationMessages.find((m: string) => {
      if (typeof m !== 'string' || !m.includes(evidenceId)) return false;
      const lower = m.toLowerCase();

      // Only evaluate explicit claim-support rejection diagnostics:
      const isClaimDiagnostic =
        lower.includes('claim support mismatch') ||
        lower.includes('lacking') ||
        lower.includes('does not support') ||
        lower.includes('unsupported claim');

      if (!isClaimDiagnostic) {
        return false;
      }

      // If message specifies a selector, but componentContext has no matching selector context, do not attribute
      const anySelectorRegex = /\bselector ['"]?([^'"]+)['"]?/i;
      const selectorMatch = m.match(anySelectorRegex);
      if (selectorMatch) {
        if (!componentContext?.selectorId || componentContext.selectorId === 'NOT_RECORDED' || selectorMatch[1] !== componentContext.selectorId) {
          return false;
        }
      } else if (componentContext?.selectorId && componentContext.selectorId !== 'NOT_RECORDED') {
        const selectorRegex = new RegExp(`\\bselector ['"]?${componentContext.selectorId}['"]?\\b`, 'i');
        if (!selectorRegex.test(m)) {
          return false;
        }
      }

      // Check field scoping with exact matching:
      const anyFieldRegex = /\bfield ['"]?([^'"]+)['"]?/i;
      const fieldMatch = m.match(anyFieldRegex);
      if (fieldMatch) {
        if (!componentContext?.field || componentContext.field === 'FIELD_NOT_RECORDED' || fieldMatch[1] !== componentContext.field) {
          return false;
        }
      }

      return true;
    });

    if (matchingMsg) {
      claimSupportStatus = 'CLAIM_SUPPORT_REJECTED';
      claimSupportNote = `Stage 9 validation recorded claim rejection: ${matchingMsg}`;
    }
  }

  // Validate scores with Number.isFinite:
  const getFiniteScore = (val: any): number | null => {
    return (typeof val === 'number' && Number.isFinite(val)) ? val : null;
  };

  const evidenceTextNotice = match
    ? 'CTI source text is not cached in local relational tables. Reference resolved in benchmark retrieval index.'
    : 'Evidence ID cited in component, but item was not exposed in top retrieval trace records for this run.';

  let sourceProvenance = 'NOT_RECORDED';
  if (match?.source_provenance) {
    sourceProvenance = String(match.source_provenance);
  } else if (match?.source_dataset) {
    const ds = String(match.source_dataset).toLowerCase();
    if (ds.includes('mitre')) {
      sourceProvenance = 'LOCAL_CATALOG_LOOKUP';
    } else if (ds.includes('frozen') || ds.includes('authoritative') || ds.includes('benchmark') || ds.includes('fixture')) {
      sourceProvenance = 'FROZEN_FIXTURE_LOOKUP';
    } else if (match.retrieval_score !== undefined || match.rank !== undefined) {
      sourceProvenance = 'RETRIEVAL_TRACE_METADATA';
    } else {
      sourceProvenance = 'LOCAL_CATALOG_LOOKUP';
    }
  } else if (match) {
    sourceProvenance = 'RETRIEVAL_TRACE_METADATA';
  }

  const multiComponentCitationNote =
    'Shared evidence ID citation across multiple specification components indicates catalog relevance, but does not constitute independent empirical proof for all distinct claims.';

  return {
    evidenceId,
    resolutionStatus,
    claimSupportStatus,
    claimSupportNote,
    sourceDataset: match?.source_dataset || null,
    sourceUri: match?.source_uri || null,
    canonicalEntityId: match?.canonical_entity_id || null,
    retrievalScore: getFiniteScore(match?.retrieval_score),
    bm25Score: getFiniteScore(match?.bm25_score),
    denseScore: getFiniteScore(match?.dense_score),
    rrfScore: getFiniteScore(match?.rrf_score),
    evidenceTextNotice,
    sourceProvenance,
    multiComponentCitationNote,
  };
}

// =============================================================================
// FC1.1: BOOLEAN AST PARSER & CLAUSE MAPPING
// =============================================================================

export interface BooleanClauseExplanation {
  clauseId: string;
  field?: string;
  operator?: string;
  value?: string;
  evidenceIds: string[];
  rationale?: string;
  role: 'SELECTION' | 'FILTER' | 'WILDCARD' | 'UNKNOWN';
  description: string;
}

export interface BooleanASTNode {
  type: 'IDENTIFIER' | 'WILDCARD' | 'AND' | 'OR' | 'NOT' | 'GROUP';
  value?: string;
  quantifier?: '1' | 'all' | 'any';
  children?: BooleanASTNode[];
  rawText: string;
}

export interface BooleanParseResult {
  rawExpression: string;
  isParsed: boolean;
  ast: BooleanASTNode | null;
  errorMessage: string | null;
  clauseExplanations: BooleanClauseExplanation[];
  evaluationSummary: string;
  referencedSelectionIds: string[];
}

/**
 * Parses a detection specification condition string into an AST without silent wildcard normalization.
 * Distinguishes explicit AND, OR, NOT, grouping, and supported wildcards.
 */
export function parseBooleanCondition(
  rawExpression: string | null | undefined,
  selectionConditions: any[] = [],
  filters: any[] = []
): BooleanParseResult {
  if (!rawExpression || typeof rawExpression !== 'string' || !rawExpression.trim()) {
    return {
      rawExpression: rawExpression || '',
      isParsed: false,
      ast: null,
      errorMessage: 'Empty condition expression',
      clauseExplanations: [],
      evaluationSummary: 'No condition expression recorded.',
      referencedSelectionIds: [],
    };
  }

  const str = rawExpression.trim();

  // Index known definitions
  const selMap = new Map<string, any>();
  selectionConditions.forEach((sc) => {
    if (sc && sc.selection_id) selMap.set(String(sc.selection_id), sc);
  });
  const filterMap = new Map<string, any>();
  filters.forEach((flt) => {
    if (flt && flt.filter_id) filterMap.set(String(flt.filter_id), flt);
  });

  // Tokenizer
  const tokenRegex = /\s*(\(|\)|1\s+of\s+selection\*|all\s+of\s+selection\*|any\s+of\s+selection\*|1\s+of\s+them|all\s+of\s+them|any\s+of\s+them|and\b|or\b|not\b|[a-zA-Z0-9_\*]+)\s*/gi;
  const tokens: string[] = [];
  let m: RegExpExecArray | null;
  let lastIndex = 0;

  while ((m = tokenRegex.exec(str)) !== null) {
    if (m.index !== lastIndex) {
      return {
        rawExpression: str,
        isParsed: false,
        ast: null,
        errorMessage: `Unexpected syntax at position ${lastIndex}`,
        clauseExplanations: [],
        evaluationSummary: 'Structured interpretation unavailable: syntax error in condition.',
        referencedSelectionIds: [],
      };
    }
    tokens.push(m[1]);
    lastIndex = tokenRegex.lastIndex;
  }

  if (lastIndex !== str.length) {
    return {
      rawExpression: str,
      isParsed: false,
      ast: null,
      errorMessage: `Unparsed trailing characters at position ${lastIndex}`,
      clauseExplanations: [],
      evaluationSummary: 'Structured interpretation unavailable: syntax error in condition.',
      referencedSelectionIds: [],
    };
  }

  let pos = 0;
  function peek(): string | undefined {
    return tokens[pos];
  }
  function consume(expected?: string): string {
    const t = tokens[pos];
    if (expected && (!t || t.toLowerCase() !== expected.toLowerCase())) {
      throw new Error(`Expected '${expected}', got '${t || 'EOF'}'`);
    }
    pos++;
    return t;
  }

  function parseOr(): BooleanASTNode {
    let node = parseAnd();
    while (peek() && peek()!.toLowerCase() === 'or') {
      consume('or');
      const right = parseAnd();
      node = {
        type: 'OR',
        children: [node, right],
        rawText: `${node.rawText} or ${right.rawText}`,
      };
    }
    return node;
  }

  function parseAnd(): BooleanASTNode {
    let node = parseNot();
    while (peek() && peek()!.toLowerCase() === 'and') {
      consume('and');
      const right = parseNot();
      node = {
        type: 'AND',
        children: [node, right],
        rawText: `${node.rawText} and ${right.rawText}`,
      };
    }
    return node;
  }

  function parseNot(): BooleanASTNode {
    if (peek() && peek()!.toLowerCase() === 'not') {
      consume('not');
      const child = parseNot();
      return {
        type: 'NOT',
        children: [child],
        rawText: `not ${child.rawText}`,
      };
    }
    return parsePrimary();
  }

  function parsePrimary(): BooleanASTNode {
    const t = peek();
    if (!t) throw new Error('Unexpected end of condition expression');
    if (t === '(') {
      consume('(');
      const inner = parseOr();
      consume(')');
      return {
        type: 'GROUP',
        children: [inner],
        rawText: `(${inner.rawText})`,
      };
    }

    if (/^(1\s+of\s+selection\*|all\s+of\s+selection\*|any\s+of\s+selection\*|1\s+of\s+them|all\s+of\s+them|any\s+of\s+them)$/i.test(t)) {
      consume();
      const lower = t.toLowerCase();
      const quantifier: '1' | 'all' | 'any' = lower.startsWith('1') ? '1' : lower.startsWith('any') ? 'any' : 'all';
      return {
        type: 'WILDCARD',
        value: t,
        quantifier,
        rawText: t,
      };
    }

    // Identifier token
    consume();
    return {
      type: 'IDENTIFIER',
      value: t,
      rawText: t,
    };
  }

  try {
    const ast = parseOr();
    if (pos !== tokens.length) {
      throw new Error(`Extra tokens remaining: ${tokens.slice(pos).join(' ')}`);
    }

    const clauses: BooleanClauseExplanation[] = [];
    const refIds: string[] = [];

    function collect(node: BooleanASTNode) {
      if (node.type === 'IDENTIFIER') {
        const id = node.value!;
        refIds.push(id);
        const sel = selMap.get(id);
        const flt = filterMap.get(id);

        if (sel) {
          const fieldStr = sel.field !== undefined && sel.field !== null && String(sel.field).trim() !== '' ? String(sel.field) : 'FIELD_NOT_RECORDED';
          const opStr = sel.operator !== undefined && sel.operator !== null && String(sel.operator).trim() !== '' ? String(sel.operator) : 'OPERATOR_NOT_RECORDED';
          const valStr = sel.value !== undefined && sel.value !== null && String(sel.value).trim() !== '' ? `"${sel.value}"` : 'VALUE_NOT_RECORDED';

          clauses.push({
            clauseId: id,
            field: sel.field,
            operator: sel.operator,
            value: sel.value,
            evidenceIds: Array.isArray(sel.evidence_ids) ? sel.evidence_ids : [],
            rationale: sel.rationale,
            role: 'SELECTION',
            description: `Evaluates selection '${id}': ${fieldStr} ${opStr} ${valStr}`,
          });
        } else if (flt) {
          const fieldStr = flt.field !== undefined && flt.field !== null && String(flt.field).trim() !== '' ? String(flt.field) : 'FIELD_NOT_RECORDED';
          const opStr = flt.operator !== undefined && flt.operator !== null && String(flt.operator).trim() !== '' ? String(flt.operator) : 'OPERATOR_NOT_RECORDED';
          const valStr = flt.value !== undefined && flt.value !== null && String(flt.value).trim() !== '' ? `"${flt.value}"` : 'VALUE_NOT_RECORDED';

          clauses.push({
            clauseId: id,
            field: flt.field,
            operator: flt.operator,
            value: flt.value,
            evidenceIds: Array.isArray(flt.evidence_ids) ? flt.evidence_ids : [],
            role: 'FILTER',
            description: `Evaluates filter '${id}': ${fieldStr} ${opStr} ${valStr}`,
          });
        } else {
          clauses.push({
            clauseId: id,
            evidenceIds: [],
            role: 'UNKNOWN',
            description: `Referenced identifier '${id}' is not defined in selection conditions or filters.`,
          });
        }
      } else if (node.type === 'WILDCARD') {
        const isDisjunctive = node.quantifier === '1' || node.quantifier === 'any';
        clauses.push({
          clauseId: node.value!,
          evidenceIds: [],
          role: 'WILDCARD',
          description: isDisjunctive
            ? 'Evaluates defined selection condition blocks disjunctively: at least 1 must match (disjunctive OR).'
            : 'Evaluates all defined selection condition blocks conjunctively (AND).',
        });
      }

      if (node.children) {
        node.children.forEach(collect);
      }
    }

    collect(ast);

    // Compute human-readable summary
    let summary = `Condition evaluates: ${str}`;
    if (ast.type === 'AND' && ast.children?.length === 2 && ast.children[0].type === 'IDENTIFIER' && ast.children[1].type === 'IDENTIFIER') {
      summary = `Requires both '${ast.children[0].value}' and '${ast.children[1].value}' to evaluate to true simultaneously (conjunctive AND).`;
    } else if (ast.type === 'OR' && ast.children?.length === 2 && ast.children[0].type === 'IDENTIFIER' && ast.children[1].type === 'IDENTIFIER') {
      summary = `Requires either '${ast.children[0].value}' or '${ast.children[1].value}' to evaluate to true (disjunctive OR).`;
    } else if (ast.type === 'WILDCARD') {
      const isDisjunctive = ast.quantifier === '1' || ast.quantifier === 'any';
      summary = isDisjunctive
        ? 'Requires at least one defined selection condition block to match (disjunctive OR).'
        : 'Requires all defined selection condition blocks to match simultaneously (conjunctive AND).';
    }

    return {
      rawExpression: str,
      isParsed: true,
      ast,
      errorMessage: null,
      clauseExplanations: clauses,
      evaluationSummary: summary,
      referencedSelectionIds: refIds,
    };
  } catch (err: any) {
    return {
      rawExpression: str,
      isParsed: false,
      ast: null,
      errorMessage: err.message || 'Syntax error',
      clauseExplanations: [],
      evaluationSummary: 'Structured interpretation unavailable: syntax error in condition.',
      referencedSelectionIds: [],
    };
  }
}

// =============================================================================
// FC1.2: PROMPT INJECTION TELEMETRY RESOLVER
// =============================================================================

export interface PromptTelemetryResult {
  contextSelectedCount: number | null;
  confirmationListLength: number | null;
  actualEvidenceInjectionStatus: 'CONFIRMED' | 'NOT_RECORDED' | 'INCOMPLETE';
  actualEvidenceInjectionCount: number | null;
  actualBodyInjectionCount: number | null;
  actualKgTripleInjectionCount: number | null;
  promptCaptureStatus: 'CAPTURED' | 'NOT_RECORDED' | 'INCOMPLETE';
  displaySummary: string;
  ledgerSummary: string;
  isContradictory: boolean;
  contradictionNotice: string | null;
}

const SHA256_HEX_REGEX = /^[a-f0-9]{64}$/i;

export function resolvePromptTelemetry(
  contextTrace: any,
  draftTrace: any
): PromptTelemetryResult {
  // Missing selected evidence must remain NOT_RECORDED (null), not zero!
  let contextSelectedCount: number | null = null;
  if (Array.isArray(contextTrace?.included_evidence_ids)) {
    contextSelectedCount = contextTrace.included_evidence_ids.length;
  } else if (typeof contextTrace?.evidence_item_count === 'number' && Number.isFinite(contextTrace.evidence_item_count)) {
    contextSelectedCount = contextTrace.evidence_item_count;
  }

  const rawList = draftTrace?.prompt_injected_evidence_ids;
  let confirmationListLength: number | null = null;
  let isListStructurallyValid = true;

  if (Array.isArray(rawList)) {
    confirmationListLength = rawList.length;
    // Validate each element is a valid non-empty string identifier
    for (const item of rawList) {
      if (typeof item !== 'string' || item.trim() === '') {
        isListStructurallyValid = false;
        break;
      }
    }
  }

  // Never infer successful prompt capture solely from hash presence!
  const rawCaptureStatus = draftTrace?.prompt_capture_status;
  const rawHash = draftTrace?.prompt_serialized_sha256 || draftTrace?.prompt_text_sha256;
  const isHashValidFormat = typeof rawHash === 'string' && SHA256_HEX_REGEX.test(rawHash);

  let promptCaptureStatus: 'CAPTURED' | 'NOT_RECORDED' | 'INCOMPLETE' = 'NOT_RECORDED';
  const contradictions: string[] = [];

  if (rawCaptureStatus === 'CAPTURED' || rawCaptureStatus === 'CAPTURED_AT_RUNTIME') {
    if (rawHash && !isHashValidFormat) {
      promptCaptureStatus = 'INCOMPLETE';
      contradictions.push(`Prompt hash format invalid: '${rawHash}'`);
    } else {
      promptCaptureStatus = 'CAPTURED';
    }
  } else if (rawCaptureStatus === 'INCOMPLETE') {
    promptCaptureStatus = 'INCOMPLETE';
  } else {
    // Missing or NOT_RECORDED capture status
    promptCaptureStatus = 'NOT_RECORDED';
  }

  // KG Triples injection telemetry:
  // Preserve independently recorded KG injection telemetry only when its status and count are valid and consistent.
  // Do not infer zero from absent records.
  let actualKgTripleInjectionCount: number | null = null;
  const rawKgCount = contextTrace?.kg_triples_injected_count;
  const rawKgStatus = contextTrace?.kg_prompt_injection_status;

  if (typeof rawKgCount === 'number' && Number.isFinite(rawKgCount) && rawKgCount >= 0) {
    actualKgTripleInjectionCount = rawKgCount;
    if (typeof rawKgStatus === 'string') {
      const statusIndicatesZero = rawKgStatus.includes('= 0') || rawKgStatus.includes('NOT_INJECTED');
      if (statusIndicatesZero && rawKgCount > 0) {
        contradictions.push(`KG injection contradiction: status '${rawKgStatus}' contradicts recorded count ${rawKgCount}`);
      } else if (!statusIndicatesZero && rawKgCount === 0 && !rawKgStatus.includes('0')) {
        contradictions.push(`KG injection contradiction: status '${rawKgStatus}' contradicts recorded count 0`);
      }
    }
  } else if (typeof rawKgStatus === 'string' && (rawKgStatus.includes('= 0') || rawKgStatus.includes('KG_TRIPLES_INJECTED = 0'))) {
    actualKgTripleInjectionCount = 0;
  }

  // Evidence slot injection vs Evidence body injection:
  // Do not equate evidence-ID injection with evidence-body injection unless backend contract establishes that equivalence.
  let actualEvidenceInjectionStatus: 'CONFIRMED' | 'NOT_RECORDED' | 'INCOMPLETE' = 'NOT_RECORDED';
  let actualEvidenceInjectionCount: number | null = null;
  let actualBodyInjectionCount: number | null = null;

  const rawBodyList = draftTrace?.prompt_evidence_body_included_ids;
  if (Array.isArray(rawBodyList)) {
    actualBodyInjectionCount = rawBodyList.length;
  } else {
    actualBodyInjectionCount = null; // Do not equate with ID injection!
  }

  if (promptCaptureStatus === 'CAPTURED') {
    if (!isListStructurallyValid) {
      actualEvidenceInjectionStatus = 'INCOMPLETE';
      contradictions.push('prompt_injected_evidence_ids list contains non-string or malformed identifiers');
    } else if (confirmationListLength !== null) {
      actualEvidenceInjectionStatus = 'CONFIRMED';
      actualEvidenceInjectionCount = confirmationListLength;
      // Check if injected IDs exceed or contradict context selected IDs:
      if (Array.isArray(contextTrace?.included_evidence_ids)) {
        const contextSet = new Set(contextTrace.included_evidence_ids);
        const unselectedInjected = (rawList as string[]).filter(id => !contextSet.has(id));
        if (unselectedInjected.length > 0) {
          contradictions.push(`Prompt injected evidence contains ${unselectedInjected.length} ID(s) not present in Stage 7 selected context`);
        }
      }
    } else {
      actualEvidenceInjectionStatus = 'INCOMPLETE';
    }
  } else if (promptCaptureStatus === 'INCOMPLETE') {
    actualEvidenceInjectionStatus = 'INCOMPLETE';
  } else {
    // Missing or unverified injection telemetry: an empty confirmation list does NOT establish actual zero injection
    actualEvidenceInjectionStatus = 'NOT_RECORDED';
    actualEvidenceInjectionCount = null;
  }

  const isContradictory = contradictions.length > 0;
  const contradictionNotice = isContradictory ? contradictions.join('; ') : null;

  const selCountText = contextSelectedCount !== null ? `${contextSelectedCount} selected` : 'NOT_RECORDED';
  let ledgerSummary = `${selCountText} / NOT_RECORDED`;
  if (actualEvidenceInjectionStatus === 'CONFIRMED' && actualEvidenceInjectionCount !== null) {
    ledgerSummary = `${selCountText} / ${actualEvidenceInjectionCount} confirmed injected`;
  } else if (actualEvidenceInjectionStatus === 'INCOMPLETE') {
    ledgerSummary = `${selCountText} / INCOMPLETE`;
  }

  let displaySummary = 'NOT_RECORDED';
  if (actualEvidenceInjectionStatus === 'CONFIRMED' && actualEvidenceInjectionCount !== null) {
    displaySummary = `${actualEvidenceInjectionCount} confirmed slot(s)`;
  } else if (actualEvidenceInjectionStatus === 'INCOMPLETE') {
    displaySummary = 'INCOMPLETE';
  }

  return {
    contextSelectedCount,
    confirmationListLength,
    actualEvidenceInjectionStatus,
    actualEvidenceInjectionCount,
    actualBodyInjectionCount,
    actualKgTripleInjectionCount,
    promptCaptureStatus,
    displaySummary,
    ledgerSummary,
    isContradictory,
    contradictionNotice,
  };
}

// =============================================================================
// FC1.3: COMPILATION GATE & VALIDATION OUTCOME SEPARATION
// =============================================================================

export interface CompilationGateResult {
  stage9ExecutionStatus: string;
  stage9ValidationOutcome: 'VERIFIED' | 'NEEDS_REVISION' | 'NOT_RECORDED';
  compilationGate: 'PERMITTED' | 'BLOCKED' | 'NOT_RECORDED';
  stage10ExecutionStatus: string;
  recordedValidatorScore: number | null;
  scoreText: string;
  scoreDisclaimer: string;
}

export function resolveCompilationGate(
  run: any,
  s9Step: any,
  s10Step: any,
  validationTrace: any
): CompilationGateResult {
  const stage9ExecutionStatus = s9Step?.status || 'NOT_RECORDED';

  const vStatus = validationTrace?.validation_status || (s9Step?.step_metadata as any)?.validation_status;
  let stage9ValidationOutcome: 'VERIFIED' | 'NEEDS_REVISION' | 'NOT_RECORDED' = 'NOT_RECORDED';
  if (vStatus === 'VERIFIED') stage9ValidationOutcome = 'VERIFIED';
  else if (vStatus === 'NEEDS_REVISION') stage9ValidationOutcome = 'NEEDS_REVISION';
  // Do NOT infer validation outcomes from generic execution status unless explicitly recorded!

  let compilationGate: 'PERMITTED' | 'BLOCKED' | 'NOT_RECORDED' = 'NOT_RECORDED';
  if (validationTrace?.sigma_compilation_blocked === true || stage9ValidationOutcome === 'NEEDS_REVISION' || stage9ExecutionStatus === 'FAILED') {
    compilationGate = 'BLOCKED';
  } else if (validationTrace?.sigma_compilation_blocked === false || stage9ValidationOutcome === 'VERIFIED' || s10Step?.status === 'SUCCESS') {
    compilationGate = 'PERMITTED';
  }

  const stage10ExecutionStatus = s10Step?.status || 'NOT_RECORDED';

  const rawScore =
    validationTrace?.confidence ??
    (s9Step?.step_metadata as any)?.validated_confidence ??
    null;

  let recordedValidatorScore: number | null = null;
  let scoreText = 'NOT_RECORDED';
  if (typeof rawScore === 'number' && Number.isFinite(rawScore)) {
    if (rawScore >= 0.0 && rawScore <= 1.0) {
      recordedValidatorScore = rawScore;
      scoreText = `${rawScore.toFixed(2)} (${(rawScore * 100).toFixed(1)}%)`;
    } else {
      scoreText = 'INVALID_SCORE';
    }
  }

  const scoreDisclaimer =
    'Recorded validator score is an automated schema conformance rating and must not be interpreted as empirical detection accuracy.';

  return {
    stage9ExecutionStatus,
    stage9ValidationOutcome,
    compilationGate,
    stage10ExecutionStatus,
    recordedValidatorScore,
    scoreText,
    scoreDisclaimer,
  };
}
