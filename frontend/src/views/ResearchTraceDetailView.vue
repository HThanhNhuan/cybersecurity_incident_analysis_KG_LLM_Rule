<script setup lang="ts">
import { ref, computed, watch, onMounted } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  Network,
  Cpu,
  FileCode,
  CheckCircle2,
  AlertOctagon,
  XCircle,
  ArrowLeft,
  RotateCw,
  Copy,
  Check,
  ChevronDown,
  ChevronRight,
  Layers,
  ExternalLink,
  ShieldAlert,
  Database,
  Search,
  GitBranch,
  ShieldCheck,
  FileText,
  Clock,
  Terminal,
  Activity,
  AlertTriangle,
  Info,
  Sparkles,
  ArrowRight,
  Shield,
  FileCheck,
} from 'lucide-vue-next';

import { useResearchStore } from '@/stores/research';
import { generationService } from '@/services/generationService';
import type { GenerationRunResponse } from '@/types/generation';
import {
  formatTimestamp,
  formatCount,
  formatScientificMetric,
  formatNullable,
  formatPercent,
} from '@/utils/formatters';
import { ApiError } from '@/api/client';
import type { RetrievalEvidenceItemTrace } from '@/types/research';

import PageHero from '@/components/common/PageHero.vue';
import MetricCard from '@/components/common/MetricCard.vue';
import PanelCard from '@/components/common/PanelCard.vue';
import StatusBadge from '@/components/common/StatusBadge.vue';
import CodeViewer from '@/components/common/CodeViewer.vue';
import PrimaryButton from '@/components/common/PrimaryButton.vue';
import SecondaryButton from '@/components/common/SecondaryButton.vue';
import LoadingSkeleton from '@/components/common/LoadingSkeleton.vue';
import ErrorPanel from '@/components/common/ErrorPanel.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import KGEdgeTable from '@/components/research/KGEdgeTable.vue';

const route = useRoute();
const router = useRouter();
const store = useResearchStore();

const copiedField = ref<string | null>(null);
const activeStageNumber = ref<number | null>(null);
const rawJsonExpanded = ref(false);
const expandedEvidenceUris = ref<Set<string>>(new Set());

const runId = computed(() => ((route.params.runId as string) || '').trim());
const trace = computed(() => store.trace);
const loading = computed(() => store.traceLoading);
const error = computed(() => store.traceError);

const isNotFoundError = computed(() => {
  const err = error.value;
  if (!err) return false;
  if (err instanceof ApiError && err.status === 404) return true;
  if (typeof err === 'object' && (err as any).status === 404) return true;
  return false;
});

const isIsolationViolation = computed(() => {
  const err = error.value;
  if (!err) return false;
  if (err instanceof ApiError && (err.status === 500 || err.errorCode === 'RESEARCH_TRACE_ISOLATION_VIOLATION')) {
    return true;
  }
  if (typeof err === 'object' && ((err as any).status === 500 || (err as any).errorCode === 'RESEARCH_TRACE_ISOLATION_VIOLATION')) {
    return true;
  }
  return false;
});

const errorMessage = computed(() => {
  const err = error.value;
  if (!err) return '';
  if (err instanceof ApiError) return err.message;
  if (typeof err === 'object' && (err as any).message) return (err as any).message;
  return 'Failed to load research integration trace';
});

// Authoritative 12-stage research pipeline definition
interface ResearchStageItem {
  stageNumber: number;
  workflowStage?: string;
  name: string;
  sectionKey: string;
  status: string;
  isPersisted: boolean;
  statusVariant?: 'neutral' | 'success' | 'warning' | 'danger' | 'info';
}

function resolveStageVariant(status: string | null | undefined): 'neutral' | 'success' | 'warning' | 'danger' | 'info' {
  if (!status) return 'neutral';
  const upper = status.trim().toUpperCase();
  if (['NOT_AVAILABLE', '—', 'TRACE DATA NOT SEPARATELY PERSISTED', 'TRACE NOT PERSISTED', 'NOT_AVAILABLE_FLAT_RETRIEVAL', 'PENDING', 'UNPERSISTED'].includes(upper)) {
    return 'neutral';
  }
  if (['FAILED', 'ERROR', 'NON_CONFORMANT', 'VIOLATION'].some((s) => upper.includes(s))) {
    return 'danger';
  }
  if (['WARNING', 'DEGRADED'].some((s) => upper.includes(s))) {
    return 'warning';
  }
  if (['GROUNDED', 'GENERATED', 'ENRICHED_KG', 'TRACE DATA AVAILABLE', 'PERSISTED TRACE AVAILABLE'].includes(upper)) {
    return 'info';
  }
  if (['COMPLETED', 'ENRICHED', 'PASSED', 'COMPILED', 'CONFORMANT', 'VALID', 'SUCCESS', 'BUILT', 'PARSED_OK', 'SCHEMA_VALID'].includes(upper)) {
    return 'success';
  }
  return 'neutral';
}

const researchStages = computed<ResearchStageItem[]>(() => {
  const t = trace.value;
  if (!t) return [];

  const stage1Status = t.st1 ? 'TRACE DATA AVAILABLE' : 'NOT_AVAILABLE';
  const stage2Status = t.st2?.enrichment_status || 'NOT_AVAILABLE';
  const stage3Status = t.retrieval?.retrieval_status || 'NOT_AVAILABLE';
  const stage4Status = t.knowledge_graph?.kg_execution_status || 'NOT_AVAILABLE';
  const stage5Status = t.fusion?.fusion_status || 'NOT_AVAILABLE';
  const stage6Status = t.grounding?.grounding_status || 'NOT_AVAILABLE';
  const stage7Status = t.context?.context_status || 'NOT_AVAILABLE';
  const stage8Status = 'TRACE DATA NOT SEPARATELY PERSISTED';
  const stage9Status = t.llm_draft?.draft_status || 'NOT_AVAILABLE';
  const stage10Status = t.validation?.validation_status || 'NOT_AVAILABLE';
  const stage11Status = t.sigma?.status || 'NOT_AVAILABLE';
  const stage12Status = t.conformance?.external_validation_status || 'NOT_AVAILABLE';

  return [
    {
      stageNumber: 1,
      workflowStage: 'Stages 1–2',
      name: 'Workflow Stages 1–2: ST-1 Ingestion & Quality Gate',
      sectionKey: 'st1',
      status: stage1Status,
      isPersisted: true,
      statusVariant: resolveStageVariant(stage1Status),
    },
    {
      stageNumber: 2,
      workflowStage: 'Stage 3',
      name: 'Workflow Stage 3: Normalization & Entities',
      sectionKey: 'st2',
      status: stage2Status,
      isPersisted: true,
      statusVariant: resolveStageVariant(stage2Status),
    },
    {
      stageNumber: 3,
      workflowStage: 'Stage 4',
      name: 'Workflow Stage 4: Hybrid CTI Retrieval',
      sectionKey: 'retrieval',
      status: stage3Status,
      isPersisted: true,
      statusVariant: resolveStageVariant(stage3Status),
    },
    {
      stageNumber: 4,
      workflowStage: 'Stage 5',
      name: 'Workflow Stage 5: Runtime KG Traversal',
      sectionKey: 'knowledge_graph',
      status: stage4Status,
      isPersisted: true,
      statusVariant: resolveStageVariant(stage4Status),
    },
    {
      stageNumber: 5,
      workflowStage: 'Stage 6',
      name: 'Workflow Stage 6: Multi-Source Evidence Fusion',
      sectionKey: 'fusion',
      status: stage5Status,
      isPersisted: true,
      statusVariant: resolveStageVariant(stage5Status),
    },
    {
      stageNumber: 6,
      workflowStage: 'Stage 7',
      name: 'Workflow Stage 7: Context Grounding',
      sectionKey: 'grounding',
      status: stage6Status,
      isPersisted: true,
      statusVariant: resolveStageVariant(stage6Status),
    },
    {
      stageNumber: 7,
      workflowStage: 'Stage 7',
      name: 'Workflow Stage 7: Context Assembly',
      sectionKey: 'context',
      status: stage7Status,
      isPersisted: true,
      statusVariant: resolveStageVariant(stage7Status),
    },
    {
      stageNumber: 8,
      workflowStage: 'Inter-stage',
      name: 'Prompt Compilation (Inter-stage)',
      sectionKey: 'prompt_compilation',
      status: stage8Status,
      isPersisted: false,
      statusVariant: 'neutral',
    },
    {
      stageNumber: 9,
      workflowStage: 'Stage 8',
      name: 'Workflow Stage 8: LLM Detection Draft',
      sectionKey: 'llm_draft',
      status: stage9Status,
      isPersisted: true,
      statusVariant: resolveStageVariant(stage9Status),
    },
    {
      stageNumber: 10,
      workflowStage: 'Stage 9',
      name: 'Workflow Stage 9: Specification Verification',
      sectionKey: 'validation',
      status: stage10Status,
      isPersisted: true,
      statusVariant: resolveStageVariant(stage10Status),
    },
    {
      stageNumber: 11,
      workflowStage: 'Stage 10',
      name: 'Workflow Stage 10: Deterministic Sigma Compiler',
      sectionKey: 'sigma',
      status: stage11Status,
      isPersisted: true,
      statusVariant: resolveStageVariant(stage11Status),
    },
    {
      stageNumber: 12,
      workflowStage: 'Stage 11',
      name: 'Workflow Stage 11: Multi-Gate pySigma Conformance',
      sectionKey: 'conformance',
      status: stage12Status,
      isPersisted: true,
      statusVariant: resolveStageVariant(stage12Status),
    },
  ];
});

onMounted(async () => {
  if (runId.value) {
    await loadData(runId.value);
  }
});

watch(runId, async (newId) => {
  if (newId) {
    await loadData(newId);
  }
});

const generationRun = ref<GenerationRunResponse | null>(null);

async function loadData(targetRunId: string): Promise<void> {
  const sanitized = targetRunId.trim();
  if (!sanitized) return;
  try {
    await store.loadTrace(sanitized);
  } catch {
    // Handled via store.traceError
  }
  try {
    generationRun.value = await generationService.get(sanitized);
  } catch {
    generationRun.value = null;
  }
}

async function handleRetry(): Promise<void> {
  if (runId.value) {
    await loadData(runId.value);
  }
}

// Unverified LLM Draft Object
const draftObj = computed(() => {
  if (trace.value?.llm_draft?.draft && typeof trace.value.llm_draft.draft === 'object') {
    return trace.value.llm_draft.draft;
  }
  const st8 = generationRun.value?.steps?.find((s) => s.stage_name === 'DRAFT_GENERATED');
  if (st8?.step_metadata?.draft && typeof st8.step_metadata.draft === 'object') {
    return st8.step_metadata.draft as Record<string, any>;
  }
  return null;
});

// Authoritative Verified Detection Specification
const verifiedSpec = computed(() => {
  return generationRun.value?.detection_specification || null;
});

const currentRunId = computed(() => {
  return trace.value?.generation_run_id || (route.params.runId as string) || '';
});

const recordedSpecRefId = computed<string | null>(() => {
  return (
    trace.value?.validation?.verified_spec_id ||
    (generationRun.value?.steps?.find((s) => s.stage_name === 'SPEC_VERIFIED')?.step_metadata?.verified_spec_id as string) ||
    null
  );
});

const specLineageError = computed<string | null>(() => {
  if (!verifiedSpec.value) {
    return 'Authoritative specification record unlinked or missing from generation run.';
  }
  const spec = verifiedSpec.value;
  const runId = currentRunId.value;

  // 1. Generation Run Association
  if (spec.generation_run_id && runId && spec.generation_run_id !== runId) {
    return `Lineage Error: Specification belongs to run '${spec.generation_run_id}', expected current run '${runId}'.`;
  }

  // 2. Verified Specification Reference from Generation Process
  if (recordedSpecRefId.value && spec.id !== recordedSpecRefId.value) {
    return `Lineage Error: Specification ID '${spec.id}' does not match verified specification reference '${recordedSpecRefId.value}' recorded in generation process.`;
  }

  // 3. Validation Status
  if (spec.validation_status !== 'VERIFIED') {
    return `Specification validation status is '${spec.validation_status}', not 'VERIFIED'.`;
  }

  return null;
});

const isSpecVerified = computed(() => {
  return specLineageError.value === null;
});

const verifiedSpecStatusText = computed(() => {
  if (!verifiedSpec.value) return 'NOT_VERIFIED';
  if (verifiedSpec.value.validation_status === 'FAILED') return 'FLAGGED/FAILED';
  if (specLineageError.value) return 'NOT_VERIFIED';
  return 'VERIFIED SPECIFICATION';
});

function formatLogSource(log: any): string {
  if (!log || typeof log !== 'object') return '—';
  const parts: string[] = [];
  if (log.category) parts.push(`category: ${log.category}`);
  if (log.product) parts.push(`product: ${log.product}`);
  if (log.service) parts.push(`service: ${log.service}`);
  if (log.dataset) parts.push(`dataset: ${log.dataset}`);
  return parts.length ? parts.join(', ') : 'Empty log source object';
}

interface ComparisonRow {
  attribute: string;
  draftValue: string;
  specValue: string;
  status: 'RETAINED' | 'RECORDED_DIFFERENCE' | 'NOT_VERIFIED';
  details: string;
}

const titleComparison = computed<ComparisonRow>(() => {
  if (specLineageError.value && !verifiedSpec.value) {
    return {
      attribute: 'Detection Objective / Title',
      draftValue: draftObj.value?.title || draftObj.value?.detection_objective || '—',
      specValue: '—',
      status: 'NOT_VERIFIED',
      details: specLineageError.value,
    };
  }
  const draftVal = draftObj.value?.title || draftObj.value?.detection_objective;
  const specVal = verifiedSpec.value?.title;
  if (!draftVal || !specVal) {
    return {
      attribute: 'Detection Objective / Title',
      draftValue: draftVal || '—',
      specValue: specVal || '—',
      status: 'NOT_VERIFIED',
      details: !draftVal ? 'Draft title/objective unrecorded' : 'Specification record unlinked or missing',
    };
  }
  const match = draftVal.trim().toLowerCase() === specVal.trim().toLowerCase();
  return {
    attribute: 'Detection Objective / Title',
    draftValue: draftVal,
    specValue: specVal,
    status: match ? 'RETAINED' : 'RECORDED_DIFFERENCE',
    details: match
      ? 'Detection title and objective match recorded specification without modification'
      : 'Recorded difference between proposed draft title and authorized specification title',
  };
});

const logSourceComparison = computed<ComparisonRow>(() => {
  if (specLineageError.value && !verifiedSpec.value) {
    return {
      attribute: 'Target Log Source',
      draftValue: formatLogSource(draftObj.value?.log_source),
      specValue: '—',
      status: 'NOT_VERIFIED',
      details: specLineageError.value,
    };
  }
  const dLog = draftObj.value?.log_source;
  const sLog = verifiedSpec.value?.log_source;
  if (!dLog || !sLog) {
    return {
      attribute: 'Target Log Source',
      draftValue: dLog ? formatLogSource(dLog) : '—',
      specValue: sLog ? formatLogSource(sLog) : '—',
      status: 'NOT_VERIFIED',
      details: !dLog ? 'Draft log source unrecorded' : 'Specification log source unrecorded',
    };
  }

  const dCat = dLog.category !== undefined && dLog.category !== null && String(dLog.category).trim() !== '' ? String(dLog.category).trim().toLowerCase() : null;
  const sCat = sLog.category !== undefined && sLog.category !== null && String(sLog.category).trim() !== '' ? String(sLog.category).trim().toLowerCase() : null;
  const dProd = dLog.product !== undefined && dLog.product !== null && String(dLog.product).trim() !== '' ? String(dLog.product).trim().toLowerCase() : null;
  const sProd = sLog.product !== undefined && sLog.product !== null && String(sLog.product).trim() !== '' ? String(sLog.product).trim().toLowerCase() : null;
  const dServ = dLog.service !== undefined && dLog.service !== null && String(dLog.service).trim() !== '' ? String(dLog.service).trim().toLowerCase() : null;
  const sServ = sLog.service !== undefined && sLog.service !== null && String(sLog.service).trim() !== '' ? String(sLog.service).trim().toLowerCase() : null;

  if (!dCat && !sCat) {
    return {
      attribute: 'Target Log Source',
      draftValue: formatLogSource(dLog),
      specValue: formatLogSource(sLog),
      status: 'NOT_VERIFIED',
      details: 'Insufficient data: log source category unrecorded in draft and specification',
    };
  }

  // Strict field comparison: missing does NOT match known/defined
  const catMatch = dCat === sCat;
  const prodMatch = dProd === sProd;
  const servMatch = dServ === sServ;

  const match = catMatch && prodMatch && servMatch;
  return {
    attribute: 'Target Log Source',
    draftValue: formatLogSource(dLog),
    specValue: formatLogSource(sLog),
    status: match ? 'RETAINED' : 'RECORDED_DIFFERENCE',
    details: match
      ? 'Log source category, product, and service retained without modification'
      : `Recorded difference in log source definition: draft has ${formatLogSource(dLog)} vs specification ${formatLogSource(sLog)}`,
  };
});

const attackComparison = computed<ComparisonRow>(() => {
  if (specLineageError.value && !verifiedSpec.value) {
    return {
      attribute: 'MITRE ATT&CK Techniques',
      draftValue: '—',
      specValue: '—',
      status: 'NOT_VERIFIED',
      details: specLineageError.value,
    };
  }

  // Distinguish missing property from explicitly empty array
  const dRaw = draftObj.value ? (draftObj.value.attack_techniques ?? draftObj.value.attack_technique_ids ?? trace.value?.llm_draft?.draft_attack_technique_ids) : undefined;
  const sRaw = verifiedSpec.value ? (verifiedSpec.value.attack_techniques ?? (verifiedSpec.value as any).attack_technique_ids) : undefined;

  if (dRaw === undefined || sRaw === undefined) {
    return {
      attribute: 'MITRE ATT&CK Techniques',
      draftValue: dRaw !== undefined ? (Array.isArray(dRaw) && dRaw.length ? `${dRaw.length} technique(s)` : '0 techniques') : '—',
      specValue: sRaw !== undefined ? (Array.isArray(sRaw) && sRaw.length ? `${sRaw.length} technique(s)` : '0 techniques') : '—',
      status: 'NOT_VERIFIED',
      details: dRaw === undefined ? 'Draft ATT&CK techniques array unrecorded' : 'Specification ATT&CK techniques array unrecorded',
    };
  }

  const dList: string[] = (Array.isArray(dRaw) ? dRaw : [])
    .map((a: any) => (typeof a === 'string' ? a.trim().toUpperCase() : (a.attack_id || a.technique_id || a.technique_name || '').trim().toUpperCase()))
    .filter(Boolean)
    .sort();

  const sList: string[] = (Array.isArray(sRaw) ? sRaw : [])
    .map((a: any) => (typeof a === 'string' ? a.trim().toUpperCase() : (a.attack_id || a.technique_id || a.technique_name || '').trim().toUpperCase()))
    .filter(Boolean)
    .sort();

  if (dList.length === 0 && sList.length === 0) {
    return {
      attribute: 'MITRE ATT&CK Techniques',
      draftValue: '0 techniques (explicit empty array)',
      specValue: '0 techniques (explicit empty array)',
      status: 'RETAINED',
      details: 'Explicitly recorded 0 ATT&CK techniques in draft and authorized specification',
    };
  }

  if (dList.length !== sList.length) {
    return {
      attribute: 'MITRE ATT&CK Techniques',
      draftValue: dList.length ? dList.join(', ') : '0 techniques',
      specValue: sList.length ? sList.join(', ') : '0 techniques',
      status: 'RECORDED_DIFFERENCE',
      details: `Recorded difference in technique count: draft (${dList.length}) vs specification (${sList.length})`,
    };
  }

  const match = dList.every((val, idx) => val === sList[idx]);
  return {
    attribute: 'MITRE ATT&CK Techniques',
    draftValue: dList.join(', '),
    specValue: sList.join(', '),
    status: match ? 'RETAINED' : 'RECORDED_DIFFERENCE',
    details: match
      ? 'All proposed ATT&CK techniques retained in authorized specification'
      : 'Recorded difference in ATT&CK technique identifiers between draft and specification',
  };
});

const conditionsComparison = computed<ComparisonRow>(() => {
  if (specLineageError.value && !verifiedSpec.value) {
    return {
      attribute: 'Selection Conditions',
      draftValue: '—',
      specValue: '—',
      status: 'NOT_VERIFIED',
      details: specLineageError.value,
    };
  }

  const dRaw = draftObj.value ? draftObj.value.selection_conditions : undefined;
  const sRaw = verifiedSpec.value ? verifiedSpec.value.selection_conditions : undefined;

  if (dRaw === undefined || sRaw === undefined) {
    return {
      attribute: 'Selection Conditions',
      draftValue: dRaw !== undefined ? `${Array.isArray(dRaw) ? dRaw.length : 0} condition(s)` : '—',
      specValue: sRaw !== undefined ? `${Array.isArray(sRaw) ? sRaw.length : 0} condition(s)` : '—',
      status: 'NOT_VERIFIED',
      details: dRaw === undefined ? 'Draft selection conditions unrecorded' : 'Specification selection conditions unrecorded',
    };
  }

  const dConds = Array.isArray(dRaw) ? dRaw : [];
  const sConds = Array.isArray(sRaw) ? sRaw : [];

  if (dConds.length === 0 && sConds.length === 0) {
    return {
      attribute: 'Selection Conditions',
      draftValue: '0 conditions (explicit empty array)',
      specValue: '0 conditions (explicit empty array)',
      status: 'RETAINED',
      details: 'Explicitly recorded 0 selection conditions in draft and specification',
    };
  }

  if (dConds.length !== sConds.length) {
    return {
      attribute: 'Selection Conditions',
      draftValue: `${dConds.length} condition(s)`,
      specValue: `${sConds.length} condition(s)`,
      status: 'RECORDED_DIFFERENCE',
      details: `Recorded difference in condition count: draft (${dConds.length}) vs specification (${sConds.length})`,
    };
  }

  function serializeCondition(c: any): { id: string; field: string; op: string; val: string; evs: string } {
    const id = String(c.selection_id || '').trim();
    const field = String(c.field || '').trim().toLowerCase();
    const op = String(c.operator || '').trim().toLowerCase();
    let val = '';
    if (Array.isArray(c.value)) {
      val = JSON.stringify(c.value.map((v: any) => String(v).trim().toLowerCase()).sort());
    } else {
      val = String(c.value !== undefined && c.value !== null ? c.value : '').trim().toLowerCase();
    }
    const evList = Array.isArray(c.evidence_ids)
      ? c.evidence_ids.map(String).map((s: string) => s.trim()).filter(Boolean).sort()
      : (c.evidence_id ? [String(c.evidence_id).trim()] : []);
    const evs = evList.join(',');
    return { id, field, op, val, evs };
  }

  const dParsed = dConds.map(serializeCondition);
  const sParsed = sConds.map(serializeCondition);

  // Deterministic sorting to match conditions regardless of original array order
  const sortKey = (item: any) => `${item.field}|${item.op}|${item.val}|${item.id}|${item.evs}`;
  dParsed.sort((a, b) => sortKey(a).localeCompare(sortKey(b)));
  sParsed.sort((a, b) => sortKey(a).localeCompare(sortKey(b)));

  let diffReason: string | null = null;
  for (let i = 0; i < dParsed.length; i++) {
    const d = dParsed[i];
    const s = sParsed[i];
    if (d.field !== s.field) {
      diffReason = `field mismatch: '${d.field}' vs '${s.field}'`;
      break;
    }
    if (d.op !== s.op) {
      diffReason = `operator mismatch: '${d.op}' vs '${s.op}'`;
      break;
    }
    if (d.val !== s.val) {
      diffReason = `value mismatch: '${d.val}' vs '${s.val}'`;
      break;
    }
    if (d.id && s.id && d.id !== s.id) {
      diffReason = `selection_id mismatch: '${d.id}' vs '${s.id}'`;
      break;
    }
    if (d.evs !== s.evs) {
      diffReason = `evidence citation mismatch: '${d.evs}' vs '${s.evs}'`;
      break;
    }
  }

  const formatSummary = (list: any[]) =>
    list
      .map(
        (c) =>
          `${c.field} ${c.operator} ${Array.isArray(c.value) ? JSON.stringify(c.value) : c.value}${
            c.evidence_ids?.length ? ` [${c.evidence_ids.join(',')}]` : c.evidence_id ? ` [${c.evidence_id}]` : ''
          }`
      )
      .join('; ');

  return {
    attribute: 'Selection Conditions',
    draftValue: formatSummary(dConds),
    specValue: formatSummary(sConds),
    status: diffReason === null ? 'RETAINED' : 'RECORDED_DIFFERENCE',
    details:
      diffReason === null
        ? 'All selection IDs, field names, operators, values, and evidence references retained'
        : `Recorded difference in selection conditions (${diffReason})`,
  };
});

const filtersComparison = computed<ComparisonRow>(() => {
  if (specLineageError.value && !verifiedSpec.value) {
    return {
      attribute: 'Exclusion Filters',
      draftValue: '—',
      specValue: '—',
      status: 'NOT_VERIFIED',
      details: specLineageError.value,
    };
  }

  const dRaw = draftObj.value ? draftObj.value.filters : undefined;
  const sRaw = verifiedSpec.value ? verifiedSpec.value.filters : undefined;

  if (dRaw === undefined || sRaw === undefined) {
    return {
      attribute: 'Exclusion Filters',
      draftValue: dRaw !== undefined ? `${Array.isArray(dRaw) ? dRaw.length : 0} filter(s)` : '—',
      specValue: sRaw !== undefined ? `${Array.isArray(sRaw) ? sRaw.length : 0} filter(s)` : '—',
      status: 'NOT_VERIFIED',
      details: dRaw === undefined ? 'Draft exclusion filters unrecorded' : 'Specification exclusion filters unrecorded',
    };
  }

  const dFilters = Array.isArray(dRaw) ? dRaw : [];
  const sFilters = Array.isArray(sRaw) ? sRaw : [];

  if (dFilters.length === 0 && sFilters.length === 0) {
    return {
      attribute: 'Exclusion Filters',
      draftValue: '0 filters (explicit empty array)',
      specValue: '0 filters (explicit empty array)',
      status: 'RETAINED',
      details: 'Explicitly recorded 0 exclusion filters in draft and authorized specification',
    };
  }

  if (dFilters.length !== sFilters.length) {
    return {
      attribute: 'Exclusion Filters',
      draftValue: `${dFilters.length} filter(s)`,
      specValue: `${sFilters.length} filter(s)`,
      status: 'RECORDED_DIFFERENCE',
      details: `Recorded difference in filter count: draft (${dFilters.length}) vs specification (${sFilters.length})`,
    };
  }

  function serializeFilter(f: any): { id: string; field: string; op: string; val: string; evs: string } {
    const id = String(f.filter_id || '').trim();
    const field = String(f.field || '').trim().toLowerCase();
    const op = String(f.operator || '').trim().toLowerCase();
    let val = '';
    if (Array.isArray(f.value)) {
      val = JSON.stringify(f.value.map((v: any) => String(v).trim().toLowerCase()).sort());
    } else {
      val = String(f.value !== undefined && f.value !== null ? f.value : '').trim().toLowerCase();
    }
    const evList = Array.isArray(f.evidence_ids) ? f.evidence_ids.map(String).map((s: string) => s.trim()).filter(Boolean).sort() : [];
    return { id, field, op, val, evs: evList.join(',') };
  }

  const dParsed = dFilters.map(serializeFilter);
  const sParsed = sFilters.map(serializeFilter);

  const sortKey = (item: any) => `${item.field}|${item.op}|${item.val}|${item.id}|${item.evs}`;
  dParsed.sort((a, b) => sortKey(a).localeCompare(sortKey(b)));
  sParsed.sort((a, b) => sortKey(a).localeCompare(sortKey(b)));

  let diffReason: string | null = null;
  for (let i = 0; i < dParsed.length; i++) {
    const d = dParsed[i];
    const s = sParsed[i];
    if (d.field !== s.field || d.op !== s.op || d.val !== s.val) {
      diffReason = 'predicate mismatch';
      break;
    }
    if (d.id && s.id && d.id !== s.id) {
      diffReason = `filter_id mismatch: '${d.id}' vs '${s.id}'`;
      break;
    }
    if (d.evs !== s.evs) {
      diffReason = `filter evidence citation mismatch: '${d.evs}' vs '${s.evs}'`;
      break;
    }
  }

  const formatFilterSummary = (list: any[]) => list.map((f) => `${f.field} ${f.operator} ${f.value}`).join('; ');

  return {
    attribute: 'Exclusion Filters',
    draftValue: formatFilterSummary(dFilters),
    specValue: formatFilterSummary(sFilters),
    status: diffReason === null ? 'RETAINED' : 'RECORDED_DIFFERENCE',
    details:
      diffReason === null
        ? 'All exclusion filters retained without modification'
        : `Recorded difference in exclusion filters (${diffReason})`,
  };
});

const conditionExpressionComparison = computed<ComparisonRow>(() => {
  if (specLineageError.value && !verifiedSpec.value) {
    return {
      attribute: 'Boolean Condition Expression',
      draftValue: '—',
      specValue: '—',
      status: 'NOT_VERIFIED',
      details: specLineageError.value,
    };
  }

  const dExpr = draftObj.value ? (draftObj.value.condition ?? draftObj.value.condition_expression) : undefined;
  const sExpr = verifiedSpec.value ? verifiedSpec.value.condition : undefined;

  if (dExpr === undefined || sExpr === undefined || dExpr === null || sExpr === null) {
    return {
      attribute: 'Boolean Condition Expression',
      draftValue: dExpr || '—',
      specValue: sExpr || '—',
      status: 'NOT_VERIFIED',
      details: dExpr === undefined ? 'Draft boolean expression unrecorded' : 'Specification boolean expression unrecorded',
    };
  }

  const dNorm = String(dExpr).trim().toLowerCase();
  const sNorm = String(sExpr).trim().toLowerCase();
  const match = dNorm === sNorm;

  return {
    attribute: 'Boolean Condition Expression',
    draftValue: String(dExpr),
    specValue: String(sExpr),
    status: match ? 'RETAINED' : 'RECORDED_DIFFERENCE',
    details: match
      ? 'Boolean condition expression retained without modification'
      : `Recorded difference in condition expression: draft has '${dExpr}' vs specification '${sExpr}'`,
  };
});

const evidenceReferencesComparison = computed<ComparisonRow>(() => {
  if (specLineageError.value && !verifiedSpec.value) {
    return {
      attribute: 'Grounded Evidence References',
      draftValue: '—',
      specValue: '—',
      status: 'NOT_VERIFIED',
      details: specLineageError.value,
    };
  }

  const dRaw = draftObj.value ? (draftObj.value.evidence_ids ?? trace.value?.llm_draft?.draft_evidence_ids) : undefined;
  const sRaw = verifiedSpec.value ? ((verifiedSpec.value as any).evidence_ids ?? (verifiedSpec.value as any).grounded_evidence_ids) : undefined;

  let sEvsList: string[] = [];
  if (Array.isArray(sRaw)) {
    sEvsList = sRaw.map(String).map((s: string) => s.trim()).filter(Boolean);
  } else if (verifiedSpec.value?.selection_conditions) {
    sEvsList = Array.from(
      new Set(
        verifiedSpec.value.selection_conditions.flatMap((c: any) =>
          c.evidence_ids || (c.evidence_id ? [c.evidence_id] : [])
        )
      )
    )
      .map(String)
      .map((s: string) => s.trim())
      .filter(Boolean);
  }

  if (dRaw === undefined && sRaw === undefined && sEvsList.length === 0) {
    return {
      attribute: 'Grounded Evidence References',
      draftValue: '—',
      specValue: '—',
      status: 'NOT_VERIFIED',
      details: 'Grounded evidence references unrecorded in draft and specification',
    };
  }

  const dEvs: string[] = (Array.isArray(dRaw) ? dRaw : []).map(String).map((s: string) => s.trim()).filter(Boolean).sort();
  const sEvs: string[] = sEvsList.sort();

  if (dEvs.length === 0 && sEvs.length === 0) {
    return {
      attribute: 'Grounded Evidence References',
      draftValue: '0 cited (explicit empty array)',
      specValue: '0 cited (explicit empty array)',
      status: 'RETAINED',
      details: 'Explicitly recorded 0 top-level evidence references in draft and specification',
    };
  }

  if (dEvs.length !== sEvs.length) {
    return {
      attribute: 'Grounded Evidence References',
      draftValue: dEvs.length ? dEvs.join(', ') : 'None cited',
      specValue: sEvs.length ? sEvs.join(', ') : 'None cited',
      status: 'RECORDED_DIFFERENCE',
      details: `Recorded difference in evidence citations count: draft (${dEvs.length}) vs specification (${sEvs.length})`,
    };
  }

  const match = dEvs.every((e, idx) => e === sEvs[idx]);
  return {
    attribute: 'Grounded Evidence References',
    draftValue: dEvs.join(', '),
    specValue: sEvs.join(', '),
    status: match ? 'RETAINED' : 'RECORDED_DIFFERENCE',
    details: match
      ? 'All grounded evidence citations match authorized specification without modification'
      : 'Recorded difference in cited evidence identifiers',
  };
});

const allComparisons = computed<ComparisonRow[]>(() => [
  titleComparison.value,
  logSourceComparison.value,
  attackComparison.value,
  conditionsComparison.value,
  filtersComparison.value,
  conditionExpressionComparison.value,
  evidenceReferencesComparison.value,
]);

const compRawJsonExpanded = ref(false);

async function copyValue(field: string, text?: string | null): Promise<void> {
  if (!text) return;
  try {
    if (navigator?.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      copiedField.value = field;
      setTimeout(() => {
        if (copiedField.value === field) {
          copiedField.value = null;
        }
      }, 2000);
    }
  } catch {
    // Clipboard failsafe
  }
}

function handleBack(): void {
  router.push('/research');
}

function scrollToSection(stageNumber: number, sectionKey: string): void {
  activeStageNumber.value = stageNumber;
  const el = document.getElementById(`section-${sectionKey}`);
  if (el) {
    el.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
}

function toggleEvidenceUri(evidenceId: string): void {
  if (expandedEvidenceUris.value.has(evidenceId)) {
    expandedEvidenceUris.value.delete(evidenceId);
  } else {
    expandedEvidenceUris.value.add(evidenceId);
  }
}

const formattedRawTrace = computed(() => {
  if (!trace.value) return '';
  return JSON.stringify(trace.value, null, 2);
});

const isKgFlat = computed(() => {
  return trace.value?.knowledge_graph?.kg_execution_status === 'NOT_AVAILABLE_FLAT_RETRIEVAL';
});
</script>

<template>
  <div class="trace-detail-view-container">
    <!-- Top Breadcrumb & Action Bar -->
    <div class="back-bar">
      <div class="breadcrumb-trail font-mono text-xs">
        <router-link to="/generation-runs" class="breadcrumb-link text-dim hover:text-cyan">
          Generation Runs
        </router-link>
        <template v-if="runId">
          <span class="breadcrumb-separator text-dim">/</span>
          <router-link :to="`/generation-runs/${encodeURIComponent(runId)}`" class="breadcrumb-link text-dim hover:text-cyan" data-testid="trace-breadcrumb-run-link">
            Run {{ runId.length > 8 ? runId.substring(0, 8) + '...' : runId }}
          </router-link>
        </template>
        <template v-else>
          <span class="breadcrumb-separator text-dim">/</span>
          <span class="text-dim">Run (Unspecified)</span>
        </template>
        <span class="breadcrumb-separator text-dim">/</span>
        <span class="breadcrumb-active text-cyan font-semibold">12-Stage Research Trace</span>
      </div>

      <div class="back-bar-actions">
        <SecondaryButton
          size="sm"
          :icon="Cpu"
          aria-label="Back to Generation Run"
          @click="router.push(runId ? `/generation-runs/${encodeURIComponent(runId)}` : '/generation-runs')"
        >
          Generation Run
        </SecondaryButton>

        <SecondaryButton
          v-if="trace?.sigma?.rule_id"
          size="sm"
          :icon="FileCode"
          aria-label="Inspect Compiled Sigma Rule"
          @click="router.push(`/rules/${encodeURIComponent(trace.sigma.rule_id)}`)"
        >
          Inspect Rule
        </SecondaryButton>

        <SecondaryButton
          v-if="trace?.ticket_id"
          size="sm"
          :icon="GitBranch"
          aria-label="Compare with No-KG Ablation"
          @click="router.push(`/research?tab=ablation&ticketId=${encodeURIComponent(trace.ticket_id)}`)"
        >
          Compare No-KG Ablation
        </SecondaryButton>

        <SecondaryButton size="sm" @click="handleRetry">
          <RotateCw class="w-4 h-4 mr-1.5" :class="{ 'spin-icon': loading }" />
          Refresh Trace
        </SecondaryButton>
      </div>
    </div>

    <!-- Loading Skeleton State -->
    <div v-if="loading && !trace" class="loading-container glass-panel">
      <LoadingSkeleton variant="text" :lines="2" />
      <div class="skeleton-grid">
        <LoadingSkeleton variant="card" />
        <LoadingSkeleton variant="card" />
        <LoadingSkeleton variant="card" />
        <LoadingSkeleton variant="card" />
      </div>
      <LoadingSkeleton variant="table-row" :lines="6" />
    </div>

    <!-- Isolation Violation Error (500) -->
    <div v-else-if="error && isIsolationViolation" class="error-container">
      <ErrorPanel
        title="Research Trace Isolation Violation"
        :error="error"
        :retryable="true"
        @retry="handleRetry"
      />
    </div>

    <!-- Not Found Error (404) -->
    <div v-else-if="error && isNotFoundError" class="error-container">
      <ErrorPanel
        title="Research Trace Not Found"
        :error="`No persisted research trace exists for generation run UUID: ${runId}`"
        :retryable="false"
      />
    </div>

    <!-- Generic Error -->
    <div v-else-if="error && !trace" class="error-container">
      <ErrorPanel
        title="Trace Retrieval Error"
        :error="error"
        :retryable="true"
        @retry="handleRetry"
      />
    </div>

    <!-- Main Trace Content -->
    <template v-else-if="trace">
      <!-- Page Hero -->
      <PageHero
        eyebrow="RESEARCH INTEGRATION TRACE • PERSISTED PROVENANCE"
        title="12-Stage Research Integration Trace"
        subtitle="Persisted operational provenance reconstructed from authoritative generation records"
        :icon="Network"
      >
        <template #metadata>
          <div class="hero-badge-group">
            <div class="hero-badge">
              <span class="badge-label">PERSISTED TRACE</span>
              <span class="badge-value text-cyan">AVAILABLE</span>
            </div>
            <div class="hero-badge">
              <span class="badge-label">AUDIT MODE</span>
              <span class="badge-value text-violet">REPLAY-FREE</span>
            </div>
            <div class="hero-badge">
              <span class="badge-label">STATE</span>
              <span class="badge-value text-emerald">READ ONLY</span>
            </div>
          </div>
        </template>

        <template #actions>
          <SecondaryButton
            size="sm"
            :icon="Cpu"
            aria-label="Back to Generation Run"
            @click="router.push(`/generation-runs/${encodeURIComponent(runId)}`)"
          >
            Generation Run
          </SecondaryButton>

          <SecondaryButton
            v-if="trace?.sigma?.rule_id"
            size="sm"
            :icon="FileCode"
            aria-label="Inspect Compiled Sigma Rule"
            @click="router.push(`/rules/${encodeURIComponent(trace.sigma.rule_id)}`)"
          >
            Inspect Rule
          </SecondaryButton>

          <SecondaryButton
            v-if="trace?.ticket_id"
            size="sm"
            :icon="GitBranch"
            aria-label="Compare with No-KG Ablation"
            @click="router.push(`/research?tab=ablation&ticketId=${encodeURIComponent(trace.ticket_id)}`)"
          >
            Compare No-KG Ablation
          </SecondaryButton>
        </template>
      </PageHero>

      <!-- Run Identity & Cross-Links Header Bar -->
      <section class="identity-panel glass-panel">
        <div class="identity-header">
          <div class="identity-title-group">
            <Network class="identity-icon text-violet" aria-hidden="true" />
            <div>
              <div class="identity-label">Run UUID</div>
              <div class="identity-value font-mono flex-align-center">
                <span>{{ trace.generation_run_id }}</span>
                <button
                  type="button"
                  class="copy-btn"
                  title="Copy Generation Run UUID"
                  @click="copyValue('run_id', trace.generation_run_id)"
                >
                  <Check v-if="copiedField === 'run_id'" class="w-3.5 h-3.5 text-teal" />
                  <Copy v-else class="w-3.5 h-3.5 text-dim" />
                </button>
              </div>
            </div>
          </div>

          <div class="identity-badges">
            <StatusBadge :status="trace.generation_run_status" />
            <span class="arch-badge font-mono">{{ trace.generation_architecture }}</span>
            <span class="mode-badge font-mono">{{ trace.mode }}</span>
          </div>
        </div>

        <div class="identity-meta-grid">
          <div class="meta-item">
            <span class="meta-label">Ticket ID</span>
            <span class="meta-value font-mono">
              <router-link :to="`/tickets?ticketId=${encodeURIComponent(trace.ticket_id)}`" class="cross-link">
                {{ trace.ticket_id }}
                <ExternalLink class="w-3 h-3 inline-icon" />
              </router-link>
            </span>
          </div>

          <div class="meta-item">
            <span class="meta-label">Generation Run Inspector</span>
            <span class="meta-value font-mono">
              <router-link :to="`/generation-runs/${encodeURIComponent(trace.generation_run_id)}`" class="cross-link">
                View Run Lifecycle
                <ExternalLink class="w-3 h-3 inline-icon" />
              </router-link>
            </span>
          </div>

          <div v-if="trace.sigma?.rule_id" class="meta-item">
            <span class="meta-label">Sigma Rule Detail</span>
            <span class="meta-value font-mono">
              <router-link :to="`/rules/${encodeURIComponent(trace.sigma.rule_id)}`" class="cross-link">
                {{ trace.sigma.rule_id }}
                <ExternalLink class="w-3 h-3 inline-icon" />
              </router-link>
            </span>
          </div>

          <div class="meta-item">
            <span class="meta-label">Trace Version</span>
            <span class="meta-value font-mono text-cyan">{{ trace.trace_version }}</span>
          </div>

          <div class="meta-item">
            <span class="meta-label">Created At</span>
            <span class="meta-value font-mono text-dim">{{ formatTimestamp(trace.created_at) }}</span>
          </div>
        </div>
      </section>

      <!-- Lossless Scientific Count Summary Cards -->
      <section class="summary-cards-grid">
        <MetricCard
          label="Retrieved Evidence"
          :value="trace.retrieval?.retrieved_count ?? 0"
          variant="cyan"
          :icon="Database"
          description="Total evidence items returned by hybrid retrieval"
        />
        <MetricCard
          label="KG Candidates"
          :value="trace.knowledge_graph?.candidate_node_ids?.length ?? 0"
          variant="violet"
          :icon="Network"
          description="Relational entities expanded via graph traversal"
        />
        <MetricCard
          label="KG Paths"
          :value="trace.knowledge_graph?.path_count ?? 0"
          variant="violet"
          :icon="GitBranch"
          description="Semantic multi-hop traversal paths"
        />
        <MetricCard
          label="Fusion Selected"
          :value="trace.fusion?.selected_evidence_count ?? 0"
          variant="teal"
          :icon="Layers"
          description="Evidence items integrated into detection context"
        />
      </section>

      <!-- 12-Stage Research Pipeline Stepper (Horizontal Scrollable Strip) -->
      <section class="stepper-section glass-panel">
        <div class="stepper-header">
          <div class="stepper-title-wrap">
            <Activity class="header-icon text-cyan" />
            <h3 class="stepper-title">12-Stage Research Flow Architecture</h3>
          </div>
          <span class="stepper-subtext text-dim font-mono">
            Click any stage node to jump to its authoritative provenance section
          </span>
        </div>

        <div class="stepper-track-wrap" role="region" aria-label="12-Stage Research Architecture Pipeline">
          <div class="stepper-track">
            <div
              v-for="stage in researchStages"
              :key="stage.stageNumber"
              class="stage-node"
              :class="{
                'stage-node-active': activeStageNumber === stage.stageNumber,
                'stage-node-unpersisted': !stage.isPersisted,
              }"
              tabindex="0"
              role="button"
              :aria-label="`Stage ${stage.stageNumber}: ${stage.name} - Status: ${stage.status}`"
              @click="scrollToSection(stage.stageNumber, stage.sectionKey)"
              @keydown.enter="scrollToSection(stage.stageNumber, stage.sectionKey)"
              @keydown.space.prevent="scrollToSection(stage.stageNumber, stage.sectionKey)"
            >
              <div class="stage-number-badge font-mono">{{ stage.stageNumber }}</div>
              <div class="stage-label-group">
                <div class="stage-name">{{ stage.name }}</div>
                <div class="stage-status-wrap">
                  <span
                    v-if="!stage.isPersisted"
                    class="stage-status-chip status-unpersisted font-mono"
                  >
                    UNPERSISTED
                  </span>
                  <span
                    v-else-if="stage.statusVariant === 'neutral'"
                    class="stage-status-chip status-neutral font-mono"
                  >
                    {{ stage.status }}
                  </span>
                  <span
                    v-else
                    class="stage-status-chip font-mono"
                    :class="`status-${stage.statusVariant}`"
                  >
                    {{ stage.status }}
                  </span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      <!-- Diagnostic Failure Panel (Rendered only when failure is non-null) -->
      <section v-if="trace.failure" class="failure-panel glass-panel">
        <div class="failure-header">
          <div class="failure-icon-wrap">
            <AlertOctagon class="failure-icon text-danger" />
          </div>
          <div>
            <h3 class="failure-title">Pipeline Diagnostic Failure Recorded</h3>
            <p class="failure-disclaimer text-dim">
              Failure is a diagnostic record, not a successful 12th research stage.
            </p>
          </div>
        </div>

        <div class="failure-details-grid">
          <div class="failure-item">
            <span class="failure-label">Failed Stage</span>
            <span class="failure-value font-mono text-danger">
              {{ formatNullable(trace.failure.failed_stage) }}
            </span>
          </div>

          <div class="failure-item">
            <span class="failure-label">Last Completed Stage</span>
            <span class="failure-value font-mono text-teal">
              {{ formatNullable(trace.failure.last_completed_stage) }}
            </span>
          </div>

          <div class="failure-item">
            <span class="failure-label">Public Error Code</span>
            <span class="failure-value font-mono text-danger">
              {{ formatNullable(trace.failure.public_error_code) }}
            </span>
          </div>

          <div class="failure-item failure-item-full">
            <span class="failure-label">Public Diagnostic Reason</span>
            <p class="failure-reason font-mono">
              {{ formatNullable(trace.failure.public_reason) }}
            </p>
          </div>
        </div>
      </section>

      <!-- Stage 1 & Stage 2: Ingestion & Normalization -->
      <div class="sections-two-col">
        <!-- Stage 1: ST-1 Ingestion -->
        <PanelCard
          id="section-st1"
          title="Workflow Stages 1–2: Ticket Ingestion & Quality Gate (st1)"
          :icon="FileText"
        >
          <div class="trace-section-content">
            <div class="detail-row">
              <span class="detail-label">Observable Count</span>
              <span class="detail-value font-mono text-cyan">
                {{ formatCount(trace.st1?.observable_count) }}
              </span>
            </div>

            <div class="detail-row">
              <span class="detail-label">Ticket Severity</span>
              <span class="detail-value font-mono">
                <StatusBadge :status="trace.st1?.severity || 'UNKNOWN'" />
              </span>
            </div>

            <div class="detail-block">
              <span class="detail-label">Observable Types</span>
              <div v-if="trace.st1?.observable_types?.length" class="chip-wrap">
                <span
                  v-for="typ in trace.st1.observable_types"
                  :key="typ"
                  class="semantic-chip font-mono"
                >
                  {{ typ }}
                </span>
              </div>
              <span v-else class="text-dim font-mono text-sm">None recorded</span>
            </div>

            <div class="detail-block">
              <span class="detail-label">Quality Gate Result</span>
              <div class="code-container">
                <CodeViewer
                  language="json"
                  :content="JSON.stringify(trace.st1?.quality_gate_result || {}, null, 2)"
                />
              </div>
            </div>

            <div v-if="trace.st1?.normalized_observable_summaries?.length" class="detail-block">
              <span class="detail-label">Normalized Observable Summaries</span>
              <div class="code-container">
                <CodeViewer
                  language="json"
                  :content="JSON.stringify(trace.st1.normalized_observable_summaries, null, 2)"
                />
              </div>
            </div>
          </div>
        </PanelCard>

        <!-- Stage 2: ST-2 Normalization -->
        <PanelCard
          id="section-st2"
          title="Workflow Stage 3: Normalization & Entities (st2)"
          :icon="ShieldCheck"
        >
          <div class="trace-section-content">
            <div class="detail-row">
              <span class="detail-label">Enrichment Status</span>
              <span class="detail-value font-mono">
                <StatusBadge :status="trace.st2?.enrichment_status || 'UNKNOWN'" />
              </span>
            </div>

            <div class="detail-row">
              <span class="detail-label">Grounded Reference Count</span>
              <span class="detail-value font-mono text-cyan">
                {{ formatCount(trace.st2?.grounded_reference_count) }}
              </span>
            </div>

            <div class="detail-block">
              <span class="detail-label">Canonical Entity IDs</span>
              <div v-if="trace.st2?.canonical_entity_ids?.length" class="chip-wrap">
                <span
                  v-for="entityId in trace.st2.canonical_entity_ids"
                  :key="entityId"
                  class="semantic-chip font-mono text-violet"
                >
                  {{ entityId }}
                </span>
              </div>
              <span v-else class="text-dim font-mono text-sm">None identified</span>
            </div>

            <div class="detail-block">
              <span class="detail-label">Attack Technique IDs</span>
              <div v-if="trace.st2?.attack_technique_ids?.length" class="chip-wrap">
                <span
                  v-for="techId in trace.st2.attack_technique_ids"
                  :key="techId"
                  class="semantic-chip font-mono text-cyan"
                >
                  {{ techId }}
                </span>
              </div>
              <span v-else class="text-dim font-mono text-sm">None mapped</span>
            </div>

            <div class="detail-block">
              <span class="detail-label">Persisted Query Text</span>
              <p class="query-text font-mono">
                {{ formatNullable(trace.st2?.query_text) }}
              </p>
              <span class="field-hint text-dim">
                Persisted normalization query input/output text (not private model reasoning).
              </span>
            </div>
          </div>
        </PanelCard>
      </div>

      <!-- Stage 4: Hybrid CTI Retrieval -->
      <PanelCard
        id="section-retrieval"
        title="Workflow Stage 4: Hybrid CTI Retrieval (BM25 + Dense + RRF)"
        :icon="Database"
      >
        <div class="trace-section-content">
          <div class="retrieval-summary-bar">
            <div class="summary-metric">
              <span class="label">Retrieval Status:</span>
              <StatusBadge :status="trace.retrieval?.retrieval_status || 'UNKNOWN'" />
            </div>
            <div class="summary-metric">
              <span class="label">Retrieved Evidence Count:</span>
              <span class="value font-mono text-cyan">
                {{ formatCount(trace.retrieval?.retrieved_count) }}
              </span>
            </div>
            <div class="summary-metric">
              <span class="label">Top Evidence IDs:</span>
              <span class="value font-mono text-dim">
                {{ trace.retrieval?.top_evidence_ids?.length ?? 0 }} items
              </span>
            </div>
          </div>

          <!-- Authoritative Evidence Items Table -->
          <div class="table-container">
            <div class="table-title-row">
              <h4 class="table-subheading">Authoritative Retrieved Evidence Items</h4>
              <span class="table-hint text-dim font-mono text-xs">
                Scores preserve null (—); explicit zero renders as 0.0000
              </span>
            </div>

            <div v-if="!trace.retrieval?.evidence_items?.length" class="empty-wrap">
              <EmptyState
                title="No evidence items returned."
                description="Hybrid retrieval returned 0 evidence items for this generation run."
                :icon="Database"
              />
            </div>

            <div v-else class="table-scroll-wrap">
              <table class="evidence-table" role="table">
                <thead>
                  <tr role="row">
                    <th scope="col" class="th-cell font-mono">Rank</th>
                    <th scope="col" class="th-cell font-mono">Evidence ID</th>
                    <th scope="col" class="th-cell font-mono">Source Dataset</th>
                    <th scope="col" class="th-cell font-mono">Canonical Entity</th>
                    <th scope="col" class="th-cell font-mono align-right">Retrieval Score</th>
                    <th scope="col" class="th-cell font-mono align-center">Exact Match</th>
                    <th scope="col" class="th-cell font-mono align-right">BM25</th>
                    <th scope="col" class="th-cell font-mono align-right">Dense</th>
                    <th scope="col" class="th-cell font-mono align-right">RRF</th>
                    <th scope="col" class="th-cell font-mono align-center">URI</th>
                  </tr>
                </thead>
                <tbody>
                  <template
                    v-for="(item, idx) in trace.retrieval.evidence_items"
                    :key="`${item.evidence_id}-${idx}`"
                  >
                    <tr class="evidence-row">
                      <td class="td-cell font-mono text-dim">
                        #{{ item.rank !== null && item.rank !== undefined ? item.rank : '—' }}
                      </td>
                      <td class="td-cell font-mono text-cyan">
                        {{ item.evidence_id }}
                      </td>
                      <td class="td-cell font-mono text-dim">
                        {{ formatNullable(item.source_dataset) }}
                      </td>
                      <td class="td-cell font-mono text-violet">
                        {{ formatNullable(item.canonical_entity_id) }}
                      </td>
                      <td class="td-cell font-mono align-right text-teal">
                        {{ formatScientificMetric(item.retrieval_score, 4) }}
                      </td>
                      <td class="td-cell font-mono align-center">
                        <span
                          v-if="item.exact_match === true"
                          class="exact-match-badge match-true"
                        >
                          TRUE
                        </span>
                        <span
                          v-else-if="item.exact_match === false"
                          class="exact-match-badge match-false"
                        >
                          FALSE
                        </span>
                        <span v-else class="text-dim">—</span>
                      </td>
                      <td class="td-cell font-mono align-right text-muted">
                        {{ formatScientificMetric(item.bm25_score, 4) }}
                      </td>
                      <td class="td-cell font-mono align-right text-muted">
                        {{ formatScientificMetric(item.dense_score, 4) }}
                      </td>
                      <td class="td-cell font-mono align-right text-muted">
                        {{ formatScientificMetric(item.rrf_score, 4) }}
                      </td>
                      <td class="td-cell font-mono align-center">
                        <button
                          v-if="item.source_uri"
                          type="button"
                          class="uri-toggle-btn"
                          :title="expandedEvidenceUris.has(item.evidence_id) ? 'Hide URI' : 'View URI'"
                          @click="toggleEvidenceUri(item.evidence_id)"
                        >
                          <ChevronDown
                            v-if="expandedEvidenceUris.has(item.evidence_id)"
                            class="w-3.5 h-3.5 text-cyan"
                          />
                          <ChevronRight v-else class="w-3.5 h-3.5 text-dim" />
                        </button>
                        <span v-else class="text-dim">—</span>
                      </td>
                    </tr>

                    <!-- Expandable Source URI Row (Plain Monospace, No Click Execution) -->
                    <tr
                      v-if="expandedEvidenceUris.has(item.evidence_id) && item.source_uri"
                      class="uri-expanded-row"
                    >
                      <td colspan="10" class="uri-expanded-cell font-mono">
                        <span class="uri-label">Source URI:</span>
                        <span class="uri-value">{{ item.source_uri }}</span>
                      </td>
                    </tr>
                  </template>
                </tbody>
              </table>
            </div>
          </div>

          <!-- Stage 4 Analytical Interpretation: Contribution & Limitations -->
          <div class="stage-analysis-grid mt-4 grid grid-cols-1 md:grid-cols-2 gap-3">
            <div class="analysis-card contribution-box glass-panel p-3">
              <div class="flex items-center gap-1.5 mb-1">
                <ArrowRight class="w-3.5 h-3.5 text-cyan" />
                <span class="text-[11px] font-bold uppercase tracking-wider font-mono text-cyan">Contribution to Subsequent Stage</span>
              </div>
              <p class="text-xs text-dim leading-relaxed">
                Supplies ranked candidate CTI evidence items and extracted entity identifiers to seed Knowledge Graph traversal (Workflow Stage 5) and multi-source fusion (Workflow Stage 6).
              </p>
            </div>
            <div class="analysis-card limitation-box glass-panel p-3">
              <div class="flex items-center gap-1.5 mb-1">
                <AlertTriangle class="w-3.5 h-3.5 text-warning" />
                <span class="text-[11px] font-bold uppercase tracking-wider font-mono text-warning">Scientific Limitations</span>
              </div>
              <p class="text-xs text-dim leading-relaxed">
                Lexical (BM25) and semantic (dense) retrieval scores quantify statistical similarity to ingested alert observables. A high retrieval score does not establish empirical maliciousness or causal relevance.
              </p>
            </div>
          </div>
        </div>
      </PanelCard>

      <!-- Stage 5: Runtime Knowledge Graph Traversal -->
      <PanelCard
        id="section-knowledge_graph"
        title="Workflow Stage 5: Runtime Knowledge Graph Traversal & Path Discovery"
        :icon="Network"
      >
        <div class="trace-section-content">
          <!-- Neutral Flat Retrieval Architecture Callout -->
          <div v-if="isKgFlat" class="flat-callout-panel glass-panel">
            <Info class="w-5 h-5 text-dim mr-2 flex-shrink-0" />
            <div>
              <div class="flat-callout-title font-mono">
                KG Not Executed — Flat Retrieval Architecture
              </div>
              <div class="flat-callout-desc text-dim">
                This generation run executed under baseline flat retrieval. Knowledge graph traversal was bypassed by architectural configuration.
              </div>
            </div>
          </div>

          <div class="kg-meta-bar">
            <div class="summary-metric">
              <span class="label">KG Execution Status:</span>
              <span
                v-if="isKgFlat"
                class="neutral-status-pill font-mono"
              >
                NOT_AVAILABLE_FLAT_RETRIEVAL
              </span>
              <StatusBadge v-else :status="trace.knowledge_graph?.kg_execution_status || 'UNKNOWN'" />
            </div>

            <div class="summary-metric">
              <span class="label">Bounded Hop Depth:</span>
              <span class="value font-mono text-cyan">
                {{ formatNullable(trace.knowledge_graph?.bounded_hop_depth) }}
              </span>
            </div>

            <div class="summary-metric">
              <span class="label">Discovered Path Count:</span>
              <span class="value font-mono text-violet">
                {{ formatCount(trace.knowledge_graph?.path_count) }}
              </span>
            </div>

            <div class="summary-metric">
              <span class="label">Traversed Edge Count:</span>
              <span class="value font-mono text-teal">
                {{ formatCount(trace.knowledge_graph?.edge_count) }}
              </span>
            </div>
          </div>

          <!-- Seed IDs & Candidate Node IDs -->
          <div class="kg-nodes-grid">
            <div class="detail-block">
              <span class="detail-label">Seed Entity Node IDs</span>
              <div v-if="trace.knowledge_graph?.seed_ids?.length" class="chip-wrap">
                <span
                  v-for="seedId in trace.knowledge_graph.seed_ids"
                  :key="seedId"
                  class="semantic-chip font-mono text-cyan"
                >
                  {{ seedId }}
                </span>
              </div>
              <span v-else class="text-dim font-mono text-sm">None recorded</span>
            </div>

            <div class="detail-block">
              <span class="detail-label">Candidate Node IDs</span>
              <div v-if="trace.knowledge_graph?.candidate_node_ids?.length" class="chip-wrap">
                <span
                  v-for="nodeId in trace.knowledge_graph.candidate_node_ids"
                  :key="nodeId"
                  class="semantic-chip font-mono text-violet"
                >
                  {{ nodeId }}
                </span>
              </div>
              <span v-else class="text-dim font-mono text-sm">None expanded</span>
            </div>
          </div>

          <!-- Traversed Knowledge Graph Edges Table (NO WEIGHT COLUMN) -->
          <div class="kg-table-wrap">
            <KGEdgeTable :edges="trace.knowledge_graph?.traversed_edges || []" />
          </div>

          <!-- Path Explanations -->
          <div class="detail-block">
            <span class="detail-label">Semantic Path Explanations</span>
            <div
              v-if="trace.knowledge_graph?.path_explanations?.length"
              class="explanations-list"
            >
              <div
                v-for="(expl, idx) in trace.knowledge_graph.path_explanations"
                :key="idx"
                class="explanation-card font-mono"
              >
                <span class="path-number">Path #{{ idx + 1 }}:</span>
                <span class="path-text">{{ expl }}</span>
              </div>
            </div>
            <div v-else class="empty-wrap">
              <EmptyState
                title="No path explanations recorded."
                description="Zero multi-hop paths traversed during execution."
                :icon="GitBranch"
              />
            </div>
          </div>

          <!-- Stage 5 Analytical Interpretation: Contribution & Limitations -->
          <div class="stage-analysis-grid mt-4 grid grid-cols-1 md:grid-cols-2 gap-3">
            <div class="analysis-card contribution-box glass-panel p-3">
              <div class="flex items-center gap-1.5 mb-1">
                <ArrowRight class="w-3.5 h-3.5 text-cyan" />
                <span class="text-[11px] font-bold uppercase tracking-wider font-mono text-cyan">Contribution to Subsequent Stage</span>
              </div>
              <p class="text-xs text-dim leading-relaxed">
                Provides 2-hop relational ontology nodes and structured threat paths to the Evidence Fusion engine (Workflow Stage 6) to connect observable entities with adversary techniques.
              </p>
            </div>
            <div class="analysis-card limitation-box glass-panel p-3">
              <div class="flex items-center gap-1.5 mb-1">
                <AlertTriangle class="w-3.5 h-3.5 text-warning" />
                <span class="text-[11px] font-bold uppercase tracking-wider font-mono text-warning">Scientific Limitations</span>
              </div>
              <p class="text-xs text-dim leading-relaxed">
                Graph traversal counts represent structural ontology hops across a pre-indexed CTI knowledge graph, not facts injected into the prompt. Traversal does not infer causal attacker actions.
              </p>
            </div>
          </div>
        </div>
      </PanelCard>

      <!-- Stage 6: Multi-Source Evidence Fusion -->
      <div class="sections-two-col">
        <!-- Stage 6: Evidence Fusion -->
        <PanelCard
          id="section-fusion"
          title="Workflow Stage 6: Multi-Source Evidence Fusion"
          :icon="Layers"
        >
          <div class="trace-section-content">
            <div class="detail-row">
              <span class="detail-label">Fusion Status</span>
              <StatusBadge :status="trace.fusion?.fusion_status || 'UNKNOWN'" />
            </div>

            <div class="detail-row">
              <span class="detail-label">Candidate Evidence Count</span>
              <span class="detail-value font-mono text-cyan">
                {{ formatCount(trace.fusion?.candidate_count) }}
              </span>
            </div>

            <div class="detail-row">
              <span class="detail-label">Selected Evidence Count</span>
              <span class="detail-value font-mono text-teal">
                {{ formatCount(trace.fusion?.selected_evidence_count) }}
              </span>
            </div>

            <div class="detail-row">
              <span class="detail-label">Bundle ID</span>
              <span class="detail-value font-mono text-dim">
                {{ formatNullable(trace.fusion?.bundle_id) }}
              </span>
            </div>

            <div class="detail-row">
              <span class="detail-label">Bundle Hash</span>
              <span class="detail-value font-mono text-dim text-xs">
                {{ formatNullable(trace.fusion?.bundle_hash) }}
              </span>
            </div>

            <div class="detail-block">
              <span class="detail-label">Supporting Evidence IDs</span>
              <div v-if="trace.fusion?.supporting_evidence_ids?.length" class="chip-wrap">
                <span
                  v-for="evId in trace.fusion.supporting_evidence_ids"
                  :key="evId"
                  class="semantic-chip font-mono text-teal"
                >
                  {{ evId }}
                </span>
              </div>
              <span v-else class="text-dim font-mono text-sm">None recorded</span>
            </div>

            <div class="detail-block">
              <span class="detail-label">Secondary Evidence IDs</span>
              <div v-if="trace.fusion?.secondary_evidence_ids?.length" class="chip-wrap">
                <span
                  v-for="evId in trace.fusion.secondary_evidence_ids"
                  :key="evId"
                  class="semantic-chip font-mono text-dim"
                >
                  {{ evId }}
                </span>
              </div>
              <span v-else class="text-dim font-mono text-sm">None recorded</span>
            </div>

            <div v-if="trace.fusion?.conflict_information" class="detail-block">
              <span class="detail-label">Conflict Information</span>
              <div class="code-container">
                <CodeViewer
                  language="json"
                  :content="JSON.stringify(trace.fusion.conflict_information, null, 2)"
                />
              </div>
            </div>

            <div v-if="trace.fusion?.provenance_summaries?.length" class="detail-block">
              <span class="detail-label">Provenance Summaries</span>
              <div class="code-container">
                <CodeViewer
                  language="json"
                  :content="JSON.stringify(trace.fusion.provenance_summaries, null, 2)"
                />
              </div>
            </div>

            <!-- Stage 6 Analytical Interpretation: Contribution & Limitations -->
            <div class="stage-analysis-grid mt-4 flex flex-col gap-2">
              <div class="analysis-card contribution-box glass-panel p-2.5">
                <div class="flex items-center gap-1.5 mb-1">
                  <ArrowRight class="w-3.5 h-3.5 text-teal" />
                  <span class="text-[11px] font-bold uppercase tracking-wider font-mono text-teal">Contribution to Subsequent Stage</span>
                </div>
                <p class="text-xs text-dim leading-relaxed">
                  Constructs a deduplicated, prioritized evidence bundle to satisfy Grounding Contract requirements (Workflow Stage 7) and populate bounded prompt context (Workflow Stage 7).
                </p>
              </div>
              <div class="analysis-card limitation-box glass-panel p-2.5">
                <div class="flex items-center gap-1.5 mb-1">
                  <AlertTriangle class="w-3.5 h-3.5 text-warning" />
                  <span class="text-[11px] font-bold uppercase tracking-wider font-mono text-warning">Scientific Limitations</span>
                </div>
                <p class="text-xs text-dim leading-relaxed">
                  Multi-source fusion algorithmically aggregates and prioritizes candidate evidence for context assembly. Selection does not independently establish empirical ground truth.
                </p>
              </div>
            </div>
          </div>
        </PanelCard>

        <!-- Stage 7: Context Grounding -->
        <PanelCard
          id="section-grounding"
          title="Workflow Stage 7: Context Grounding Requirements"
          :icon="ShieldCheck"
        >
          <div class="trace-section-content">
            <div class="detail-row">
              <span class="detail-label">Grounding Status</span>
              <StatusBadge :status="trace.grounding?.grounding_status || 'UNKNOWN'" />
            </div>

            <div class="detail-block">
              <span class="detail-label">Required Telemetry Fields</span>
              <div v-if="trace.grounding?.required_fields?.length" class="chip-wrap">
                <span
                  v-for="field in trace.grounding.required_fields"
                  :key="field"
                  class="semantic-chip font-mono text-cyan"
                >
                  {{ field }}
                </span>
              </div>
              <span v-else class="text-dim font-mono text-sm">None required</span>
            </div>

            <div class="detail-block">
              <span class="detail-label">Required Log Sources</span>
              <div v-if="trace.grounding?.required_log_sources?.length" class="chip-wrap">
                <span
                  v-for="src in trace.grounding.required_log_sources"
                  :key="src"
                  class="semantic-chip font-mono text-violet"
                >
                  {{ src }}
                </span>
              </div>
              <span v-else class="text-dim font-mono text-sm">None required</span>
            </div>

            <div class="grounding-boundary-note glass-panel">
              <Info class="w-4 h-4 text-cyan mr-2 flex-shrink-0" />
              <div class="text-xs text-dim">
                <strong>Grounding Trace Scope:</strong> Authoritative GroundingTrace exposes required telemetry fields and log sources only. In accordance with frozen schema specifications, raw evidence snippets and heuristic grounding scores are not persisted.
              </div>
            </div>
          </div>
        </PanelCard>
      </div>

      <!-- Stage 7 & Inter-stage: Detection Context & Prompt Compilation Availability -->
      <div class="sections-two-col">
        <!-- Stage 7: Detection Context Assembly -->
        <PanelCard
          id="section-context"
          title="Workflow Stage 7: Detection Context Assembly"
          :icon="FileCode"
        >
          <div class="trace-section-content">
            <div class="detail-row">
              <span class="detail-label">Context Status</span>
              <StatusBadge :status="trace.context?.context_status || 'UNKNOWN'" />
            </div>

            <div class="detail-row">
              <span class="detail-label">Evidence Item Count</span>
              <span class="detail-value font-mono text-cyan">
                {{ formatCount(trace.context?.evidence_item_count) }}
              </span>
            </div>

            <div class="detail-row">
              <span class="detail-label">Bounded Token Estimate</span>
              <span class="detail-value font-mono text-teal">
                {{ formatNullable(trace.context?.bounded_token_estimate) }}
              </span>
            </div>

            <div class="detail-block">
              <span class="detail-label">Included Evidence IDs</span>
              <div v-if="trace.context?.included_evidence_ids?.length" class="chip-wrap">
                <span
                  v-for="id in trace.context.included_evidence_ids"
                  :key="id"
                  class="semantic-chip font-mono text-teal"
                >
                  {{ id }}
                </span>
              </div>
              <span v-else class="text-dim font-mono text-sm">None included</span>
            </div>

            <div class="detail-block">
              <span class="detail-label">Included Attack Techniques</span>
              <div v-if="trace.context?.included_attack_techniques?.length" class="chip-wrap">
                <span
                  v-for="tech in trace.context.included_attack_techniques"
                  :key="tech"
                  class="semantic-chip font-mono text-cyan"
                >
                  {{ tech }}
                </span>
              </div>
              <span v-else class="text-dim font-mono text-sm">None included</span>
            </div>

            <!-- Stage 7 Analytical Interpretation: Contribution & Limitations -->
            <div class="stage-analysis-grid mt-4 flex flex-col gap-2">
              <div class="analysis-card contribution-box glass-panel p-2.5">
                <div class="flex items-center gap-1.5 mb-1">
                  <ArrowRight class="w-3.5 h-3.5 text-cyan" />
                  <span class="text-[11px] font-bold uppercase tracking-wider font-mono text-cyan">Contribution to Subsequent Stage</span>
                </div>
                <p class="text-xs text-dim leading-relaxed">
                  Enforces telemetry schema constraints and injects bounded, whitelisted security context into the LLM drafting prompt (Workflow Stage 8).
                </p>
              </div>
              <div class="analysis-card limitation-box glass-panel p-2.5">
                <div class="flex items-center gap-1.5 mb-1">
                  <AlertTriangle class="w-3.5 h-3.5 text-warning" />
                  <span class="text-[11px] font-bold uppercase tracking-wider font-mono text-warning">Scientific Limitations</span>
                </div>
                <p class="text-xs text-dim leading-relaxed">
                  Context assembly strictly bounds the LLM prompt to whitelisted fields and validated CTI snippets to prevent hallucination. It guarantees syntactic grounding constraints but does not prove runtime detection efficacy on unseen variations.
                </p>
              </div>
            </div>
          </div>
        </PanelCard>

        <!-- Prompt Compilation: Architectural Position Only -->
        <PanelCard
          id="section-prompt_compilation"
          title="Prompt Compilation: Architectural Position (Inter-stage)"
          :icon="Terminal"
        >
          <div class="trace-section-content">
            <div class="detail-row">
              <span class="detail-label">Architectural Position</span>
              <span class="font-mono text-dim">Stage 8 of 12</span>
            </div>

            <div class="detail-row">
              <span class="detail-label">Section Data Availability</span>
              <span class="status-unpersisted-pill font-mono">
                TRACE DATA NOT SEPARATELY PERSISTED
              </span>
            </div>

            <div class="prompt-architectural-callout glass-panel">
              <AlertTriangle class="w-5 h-5 text-warning mr-2.5 flex-shrink-0" />
              <div>
                <h5 class="callout-heading font-mono text-sm">
                  Persisted Provenance Boundary
                </h5>
                <p class="callout-body text-xs text-dim">
                  Stage 8 represents the LLM Prompt Compilation position within the 12-stage research architecture. The authoritative <code>ResearchIntegrationTrace</code> schema does not expose prompt compilation as a standalone persisted trace section.
                </p>
                <p class="callout-body text-xs text-dim mt-1.5">
                  To safeguard privacy and prevent synthetic leakage, system prompts, template strings, and raw prompt bodies are not reconstructed client-side.
                </p>
              </div>
            </div>
          </div>
        </PanelCard>
      </div>

      <!-- Workflow Stage 8 & Stage 9: LLM Draft & DetectionSpec Validation -->
      <div class="sections-two-col">
        <!-- Stage 8: LLM Draft Response -->
        <PanelCard
          id="section-llm_draft"
          title="Workflow Stage 8: LLM Detection Draft Response Metadata"
          :icon="Cpu"
        >
          <div class="trace-section-content">
            <div class="detail-row">
              <span class="detail-label">Draft Status</span>
              <StatusBadge :status="trace.llm_draft?.draft_status || 'UNKNOWN'" />
            </div>

            <div class="detail-row">
              <span class="detail-label">Draft Provider</span>
              <span class="detail-value font-mono text-cyan">
                {{ formatNullable(trace.llm_draft?.provider_class) }}
              </span>
            </div>

            <div class="detail-row">
              <span class="detail-label">Provider Mode</span>
              <span class="detail-value font-mono text-violet">
                {{ formatNullable(trace.llm_draft?.provider_mode) }}
              </span>
            </div>

            <div class="detail-row">
              <span class="detail-label">Model Identifier</span>
              <span class="detail-value font-mono text-dim">
                {{ formatNullable(trace.llm_draft?.model_identifier) }}
              </span>
            </div>

            <div class="detail-row">
              <span class="detail-label">Draft Generated</span>
              <span class="detail-value font-mono">
                <span
                  v-if="trace.llm_draft?.draft_generated === true"
                  class="exact-match-badge match-true"
                >
                  YES
                </span>
                <span
                  v-else-if="trace.llm_draft?.draft_generated === false"
                  class="exact-match-badge match-false"
                >
                  NO
                </span>
                <span v-else class="text-dim">—</span>
              </span>
            </div>

            <div class="detail-row">
              <span class="detail-label">Draft Title</span>
              <span class="detail-value font-mono text-primary">
                {{ formatNullable(trace.llm_draft?.draft_title) }}
              </span>
            </div>

            <div class="detail-block">
              <span class="detail-label">Draft Evidence IDs</span>
              <div v-if="trace.llm_draft?.draft_evidence_ids?.length" class="chip-wrap">
                <span
                  v-for="id in trace.llm_draft.draft_evidence_ids"
                  :key="id"
                  class="semantic-chip font-mono text-teal"
                >
                  {{ id }}
                </span>
              </div>
              <span v-else class="text-dim font-mono text-sm">None recorded</span>
            </div>

            <div class="detail-block">
              <span class="detail-label">Draft ATT&CK Techniques</span>
              <div v-if="trace.llm_draft?.draft_attack_technique_ids?.length" class="chip-wrap">
                <span
                  v-for="tech in trace.llm_draft.draft_attack_technique_ids"
                  :key="tech"
                  class="semantic-chip font-mono text-cyan"
                >
                  {{ tech }}
                </span>
              </div>
              <span v-else class="text-dim font-mono text-sm">None mapped</span>
            </div>

            <!-- Structured Unverified LLM Detection Specification Draft Notice & Summary -->
            <div v-if="trace.llm_draft?.draft" class="detail-block mt-3 p-3 rounded glass-panel border border-violet/30">
              <div class="flex items-center justify-between mb-2">
                <span class="text-xs font-mono font-bold text-violet">Structured Unverified LLM Detection Specification Draft</span>
                <span class="font-mono text-[10px] px-1.5 py-0.5 rounded bg-violet/10 text-violet border border-violet/30">
                  UNVERIFIED – generated by LLM before deterministic validation
                </span>
              </div>
              <div class="text-xs font-mono space-y-1">
                <div><span class="text-dim">Condition:</span> <span class="text-amber">{{ trace.llm_draft.draft.condition || '—' }}</span></div>
                <div><span class="text-dim">Selections:</span> <span class="text-cyan">{{ trace.llm_draft.draft.selection_conditions?.length || 0 }} conditions</span></div>
                <div><span class="text-dim">Filters:</span> <span class="text-emerald">{{ trace.llm_draft.draft.filters?.length || 0 }} exclusions</span></div>
              </div>
            </div>
          </div>
        </PanelCard>

        <!-- Stage 9: DetectionSpec Validation -->
        <PanelCard
          id="section-validation"
          title="Workflow Stage 9: DetectionSpec Deterministic Validation"
          :icon="ShieldCheck"
        >
          <div class="trace-section-content">
            <div class="detail-row">
              <span class="detail-label">Validation Status</span>
              <StatusBadge :status="trace.validation?.validation_status || 'UNKNOWN'" />
            </div>

            <div class="detail-row">
              <span class="detail-label">Validated Confidence</span>
              <span class="detail-value font-mono text-teal">
                {{
                  trace.validation?.confidence !== null && trace.validation?.confidence !== undefined
                    ? formatScientificMetric(trace.validation.confidence, 4)
                    : '—'
                }}
              </span>
            </div>

            <div class="detail-row">
              <span class="detail-label">Validation Issue Count</span>
              <span class="detail-value font-mono text-cyan">
                {{ formatCount(trace.validation?.validation_issue_count) }}
              </span>
            </div>

            <div class="detail-block">
              <span class="detail-label">Public Validation Reasons</span>
              <div
                v-if="trace.validation?.public_validation_reasons?.length"
                class="validation-reasons-list"
              >
                <div
                  v-for="(reason, idx) in trace.validation.public_validation_reasons"
                  :key="idx"
                  class="reason-item font-mono"
                >
                  <CheckCircle2 class="w-3.5 h-3.5 text-teal mr-1.5 inline-icon" />
                  <span>{{ reason }}</span>
                </div>
              </div>
              <span v-else class="text-dim font-mono text-sm">None recorded</span>
            </div>
          </div>
        </PanelCard>
      </div>

      <!-- Stage 9-10 Comparative Analysis Workbench: Draft vs. Verified Detection Specification -->
      <PanelCard
        id="section-draft-vs-spec"
        title="Comparative Analysis: LLM Proposed Draft vs. Verified Detection Specification"
        subtitle="Side-by-side reconciliation of unverified generation proposals against the authoritative validated specification"
        :icon="FileCheck"
        highlight="cyan"
        class="comparative-workbench-panel"
      >
        <div class="trace-section-content">
          <!-- Top Columns Delineation Strip -->
          <div class="comparison-header-strip grid grid-cols-1 md:grid-cols-2 gap-3 mb-3">
            <div class="comparison-column-header draft-header glass-panel p-3 rounded-lg border border-amber/30 bg-amber/5">
              <div class="flex items-center justify-between">
                <span class="font-bold text-xs uppercase tracking-wider text-amber font-mono flex items-center gap-1.5">
                  <Sparkles class="w-3.5 h-3.5 text-amber" />
                  LLM Proposed Detection Draft
                </span>
                <span class="px-2 py-0.5 rounded text-[10px] font-bold bg-amber/15 text-amber border border-amber/40 font-mono">
                  UNVERIFIED PROPOSAL
                </span>
              </div>
              <div class="text-[11px] text-dim flex flex-wrap items-center gap-x-3 gap-y-1 mt-2 font-mono">
                <span>Provider: <span class="text-white">{{ trace.llm_draft?.provider_class || 'UNKNOWN' }}</span></span>
                <span>Mode: <span class="text-violet">{{ trace.llm_draft?.provider_mode || 'NOT_RECORDED' }}</span></span>
                <span v-if="trace.llm_draft?.model_identifier">Model: <span class="text-cyan">{{ trace.llm_draft.model_identifier }}</span></span>
              </div>
            </div>

            <div class="comparison-column-header spec-header glass-panel p-3 rounded-lg border border-emerald/30 bg-emerald/5">
              <div class="flex items-center justify-between">
                <span class="font-bold text-xs uppercase tracking-wider text-emerald font-mono flex items-center gap-1.5">
                  <ShieldCheck class="w-3.5 h-3.5 text-emerald" />
                  Authoritative Detection Specification
                </span>
                <span
                  class="px-2 py-0.5 rounded text-[10px] font-bold font-mono"
                  :class="isSpecVerified ? 'bg-emerald/15 text-emerald border border-emerald/40' : verifiedSpec?.validation_status === 'FAILED' ? 'bg-red/15 text-red border border-red/40' : 'bg-amber/15 text-amber border border-amber/40'"
                >
                  {{ verifiedSpecStatusText }}
                </span>
              </div>
              <div class="text-[11px] text-dim flex flex-wrap items-center gap-x-3 gap-y-1 mt-2 font-mono">
                <span>Spec ID: <span class="text-white">{{ verifiedSpec?.id ? `SPEC-${verifiedSpec.id.substring(0, 8)}` : (trace.validation?.verified_spec_id ? `SPEC-${trace.validation.verified_spec_id.substring(0, 8)}` : 'NOT_RECORDED') }}</span></span>
                <span>Confidence: <span class="text-teal">{{ verifiedSpec?.validated_confidence != null ? formatPercent(verifiedSpec.validated_confidence) : (trace.validation?.confidence != null ? formatPercent(trace.validation.confidence) : 'NOT_EVALUATED') }}</span></span>
                <span v-if="verifiedSpec?.spec_hash">Hash: <span class="text-dim text-[10px]">{{ verifiedSpec.spec_hash.substring(0, 12) }}...</span></span>
              </div>
            </div>
          </div>

          <!-- Lineage and Verification Integrity Alert -->
          <div v-if="specLineageError" class="p-2.5 rounded bg-red/10 border border-red/40 text-red text-xs font-mono mb-3 flex items-center gap-2">
            <AlertTriangle class="w-4 h-4 text-red flex-shrink-0" />
            <span>{{ specLineageError }}</span>
          </div>

          <!-- Comparative Reconciled Attributes Table -->
          <div class="comp-table-wrap overflow-x-auto rounded-lg border border-white/10">
            <table class="comparison-table w-full text-xs" role="table">
              <thead>
                <tr class="bg-slate-900/80 border-b border-white/10 text-left font-mono text-[11px] text-dim">
                  <th scope="col" class="py-2.5 px-3 w-[22%]">Specification Attribute</th>
                  <th scope="col" class="py-2.5 px-3 w-[31%] text-amber">LLM Draft (UNVERIFIED)</th>
                  <th scope="col" class="py-2.5 px-3 w-[31%] text-emerald">Verified Specification</th>
                  <th scope="col" class="py-2.5 px-3 w-[16%] text-center">Reconciliation Status</th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="comp in allComparisons"
                  :key="comp.attribute"
                  class="border-b border-white/5 hover:bg-white/[0.02] transition-colors"
                >
                  <td class="py-2.5 px-3 font-mono font-semibold text-white align-top">
                    {{ comp.attribute }}
                  </td>
                  <td class="py-2.5 px-3 font-mono text-amber/90 align-top break-all">
                    {{ comp.draftValue }}
                  </td>
                  <td class="py-2.5 px-3 font-mono text-emerald/90 align-top break-all">
                    {{ comp.specValue }}
                  </td>
                  <td class="py-2.5 px-3 font-mono text-center align-top">
                    <span
                      class="px-2 py-0.5 rounded text-[10px] font-bold inline-block"
                      :class="{
                        'bg-emerald/15 text-emerald border border-emerald/40': comp.status === 'RETAINED',
                        'bg-amber/15 text-amber border border-amber/40': comp.status === 'RECORDED_DIFFERENCE',
                        'bg-slate-800 text-dim border border-slate-700': comp.status === 'NOT_VERIFIED',
                      }"
                    >
                      {{ comp.status }}
                    </span>
                    <span class="block text-[10px] text-dim mt-0.5 font-sans">{{ comp.details }}</span>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          <!-- Academic Methodology & Scientific Disclaimer Note -->
          <div class="comp-disclaimer-panel glass-panel p-3 rounded-lg border border-cyan/20 mt-3 flex items-start gap-2">
            <Info class="w-4 h-4 text-cyan flex-shrink-0 mt-0.5" />
            <div class="text-xs text-dim leading-relaxed">
              <strong class="text-white">Scientific Verification Note:</strong> Deterministic specification validation enforces schema constraints, valid log source categories, supported field operators, and syntax invariants. Attributes marked <strong class="text-emerald font-mono">RETAINED</strong> matched schema invariants and were accepted. Attributes marked <strong class="text-amber font-mono">RECORDED_DIFFERENCE</strong> reflect schema enforcement or adjustments. The validator rejects invalid drafts and does not perform autonomous heuristic repair.
            </div>
          </div>

          <!-- Collapsible Technical JSON Inspection for Draft & Spec -->
          <div class="comp-raw-toggle-wrap mt-3 pt-2 border-t border-white/5">
            <button
              type="button"
              class="comp-toggle-btn font-mono text-xs text-cyan hover:text-white flex items-center gap-1.5 transition-colors cursor-pointer bg-transparent border-none p-0"
              @click="compRawJsonExpanded = !compRawJsonExpanded"
            >
              <ChevronDown v-if="compRawJsonExpanded" class="w-3.5 h-3.5 text-cyan" />
              <ChevronRight v-else class="w-3.5 h-3.5 text-dim" />
              <span>{{ compRawJsonExpanded ? 'Hide Raw Draft & Spec Payloads' : 'Inspect Raw Draft & Spec Payloads (Collapsible)' }}</span>
            </button>

            <div v-if="compRawJsonExpanded" class="grid grid-cols-1 md:grid-cols-2 gap-3 mt-2.5">
              <div class="raw-box">
                <span class="text-[11px] font-mono text-amber block mb-1">Raw LLM Proposed Draft JSON:</span>
                <CodeViewer language="json" :content="JSON.stringify(draftObj || {}, null, 2)" />
              </div>
              <div class="raw-box">
                <span class="text-[11px] font-mono text-emerald block mb-1">Raw Verified Detection Specification JSON:</span>
                <CodeViewer language="json" :content="JSON.stringify(verifiedSpec || {}, null, 2)" />
              </div>
            </div>
          </div>
        </div>
      </PanelCard>

      <!-- Workflow Stage 10 & Stage 11: Sigma & pySigma Conformance -->
      <div class="sections-two-col">
        <!-- Stage 10: Deterministic Sigma Compilation -->
        <PanelCard
          id="section-sigma"
          title="Workflow Stage 10: Deterministic Sigma Compilation"
          :icon="FileCode"
        >
          <div class="trace-section-content">
            <div class="detail-row">
              <span class="detail-label">Compilation Status</span>
              <StatusBadge :status="trace.sigma?.status || 'UNKNOWN'" />
            </div>

            <div class="detail-row">
              <span class="detail-label">Rule ID</span>
              <span class="detail-value font-mono">
                <router-link
                  v-if="trace.sigma?.rule_id"
                  :to="`/rules/${encodeURIComponent(trace.sigma.rule_id)}`"
                  class="cross-link"
                >
                  {{ trace.sigma.rule_id }}
                  <ExternalLink class="w-3 h-3 inline-icon" />
                </router-link>
                <span v-else class="text-dim">—</span>
              </span>
            </div>

            <div class="detail-row">
              <span class="detail-label">Logical Rule ID</span>
              <span class="detail-value font-mono text-dim">
                {{ formatNullable(trace.sigma?.logical_rule_id) }}
              </span>
            </div>

            <div class="detail-row">
              <span class="detail-label">Version</span>
              <span class="detail-value font-mono text-cyan">
                {{ formatNullable(trace.sigma?.version) }}
              </span>
            </div>

            <div class="detail-row">
              <span class="detail-label">Sigma Title</span>
              <span class="detail-value font-mono text-primary">
                {{ formatNullable(trace.sigma?.sigma_title) }}
              </span>
            </div>

            <div class="detail-row">
              <span class="detail-label">Sigma Level</span>
              <span class="detail-value font-mono">
                <StatusBadge
                  v-if="trace.sigma?.sigma_level"
                  :status="trace.sigma.sigma_level"
                />
                <span v-else class="text-dim">—</span>
              </span>
            </div>

            <div class="detail-row">
              <span class="detail-label">Rule Artifact Path</span>
              <span class="detail-value font-mono text-dim text-xs">
                {{ formatNullable(trace.sigma?.rule_artifact_path) }}
              </span>
            </div>

            <div v-if="trace.sigma?.sigma_logsource" class="detail-block">
              <span class="detail-label">Sigma Log Source</span>
              <div class="code-container">
                <CodeViewer
                  language="json"
                  :content="JSON.stringify(trace.sigma.sigma_logsource, null, 2)"
                />
              </div>
            </div>
          </div>
        </PanelCard>

        <!-- Stage 11: External pySigma Conformance -->
        <PanelCard
          id="section-conformance"
          title="Workflow Stage 11: Multi-Gate pySigma Conformance"
          :icon="ShieldCheck"
        >
          <div class="trace-section-content">
            <div class="detail-row">
              <span class="detail-label">External Validation Status</span>
              <StatusBadge :status="trace.conformance?.external_validation_status || 'UNKNOWN'" />
            </div>

            <div class="detail-row">
              <span class="detail-label">Parser Status</span>
              <span class="detail-value font-mono text-teal">
                {{ formatNullable(trace.conformance?.parser_status) }}
              </span>
            </div>

            <div class="detail-row">
              <span class="detail-label">Schema Status</span>
              <span class="detail-value font-mono text-cyan">
                {{ formatNullable(trace.conformance?.schema_status) }}
              </span>
            </div>

            <div class="detail-row">
              <span class="detail-label">Error Count</span>
              <span class="detail-value font-mono text-danger">
                {{ formatCount(trace.conformance?.error_count) }}
              </span>
            </div>

            <div class="detail-row">
              <span class="detail-label">Warning Count</span>
              <span class="detail-value font-mono text-warning">
                {{ formatCount(trace.conformance?.warning_count) }}
              </span>
            </div>

            <div class="conformance-boundary-note glass-panel">
              <Info class="w-4 h-4 text-cyan mr-2 flex-shrink-0" />
              <div class="text-xs text-dim">
                <strong>Conformance Authority:</strong> pySigma validation verifies syntactic and schema compliance against official pySigma schemas. Conformance does not infer detection efficacy or ground-truth accuracy.
              </div>
            </div>
          </div>
        </PanelCard>
      </div>

      <!-- Raw Persisted Trace JSON Inspector (Collapsible) -->
      <section class="raw-json-section glass-panel">
        <div
          class="raw-json-header"
          role="button"
          tabindex="0"
          :aria-expanded="rawJsonExpanded"
          @click="rawJsonExpanded = !rawJsonExpanded"
          @keydown.enter="rawJsonExpanded = !rawJsonExpanded"
          @keydown.space.prevent="rawJsonExpanded = !rawJsonExpanded"
        >
          <div class="raw-json-title-wrap">
            <Terminal class="header-icon text-cyan" />
            <h4 class="raw-json-title">Persisted Research Trace JSON Inspector</h4>
          </div>
          <div class="flex-align-center">
            <span class="text-xs text-dim font-mono mr-2">
              {{ rawJsonExpanded ? 'Hide Raw JSON' : 'Expand Raw JSON' }}
            </span>
            <ChevronDown v-if="rawJsonExpanded" class="w-4 h-4 text-cyan" />
            <ChevronRight v-else class="w-4 h-4 text-dim" />
          </div>
        </div>

        <div v-if="rawJsonExpanded" class="raw-json-body">
          <CodeViewer language="json" :content="formattedRawTrace" />
        </div>
      </section>
    </template>
  </div>
</template>

<style scoped>
.trace-detail-view-container {
  display: flex;
  flex-direction: column;
  gap: var(--space-xl);
  padding-bottom: var(--space-2xl);
}

.back-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-md);
  flex-wrap: wrap;
}

.breadcrumb-trail {
  display: flex;
  align-items: center;
  gap: var(--space-xs);
  flex-wrap: wrap;
}

.breadcrumb-link {
  text-decoration: none;
  transition: color 0.15s ease;
}

.breadcrumb-separator {
  user-select: none;
}

.breadcrumb-active {
  font-weight: 600;
}

.back-bar-actions {
  display: flex;
  align-items: center;
  gap: var(--space-xs);
  flex-wrap: wrap;
}

.loading-container {
  padding: var(--space-2xl);
  display: flex;
  flex-direction: column;
  gap: var(--space-lg);
}

.skeleton-grid {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: var(--space-md);
}

.error-container {
  margin-top: var(--space-lg);
}

/* Static Badges */
.static-badge {
  display: inline-flex;
  align-items: center;
  padding: 4px 10px;
  border-radius: var(--radius-sm);
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.05em;
  text-transform: uppercase;
}

.badge-trace {
  background: rgba(139, 92, 246, 0.12);
  color: var(--color-primary-violet);
  border: 1px solid rgba(139, 92, 246, 0.3);
}

.badge-reconstructed {
  background: rgba(6, 182, 212, 0.12);
  color: var(--color-accent-cyan);
  border: 1px solid rgba(6, 182, 212, 0.3);
}

.badge-readonly {
  background: rgba(148, 163, 184, 0.12);
  color: var(--color-text-dim);
  border: 1px solid rgba(148, 163, 184, 0.25);
}

/* Identity Panel */
.identity-panel {
  padding: var(--space-lg);
  border-radius: var(--radius-lg);
  display: flex;
  flex-direction: column;
  gap: var(--space-md);
  border-left: 3px solid var(--color-primary-violet);
}

.identity-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: var(--space-md);
  border-bottom: 1px solid var(--border-subtle);
  padding-bottom: var(--space-md);
}

.identity-title-group {
  display: flex;
  align-items: center;
  gap: var(--space-md);
}

.identity-icon {
  width: 28px;
  height: 28px;
  flex-shrink: 0;
}

.identity-label {
  font-size: 11px;
  text-transform: uppercase;
  color: var(--color-text-dim);
  letter-spacing: 0.05em;
}

.identity-value {
  font-size: 15px;
  font-weight: 600;
  color: var(--color-text-primary);
  display: flex;
  align-items: center;
  gap: var(--space-xs);
}

.copy-btn {
  background: transparent;
  border: none;
  cursor: pointer;
  padding: 2px 4px;
  border-radius: var(--radius-sm);
  display: flex;
  align-items: center;
  justify-content: center;
  transition: background 0.15s ease;
}

.copy-btn:hover {
  background: rgba(255, 255, 255, 0.06);
}

.identity-badges {
  display: flex;
  align-items: center;
  gap: var(--space-xs);
  flex-wrap: wrap;
}

.arch-badge,
.mode-badge {
  padding: 3px 8px;
  border-radius: var(--radius-sm);
  font-size: 11px;
  background: rgba(255, 255, 255, 0.04);
  border: 1px solid var(--border-subtle);
  color: var(--color-text-secondary);
}

.identity-meta-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: var(--space-md);
}

.meta-item {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.meta-label {
  font-size: 11px;
  color: var(--color-text-dim);
  text-transform: uppercase;
  letter-spacing: 0.04em;
}

.meta-value {
  font-size: 13px;
  color: var(--color-text-primary);
  word-break: break-all;
}

.cross-link {
  color: var(--color-accent-cyan);
  text-decoration: none;
  display: inline-flex;
  align-items: center;
  gap: 4px;
  transition: color 0.15s ease;
}

.cross-link:hover {
  color: var(--color-primary-violet);
  text-decoration: underline;
}

.inline-icon {
  flex-shrink: 0;
}

/* Summary Cards Grid */
.summary-cards-grid {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: var(--space-md);
}

/* Stepper Section */
.stepper-section {
  padding: var(--space-lg);
  border-radius: var(--radius-lg);
  display: flex;
  flex-direction: column;
  gap: var(--space-md);
}

.stepper-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: var(--space-sm);
}

.stepper-title-wrap {
  display: flex;
  align-items: center;
  gap: var(--space-sm);
}

.stepper-title {
  font-size: 15px;
  font-weight: 600;
  color: var(--color-text-primary);
}

.stepper-subtext {
  font-size: 12px;
}

.stepper-track-wrap {
  overflow-x: auto;
  padding-bottom: var(--space-xs);
}

.stepper-track {
  display: flex;
  gap: var(--space-sm);
  min-width: max-content;
  padding: 4px 2px;
}

.stage-node {
  display: flex;
  align-items: center;
  gap: var(--space-xs);
  padding: 8px 12px;
  border-radius: var(--radius-md);
  background: rgba(255, 255, 255, 0.02);
  border: 1px solid var(--border-subtle);
  cursor: pointer;
  transition: all 0.2s ease;
  user-select: none;
}

.stage-node:hover {
  background: rgba(139, 92, 246, 0.08);
  border-color: rgba(139, 92, 246, 0.3);
  transform: translateY(-1px);
}

.stage-node-active {
  background: rgba(139, 92, 246, 0.14);
  border-color: var(--color-primary-violet);
  box-shadow: 0 0 12px rgba(139, 92, 246, 0.2);
}

.stage-node-unpersisted {
  opacity: 0.8;
  border-style: dashed;
}

.stage-number-badge {
  width: 22px;
  height: 22px;
  border-radius: var(--radius-full);
  background: rgba(255, 255, 255, 0.06);
  border: 1px solid var(--border-subtle);
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 11px;
  font-weight: 600;
  color: var(--color-text-primary);
  flex-shrink: 0;
}

.stage-label-group {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.stage-name {
  font-size: 12px;
  font-weight: 500;
  color: var(--color-text-primary);
  white-space: nowrap;
}

.stage-status-wrap {
  display: flex;
}

.stage-status-chip {
  font-size: 9px;
  padding: 1px 5px;
  border-radius: var(--radius-sm);
  text-transform: uppercase;
  letter-spacing: 0.04em;
  font-weight: 600;
}

.status-success {
  background: rgba(16, 185, 129, 0.12);
  color: var(--color-accent-teal);
  border: 1px solid rgba(16, 185, 129, 0.25);
}

.status-info {
  background: rgba(6, 182, 212, 0.12);
  color: var(--color-accent-cyan);
  border: 1px solid rgba(6, 182, 212, 0.25);
}

.status-danger {
  background: rgba(239, 68, 68, 0.12);
  color: var(--color-accent-danger, #ef4444);
  border: 1px solid rgba(239, 68, 68, 0.25);
}

.status-warning {
  background: rgba(245, 158, 11, 0.12);
  color: var(--color-accent-amber, #f59e0b);
  border: 1px solid rgba(245, 158, 11, 0.25);
}

.status-neutral {
  background: rgba(148, 163, 184, 0.12);
  color: var(--color-text-dim);
  border: 1px solid rgba(148, 163, 184, 0.2);
}

.status-unpersisted {
  background: rgba(245, 158, 11, 0.12);
  color: var(--color-accent-amber, #f59e0b);
  border: 1px solid rgba(245, 158, 11, 0.25);
}

/* Diagnostic Failure Panel */
.failure-panel {
  padding: var(--space-lg);
  border-radius: var(--radius-lg);
  border-left: 3px solid var(--color-accent-danger, #ef4444);
  background: rgba(239, 68, 68, 0.04);
  display: flex;
  flex-direction: column;
  gap: var(--space-md);
}

.failure-header {
  display: flex;
  align-items: center;
  gap: var(--space-md);
}

.failure-icon-wrap {
  width: 36px;
  height: 36px;
  border-radius: var(--radius-md);
  background: rgba(239, 68, 68, 0.12);
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.failure-title {
  font-size: 15px;
  font-weight: 600;
  color: var(--color-accent-danger, #ef4444);
}

.failure-disclaimer {
  font-size: 12px;
}

.failure-details-grid {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: var(--space-md);
}

.failure-item {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.failure-item-full {
  grid-column: 1 / -1;
}

.failure-label {
  font-size: 11px;
  color: var(--color-text-dim);
  text-transform: uppercase;
}

.failure-value {
  font-size: 13px;
  font-weight: 500;
}

.failure-reason {
  font-size: 12px;
  color: var(--color-text-secondary);
  background: rgba(0, 0, 0, 0.25);
  padding: 8px 12px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border-subtle);
  line-height: 1.5;
}

/* Two-column layout for detailed stages */
.sections-two-col {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: var(--space-lg);
}

.trace-section-content {
  display: flex;
  flex-direction: column;
  gap: var(--space-md);
}

.detail-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-md);
  font-size: 13px;
  border-bottom: 1px solid rgba(255, 255, 255, 0.03);
  padding-bottom: 6px;
}

.detail-label {
  color: var(--color-text-secondary);
  font-size: 12px;
}

.detail-value {
  font-weight: 500;
}

.detail-block {
  display: flex;
  flex-direction: column;
  gap: var(--space-xs);
}

.chip-wrap {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.semantic-chip {
  padding: 2px 8px;
  border-radius: var(--radius-sm);
  font-size: 11px;
  background: rgba(255, 255, 255, 0.04);
  border: 1px solid var(--border-subtle);
  word-break: break-all;
}

.query-text {
  font-size: 12px;
  color: var(--color-text-primary);
  background: rgba(0, 0, 0, 0.25);
  padding: 8px 12px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border-subtle);
  line-height: 1.5;
  white-space: pre-wrap;
  word-break: break-word;
}

.field-hint {
  font-size: 11px;
}

.code-container {
  border-radius: var(--radius-sm);
  overflow: hidden;
}

/* Retrieval Section Elements */
.retrieval-summary-bar {
  display: flex;
  align-items: center;
  gap: var(--space-xl);
  flex-wrap: wrap;
  padding: 10px 14px;
  border-radius: var(--radius-md);
  background: rgba(255, 255, 255, 0.02);
  border: 1px solid var(--border-subtle);
}

.summary-metric {
  display: flex;
  align-items: center;
  gap: var(--space-xs);
  font-size: 13px;
}

.summary-metric .label {
  color: var(--color-text-secondary);
}

.table-container {
  display: flex;
  flex-direction: column;
  gap: var(--space-sm);
}

.table-title-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.table-subheading {
  font-size: 14px;
  font-weight: 600;
  color: var(--color-text-primary);
}

.table-scroll-wrap {
  overflow-x: auto;
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-md);
  background: rgba(15, 23, 42, 0.5);
}

.evidence-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
}

.th-cell {
  padding: 8px 12px;
  text-align: left;
  font-size: 11px;
  color: var(--color-text-dim);
  text-transform: uppercase;
  letter-spacing: 0.04em;
  background: rgba(255, 255, 255, 0.02);
  border-bottom: 1px solid var(--border-subtle);
}

.td-cell {
  padding: 8px 12px;
  border-bottom: 1px solid rgba(255, 255, 255, 0.03);
  vertical-align: middle;
}

.align-right {
  text-align: right;
}

.align-center {
  text-align: center;
}

.exact-match-badge {
  padding: 2px 6px;
  border-radius: var(--radius-sm);
  font-size: 10px;
  font-weight: 600;
}

.match-true {
  background: rgba(16, 185, 129, 0.15);
  color: var(--color-accent-teal);
  border: 1px solid rgba(16, 185, 129, 0.3);
}

.match-false {
  background: rgba(239, 68, 68, 0.15);
  color: var(--color-accent-danger, #ef4444);
  border: 1px solid rgba(239, 68, 68, 0.3);
}

.uri-toggle-btn {
  background: transparent;
  border: none;
  cursor: pointer;
  padding: 4px;
  border-radius: var(--radius-sm);
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.uri-toggle-btn:hover {
  background: rgba(255, 255, 255, 0.08);
}

.uri-expanded-row {
  background: rgba(0, 0, 0, 0.35);
}

.uri-expanded-cell {
  padding: 10px 14px;
  font-size: 11px;
  border-bottom: 1px solid var(--border-subtle);
  word-break: break-all;
}

.uri-label {
  color: var(--color-accent-cyan);
  margin-right: 6px;
  font-weight: 600;
}

.uri-value {
  color: var(--color-text-secondary);
}

/* KG Section Elements */
.flat-callout-panel {
  padding: 12px 16px;
  border-radius: var(--radius-md);
  border-left: 3px solid var(--color-text-dim);
  display: flex;
  align-items: center;
}

.flat-callout-title {
  font-size: 13px;
  font-weight: 600;
  color: var(--color-text-primary);
}

.flat-callout-desc {
  font-size: 12px;
  margin-top: 2px;
}

.neutral-status-pill {
  padding: 2px 8px;
  border-radius: var(--radius-sm);
  font-size: 11px;
  background: rgba(148, 163, 184, 0.12);
  color: var(--color-text-dim);
  border: 1px solid rgba(148, 163, 184, 0.25);
}

.kg-meta-bar {
  display: flex;
  align-items: center;
  gap: var(--space-xl);
  flex-wrap: wrap;
  padding: 10px 14px;
  border-radius: var(--radius-md);
  background: rgba(255, 255, 255, 0.02);
  border: 1px solid var(--border-subtle);
}

.kg-nodes-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: var(--space-md);
}

.kg-table-wrap {
  margin-top: var(--space-xs);
}

.explanations-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.explanation-card {
  padding: 8px 12px;
  border-radius: var(--radius-sm);
  background: rgba(0, 0, 0, 0.25);
  border: 1px solid var(--border-subtle);
  font-size: 12px;
  display: flex;
  gap: 8px;
}

.path-number {
  color: var(--color-primary-violet);
  font-weight: 600;
  flex-shrink: 0;
}

.path-text {
  color: var(--color-text-secondary);
  line-height: 1.4;
}

/* Grounding / Conformance Callouts */
.grounding-boundary-note,
.conformance-boundary-note {
  padding: 10px 14px;
  border-radius: var(--radius-md);
  display: flex;
  align-items: flex-start;
  border-left: 2px solid var(--color-accent-cyan);
}

/* Prompt Compilation Architectural Callout */
.status-unpersisted-pill {
  padding: 2px 8px;
  border-radius: var(--radius-sm);
  font-size: 11px;
  background: rgba(245, 158, 11, 0.12);
  color: var(--color-accent-amber, #f59e0b);
  border: 1px solid rgba(245, 158, 11, 0.3);
}

.prompt-architectural-callout {
  padding: 12px 16px;
  border-radius: var(--radius-md);
  border-left: 3px solid var(--color-accent-amber, #f59e0b);
  display: flex;
  align-items: flex-start;
}

.callout-heading {
  font-weight: 600;
  color: var(--color-accent-amber, #f59e0b);
}

.callout-body {
  line-height: 1.5;
  margin-top: 4px;
}

/* Validation Reasons */
.validation-reasons-list {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.reason-item {
  font-size: 12px;
  color: var(--color-text-secondary);
  display: flex;
  align-items: center;
}

/* Raw JSON Section */
.raw-json-section {
  border-radius: var(--radius-lg);
  overflow: hidden;
}

.raw-json-header {
  padding: var(--space-md) var(--space-lg);
  display: flex;
  align-items: center;
  justify-content: space-between;
  cursor: pointer;
  user-select: none;
  background: rgba(255, 255, 255, 0.02);
  transition: background 0.15s ease;
}

.raw-json-header:hover {
  background: rgba(255, 255, 255, 0.04);
}

.raw-json-title-wrap {
  display: flex;
  align-items: center;
  gap: var(--space-sm);
}

.raw-json-title {
  font-size: 14px;
  font-weight: 600;
  color: var(--color-text-primary);
}

.raw-json-body {
  padding: var(--space-md);
  border-top: 1px solid var(--border-subtle);
}

/* Typography & Glow Helpers */
.text-cyan { color: var(--color-accent-cyan); }
.text-violet { color: var(--color-primary-violet); }
.text-teal { color: var(--color-accent-teal); }
.text-warning { color: var(--color-accent-amber, #f59e0b); }
.text-danger { color: var(--color-accent-danger, #ef4444); }
.text-dim { color: var(--color-text-dim); }
.text-muted { color: var(--color-text-secondary); }
.text-primary { color: var(--color-text-primary); }

.spin-icon {
  animation: spin 1s linear infinite;
}

@keyframes spin {
  from { transform: rotate(0deg); }
  to { transform: rotate(360deg); }
}

.flex-align-center {
  display: flex;
  align-items: center;
}

/* Responsive Media Queries */
@media (max-width: 1024px) {
  .sections-two-col {
    grid-template-columns: 1fr;
  }
  .summary-cards-grid {
    grid-template-columns: repeat(2, 1fr);
  }
  .kg-nodes-grid {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 640px) {
  .summary-cards-grid {
    grid-template-columns: 1fr;
  }
  .failure-details-grid {
    grid-template-columns: 1fr;
  }
}
</style>
