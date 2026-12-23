<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue';
import {
  X,
  ChevronLeft,
  ChevronRight,
  AlertTriangle,
  ShieldCheck,
  FileCode,
  Database,
  Layers,
  Activity,
  Copy,
  Check,
  Search,
  ArrowRight,
  CheckCircle2,
  XCircle,
  MinusCircle,
} from 'lucide-vue-next';

import { caseService } from '@/services/caseService';
import type {
  AuthoritativeCaseDetail,
  AuthoritativeCaseSummary,
  FrozenE2CaseDetail,
  FrozenE2CaseSummary,
} from '@/types/cases';
import CodeViewer from '@/components/common/CodeViewer.vue';
import StatusBadge from '@/components/common/StatusBadge.vue';
import LoadingSkeleton from '@/components/common/LoadingSkeleton.vue';
import ErrorPanel from '@/components/common/ErrorPanel.vue';
import PrimaryButton from '@/components/common/PrimaryButton.vue';
import SecondaryButton from '@/components/common/SecondaryButton.vue';
import FrozenResearchEvidencePanel from '@/components/cases/FrozenResearchEvidencePanel.vue';

export type ModalTab = 'overview' | 'evidence' | 'rule' | 'evaluation' | 'artifacts';

const MODAL_TABS: readonly { id: ModalTab; label: string }[] = [
  { id: 'overview', label: 'Overview' },
  { id: 'evidence', label: 'Evidence & Grounding' },
  { id: 'rule', label: 'Rule & Verification' },
  { id: 'evaluation', label: 'Evaluation' },
  { id: 'artifacts', label: 'Artifacts & Reproducibility' },
];

const TAB_QUESTIONS: Record<ModalTab, string> = {
  overview: 'What happened in the incident?',
  evidence: 'Which recorded evidence and behavioral requirements supported the generation?',
  rule: 'What detection logic was produced, how was it verified, and what limitations remain?',
  evaluation: 'Which events were classified correctly, incorrectly, skipped or indeterminate?',
  artifacts: 'Which authoritative artifacts support the recorded research outcome?',
};

const props = defineProps<{
  open: boolean;
  cohort: 'e2' | 'legacy';
  caseId: string | null;
  activeTab: ModalTab;
  e2Cases: FrozenE2CaseSummary[];
  legacyCases: AuthoritativeCaseSummary[];
}>();

const emit = defineEmits<{
  (e: 'close'): void;
  (e: 'select-tab', tab: ModalTab): void;
  (e: 'navigate-case', caseId: string): void;
}>();

const modalRef = ref<HTMLElement | null>(null);
const closeBtnRef = ref<HTMLButtonElement | null>(null);
const bodyRef = ref<HTMLElement | null>(null);

const loading = ref(false);
const errorMsg = ref<string | null>(null);
const e2Detail = ref<FrozenE2CaseDetail | null>(null);
const legacyDetail = ref<AuthoritativeCaseDetail | null>(null);
const copiedKey = ref<string | null>(null);
const refSearch = ref('');
const expandedArtifactId = ref<string | null>(null);
let fetchSeq = 0;
let previousFocusEl: HTMLElement | null = null;

async function copyText(key: string, val: string | null | undefined): Promise<void> {
  if (!val) return;
  try {
    if (navigator?.clipboard?.writeText) {
      await navigator.clipboard.writeText(val);
      copiedKey.value = key;
      setTimeout(() => {
        if (copiedKey.value === key) copiedKey.value = null;
      }, 1800);
    }
  } catch {
    // Clipboard unavailable in headless/sandbox environments
  }
}

const cohortIds = computed<string[]>(() => {
  if (props.cohort === 'e2') return props.e2Cases.map((c) => c.case_id);
  return props.legacyCases.map((c) => c.case_id);
});

const currentIndex = computed<number>(() => {
  if (!props.caseId) return -1;
  return cohortIds.value.indexOf(props.caseId);
});

const hasPrev = computed(() => currentIndex.value > 0);
const hasNext = computed(() => currentIndex.value >= 0 && currentIndex.value < cohortIds.value.length - 1);

const summaryE2 = computed<FrozenE2CaseSummary | null>(() => {
  if (props.cohort !== 'e2' || !props.caseId) return null;
  return props.e2Cases.find((c) => c.case_id === props.caseId) || null;
});

const summaryLegacy = computed<AuthoritativeCaseSummary | null>(() => {
  if (props.cohort !== 'legacy' || !props.caseId) return null;
  return props.legacyCases.find((c) => c.case_id === props.caseId) || null;
});

const headerTitle = computed(() => {
  if (props.cohort === 'e2') {
    return e2Detail.value?.title || summaryE2.value?.title || props.caseId || 'Unknown Case';
  }
  return legacyDetail.value?.title || summaryLegacy.value?.title || props.caseId || 'Unknown Case';
});

const headerOutcome = computed(() => {
  if (props.cohort === 'e2') {
    const src = e2Detail.value || summaryE2.value;
    if (!src) return 'Not Found';
    if (src.compiled) return 'Compiled Rule';
    if ((src.overall_status || '').toUpperCase().includes('ABSTENTION')) return 'Abstained (Preflight)';
    return src.overall_status || 'Not Compiled';
  }
  const src = legacyDetail.value || summaryLegacy.value;
  return src?.evaluation_status || src?.replay_status || 'Historical Demo';
});

function readableAlignment(raw: string | null | undefined, abstained?: boolean): string {
  if (abstained || raw === 'DETERMINISTIC_PREFLIGHT_ABSTENTION') return 'Not Applicable';
  const u = (raw || '').trim().toUpperCase();
  if (u === 'FULL') return 'Full Alignment';
  if (u === 'PARTIAL') return 'Partial Alignment';
  if (!u || u === 'NOT_RECORDED' || u === 'UNKNOWN') return 'Not Recorded';
  if (u === 'NOT_APPLICABLE') return 'Not Applicable';
  return raw || 'Not Recorded';
}

function readableScope(raw: string | null | undefined, abstained?: boolean): string {
  if (abstained || raw === 'DETERMINISTIC_PREFLIGHT_ABSTENTION') return 'Not Applicable';
  const u = (raw || '').trim().toUpperCase();
  if (u === 'APPROPRIATE') return 'Appropriate';
  if (u === 'OVERLY_BROAD') return 'Overly Broad';
  if (u === 'OVERLY_NARROW') return 'Overly Narrow';
  if (!u || u === 'NOT_RECORDED' || u === 'UNKNOWN') return 'Not Recorded';
  if (u === 'NOT_APPLICABLE') return 'Not Applicable';
  return raw || 'Not Recorded';
}

// --- SIED & Evaluation Computations ---

const parsedSied = computed(() => {
  const raw = (e2Detail.value?.sied_tp_fp_tn_fn || summaryE2.value?.sied_tp_fp_tn_fn || '').trim();
  if (!raw) return { kind: 'raw' as const, text: 'Not recorded' };
  if (raw.toUpperCase() === 'NON_DETERMINATE_ONLY') {
    return { kind: 'non_determinate' as const, text: 'No determinate event outcomes' };
  }
  const m = raw.match(/^(\d+)\s*\/\s*(\d+)\s*\/\s*(\d+)\s*\/\s*(\d+)$/);
  if (m) {
    return {
      kind: 'tuple' as const,
      tp: Number(m[1]),
      fp: Number(m[2]),
      tn: Number(m[3]),
      fn: Number(m[4]),
      text: raw,
    };
  }
  return { kind: 'raw' as const, text: raw };
});

const evalStats = computed(() => {
  const events = e2Detail.value?.sied_events || [];
  const total = events.length;
  if (parsedSied.value.kind !== 'tuple') {
    return {
      total,
      determinate: 0,
      nonDeterminate: total,
      hasDeterminate: false,
      tp: null as number | null,
      fp: null as number | null,
      tn: null as number | null,
      fn: null as number | null,
      precision: null as string | null,
      precisionNote: 'Undefined (0 predicted positives)',
      recall: null as string | null,
      recallNote: 'Undefined (0 actual positives)',
      f1: null as string | null,
      f1Note: 'Not eligible without valid Precision and Recall',
      fpr: null as string | null,
      fprNote: 'Undefined (0 actual negatives)',
    };
  }
  const { tp, fp, tn, fn } = parsedSied.value;
  const det = tp + fp + tn + fn;
  const nonDet = Math.max(0, total - det);
  const posPred = tp + fp;
  const posAct = tp + fn;
  const negAct = fp + tn;

  const precisionVal = posPred > 0 ? tp / posPred : null;
  const recallVal = posAct > 0 ? tp / posAct : null;
  const f1Val =
    precisionVal !== null && recallVal !== null && precisionVal + recallVal > 0
      ? (2 * precisionVal * recallVal) / (precisionVal + recallVal)
      : null;
  const fprVal = negAct > 0 ? fp / negAct : null;

  return {
    total,
    determinate: det,
    nonDeterminate: nonDet,
    hasDeterminate: det > 0,
    tp,
    fp,
    tn,
    fn,
    precision: precisionVal !== null ? precisionVal.toFixed(4) : null,
    precisionNote: posPred > 0 ? `Denominator: ${posPred} predicted positive(s)` : 'Undefined (TP + FP = 0)',
    recall: recallVal !== null ? recallVal.toFixed(4) : null,
    recallNote: posAct > 0 ? `Denominator: ${posAct} actual positive(s)` : 'Undefined (TP + FN = 0)',
    f1: f1Val !== null ? f1Val.toFixed(4) : null,
    f1Note: f1Val !== null ? 'Harmonic mean of eligible Precision and Recall' : 'Ineligible (Precision or Recall undefined)',
    fpr: fprVal !== null ? fprVal.toFixed(4) : null,
    fprNote: negAct > 0 ? `Denominator: ${negAct} negative event(s)` : 'Undefined (FP + TN = 0)',
  };
});

// --- Evidence & Grounding Computations ---

const filteredReferenceGuidance = computed(() => {
  const list = e2Detail.value?.reference_guidance || [];
  const q = refSearch.value.trim().toLowerCase();
  if (!q) return list;
  return list.filter((r: any) => {
    const str = `${r.reference_alias || ''} ${r.evidence_id || ''} ${r.title || ''} ${r.supporting_span || ''} ${r.record_kind || ''}`.toLowerCase();
    return str.includes(q);
  });
});

const modelSelectedCanonSet = computed(() => new Set<string>(e2Detail.value?.model_selected_canonical_ids || []));
const compiledCanonSet = computed(() => new Set<string>(e2Detail.value?.compiled_canonical_ids || []));
const candAliasToId = computed<Record<string, string>>(() => e2Detail.value?.candidate_alias_to_id || {});
const candIdToAlias = computed<Record<string, string>>(() => e2Detail.value?.candidate_id_to_alias || {});

function getCandidateAliasesForCanon(c: any): string[] {
  const aliases = new Set<string>();
  const map = candIdToAlias.value;
  if (c.representative_candidate_id && map[c.representative_candidate_id]) {
    aliases.add(map[c.representative_candidate_id]);
  }
  for (const oid of c.original_candidate_ids || []) {
    if (map[oid]) aliases.add(map[oid]);
  }
  return Array.from(aliases);
}

function resolveAliasDetails(alias: string): { alias: string; origId: string | null; label: string } {
  const origId = candAliasToId.value[alias] || null;
  if (!origId) return { alias, origId: null, label: alias };
  const c = (e2Detail.value?.canonical_candidates || []).find(
    (cand: any) =>
      cand.representative_candidate_id === origId ||
      (Array.isArray(cand.original_candidate_ids) && cand.original_candidate_ids.includes(origId))
  );
  if (c) {
    return { alias, origId, label: `${c.field} ${c.operator} ${c.value}` };
  }
  return { alias, origId, label: origId };
}

const reqToCandEntries = computed<any[]>(() => {
  const raw = e2Detail.value?.requirement_to_candidate_support;
  if (!raw) return [];
  if (Array.isArray(raw)) return raw;
  if (typeof raw === 'object') {
    return Object.entries(raw).map(([k, v]) => ({ requirement_id: k, ...(typeof v === 'object' ? v : { support_classification: String(v) }) }));
  }
  return [];
});

const reqSupportById = computed<Record<string, any>>(() => {
  const map: Record<string, any> = {};
  for (const entry of reqToCandEntries.value) {
    if (entry && entry.requirement_id) {
      map[String(entry.requirement_id)] = entry;
    }
  }
  return map;
});

function readableBehavioralStatus(raw: string | null | undefined, abstained?: boolean): string {
  if (abstained) return 'Not applicable (Preflight Abstention)';
  if (!raw) return 'Not recorded';
  const u = raw.toUpperCase();
  if (u === 'BEHAVIORAL_COVERAGE_VERIFIED_COMPLETE') return 'Verified Complete';
  if (u === 'BEHAVIORAL_COVERAGE_VERIFIED_PARTIAL') return 'Verified Partial';
  if (u.includes('REJECT')) return 'Rejected';
  return raw;
}

// --- Exact Boolean AST Parser (R5-D) ---

type BoolAstNode =
  | { type: 'PRED'; id: string }
  | { type: 'NOT'; child: BoolAstNode }
  | { type: 'AND' | 'OR'; children: BoolAstNode[] };

function tokenizeCondition(expr: string): string[] {
  return expr
    .replace(/\(/g, ' ( ')
    .replace(/\)/g, ' ) ')
    .trim()
    .split(/\s+/)
    .filter(Boolean);
}

function parseConditionAst(expr: string): { ok: true; ast: BoolAstNode } | { ok: false } {
  const tokens = tokenizeCondition(expr);
  if (tokens.length === 0) return { ok: false };
  // Reject Sigma wildcard/aggregation expressions such as "1 of selection*" or "all of them"
  if (tokens.some((t) => t.toLowerCase() === 'of' || t.includes('*'))) {
    return { ok: false };
  }
  let pos = 0;

  function parseOr(): BoolAstNode | null {
    const children: BoolAstNode[] = [];
    const first = parseAnd();
    if (!first) return null;
    children.push(first);
    while (pos < tokens.length && tokens[pos].toLowerCase() === 'or') {
      pos++;
      const next = parseAnd();
      if (!next) return null;
      children.push(next);
    }
    return children.length === 1 ? children[0] : { type: 'OR', children };
  }

  function parseAnd(): BoolAstNode | null {
    const children: BoolAstNode[] = [];
    const first = parseNot();
    if (!first) return null;
    children.push(first);
    while (pos < tokens.length && tokens[pos].toLowerCase() === 'and') {
      pos++;
      const next = parseNot();
      if (!next) return null;
      children.push(next);
    }
    return children.length === 1 ? children[0] : { type: 'AND', children };
  }

  function parseNot(): BoolAstNode | null {
    if (pos < tokens.length && tokens[pos].toLowerCase() === 'not') {
      pos++;
      const child = parseNot();
      if (!child) return null;
      return { type: 'NOT', child };
    }
    return parsePrimary();
  }

  function parsePrimary(): BoolAstNode | null {
    if (pos >= tokens.length) return null;
    const tok = tokens[pos];
    if (tok === '(') {
      pos++;
      const inner = parseOr();
      if (!inner || pos >= tokens.length || tokens[pos] !== ')') return null;
      pos++;
      return inner;
    }
    if (tok === ')' || ['and', 'or'].includes(tok.toLowerCase())) {
      return null;
    }
    pos++;
    return { type: 'PRED', id: tok };
  }

  const ast = parseOr();
  if (!ast || pos !== tokens.length) return { ok: false };
  return { ok: true, ast };
}

const parsedCondition = computed(() => {
  const raw = String(e2Detail.value?.final_spec_dict?.condition || '').trim();
  if (!raw) return { ok: false as const, raw };
  const res = parseConditionAst(raw);
  return res.ok ? { ok: true as const, ast: res.ast, raw } : { ok: false as const, raw };
});

function formatAstHuman(node: BoolAstNode, predMap: Map<string, any>): string {
  if (node.type === 'PRED') {
    const p = predMap.get(node.id);
    return p ? `${p.field} ${p.operator} ${p.value}` : node.id;
  }
  if (node.type === 'NOT') {
    return `NOT (${formatAstHuman(node.child, predMap)})`;
  }
  const inner = node.children.map((c) => {
    const s = formatAstHuman(c, predMap);
    return c.type === 'AND' || c.type === 'OR' ? `(${s})` : s;
  });
  return inner.join(` ${node.type} `);
}

const specPredicateMap = computed(() => {
  const m = new Map<string, any>();
  for (const sc of specConditions.value) {
    if (sc?.selection_id) m.set(String(sc.selection_id), sc);
  }
  return m;
});

const astFormattedExpression = computed(() => {
  if (!parsedCondition.value.ok) return null;
  return formatAstHuman(parsedCondition.value.ast, specPredicateMap.value);
});

// --- Rule & Verification Computations ---

const parsedYamlMeta = computed(() => {
  const yaml = e2Detail.value?.sigma_yaml || '';
  const lvl = yaml.match(/^\s*level:\s*([^\s#]+)/im)?.[1]?.trim() || 'Not recorded';
  const st = yaml.match(/^\s*status:\s*([^\s#]+)/im)?.[1]?.trim() || 'Not recorded';
  return { level: lvl, status: st };
});

const specConditions = computed<any[]>(() => {
  const spec = e2Detail.value?.final_spec_dict;
  if (spec && Array.isArray(spec.selection_conditions)) return spec.selection_conditions;
  return [];
});

// --- Artifact Registry Helpers ---

const artifactRows = computed(() => {
  const list = e2Detail.value?.artifacts;
  if (Array.isArray(list) && list.length > 0) return list;
  const h = e2Detail.value?.artifact_hashes || {};
  return [
    {
      artifact_id: 'manifest',
      name: 'E2 Closure Execution Manifest',
      artifact_type: 'MANIFEST_JSON',
      available: Boolean(h.manifest_sha256),
      sha256: h.manifest_sha256 || null,
      integrity_status: e2Detail.value?.manifest_verified ? 'VERIFIED_SHA256' : 'NOT_RECORDED',
    },
    {
      artifact_id: 'selection_request',
      name: 'Effective Model Request Payload',
      artifact_type: 'MODEL_REQUEST_JSON',
      available: Boolean(h.request_sha256),
      sha256: h.request_sha256 || null,
      integrity_status: h.request_sha256 ? 'VERIFIED_SHA256' : 'NOT_RECORDED',
    },
    {
      artifact_id: 'selection_response',
      name: 'Recorded Model Response',
      artifact_type: 'MODEL_RESPONSE_JSON',
      available: Boolean(e2Detail.value?.response_recorded),
      sha256: h.response_sha256 || null,
      integrity_status: h.response_sha256 ? 'VERIFIED_SHA256' : e2Detail.value?.abstained ? 'NOT_APPLICABLE_PREFLIGHT_ABSTENTION' : 'NOT_RECORDED',
    },
  ];
});

function getInspectableArtifactContent(artifactId: string): string | null {
  if (!e2Detail.value) return null;
  if (artifactId === 'requirement_bundle') {
    return JSON.stringify(e2Detail.value.requirements, null, 2);
  }
  if (artifactId === 'canonical_registry') {
    return JSON.stringify(e2Detail.value.canonical_candidates, null, 2);
  }
  if (artifactId === 'selection_request') {
    return JSON.stringify(
      {
        observed_facts: e2Detail.value.observed_facts,
        graph_evidence: e2Detail.value.graph_evidence,
        reference_guidance_count: e2Detail.value.reference_guidance.length,
        provider_model: e2Detail.value.provider_model,
      },
      null,
      2
    );
  }
  if (artifactId === 'closure_checkpoint') {
    return JSON.stringify(
      {
        overall_status: e2Detail.value.overall_status,
        c0_accepted: e2Detail.value.c0_accepted,
        behavioral_verification: e2Detail.value.behavioral_verification,
        final_spec_dict: e2Detail.value.final_spec_dict,
      },
      null,
      2
    );
  }
  return null;
}

function toggleArtifactInspect(id: string): void {
  expandedArtifactId.value = expandedArtifactId.value === id ? null : id;
}

// --- Modal Data Loading & Scroll/Focus Management ---

async function loadCaseDetail(): Promise<void> {
  const cid = props.caseId?.trim();
  const seq = ++fetchSeq;
  e2Detail.value = null;
  legacyDetail.value = null;
  errorMsg.value = null;
  refSearch.value = '';
  expandedArtifactId.value = null;

  if (!props.open || !cid) {
    loading.value = false;
    return;
  }

  loading.value = true;
  try {
    if (props.cohort === 'e2') {
      const detail = await caseService.getFrozenE2Detail(cid);
      if (seq !== fetchSeq) return;
      e2Detail.value = detail;
    } else {
      const detail = await caseService.getAuthoritative(cid);
      if (seq !== fetchSeq) return;
      legacyDetail.value = detail;
    }
  } catch (err: any) {
    if (seq !== fetchSeq) return;
    errorMsg.value = err?.message || `Unable to load frozen case "${cid}".`;
  } finally {
    if (seq === fetchSeq) {
      loading.value = false;
      await nextTick();
      if (bodyRef.value) bodyRef.value.scrollTop = 0;
    }
  }
}

function lockBodyScroll(lock: boolean): void {
  if (typeof document === 'undefined') return;
  document.body.style.overflow = lock ? 'hidden' : '';
}

function handleKeydown(e: KeyboardEvent): void {
  if (!props.open) return;
  if (e.key === 'Escape') {
    e.preventDefault();
    emit('close');
    return;
  }
  if (e.key === 'Tab' && modalRef.value) {
    const focusables = modalRef.value.querySelectorAll<HTMLElement>(
      'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
    );
    if (focusables.length === 0) return;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  }
}

watch(
  () => props.open,
  async (isOpen) => {
    if (isOpen) {
      previousFocusEl = (document.activeElement as HTMLElement) || null;
      lockBodyScroll(true);
      window.addEventListener('keydown', handleKeydown);
      void loadCaseDetail();
      await nextTick();
      closeBtnRef.value?.focus();
    } else {
      lockBodyScroll(false);
      window.removeEventListener('keydown', handleKeydown);
      if (previousFocusEl && typeof previousFocusEl.focus === 'function') {
        previousFocusEl.focus();
      }
      previousFocusEl = null;
    }
  },
  { immediate: true }
);

watch(
  () => [props.caseId, props.cohort] as const,
  () => {
    if (props.open) {
      void loadCaseDetail();
    }
  }
);

watch(
  () => props.activeTab,
  async () => {
    await nextTick();
    if (bodyRef.value) bodyRef.value.scrollTop = 0;
  }
);

onBeforeUnmount(() => {
  lockBodyScroll(false);
  window.removeEventListener('keydown', handleKeydown);
});

function goPrev(): void {
  if (!hasPrev.value) return;
  emit('navigate-case', cohortIds.value[currentIndex.value - 1]);
}

function goNext(): void {
  if (!hasNext.value) return;
  emit('navigate-case', cohortIds.value[currentIndex.value + 1]);
}
</script>

<template>
  <Teleport to="body">
    <div
      v-if="open"
      class="case-modal-backdrop"
      data-testid="benchmark-case-modal-backdrop"
      @click.self="emit('close')"
    >
      <div
        ref="modalRef"
        class="case-modal-shell"
        role="dialog"
        aria-modal="true"
        aria-labelledby="case-modal-title"
        data-testid="benchmark-case-modal"
      >
        <!-- 1. Fixed Modal Header -->
        <header class="modal-header">
          <div class="header-left">
            <div class="header-badges">
              <span class="cohort-badge">
                {{ cohort === 'e2' ? 'E2 Research Replay' : 'Legacy Frozen Demo' }}
              </span>
              <span class="outcome-badge">{{ headerOutcome }}</span>
              <span class="readonly-badge">Read-Only Research Inspection · 0 Live LLM Calls</span>
            </div>
            <h2 id="case-modal-title" class="modal-title">{{ headerTitle }}</h2>
            <div class="modal-submeta">
              <span class="mono-id">{{ caseId }}</span>
              <template v-if="cohort === 'e2' && (e2Detail || summaryE2)">
                <span class="meta-sep">•</span>
                <span>Role: <strong>{{ (e2Detail || summaryE2)?.case_role === 'CONTROL_CASE' ? 'Negative Control' : (e2Detail || summaryE2)?.case_role }}</strong></span>
                <span class="meta-sep">•</span>
                <span>Logsource: <strong>{{ (e2Detail || summaryE2)?.incident_logsource || (e2Detail || summaryE2)?.logsource_category }}</strong></span>
              </template>
            </div>
          </div>
          <button
            ref="closeBtnRef"
            type="button"
            class="close-icon-btn"
            aria-label="Close Details"
            data-testid="modal-close-x"
            @click="emit('close')"
          >
            <X class="w-5 h-5" />
          </button>
        </header>

        <!-- 2. Visual Status Summary Strip -->
        <div class="modal-summary-strip">
          <template v-if="cohort === 'e2'">
            <div class="mini-card">
              <span class="mini-kicker">Generation Outcome</span>
              <strong class="mini-val">{{ headerOutcome }}</strong>
              <span class="mini-sub">{{ e2Detail?.dispatch_action || 'Frozen M3 Replay' }}</span>
            </div>
            <div class="mini-card">
              <span class="mini-kicker">Provisional Alignment</span>
              <strong class="mini-val">
                {{ readableAlignment((e2Detail || summaryE2)?.provisional_alignment, e2Detail?.abstained) }}
              </strong>
              <span class="mini-sub">Preliminary semantic review</span>
            </div>
            <div class="mini-card">
              <span class="mini-kicker">Provisional Scope</span>
              <strong class="mini-val">
                {{ readableScope((e2Detail || summaryE2)?.provisional_scope, e2Detail?.abstained) }}
              </strong>
              <span class="mini-sub">Condition breadth assessment</span>
            </div>
            <div class="mini-card">
              <span class="mini-kicker">Evaluation Coverage</span>
              <template v-if="parsedSied.kind === 'tuple'">
                <div class="sied-mini-pills">
                  <span class="sied-chip">TP <strong>{{ parsedSied.tp }}</strong></span>
                  <span class="sied-chip">FP <strong>{{ parsedSied.fp }}</strong></span>
                  <span class="sied-chip">TN <strong>{{ parsedSied.tn }}</strong></span>
                  <span class="sied-chip">FN <strong>{{ parsedSied.fn }}</strong></span>
                </div>
                <span class="mini-sub">{{ evalStats.determinate }} / {{ evalStats.total || evalStats.determinate }} determinate events</span>
              </template>
              <template v-else>
                <strong class="mini-val">{{ parsedSied.text }}</strong>
                <span class="mini-sub">No determinate confusion matrix</span>
              </template>
            </div>
          </template>
          <template v-else>
            <div class="mini-card">
              <span class="mini-kicker">Severity</span>
              <strong class="mini-val">{{ legacyDetail?.severity || summaryLegacy?.severity || '—' }}</strong>
            </div>
            <div class="mini-card">
              <span class="mini-kicker">Logical Rule ID</span>
              <strong class="mini-val mono-id">{{ legacyDetail?.logical_rule_id || summaryLegacy?.logical_rule_id || '—' }}</strong>
            </div>
            <div class="mini-card">
              <span class="mini-kicker">Replay Status</span>
              <strong class="mini-val">{{ legacyDetail?.replay_status || summaryLegacy?.replay_status || '—' }}</strong>
            </div>
            <div class="mini-card">
              <span class="mini-kicker">Evaluation Status</span>
              <strong class="mini-val">{{ legacyDetail?.evaluation_status || summaryLegacy?.evaluation_status || '—' }}</strong>
            </div>
          </template>
        </div>

        <!-- 3. Sticky Horizontal Content Tabs -->
        <nav class="modal-tabs-bar" role="tablist" aria-label="Case Detail Sections">
          <button
            v-for="t in MODAL_TABS"
            :key="t.id"
            type="button"
            role="tab"
            :data-testid="`modal-tab-${t.id}`"
            :aria-selected="activeTab === t.id"
            :class="['modal-tab-btn', { active: activeTab === t.id }]"
            @click="emit('select-tab', t.id)"
          >
            {{ t.label }}
          </button>
        </nav>

        <!-- 4. Independently Scrollable Content Body -->
        <main ref="bodyRef" class="modal-body" data-testid="modal-scroll-body">
          <div class="tab-question-banner">
            {{ TAB_QUESTIONS[activeTab] }}
          </div>

          <div v-if="loading" class="py-4">
            <LoadingSkeleton height="110px" count="3" />
          </div>

          <div v-else-if="errorMsg" class="py-4">
            <ErrorPanel :error="errorMsg" title="Frozen Case Detail Unavailable" />
          </div>

          <!-- E2 COHORT CONTENT -->
          <template v-else-if="cohort === 'e2' && e2Detail">
            <!-- TAB 1: OVERVIEW -->
            <section v-if="activeTab === 'overview'" class="tab-stack">
              <div class="content-card">
                <h3 class="card-title"><Layers class="w-4 h-4 text-[#4F67D8]" /> Incident Summary</h3>
                <p v-if="e2Detail.description" class="incident-desc">{{ e2Detail.description }}</p>
                <div class="facts-meta-grid">
                  <div class="meta-tile"><span class="tile-k">Case Role</span><strong>{{ e2Detail.case_role }}</strong></div>
                  <div class="meta-tile"><span class="tile-k">Platform</span><strong>{{ e2Detail.platform || 'Not recorded' }}</strong></div>
                  <div class="meta-tile"><span class="tile-k">Incident Logsource</span><strong>{{ e2Detail.incident_logsource || 'Not recorded' }}</strong></div>
                  <div class="meta-tile"><span class="tile-k">Required Logsource</span><strong>{{ e2Detail.required_logsource || 'Not recorded' }}</strong></div>
                  <div class="meta-tile"><span class="tile-k">Compiled Logsource</span><strong>{{ e2Detail.compiled_logsource || 'Not applicable' }}</strong></div>
                  <div class="meta-tile"><span class="tile-k">Generation Outcome</span><strong>{{ headerOutcome }}</strong></div>
                </div>
              </div>

              <div class="content-card">
                <h3 class="card-title"><Activity class="w-4 h-4 text-[#4F67D8]" /> Recorded Observed Facts ({{ e2Detail.observed_facts.length }})</h3>
                <div v-if="e2Detail.observed_facts.length === 0" class="muted-note">
                  No structured observed facts recorded in the frozen request payload.
                </div>
                <div v-else class="obs-cards-stack">
                  <div v-for="(obs, idx) in e2Detail.observed_facts" :key="obs.observation_id || idx" class="obs-card">
                    <div class="obs-card-head">
                      <span class="mono-pill">{{ obs.observation_id || `OBS-${idx + 1}` }}</span>
                      <span class="role-pill">{{ obs.logsource_category || e2Detail.incident_logsource || 'telemetry' }}</span>
                    </div>

                    <!-- Process Creation Relationship Diagram -->
                    <div
                      v-if="(obs.normalized_fields?.ParentImage || obs.normalized_fields?.Image)"
                      class="process-flow-box"
                    >
                      <div class="flow-caption">Observed Telemetry Process Relationship (not a CTI Knowledge Graph edge)</div>
                      <div class="process-chain">
                        <div v-if="obs.normalized_fields?.ParentImage" class="proc-node">
                          <span class="proc-label">Parent Process</span>
                          <code class="proc-val">{{ obs.normalized_fields.ParentImage }}</code>
                        </div>
                        <ArrowRight v-if="obs.normalized_fields?.ParentImage && obs.normalized_fields?.Image" class="w-4 h-4 text-[#4F67D8] flex-shrink-0" />
                        <div v-if="obs.normalized_fields?.Image" class="proc-node proc-node-target">
                          <span class="proc-label">Observed Process</span>
                          <code class="proc-val">{{ obs.normalized_fields.Image }}</code>
                        </div>
                      </div>
                    </div>

                    <!-- Copyable CommandLine / ParentCommandLine & Other Fields -->
                    <div v-if="obs.normalized_fields" class="fields-grid">
                      <div v-for="(fval, fname) in obs.normalized_fields" :key="String(fname)" class="field-row">
                        <div class="field-head">
                          <span class="field-name">{{ fname }}</span>
                          <button
                            type="button"
                            class="copy-mini-btn"
                            @click="copyText(`obs-${idx}-${fname}`, String(fval))"
                          >
                            <Check v-if="copiedKey === `obs-${idx}-${fname}`" class="w-3 h-3 text-emerald-600" />
                            <Copy v-else class="w-3 h-3" />
                            <span>{{ copiedKey === `obs-${idx}-${fname}` ? 'Copied' : 'Copy' }}</span>
                          </button>
                        </div>
                        <code class="field-value">{{ fval }}</code>
                      </div>
                    </div>
                  </div>
                </div>

                <details class="tech-details-box mt-4">
                  <summary>Technical Details: View Raw Observed Facts</summary>
                  <pre class="light-pre mt-2">{{ JSON.stringify(e2Detail.observed_facts, null, 2) }}</pre>
                </details>
              </div>
            </section>

            <!-- TAB 2: EVIDENCE & GROUNDING -->
            <section v-else-if="activeTab === 'evidence'" class="tab-stack">
              <div class="evidence-kpi-strip">
                <div class="mini-card">
                  <span class="mini-kicker">Reference Guidance</span>
                  <strong class="mini-val">{{ e2Detail.reference_guidance.length }}</strong>
                </div>
                <div class="mini-card">
                  <span class="mini-kicker">Graph Evidence in Request</span>
                  <strong class="mini-val">{{ e2Detail.graph_evidence.length }}</strong>
                </div>
                <div class="mini-card">
                  <span class="mini-kicker">Model-Cited Graph IDs</span>
                  <strong class="mini-val">
                    {{
                      e2Detail.response_recorded
                        ? `${e2Detail.llm_cited_graph_evidence_ids.length} (verified)`
                        : 'Not applicable (no response)'
                    }}
                  </strong>
                </div>
                <div class="mini-card">
                  <span class="mini-kicker">Behavioral Requirements</span>
                  <strong class="mini-val">{{ e2Detail.requirements.length }}</strong>
                </div>
                <div class="mini-card">
                  <span class="mini-kicker">Canonical Candidates</span>
                  <strong class="mini-val">{{ e2Detail.canonical_candidates.length }}</strong>
                </div>
              </div>

              <!-- 7.2 Graph Evidence Membership -->
              <div class="content-card">
                <h3 class="card-title"><Database class="w-4 h-4 text-[#4F67D8]" /> Graph Evidence in Model Request ({{ e2Detail.graph_evidence.length }})</h3>
                <p class="section-note">
                  Displays recorded membership in the model request payload. Request inclusion does not imply KG traversal topology or causal LLM reliance.
                </p>
                <div v-if="e2Detail.graph_evidence.length === 0" class="muted-note">
                  Zero graph evidence entries were included in the model request.
                </div>
                <div v-else class="graph-cards-grid">
                  <div v-for="(g, i) in e2Detail.graph_evidence" :key="g.alias || i" class="graph-member-card">
                    <div class="flex items-center justify-between gap-2">
                      <span class="mono-pill">{{ g.alias || `G0${i + 1}` }}</span>
                      <span
                        class="citation-pill"
                        :class="e2Detail.llm_cited_graph_evidence_ids.includes(g.node_id || g.alias) ? 'cit-yes' : 'cit-no'"
                      >
                        {{
                          e2Detail.llm_cited_graph_evidence_ids.includes(g.node_id || g.alias)
                            ? 'Cited by Model'
                            : 'In Request (Not Cited)'
                        }}
                      </span>
                    </div>
                    <div class="mt-2 font-semibold text-xs text-[#303F69]">{{ g.node_id || g.record_id || '—' }}</div>
                    <div class="text-xs text-[#64748B]">Kind: {{ g.record_kind || 'Not recorded' }}</div>
                    <p v-if="g.description" class="text-xs text-[#475569] mt-1">{{ g.description }}</p>
                  </div>
                </div>
              </div>

              <!-- 7.3 Reference Guidance Registry -->
              <div class="content-card">
                <div class="flex flex-wrap justify-between items-center gap-2 mb-3">
                  <h3 class="card-title mb-0">Reference Guidance Registry ({{ filteredReferenceGuidance.length }} / {{ e2Detail.reference_guidance.length }})</h3>
                  <div v-if="e2Detail.reference_guidance.length > 3" class="search-box-wrap">
                    <Search class="w-3.5 h-3.5 text-[#64748B]" />
                    <input
                      v-model="refSearch"
                      type="text"
                      class="mini-search-input"
                      placeholder="Filter references…"
                      aria-label="Filter reference guidance"
                    />
                  </div>
                </div>
                <div v-if="filteredReferenceGuidance.length === 0" class="muted-note">No matching reference guidance entries.</div>
                <div v-else class="ref-cards-stack">
                  <div v-for="(refItem, idx) in filteredReferenceGuidance" :key="refItem.evidence_id || idx" class="ref-item-card">
                    <div class="ref-item-head">
                      <div class="flex items-center gap-2 flex-wrap">
                        <span class="mono-pill">{{ refItem.reference_alias || `R${idx + 1}` }}</span>
                        <span class="role-pill">{{ refItem.record_kind || 'reference' }}</span>
                        <span v-if="refItem.rank" class="rank-pill">Rank #{{ refItem.rank }}</span>
                      </div>
                      <span class="origin-pill">{{ refItem.retrieval_origin || 'ORIGIN_NOT_RECORDED' }}</span>
                    </div>
                    <div class="ref-id-line">{{ refItem.evidence_id }}</div>
                    <p v-if="refItem.supporting_span" class="ref-excerpt">{{ refItem.supporting_span }}</p>
                  </div>
                </div>
              </div>

              <!-- 7.4 Behavioral Requirements -->
              <div class="content-card">
                <h3 class="card-title">Behavioral Requirements ({{ e2Detail.requirements.length }})</h3>
                <div v-if="e2Detail.requirements.length === 0" class="muted-note">No behavioral requirements recorded.</div>
                <div v-else class="req-cards-grid">
                  <div v-for="req in e2Detail.requirements" :key="req.requirement_id" class="req-card">
                    <div class="flex items-center justify-between gap-2 flex-wrap mb-1">
                      <span class="mono-pill">{{ req.requirement_id }}</span>
                      <span class="role-pill">{{ req.role }} · {{ req.modality || 'REQUIRED' }}</span>
                    </div>
                    <div class="text-xs font-semibold text-[#303F69] mt-1 wrap-anywhere">Span: {{ req.source_text_span || '—' }}</div>
                    <div class="text-xs font-mono text-[#475569] mt-1 wrap-anywhere">{{ req.expected_telemetry_semantics || '—' }}</div>
                    <div class="text-xs text-[#64748B] mt-1 wrap-anywhere">
                      Observations: {{ (req.observed_evidence_refs || []).join(', ') || 'None' }}
                    </div>
                    <div v-if="reqSupportById[req.requirement_id]" class="req-support-footer">
                      <span
                        class="sel-pill"
                        :class="reqSupportById[req.requirement_id].support_classification === 'SUPPORTED' ? 'sel-yes' : 'sel-no'"
                      >
                        {{ reqSupportById[req.requirement_id].support_classification || 'UNRECORDED' }}
                      </span>
                      <span v-if="(reqSupportById[req.requirement_id].candidate_aliases || []).length" class="mono-id">
                        Aliases: {{ reqSupportById[req.requirement_id].candidate_aliases.join(', ') }}
                      </span>
                    </div>
                  </div>
                </div>
              </div>

              <!-- 7.5 Candidate Registry Table -->
              <div class="content-card">
                <h3 class="card-title">Canonical Candidate Registry ({{ e2Detail.canonical_candidates.length }})</h3>
                <div v-if="e2Detail.canonical_candidates.length === 0" class="muted-note">No canonical candidates constructed.</div>
                <div v-else class="overflow-x-auto">
                  <table class="data-table">
                    <thead>
                      <tr>
                        <th>Candidate / Alias</th>
                        <th>Field</th>
                        <th>Operator</th>
                        <th>Value</th>
                        <th>Origin / Refs</th>
                        <th>Model &amp; Compilation State</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr v-for="c in e2Detail.canonical_candidates" :key="c.canonical_candidate_id">
                        <td class="mono-id">
                          <div class="flex items-center gap-1 flex-wrap">
                            <span>{{ c.canonical_candidate_id }}</span>
                            <button type="button" class="copy-mini-btn" @click="copyText(c.canonical_candidate_id, c.canonical_candidate_id)">
                              <Check v-if="copiedKey === c.canonical_candidate_id" class="w-3 h-3 text-emerald-600" />
                              <Copy v-else class="w-3 h-3" />
                            </button>
                          </div>
                          <div v-if="getCandidateAliasesForCanon(c).length > 0" class="text-[11px] text-[#4F67D8] font-semibold mt-0.5">
                            Alias: {{ getCandidateAliasesForCanon(c).join(', ') }}
                          </div>
                        </td>
                        <td class="mono-id">{{ c.field }}</td>
                        <td class="mono-id">{{ c.operator }}</td>
                        <td class="wrap-cell mono-id">{{ c.value }}</td>
                        <td>
                          <span class="role-pill">{{ c.has_graph_support ? 'FLAT + GRAPH' : 'FLAT' }}</span>
                          <div class="text-[11px] text-[#64748B] mt-1">
                            {{ (c.supporting_reference_ids || []).length }} refs
                          </div>
                        </td>
                        <td>
                          <div class="flex flex-col gap-1 items-start">
                            <span
                              v-if="modelSelectedCanonSet.has(c.canonical_candidate_id)"
                              class="sel-pill sel-yes"
                            >
                              Selected by Historical Model
                            </span>
                            <span
                              v-else-if="e2Detail.response_recorded"
                              class="sel-pill sel-no"
                            >
                              Not Selected by Model
                            </span>
                            <span v-else class="sel-pill sel-no">
                              Selection Not Recorded
                            </span>
                            <span
                              v-if="compiledCanonSet.has(c.canonical_candidate_id)"
                              class="sel-pill sel-compiled"
                            >
                              Compiled Predicate
                            </span>
                          </div>
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </div>

              <!-- 7.6 Requirement-to-Candidate Mapping -->
              <div class="content-card">
                <h3 class="card-title">Requirement-to-Candidate Mapping</h3>
                <div v-if="reqToCandEntries.length === 0" class="muted-note">
                  No explicit requirement-to-candidate support matrix was persisted in the frozen request payload.
                </div>
                <div v-else class="overflow-x-auto">
                  <table class="data-table">
                    <thead>
                      <tr>
                        <th>Requirement</th>
                        <th>Role / Modality</th>
                        <th>Support Classification</th>
                        <th>Supporting Candidate Aliases</th>
                        <th>Parent-Path-Only</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr v-for="(entry, idx) in reqToCandEntries" :key="entry.requirement_id || idx">
                        <td class="mono-id font-semibold">{{ entry.requirement_id }}</td>
                        <td>{{ entry.role || '—' }} · {{ entry.modality || '—' }}</td>
                        <td>
                          <span
                            class="sel-pill"
                            :class="entry.support_classification === 'SUPPORTED' ? 'sel-yes' : 'sel-no'"
                          >
                            {{ entry.support_classification || 'UNRECORDED' }}
                          </span>
                        </td>
                        <td>
                          <div v-if="(entry.candidate_aliases || []).length === 0" class="text-xs text-[#64748B]">None</div>
                          <div v-else class="flex flex-col gap-1">
                            <div v-for="al in entry.candidate_aliases" :key="al" class="text-xs">
                              <span class="mono-pill">{{ al }}</span>
                              <span class="ml-1.5 font-mono text-[#303F69]">{{ resolveAliasDetails(al).label }}</span>
                            </div>
                          </div>
                        </td>
                        <td class="mono-id">
                          {{ (entry.parent_path_only_candidates || []).join(', ') || 'None' }}
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </div>

              <details class="tech-details-box">
                <summary>Technical Details: Raw Evidence, Requirements, Mappings &amp; Candidates JSON</summary>
                <pre class="light-pre mt-2">{{ JSON.stringify({ graph_evidence: e2Detail.graph_evidence, requirements: e2Detail.requirements, requirement_to_candidate_support: e2Detail.requirement_to_candidate_support, canonical_candidates: e2Detail.canonical_candidates }, null, 2) }}</pre>
              </details>
            </section>

            <!-- TAB 3: RULE & VERIFICATION -->
            <section v-else-if="activeTab === 'rule'" class="tab-stack">
              <!-- 8.1 Detection Logic Visualization -->
              <div class="content-card">
                <h3 class="card-title"><FileCode class="w-4 h-4 text-[#4F67D8]" /> Detection Logic Structure</h3>
                <div v-if="specConditions.length === 0" class="muted-note">
                  No compiled detection specification was produced ({{ e2Detail.abstention_reason || e2Detail.overall_status }}).
                </div>
                <template v-else>
                  <div v-if="parsedCondition.ok && astFormattedExpression" class="ast-expression-box" data-testid="boolean-ast-expression">
                    <div class="text-xs font-semibold text-[#64748B] mb-1">Faithful Boolean Logic Expression</div>
                    <div class="ast-expr-text">{{ astFormattedExpression }}</div>
                  </div>
                  <div v-else-if="parsedCondition.raw" class="notice-banner mb-3" data-testid="boolean-fallback-notice">
                    Complex or non-standard Sigma condition — displaying individual predicates and the exact condition expression without simplifying Boolean grouping.
                  </div>

                  <div class="logic-flow-stack">
                    <div v-for="(cond, idx) in specConditions" :key="cond.selection_id || idx" class="logic-predicate-card">
                      <span class="mono-pill">{{ cond.selection_id || `PRED-${idx + 1}` }}</span>
                      <span class="logic-field">{{ cond.field }}</span>
                      <span class="logic-op">{{ cond.operator }}</span>
                      <code class="logic-val">{{ cond.value }}</code>
                    </div>
                  </div>
                  <div v-if="e2Detail.final_spec_dict?.condition" class="condition-bar mt-3">
                    <span>Exact Condition:</span>
                    <code class="wrap-anywhere">{{ e2Detail.final_spec_dict.condition }}</code>
                  </div>
                </template>
              </div>

              <!-- 8.2 Historical Model & Verification -->
              <div class="content-card">
                <h3 class="card-title"><ShieldCheck class="w-4 h-4 text-[#4F67D8]" /> Historical Model &amp; Verification</h3>
                <div class="notice-banner mb-3">
                  Recorded historical experiment execution from frozen E2 M3 closure (0 new live Ollama calls in this modal).
                </div>
                <div class="verif-three-col">
                  <div class="meta-tile"><span class="tile-k">Model Identity</span><strong class="mono-id wrap-anywhere">{{ e2Detail.provider_model || 'Not recorded' }}</strong></div>
                  <div class="meta-tile"><span class="tile-k">Historical Dispatch Action</span><strong class="mono-id wrap-anywhere">{{ e2Detail.dispatch_action || 'Not recorded' }}</strong></div>
                  <div class="meta-tile"><span class="tile-k">Response Availability</span><strong>{{ e2Detail.response_recorded ? 'Recorded' : (e2Detail.abstained ? 'Not Applicable (Preflight Abstention)' : 'Missing / Failed') }}</strong></div>
                  <div class="meta-tile"><span class="tile-k">Inference Latency</span><strong>{{ e2Detail.inference_latency_seconds != null ? `${e2Detail.inference_latency_seconds.toFixed(2)}s` : 'Not recorded' }}</strong></div>
                  <div class="meta-tile"><span class="tile-k">C0 Structural Check</span><strong>{{ e2Detail.c0_accepted === null || e2Detail.c0_accepted === undefined ? 'Not applicable' : e2Detail.c0_accepted ? 'Accepted' : 'Rejected' }}</strong></div>
                  <div class="meta-tile">
                    <span class="tile-k">Behavioral Verification</span>
                    <strong class="wrap-anywhere">{{ readableBehavioralStatus(e2Detail.behavioral_verification?.behavioral_status, e2Detail.abstained) }}</strong>
                    <span v-if="e2Detail.behavioral_verification?.behavioral_status" class="text-[11px] font-mono text-[#64748B] wrap-anywhere">
                      {{ e2Detail.behavioral_verification.behavioral_status }}
                    </span>
                  </div>
                </div>
                <div v-if="e2Detail.errors && e2Detail.errors.length > 0" class="error-list-box mt-3">
                  <strong>Recorded Errors:</strong> {{ e2Detail.errors.join('; ') }}
                </div>
              </div>

              <!-- 8.3 Semantic Assessment -->
              <div class="content-card">
                <h3 class="card-title">Provisional Semantic Assessment</h3>
                <div class="facts-meta-grid">
                  <div class="meta-tile"><span class="tile-k">Provisional Alignment</span><strong>{{ readableAlignment(e2Detail.provisional_alignment, e2Detail.abstained) }}</strong></div>
                  <div class="meta-tile"><span class="tile-k">Provisional Scope</span><strong>{{ readableScope(e2Detail.provisional_scope, e2Detail.abstained) }}</strong></div>
                </div>
                <p class="section-note mt-3">
                  Provisional semantic assessments are researcher-annotated preliminary findings; successful compilation does not establish complete behavioral coverage.
                </p>
              </div>

              <!-- 8.4 Compiled Sigma Artifact -->
              <div class="content-card">
                <div class="flex flex-wrap justify-between items-center gap-2 mb-3">
                  <h3 class="card-title mb-0">Compiled Sigma Artifact</h3>
                  <div v-if="e2Detail.sigma_yaml" class="flex items-center gap-2">
                    <span class="role-pill">YAML Level: {{ parsedYamlMeta.level }}</span>
                    <span class="role-pill">YAML Status: {{ parsedYamlMeta.status }}</span>
                  </div>
                </div>
                <CodeViewer
                  v-if="e2Detail.sigma_yaml"
                  :content="e2Detail.sigma_yaml"
                  language="yaml"
                  :file-name="`${e2Detail.case_id}.yml`"
                />
                <div v-else class="notice-banner">
                  No Sigma YAML was compiled ({{ e2Detail.abstention_reason || e2Detail.overall_status }}).
                </div>
              </div>
            </section>

            <!-- TAB 4: EVALUATION -->
            <section v-else-if="activeTab === 'evaluation'" class="tab-stack">
              <!-- 9.1 Population & Coverage -->
              <div class="evidence-kpi-strip">
                <div class="mini-card">
                  <span class="mini-kicker">Total Ledger Events</span>
                  <strong class="mini-val">{{ evalStats.total }}</strong>
                </div>
                <div class="mini-card">
                  <span class="mini-kicker">Determinate Events</span>
                  <strong class="mini-val">{{ evalStats.determinate }}</strong>
                </div>
                <div class="mini-card">
                  <span class="mini-kicker">Non-Determinate / Skipped</span>
                  <strong class="mini-val">{{ evalStats.nonDeterminate }}</strong>
                </div>
                <div class="mini-card">
                  <span class="mini-kicker">Determinate Coverage</span>
                  <strong class="mini-val">{{ evalStats.total > 0 ? `${evalStats.determinate} / ${evalStats.total}` : '0 / 0' }}</strong>
                </div>
                <div class="mini-card">
                  <span class="mini-kicker">Evaluation Population</span>
                  <strong class="mini-val">FROZEN_E2_SIED_V1</strong>
                </div>
              </div>

              <!-- 9.2 Confusion Matrix & 9.3 Metrics -->
              <div class="two-col-grid">
                <div class="content-card">
                  <h3 class="card-title">2×2 Confusion Matrix</h3>
                  <div v-if="!evalStats.hasDeterminate" class="notice-banner">
                    Unavailable (NON_DETERMINATE_ONLY) — no determinate event outcomes were recorded. Zero-valued confusion cells are suppressed.
                  </div>
                  <table v-else class="cm-table">
                    <thead>
                      <tr>
                        <th></th>
                        <th>Predicted Positive</th>
                        <th>Predicted Negative</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr>
                        <th>Actual Positive</th>
                        <td class="cm-cell cm-tp"><span>TP</span><strong>{{ evalStats.tp }}</strong></td>
                        <td class="cm-cell cm-fn"><span>FN</span><strong>{{ evalStats.fn }}</strong></td>
                      </tr>
                      <tr>
                        <th>Actual Negative</th>
                        <td class="cm-cell cm-fp"><span>FP</span><strong>{{ evalStats.fp }}</strong></td>
                        <td class="cm-cell cm-tn"><span>TN</span><strong>{{ evalStats.tn }}</strong></td>
                      </tr>
                    </tbody>
                  </table>
                </div>

                <div class="content-card">
                  <h3 class="card-title">Eligible Detection Metrics</h3>
                  <div class="metrics-list">
                    <div class="metric-row">
                      <div><strong>Precision</strong><div class="text-xs text-[#64748B]">{{ evalStats.precisionNote }}</div></div>
                      <span class="mono-val">{{ evalStats.precision ?? 'N/A' }}</span>
                    </div>
                    <div class="metric-row">
                      <div><strong>Recall</strong><div class="text-xs text-[#64748B]">{{ evalStats.recallNote }}</div></div>
                      <span class="mono-val">{{ evalStats.recall ?? 'N/A' }}</span>
                    </div>
                    <div class="metric-row">
                      <div><strong>F1 Score</strong><div class="text-xs text-[#64748B]">{{ evalStats.f1Note }}</div></div>
                      <span class="mono-val">{{ evalStats.f1 ?? 'N/A' }}</span>
                    </div>
                    <div class="metric-row">
                      <div><strong>False Positive Rate</strong><div class="text-xs text-[#64748B]">{{ evalStats.fprNote }}</div></div>
                      <span class="mono-val">{{ evalStats.fpr ?? 'N/A' }}</span>
                    </div>
                  </div>
                </div>
              </div>

              <!-- 9.4 Event-level Evidence -->
              <div class="content-card">
                <h3 class="card-title">Event-Level SIED Ledger ({{ e2Detail.sied_events.length }})</h3>
                <div v-if="e2Detail.sied_events.length === 0" class="muted-note">No SIED ledger events recorded for this case.</div>
                <div v-else class="overflow-x-auto">
                  <table class="data-table">
                    <thead>
                      <tr>
                        <th>Event UID</th>
                        <th>Ground-Truth Label</th>
                        <th>Variant Kind</th>
                        <th>Replay Outcome</th>
                        <th>Classification</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr v-for="ev in e2Detail.sied_events" :key="ev.event_uid">
                        <td class="mono-id">{{ ev.event_uid }}</td>
                        <td>{{ ev.final_label }}</td>
                        <td>{{ ev.final_variant_kind }}</td>
                        <td>{{ ev.replay_status }}</td>
                        <td><StatusBadge :status="ev.reconciled_outcome" size="sm" /></td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </div>

              <!-- 9.5 Interpretation -->
              <div class="content-card">
                <h3 class="card-title">Evidence-Grounded Interpretation</h3>
                <p class="text-xs text-[#475569] leading-relaxed">
                  <template v-if="!evalStats.hasDeterminate">
                    All recorded ledger events for this case are non-determinate or skipped. No attack detection effectiveness or false-positive rate can be derived.
                  </template>
                  <template v-else-if="(evalStats.tp || 0) + (evalStats.fn || 0) === 0">
                    No determinate positive attack events exist in this case's ledger ({{ evalStats.tn }} TN, {{ evalStats.fp }} FP, {{ evalStats.nonDeterminate }} non-determinate). Attack detection effectiveness cannot be claimed from negative-only events.
                  </template>
                  <template v-else>
                    Recorded determinate outcomes across {{ evalStats.determinate }} / {{ evalStats.total }} events: TP={{ evalStats.tp }}, FP={{ evalStats.fp }}, TN={{ evalStats.tn }}, FN={{ evalStats.fn }}. These frozen SIED counts are strictly separate from operational Run 003 application evaluation.
                  </template>
                </p>
              </div>
            </section>

            <!-- TAB 5: ARTIFACTS & REPRODUCIBILITY -->
            <section v-else-if="activeTab === 'artifacts'" class="tab-stack">
              <div class="content-card">
                <h3 class="card-title">Authoritative Artifact Registry</h3>
                <div class="overflow-x-auto">
                  <table class="data-table">
                    <thead>
                      <tr>
                        <th>Artifact</th>
                        <th>Type</th>
                        <th>Availability</th>
                        <th>Recorded Digest (SHA-256)</th>
                        <th>Integrity Status</th>
                        <th>Inspect</th>
                      </tr>
                    </thead>
                    <tbody>
                      <template v-for="art in artifactRows" :key="art.artifact_id">
                        <tr>
                          <td class="font-semibold text-[#303F69]">{{ art.name }}</td>
                          <td class="mono-id">{{ art.artifact_type }}</td>
                          <td>{{ art.available ? 'Available' : 'Not Recorded' }}</td>
                          <td class="mono-id">
                            <div v-if="art.sha256" class="flex items-center gap-1.5">
                              <span :title="art.sha256">{{ String(art.sha256).slice(0, 16) }}…</span>
                              <button type="button" class="copy-mini-btn" @click="copyText(`art-${art.artifact_id}`, art.sha256)">
                                <Check v-if="copiedKey === `art-${art.artifact_id}`" class="w-3 h-3 text-emerald-600" />
                                <Copy v-else class="w-3 h-3" />
                              </button>
                            </div>
                            <span v-else class="text-[#64748B]">—</span>
                          </td>
                          <td>
                            <span
                              class="sel-pill"
                              :class="art.integrity_status === 'VERIFIED_SHA256' ? 'sel-yes' : 'sel-no'"
                            >
                              {{ art.integrity_status }}
                            </span>
                          </td>
                          <td>
                            <SecondaryButton
                              v-if="getInspectableArtifactContent(art.artifact_id)"
                              size="sm"
                              @click="toggleArtifactInspect(art.artifact_id)"
                            >
                              {{ expandedArtifactId === art.artifact_id ? 'Hide Summary' : 'Inspect Extracted Summary' }}
                            </SecondaryButton>
                            <span v-else class="text-xs text-[#64748B]">Digest verified</span>
                          </td>
                        </tr>
                        <tr v-if="expandedArtifactId === art.artifact_id && getInspectableArtifactContent(art.artifact_id)">
                          <td colspan="6">
                            <pre class="light-pre">{{ getInspectableArtifactContent(art.artifact_id) }}</pre>
                          </td>
                        </tr>
                      </template>
                    </tbody>
                  </table>
                </div>
              </div>

              <div class="content-card">
                <h3 class="card-title">Case Provenance &amp; Cohort Limitations</h3>
                <div class="facts-meta-grid mb-3">
                  <div class="meta-tile"><span class="tile-k">Methodology</span><strong class="mono-id">{{ e2Detail.methodology_version }}</strong></div>
                  <div class="meta-tile"><span class="tile-k">Execution Mode</span><strong class="mono-id">{{ e2Detail.execution_mode }}</strong></div>
                  <div class="meta-tile"><span class="tile-k">Governance Decision</span><strong>RETAIN_E2_WITH_EXPLICIT_LIMITS</strong></div>
                </div>
                <ul v-if="e2Detail.limitations.length > 0" class="lim-list">
                  <li v-for="(lim, i) in e2Detail.limitations" :key="i">{{ lim }}</li>
                </ul>
              </div>

              <details class="tech-details-box">
                <summary>Technical Details: Full Artifact Paths &amp; Raw Metadata</summary>
                <pre class="light-pre mt-2">{{ JSON.stringify(e2Detail.artifact_hashes, null, 2) }}</pre>
              </details>
            </section>
          </template>

          <!-- LEGACY FROZEN DEMO COHORT CONTENT -->
          <template v-else-if="cohort === 'legacy' && legacyDetail">
            <section v-if="activeTab === 'overview'" class="tab-stack">
              <div class="content-card">
                <h3 class="card-title">Historical APP-4.4D Case Overview</h3>
                <p v-if="legacyDetail.threat_behavior" class="incident-desc">{{ legacyDetail.threat_behavior }}</p>
                <div class="facts-meta-grid">
                  <div class="meta-tile"><span class="tile-k">Case ID</span><strong class="mono-id">{{ legacyDetail.case_id }}</strong></div>
                  <div class="meta-tile"><span class="tile-k">Ticket ID</span><strong class="mono-id">{{ legacyDetail.ticket_id }}</strong></div>
                  <div class="meta-tile"><span class="tile-k">Logical Rule ID</span><strong class="mono-id">{{ legacyDetail.logical_rule_id }}</strong></div>
                  <div class="meta-tile"><span class="tile-k">Checkpoint</span><strong class="mono-id">{{ legacyDetail.research_checkpoint }}</strong></div>
                </div>
              </div>
            </section>
            <section v-else-if="activeTab === 'evidence'" class="tab-stack">
              <div class="notice-banner mb-3">
                Historical APP-4.4D demonstration case — E2 candidate registries and behavioral requirement bundles are not applicable to this cohort.
              </div>
              <FrozenResearchEvidencePanel :case-id="legacyDetail.case_id" />
            </section>
            <section v-else-if="activeTab === 'rule'" class="tab-stack">
              <div class="content-card">
                <h3 class="card-title">Historical Generation &amp; Rule References</h3>
                <div class="facts-meta-grid">
                  <div class="meta-tile"><span class="tile-k">Architecture</span><strong class="mono-id">{{ legacyDetail.generation_architecture }}</strong></div>
                  <div class="meta-tile"><span class="tile-k">Generation Run ID</span><strong class="mono-id">{{ legacyDetail.generation_run_id || 'Not projected' }}</strong></div>
                  <div class="meta-tile"><span class="tile-k">Rule ID</span><strong class="mono-id">{{ legacyDetail.rule_id || 'Not projected' }}</strong></div>
                </div>
              </div>
            </section>
            <section v-else-if="activeTab === 'evaluation'" class="tab-stack">
              <div class="content-card">
                <h3 class="card-title">Historical Replay &amp; Evaluation Status</h3>
                <div class="facts-meta-grid">
                  <div class="meta-tile"><span class="tile-k">Replay Status</span><strong>{{ legacyDetail.replay_status || 'Not recorded' }}</strong></div>
                  <div class="meta-tile"><span class="tile-k">Evaluation Status</span><strong>{{ legacyDetail.evaluation_status || 'Not recorded' }}</strong></div>
                </div>
              </div>
            </section>
            <section v-else-if="activeTab === 'artifacts'" class="tab-stack">
              <div class="content-card">
                <h3 class="card-title">Historical CTI Sources &amp; Limitations</h3>
                <ul class="lim-list">
                  <li v-for="(s, i) in legacyDetail.cti_sources" :key="`s-${i}`">{{ s }}</li>
                  <li v-for="(l, i) in legacyDetail.known_scientific_limitations" :key="`l-${i}`">{{ l }}</li>
                </ul>
              </div>
            </section>
          </template>
        </main>

        <!-- 5. Fixed Modal Footer -->
        <footer class="modal-footer">
          <div class="footer-nav-group">
            <SecondaryButton
              size="sm"
              :disabled="!hasPrev"
              data-testid="modal-prev-case"
              @click="goPrev"
            >
              <span class="btn-inline-content">
                <ChevronLeft class="w-4 h-4" />
                <span>Previous Case</span>
              </span>
            </SecondaryButton>
            <span class="position-indicator" data-testid="modal-case-position">
              <template v-if="currentIndex >= 0">
                Case {{ currentIndex + 1 }} of {{ cohortIds.length }}
              </template>
              <template v-else>
                Case outside current filter
              </template>
            </span>
            <SecondaryButton
              size="sm"
              :disabled="!hasNext"
              data-testid="modal-next-case"
              @click="goNext"
            >
              <span class="btn-inline-content">
                <span>Next Case</span>
                <ChevronRight class="w-4 h-4" />
              </span>
            </SecondaryButton>
          </div>
          <PrimaryButton size="sm" data-testid="modal-close-footer" @click="emit('close')">
            Close Details
          </PrimaryButton>
        </footer>
      </div>
    </div>
  </Teleport>
</template>

<style scoped>
.case-modal-backdrop {
  position: fixed;
  inset: 0;
  z-index: 60;
  background: rgba(15, 23, 42, 0.45);
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 16px;
}

.case-modal-shell {
  width: min(95vw, 1440px);
  height: 92dvh;
  background: #ffffff;
  border: 1px solid #b4c4f0;
  border-radius: 14px;
  box-shadow: 0 20px 50px rgba(30, 41, 59, 0.22);
  display: flex;
  flex-direction: column;
  overflow: hidden;
  color: #475569;
  font-size: 13.5px;
}

@media (max-width: 768px) {
  .case-modal-backdrop {
    padding: 0;
  }
  .case-modal-shell {
    width: 100vw;
    height: 100dvh;
    border-radius: 0;
  }
}

.modal-header {
  padding: 16px 24px;
  border-bottom: 1px solid #dce3f5;
  background: #ffffff;
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 16px;
  flex-shrink: 0;
}

.header-badges {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 6px;
}

.cohort-badge,
.outcome-badge,
.readonly-badge {
  font-size: 11px;
  font-weight: 600;
  padding: 2px 8px;
  border-radius: 6px;
}

.cohort-badge {
  background: #e3e9ff;
  color: #303f69;
}

.outcome-badge {
  background: #ecfdf5;
  color: #065f46;
}

.readonly-badge {
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  color: #64748b;
}

.modal-title {
  margin: 0;
  font-size: 19px;
  font-weight: 700;
  color: #303f69;
}

.modal-submeta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-top: 4px;
  font-size: 12.5px;
  color: #64748b;
}

.mono-id {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 12px;
}

.close-icon-btn {
  border: 1px solid #dce3f5;
  background: #f5f7fd;
  color: #303f69;
  border-radius: 8px;
  width: 34px;
  height: 34px;
  display: flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
}

.close-icon-btn:hover {
  background: #e3e9ff;
}

.modal-summary-strip {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
  padding: 12px 24px;
  background: #f5f7fd;
  border-bottom: 1px solid #dce3f5;
  flex-shrink: 0;
}

@media (max-width: 900px) {
  .modal-summary-strip {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

.mini-card {
  background: #ffffff;
  border: 1px solid #dce3f5;
  border-radius: 10px;
  padding: 10px 12px;
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.mini-kicker {
  font-size: 11px;
  color: #64748b;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.03em;
}

.mini-val {
  font-size: 13.5px;
  color: #303f69;
  font-weight: 700;
}

.mini-sub {
  font-size: 11.5px;
  color: #64748b;
}

.sied-mini-pills {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}

.sied-chip {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 11px;
  padding: 2px 6px;
  border-radius: 5px;
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  color: #303f69;
}

.modal-tabs-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  padding: 10px 24px 0;
  background: #ffffff;
  border-bottom: 1px solid #dce3f5;
  flex-shrink: 0;
}

.modal-tab-btn {
  padding: 8px 14px;
  border: 1px solid transparent;
  border-bottom: none;
  border-radius: 8px 8px 0 0;
  background: transparent;
  color: #475569;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
}

.modal-tab-btn.active {
  background: #f0f3fc;
  border-color: #dce3f5;
  color: #4f67d8;
}

.modal-body {
  flex: 1;
  overflow-y: auto;
  overflow-x: hidden;
  padding: 20px 24px;
  background: #f0f3fc;
}

.content-card,
.req-card,
.meta-tile,
.graph-member-card,
.mini-card {
  min-width: 0;
}

.wrap-anywhere {
  overflow-wrap: anywhere;
  word-break: break-word;
}

.verif-three-col {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
}

@media (max-width: 1024px) {
  .verif-three-col {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 640px) {
  .verif-three-col {
    grid-template-columns: 1fr;
  }
}

.req-support-footer {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-top: 8px;
  padding-top: 8px;
  border-top: 1px solid #dce3f5;
}

.sel-compiled {
  background: #e3e9ff;
  color: #303f69;
}

.ast-expression-box {
  background: #f5f7fd;
  border: 1px solid #b4c4f0;
  border-radius: 8px;
  padding: 12px 14px;
  margin-bottom: 12px;
}

.ast-expr-text {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 12.5px;
  font-weight: 600;
  color: #303f69;
  overflow-wrap: anywhere;
}

.tab-question-banner {
  margin-bottom: 16px;
  font-size: 14px;
  font-weight: 600;
  color: #303f69;
}

.tab-stack {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.content-card {
  background: #ffffff;
  border: 1px solid #dce3f5;
  border-radius: 12px;
  padding: 20px;
}

.card-title {
  margin: 0 0 12px;
  font-size: 14.5px;
  font-weight: 700;
  color: #303f69;
  display: flex;
  align-items: center;
  gap: 8px;
}

.incident-desc {
  margin: 0 0 14px;
  padding: 12px 14px;
  border-radius: 8px;
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  color: #303f69;
  line-height: 1.5;
}

.facts-meta-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: 10px;
}

.meta-tile {
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  border-radius: 8px;
  padding: 10px 12px;
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.tile-k {
  font-size: 11px;
  color: #64748b;
  font-weight: 600;
}

.obs-cards-stack,
.ref-cards-stack {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.obs-card,
.ref-item-card,
.req-card,
.graph-member-card {
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  border-radius: 10px;
  padding: 14px;
}

.obs-card-head,
.ref-item-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  margin-bottom: 10px;
}

.mono-pill {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 11.5px;
  font-weight: 700;
  padding: 2px 8px;
  border-radius: 6px;
  background: #e3e9ff;
  color: #303f69;
}

.role-pill,
.rank-pill,
.origin-pill {
  font-size: 11px;
  font-weight: 600;
  padding: 2px 8px;
  border-radius: 6px;
  background: #ffffff;
  border: 1px solid #dce3f5;
  color: #475569;
}

.process-flow-box {
  background: #ffffff;
  border: 1px solid #b4c4f0;
  border-radius: 8px;
  padding: 12px;
  margin-bottom: 12px;
}

.flow-caption {
  font-size: 11px;
  font-weight: 600;
  color: #64748b;
  margin-bottom: 8px;
}

.process-chain {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
}

.proc-node {
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  border-radius: 8px;
  padding: 8px 12px;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.proc-node-target {
  background: #e3e9ff;
  border-color: #4f67d8;
}

.proc-label {
  font-size: 10.5px;
  font-weight: 700;
  color: #64748b;
  text-transform: uppercase;
}

.proc-val {
  font-size: 12px;
  color: #303f69;
  word-break: break-all;
}

.fields-grid {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.field-row {
  background: #ffffff;
  border: 1px solid #dce3f5;
  border-radius: 8px;
  padding: 10px 12px;
}

.field-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 4px;
}

.field-name {
  font-size: 11.5px;
  font-weight: 700;
  color: #303f69;
}

.field-value {
  display: block;
  font-size: 12px;
  color: #475569;
  white-space: pre-wrap;
  word-break: break-word;
}

.copy-mini-btn {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  border: 1px solid #dce3f5;
  background: #f5f7fd;
  border-radius: 5px;
  padding: 2px 6px;
  font-size: 11px;
  color: #475569;
  cursor: pointer;
}

.evidence-kpi-strip {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 12px;
}

@media (max-width: 1024px) {
  .evidence-kpi-strip {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

.graph-cards-grid,
.req-cards-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
  gap: 12px;
}

.citation-pill {
  font-size: 11px;
  font-weight: 600;
  padding: 2px 7px;
  border-radius: 6px;
}

.cit-yes {
  background: #ecfdf5;
  color: #065f46;
}

.cit-no {
  background: #f1f5f9;
  color: #475569;
}

.search-box-wrap {
  display: flex;
  align-items: center;
  gap: 6px;
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  border-radius: 8px;
  padding: 4px 10px;
}

.mini-search-input {
  border: none;
  background: transparent;
  font-size: 12.5px;
  color: #303f69;
  outline: none;
}

.ref-id-line {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 11.5px;
  color: #64748b;
  word-break: break-all;
}

.ref-excerpt {
  margin: 6px 0 0;
  font-size: 12.5px;
  color: #303f69;
  line-height: 1.5;
}

.data-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12.5px;
}

.data-table th {
  text-align: left;
  padding: 10px 12px;
  background: #f5f7fd;
  border-bottom: 1px solid #dce3f5;
  color: #303f69;
  font-weight: 700;
}

.data-table td {
  padding: 10px 12px;
  border-bottom: 1px solid #f1f5f9;
  vertical-align: top;
}

.wrap-cell {
  white-space: normal;
  word-break: break-word;
  max-width: 300px;
}

.sel-pill {
  display: inline-block;
  font-size: 11px;
  font-weight: 600;
  padding: 2px 8px;
  border-radius: 999px;
}

.sel-yes {
  background: #ecfdf5;
  color: #065f46;
}

.sel-no {
  background: #f1f5f9;
  color: #475569;
}

.logic-flow-stack {
  display: flex;
  flex-direction: column;
  align-items: stretch;
  gap: 8px;
}

.logic-predicate-card {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  border-radius: 8px;
  padding: 10px 14px;
}

.logic-field {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-weight: 700;
  color: #303f69;
}

.logic-op {
  font-size: 11.5px;
  font-weight: 700;
  padding: 2px 7px;
  border-radius: 5px;
  background: #ffffff;
  border: 1px solid #dce3f5;
  color: #4f67d8;
}

.logic-val {
  font-size: 12.5px;
  color: #303f69;
  word-break: break-all;
}

.logic-joiner {
  align-self: center;
  font-size: 11.5px;
  font-weight: 700;
  padding: 2px 10px;
  border-radius: 999px;
  background: #e3e9ff;
  color: #303f69;
}

.condition-bar {
  padding: 10px 12px;
  border-radius: 8px;
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  font-size: 12px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.two-col-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 16px;
}

@media (max-width: 900px) {
  .two-col-grid {
    grid-template-columns: 1fr;
  }
}

.cm-table {
  width: 100%;
  border-collapse: separate;
  border-spacing: 6px;
  font-size: 12px;
}

.cm-table th {
  color: #64748b;
  font-weight: 600;
  text-align: center;
  padding: 6px;
}

.cm-cell {
  border-radius: 8px;
  padding: 12px;
  text-align: center;
  border: 1px solid #dce3f5;
}

.cm-cell span {
  display: block;
  font-size: 11px;
  font-weight: 700;
}

.cm-cell strong {
  font-size: 20px;
  color: #303f69;
}

.cm-tp,
.cm-tn {
  background: #ecfdf5;
  border-color: #a7f3d0;
}

.cm-fp,
.cm-fn {
  background: #fef2f2;
  border-color: #fecaca;
}

.metrics-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.metric-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 10px 12px;
  border-radius: 8px;
  background: #f5f7fd;
  border: 1px solid #dce3f5;
}

.mono-val {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 14px;
  font-weight: 700;
  color: #303f69;
}

.section-note,
.notice-banner {
  margin: 0 0 10px;
  padding: 10px 12px;
  border-radius: 8px;
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  font-size: 12.5px;
  color: #475569;
}

.error-list-box {
  padding: 10px 12px;
  border-radius: 8px;
  background: #fef2f2;
  border: 1px solid #fecaca;
  color: #991b1b;
  font-size: 12px;
}

.muted-note {
  font-size: 12.5px;
  color: #64748b;
}

.tech-details-box {
  background: #ffffff;
  border: 1px solid #dce3f5;
  border-radius: 10px;
  padding: 12px 16px;
  font-size: 12.5px;
}

.tech-details-box summary {
  cursor: pointer;
  font-weight: 600;
  color: #303f69;
}

.light-pre {
  margin: 0;
  padding: 12px;
  border-radius: 8px;
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  color: #303f69;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 11.5px;
  overflow-x: auto;
  max-height: 320px;
}

.lim-list {
  margin: 0;
  padding-left: 18px;
  font-size: 12.5px;
  color: #475569;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.modal-footer {
  padding: 12px 24px;
  border-top: 1px solid #dce3f5;
  background: #ffffff;
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  flex-shrink: 0;
}

.footer-nav-group {
  display: flex;
  align-items: center;
  gap: 10px;
}

.btn-inline-content {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.position-indicator {
  font-size: 12.5px;
  font-weight: 600;
  color: #475569;
}
</style>
