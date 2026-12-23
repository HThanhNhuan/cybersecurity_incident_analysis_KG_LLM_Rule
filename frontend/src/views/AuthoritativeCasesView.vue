<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import { useRouter, useRoute } from 'vue-router';
import {
  ShieldCheck,
  RotateCw,
  PlayCircle,
  Cpu,
  FileCode,
  Layers,
  AlertTriangle,
  Inbox,
  ExternalLink,
  BookOpen,
  Search,
  Table2,
  LayoutGrid,
  X,
} from 'lucide-vue-next';

import { useCasesStore } from '@/stores/cases';
import { caseService } from '@/services/caseService';
import type { FrozenE2CaseSummary } from '@/types/cases';
import StatusBadge from '@/components/common/StatusBadge.vue';
import PrimaryButton from '@/components/common/PrimaryButton.vue';
import SecondaryButton from '@/components/common/SecondaryButton.vue';
import LoadingSkeleton from '@/components/common/LoadingSkeleton.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import ErrorPanel from '@/components/common/ErrorPanel.vue';
import FrozenResearchEvidencePanel from '@/components/cases/FrozenResearchEvidencePanel.vue';
import BenchmarkCaseDetailModal, { type ModalTab } from '@/components/cases/BenchmarkCaseDetailModal.vue';

const router = useRouter();
const route = useRoute();
const casesStore = useCasesStore();

const CANONICAL_SLUG_MAP: Record<string, string> = {
  'case_01_powershell_encoded': 'case_01_powershell_encoded',
  'powershell-encoded': 'case_01_powershell_encoded',
  'case-01': 'case_01_powershell_encoded',
  'case_02_scheduled_task': 'case_02_scheduled_task',
  'scheduled-task': 'case_02_scheduled_task',
  'case-02': 'case_02_scheduled_task',
  'case_03_c2_network_connection': 'case_03_c2_network_connection',
  'c2-network-connection': 'case_03_c2_network_connection',
  'case-03': 'case_03_c2_network_connection',
};

const activeCohortTab = ref<'e2' | 'legacy'>('e2');
const e2Cases = ref<FrozenE2CaseSummary[]>([]);
const e2Loading = ref<boolean>(false);
const e2OpeningId = ref<string | null>(null);
const e2ListError = ref<string | null>(null);
const e2OpenError = ref<string | null>(null);

// E2 Registry Filters & View Mode
const searchQuery = ref('');
const outcomeFilter = ref<'ALL' | 'COMPILED' | 'ABSTAINED' | 'OTHER'>('ALL');
const roleFilter = ref<string>('ALL');
const logsourceFilter = ref<string>('ALL');
const viewMode = ref<'table' | 'cards'>('table');
const selectedE2CaseId = ref<string | null>(null);

// URL-backed Full-Screen Benchmark Case Detail Modal state
const modalOpen = ref(false);
const modalCohort = ref<'e2' | 'legacy'>('e2');
const modalCaseId = ref<string | null>(null);
const modalTab = ref<ModalTab>('overview');

const VALID_MODAL_TABS: readonly ModalTab[] = ['overview', 'evidence', 'rule', 'evaluation', 'artifacts'];

function parseModalTab(raw: unknown): ModalTab {
  if (typeof raw === 'string' && VALID_MODAL_TABS.includes(raw as ModalTab)) {
    return raw as ModalTab;
  }
  return 'overview';
}

function syncModalFromQuery(): void {
  const qCohort = route.query.cohort === 'legacy' ? 'legacy' : 'e2';
  const qCase = typeof route.query.case === 'string' && route.query.case.trim() ? route.query.case.trim() : null;
  const qTab = parseModalTab(route.query.tab);

  if (route.query.cohort === 'legacy' || route.query.cohort === 'e2') {
    activeCohortTab.value = qCohort;
  }

  if (qCase) {
    modalCohort.value = qCohort;
    modalCaseId.value = qCase;
    modalTab.value = qTab;
    modalOpen.value = true;
    if (qCohort === 'e2') {
      selectedE2CaseId.value = qCase;
    } else if (casesStore.selectedCaseId !== qCase) {
      casesStore.selectCase(qCase);
    }
  } else {
    modalOpen.value = false;
    modalCaseId.value = null;
  }
}

function openCaseModal(caseId: string, cohort: 'e2' | 'legacy', tab: ModalTab = 'overview'): void {
  if (!caseId) return;
  modalCohort.value = cohort;
  modalCaseId.value = caseId;
  modalTab.value = tab;
  modalOpen.value = true;
  if (cohort === 'e2') {
    selectedE2CaseId.value = caseId;
  } else {
    casesStore.selectCase(caseId);
  }
  router.replace({
    query: {
      ...route.query,
      cohort,
      case: caseId,
      tab,
    },
  });
}

function closeCaseModal(): void {
  modalOpen.value = false;
  modalCaseId.value = null;
  const nextQuery: Record<string, any> = { ...route.query };
  delete nextQuery.case;
  delete nextQuery.tab;
  router.replace({ query: nextQuery });
}

function updateModalTab(tab: ModalTab): void {
  modalTab.value = tab;
  if (modalOpen.value && modalCaseId.value) {
    router.replace({
      query: {
        ...route.query,
        cohort: modalCohort.value,
        case: modalCaseId.value,
        tab,
      },
    });
  }
}

function navigateModalCase(nextCaseId: string): void {
  openCaseModal(nextCaseId, modalCohort.value, modalTab.value);
}

watch(
  () => [route.query.cohort, route.query.case, route.query.tab],
  () => {
    syncModalFromQuery();
  }
);

const queryEvidenceSlug = computed<string | undefined>(() => {
  const q = route.query.evidence;
  if (!q || typeof q !== 'string') return undefined;
  return CANONICAL_SLUG_MAP[q.trim().toLowerCase()];
});

const effectiveEvidenceCaseId = computed<string | undefined>(() => {
  return queryEvidenceSlug.value || casesStore.selectedCaseId || undefined;
});

function syncEvidenceFromQuery(): void {
  const mapped = queryEvidenceSlug.value;
  if (mapped) {
    activeCohortTab.value = 'legacy';
    if (casesStore.selectedCaseId !== mapped) {
      casesStore.selectCase(mapped);
    }
  }
}

watch(
  () => route.query.evidence,
  () => {
    syncEvidenceFromQuery();
  }
);

const selectedCase = computed(() => casesStore.selectedCase);

const failedRunId = computed<string | undefined>(() => {
  const err = casesStore.openError as any;
  if (!err) return undefined;
  return err.generationRunId || err.generation_run_id;
});

function handleOpenCase(): void {
  casesStore.openSelectedCase();
}

function navigateToRun(runId: string): void {
  if (!runId) return;
  router.push(`/generation-runs/${encodeURIComponent(runId)}`);
}

function navigateToRule(ruleId: string): void {
  if (!ruleId) return;
  router.push(`/rules/${encodeURIComponent(ruleId)}`);
}

function navigateToTicket(ticketId?: string | null): void {
  if (!ticketId) return;
  router.push(`/tickets?ticketId=${encodeURIComponent(ticketId)}`);
}

// --- E2 Semantic Helpers ---

function isAbstainedCase(item: FrozenE2CaseSummary): boolean {
  if (item.compiled) return false;
  const st = (item.overall_status || '').toUpperCase();
  const align = (item.provisional_alignment || '').toUpperCase();
  return (
    st.includes('ABSTENTION') ||
    st.includes('ABSTAINED') ||
    align === 'DETERMINISTIC_PREFLIGHT_ABSTENTION'
  );
}

function isPositiveRole(role: string | null | undefined): boolean {
  const r = (role || '').toUpperCase();
  return r === 'POSITIVE' || r === 'POSITIVE_CASE' || r === 'TARGET';
}

function isControlRole(role: string | null | undefined): boolean {
  const r = (role || '').toUpperCase();
  return r === 'CONTROL_CASE' || r === 'NEGATIVE_CONTROL' || r === 'CONTROL';
}

function formatCaseRole(role: string | null | undefined): string {
  if (isControlRole(role)) return 'Negative Control';
  if (isPositiveRole(role)) return 'Positive';
  return role && role.trim() ? role.trim() : 'Unknown Role';
}

function formatE2Outcome(item: FrozenE2CaseSummary): {
  label: string;
  tone: 'compiled' | 'abstained' | 'failed' | 'neutral';
} {
  if (item.compiled) return { label: 'Compiled', tone: 'compiled' };
  if (isAbstainedCase(item)) return { label: 'Abstained (Preflight)', tone: 'abstained' };
  const st = (item.overall_status || '').toUpperCase();
  if (st.includes('FAIL') || st.includes('REJECT') || st.includes('ERROR')) {
    return { label: item.overall_status || 'Failed', tone: 'failed' };
  }
  return { label: item.overall_status || 'Not Compiled', tone: 'neutral' };
}

function formatProvisionalAlignment(item: FrozenE2CaseSummary): {
  label: string;
  note?: string;
  tone: 'ok' | 'warn' | 'muted';
} {
  if (isAbstainedCase(item) || item.provisional_alignment === 'DETERMINISTIC_PREFLIGHT_ABSTENTION') {
    return { label: 'Not Applicable', note: 'Preflight abstention', tone: 'muted' };
  }
  const raw = (item.provisional_alignment || '').trim().toUpperCase();
  if (!raw || raw === 'NOT_RECORDED' || raw === 'UNKNOWN' || raw === 'NONE' || raw === 'N/A') {
    return { label: 'Not Recorded', tone: 'muted' };
  }
  if (raw === 'FULL') return { label: 'Full Alignment', tone: 'ok' };
  if (raw === 'PARTIAL') return { label: 'Partial Alignment', tone: 'warn' };
  if (raw === 'NOT_APPLICABLE') return { label: 'Not Applicable', tone: 'muted' };
  return { label: item.provisional_alignment, tone: 'muted' };
}

function formatProvisionalScope(item: FrozenE2CaseSummary): {
  label: string;
  tone: 'ok' | 'warn' | 'muted';
} {
  if (isAbstainedCase(item) || item.provisional_alignment === 'DETERMINISTIC_PREFLIGHT_ABSTENTION') {
    return { label: 'Not Applicable', tone: 'muted' };
  }
  const raw = (item.provisional_scope || '').trim().toUpperCase();
  if (!raw || raw === 'NOT_RECORDED' || raw === 'UNKNOWN' || raw === 'NONE' || raw === 'N/A') {
    return { label: 'Not Recorded', tone: 'muted' };
  }
  if (raw === 'APPROPRIATE') return { label: 'Appropriate', tone: 'ok' };
  if (raw === 'OVERLY_BROAD') return { label: 'Overly Broad', tone: 'warn' };
  if (raw === 'OVERLY_NARROW') return { label: 'Overly Narrow', tone: 'warn' };
  if (raw === 'NOT_APPLICABLE') return { label: 'Not Applicable', tone: 'muted' };
  return { label: item.provisional_scope, tone: 'muted' };
}

interface ParsedSied {
  kind: 'tuple' | 'non_determinate' | 'raw';
  tp?: number;
  fp?: number;
  tn?: number;
  fn?: number;
  rawText: string;
}

function parseSiedValue(raw: string | null | undefined): ParsedSied {
  const text = (raw || '').trim();
  if (!text) {
    return { kind: 'raw', rawText: 'Not recorded' };
  }
  if (text.toUpperCase() === 'NON_DETERMINATE_ONLY') {
    return { kind: 'non_determinate', rawText: text };
  }
  const match = text.match(/^(\d+)\s*\/\s*(\d+)\s*\/\s*(\d+)\s*\/\s*(\d+)$/);
  if (match) {
    return {
      kind: 'tuple',
      tp: Number(match[1]),
      fp: Number(match[2]),
      tn: Number(match[3]),
      fn: Number(match[4]),
      rawText: text,
    };
  }
  return { kind: 'raw', rawText: text };
}

// --- E2 Cohort Aggregations ---

const e2ManifestFull = computed<string | null>(() => e2Cases.value[0]?.manifest_sha256 || null);
const e2ManifestShort = computed<string>(() => (e2ManifestFull.value ? e2ManifestFull.value.slice(0, 12) : '—'));
const e2MethodologyVersion = computed<string>(() => e2Cases.value[0]?.methodology_version || 'task03j_e2_brgdg_v1');
const e2ExecutionMode = computed<string>(() => e2Cases.value[0]?.execution_mode || 'FROZEN_E2_RESEARCH_REPLAY');

const e2TotalCount = computed(() => e2Cases.value.length);
const e2PositiveCount = computed(() => e2Cases.value.filter((c) => isPositiveRole(c.case_role)).length);
const e2ControlCount = computed(() => e2Cases.value.filter((c) => isControlRole(c.case_role)).length);
const e2UnknownRoleCount = computed(
  () => e2Cases.value.filter((c) => !isPositiveRole(c.case_role) && !isControlRole(c.case_role)).length
);
const e2CompiledCount = computed(() => e2Cases.value.filter((c) => c.compiled).length);
const e2PositiveCompiledCount = computed(
  () => e2Cases.value.filter((c) => c.compiled && isPositiveRole(c.case_role)).length
);
const e2AbstainedCount = computed(() => e2Cases.value.filter((c) => isAbstainedCase(c)).length);
const e2OtherOutcomeCount = computed(
  () => e2Cases.value.filter((c) => !c.compiled && !isAbstainedCase(c)).length
);
const e2PositiveAbstainedCount = computed(
  () => e2Cases.value.filter((c) => isAbstainedCase(c) && isPositiveRole(c.case_role)).length
);
const e2ControlAbstainedCount = computed(
  () => e2Cases.value.filter((c) => isAbstainedCase(c) && isControlRole(c.case_role)).length
);

const e2Limitations = computed<string[]>(() => e2Cases.value[0]?.limitations ?? []);

// Available filter options derived from loaded cases
const availableRoles = computed<string[]>(() => {
  const set = new Set<string>();
  for (const c of e2Cases.value) {
    if (c.case_role) set.add(c.case_role);
  }
  return Array.from(set);
});

const availableLogsources = computed<string[]>(() => {
  const set = new Set<string>();
  for (const c of e2Cases.value) {
    const ls = c.incident_logsource || c.logsource_category;
    if (ls) set.add(ls);
  }
  return Array.from(set).sort();
});

const filteredE2Cases = computed<FrozenE2CaseSummary[]>(() => {
  const q = searchQuery.value.trim().toLowerCase();
  return e2Cases.value.filter((item) => {
    if (q) {
      const titleMatch = (item.title || '').toLowerCase().includes(q);
      const idMatch = (item.case_id || '').toLowerCase().includes(q);
      if (!titleMatch && !idMatch) return false;
    }
    if (outcomeFilter.value === 'COMPILED' && !item.compiled) return false;
    if (outcomeFilter.value === 'ABSTAINED' && !isAbstainedCase(item)) return false;
    if (outcomeFilter.value === 'OTHER' && (item.compiled || isAbstainedCase(item))) return false;
    if (roleFilter.value !== 'ALL' && item.case_role !== roleFilter.value) return false;
    if (logsourceFilter.value !== 'ALL') {
      const ls = item.incident_logsource || item.logsource_category || '';
      if (ls !== logsourceFilter.value) return false;
    }
    return true;
  });
});

const hasActiveFilters = computed(
  () =>
    searchQuery.value.trim() !== '' ||
    outcomeFilter.value !== 'ALL' ||
    roleFilter.value !== 'ALL' ||
    logsourceFilter.value !== 'ALL'
);

function resetFilters(): void {
  searchQuery.value = '';
  outcomeFilter.value = 'ALL';
  roleFilter.value = 'ALL';
  logsourceFilter.value = 'ALL';
}

const selectedE2Case = computed<FrozenE2CaseSummary | null>(() => {
  if (!selectedE2CaseId.value) return null;
  return e2Cases.value.find((c) => c.case_id === selectedE2CaseId.value) || null;
});

function selectE2Case(caseId: string): void {
  openCaseModal(caseId, 'e2', 'overview');
}

async function loadE2Cases(): Promise<void> {
  e2Loading.value = true;
  e2ListError.value = null;
  try {
    e2Cases.value = await caseService.listFrozenE2();
    if (selectedE2CaseId.value && !e2Cases.value.some((c) => c.case_id === selectedE2CaseId.value)) {
      selectedE2CaseId.value = null;
    }
  } catch (err: any) {
    e2ListError.value = err?.message || 'Failed to load E2 research cases';
  } finally {
    e2Loading.value = false;
  }
}

async function refreshActiveCohort(): Promise<void> {
  if (activeCohortTab.value === 'e2') {
    await loadE2Cases();
  } else {
    await casesStore.refresh();
  }
}

async function openE2InWorkspace(caseId: string): Promise<void> {
  if (e2OpeningId.value) return;
  e2OpeningId.value = caseId;
  e2OpenError.value = null;
  try {
    const res = await caseService.openFrozenE2(caseId);
    await loadE2Cases();
    router.push({ path: '/workspace', query: { runId: res.generation_run.id, caseId } });
  } catch (err: any) {
    e2OpenError.value = `Failed to open ${caseId}: ${err?.message || 'Unknown error'}`;
  } finally {
    e2OpeningId.value = null;
  }
}

onMounted(() => {
  syncModalFromQuery();
  void loadE2Cases();
  if (casesStore.items.length === 0) {
    casesStore.loadCases().then(() => {
      syncEvidenceFromQuery();
      syncModalFromQuery();
    });
  } else if (casesStore.selectedCaseId && !casesStore.selectedCase) {
    casesStore.selectCase(casesStore.selectedCaseId);
    syncEvidenceFromQuery();
  } else {
    syncEvidenceFromQuery();
  }
});
</script>

<template>
  <div class="benchmark-library-page">
    <!-- 1. Compact Header -->
    <header class="library-header-card">
      <div class="header-main">
        <div class="header-title-group">
          <div class="header-icon-box" aria-hidden="true">
            <ShieldCheck class="w-5 h-5 text-[#4F67D8]" />
          </div>
          <div>
            <h1 class="library-title">Benchmark Library</h1>
            <p class="library-subtitle">Explore reproducible cybersecurity research cases.</p>
          </div>
        </div>

        <div class="header-actions">
          <span v-if="activeCohortTab === 'e2'" class="context-pill context-pill-primary">
            Frozen Research Replay · 0 Live LLM Calls
          </span>
          <span v-else class="context-pill context-pill-neutral">
            Historical APP-4.4D Demo Cohort
          </span>

          <span
            v-if="activeCohortTab === 'e2'"
            class="context-pill"
            :class="e2ManifestFull ? 'context-pill-neutral' : 'context-pill-warn'"
            title="Presence of a manifest digest does not constitute independent runtime verification."
          >
            {{ e2ManifestFull ? `Manifest Digest Recorded (${e2ManifestShort}…)` : 'Manifest Digest Not Recorded' }}
          </span>

          <SecondaryButton
            size="sm"
            :icon="RotateCw"
            :disabled="activeCohortTab === 'e2' ? e2Loading : (casesStore.listLoading || casesStore.detailLoading)"
            aria-label="Refresh Benchmark Library"
            @click="refreshActiveCohort()"
          >
            Refresh
          </SecondaryButton>
        </div>
      </div>
    </header>

    <!-- 2. Cohort Tabs -->
    <div class="cohort-tabs" role="tablist" aria-label="Research Cohort Switcher">
      <button
        type="button"
        role="tab"
        data-testid="tab-e2-research"
        :aria-selected="activeCohortTab === 'e2'"
        :class="['cohort-tab-btn', { active: activeCohortTab === 'e2' }]"
        @click="activeCohortTab = 'e2'"
      >
        <span>E2 Research Replay</span>
        <span class="tab-count">{{ e2Cases.length }} Cases</span>
      </button>
      <button
        type="button"
        role="tab"
        data-testid="tab-legacy-demo"
        :aria-selected="activeCohortTab === 'legacy'"
        :class="['cohort-tab-btn', { active: activeCohortTab === 'legacy' }]"
        @click="activeCohortTab = 'legacy'"
      >
        <span>Legacy Frozen Demo</span>
        <span class="tab-count">{{ casesStore.totalCases }} Cases</span>
      </button>
    </div>

    <!-- TAB 1: E2 Research Replay -->
    <template v-if="activeCohortTab === 'e2'">
      <!-- 3. Four E2 Cohort Summary Cards -->
      <section class="summary-cards-grid" aria-label="E2 Cohort Summary">
        <div class="summary-card">
          <span class="card-kicker">Total Research Cases</span>
          <strong class="card-value">{{ e2TotalCount }}</strong>
          <span class="card-sub">
            {{ e2PositiveCount }} positive · {{ e2ControlCount }} negative control
            <template v-if="e2UnknownRoleCount > 0"> · {{ e2UnknownRoleCount }} unknown</template>
          </span>
        </div>

        <div class="summary-card">
          <span class="card-kicker">Positive Cases</span>
          <strong class="card-value">{{ e2PositiveCount }}</strong>
          <span class="card-sub">Target threat-behavior fixtures</span>
        </div>

        <div class="summary-card">
          <span class="card-kicker">Compiled Rules</span>
          <strong class="card-value text-emerald-700">{{ e2CompiledCount }}</strong>
          <span class="card-sub">
            {{ e2CompiledCount }} / {{ e2TotalCount }} cohort ({{ e2PositiveCompiledCount }} / {{ e2PositiveCount }} positive)
          </span>
        </div>

        <div class="summary-card">
          <span class="card-kicker">Abstained Cases</span>
          <strong class="card-value text-amber-700">{{ e2AbstainedCount }}</strong>
          <span class="card-sub">
            Deterministic preflight abstentions (incl. {{ e2ControlAbstainedCount }} control)
          </span>
        </div>
      </section>

      <!-- 4. Compact Cohort Visualizations -->
      <section v-if="e2Cases.length > 0" class="charts-two-col" aria-label="Cohort Visualizations">
        <div class="surface-card">
          <h2 class="section-heading">Generation Outcomes</h2>
          <p class="section-sub">Cohort-level compilation and deterministic abstention counts (denominator: {{ e2TotalCount }} cases).</p>

          <div class="bar-stack">
            <div class="bar-row">
              <div class="bar-label-row">
                <span>Compiled Rules</span>
                <span class="mono-num">{{ e2CompiledCount }} / {{ e2TotalCount }}</span>
              </div>
              <div class="bar-track">
                <div
                  class="bar-fill bar-fill-green"
                  :style="{ width: e2TotalCount ? `${(e2CompiledCount / e2TotalCount) * 100}%` : '0%' }"
                />
              </div>
            </div>

            <div class="bar-row">
              <div class="bar-label-row">
                <span>Deterministic Abstentions</span>
                <span class="mono-num">{{ e2AbstainedCount }} / {{ e2TotalCount }}</span>
              </div>
              <div class="bar-track">
                <div
                  class="bar-fill bar-fill-amber"
                  :style="{ width: e2TotalCount ? `${(e2AbstainedCount / e2TotalCount) * 100}%` : '0%' }"
                />
              </div>
            </div>

            <div v-if="e2OtherOutcomeCount > 0" class="bar-row">
              <div class="bar-label-row">
                <span>Other Outcomes</span>
                <span class="mono-num">{{ e2OtherOutcomeCount }} / {{ e2TotalCount }}</span>
              </div>
              <div class="bar-track">
                <div
                  class="bar-fill bar-fill-slate"
                  :style="{ width: e2TotalCount ? `${(e2OtherOutcomeCount / e2TotalCount) * 100}%` : '0%' }"
                />
              </div>
            </div>
          </div>
          <p class="chart-footnote">
            Note: Cohort compilation ({{ e2CompiledCount }}/{{ e2TotalCount }}) includes the negative control; positive-case compilation is {{ e2PositiveCompiledCount }}/{{ e2PositiveCount }}.
          </p>
        </div>

        <div class="surface-card">
          <h2 class="section-heading">Cohort Composition</h2>
          <p class="section-sub">Case roles and generation outcome breakdown by role.</p>

          <div class="bar-stack">
            <div class="bar-row">
              <div class="bar-label-row">
                <span>Positive Cases</span>
                <span class="mono-num">{{ e2PositiveCount }} / {{ e2TotalCount }}</span>
              </div>
              <div class="bar-track">
                <div
                  class="bar-fill bar-fill-indigo"
                  :style="{ width: e2TotalCount ? `${(e2PositiveCount / e2TotalCount) * 100}%` : '0%' }"
                />
              </div>
              <div class="role-sub-stats">
                {{ e2PositiveCompiledCount }} compiled · {{ e2PositiveAbstainedCount }} abstained
              </div>
            </div>

            <div class="bar-row">
              <div class="bar-label-row">
                <span>Negative Controls</span>
                <span class="mono-num">{{ e2ControlCount }} / {{ e2TotalCount }}</span>
              </div>
              <div class="bar-track">
                <div
                  class="bar-fill bar-fill-slate"
                  :style="{ width: e2TotalCount ? `${(e2ControlCount / e2TotalCount) * 100}%` : '0%' }"
                />
              </div>
              <div class="role-sub-stats">
                {{ e2ControlAbstainedCount }} abstained (expected preflight abstention)
              </div>
            </div>
          </div>
        </div>
      </section>

      <!-- 5. Research Case Registry -->
      <section class="surface-card" aria-label="Research Case Registry">
        <div class="registry-header">
          <div>
            <h2 class="section-heading">E2 Research Case Registry</h2>
            <p class="section-sub">
              Showing <strong>{{ filteredE2Cases.length }}</strong> of <strong>{{ e2TotalCount }}</strong> research cases
            </p>
          </div>

          <div class="view-toggle-group" role="group" aria-label="Registry View Mode">
            <button
              type="button"
              class="view-toggle-btn"
              :class="{ active: viewMode === 'table' }"
              @click="viewMode = 'table'"
            >
              <Table2 class="w-3.5 h-3.5" />
              Table
            </button>
            <button
              type="button"
              class="view-toggle-btn"
              :class="{ active: viewMode === 'cards' }"
              @click="viewMode = 'cards'"
            >
              <LayoutGrid class="w-3.5 h-3.5" />
              Cards
            </button>
          </div>
        </div>

        <!-- Search & Filter Toolbar -->
        <div class="filter-toolbar">
          <div class="search-input-wrap">
            <Search class="w-4 h-4 text-[#64748B] search-icon" aria-hidden="true" />
            <input
              v-model="searchQuery"
              type="text"
              class="light-input search-input"
              placeholder="Search by case title or case ID…"
              aria-label="Search research cases"
            />
          </div>

          <select v-model="outcomeFilter" class="light-select" aria-label="Filter by Generation Outcome">
            <option value="ALL">All Outcomes</option>
            <option value="COMPILED">Compiled</option>
            <option value="ABSTAINED">Abstained</option>
            <option v-if="e2OtherOutcomeCount > 0" value="OTHER">Other</option>
          </select>

          <select v-model="roleFilter" class="light-select" aria-label="Filter by Case Role">
            <option value="ALL">All Roles</option>
            <option v-for="r in availableRoles" :key="r" :value="r">
              {{ formatCaseRole(r) }}
            </option>
          </select>

          <select v-model="logsourceFilter" class="light-select" aria-label="Filter by Incident Logsource">
            <option value="ALL">All Incident Logsources</option>
            <option v-for="ls in availableLogsources" :key="ls" :value="ls">
              {{ ls }}
            </option>
          </select>

          <SecondaryButton
            v-if="hasActiveFilters"
            size="sm"
            :icon="X"
            @click="resetFilters"
          >
            Reset Filters
          </SecondaryButton>
        </div>

        <div v-if="e2OpenError" class="mb-4">
          <ErrorPanel :error="e2OpenError" title="Failed to Open Selected E2 Case" />
        </div>

        <div v-if="e2Loading && e2Cases.length === 0" class="loading-wrap">
          <LoadingSkeleton height="120px" count="2" />
        </div>

        <div v-else-if="e2ListError" class="error-wrap">
          <ErrorPanel
            :error="e2ListError"
            title="Failed to Load E2 Research Cases"
            retryable
            @retry="loadE2Cases()"
          />
        </div>

        <div v-else-if="e2Cases.length === 0" class="empty-wrap">
          <EmptyState
            title="No E2 Research Cases Available"
            description="No frozen E2 manifest entries were returned by the backend."
            :icon="Inbox"
          />
        </div>

        <div v-else-if="filteredE2Cases.length === 0" class="empty-wrap">
          <EmptyState
            title="No Matching Research Cases"
            description="Adjust or reset your search and filter criteria to view the E2 cohort."
            :icon="Search"
          />
        </div>

        <!-- Primary Desktop Table Presentation -->
        <div v-else-if="viewMode === 'table'" class="e2-table-wrap">
          <table class="e2-cohort-table">
            <colgroup>
              <col class="col-case" />
              <col class="col-logsource" />
              <col class="col-outcome" />
              <col class="col-align" />
              <col class="col-scope" />
              <col class="col-sied" />
              <col class="col-action" />
            </colgroup>
            <thead>
              <tr>
                <th>Research Case</th>
                <th>Incident Logsource</th>
                <th>Generation Outcome</th>
                <th>Provisional Alignment</th>
                <th>Provisional Scope</th>
                <th>SIED Evidence Summary</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="item in filteredE2Cases"
                :key="item.case_id"
                class="e2-row"
                :class="{ 'is-selected': selectedE2CaseId === item.case_id }"
                tabindex="0"
                @click="selectE2Case(item.case_id)"
                @keydown.enter="selectE2Case(item.case_id)"
                @keydown.space.prevent="selectE2Case(item.case_id)"
              >
                <td>
                  <div class="case-title-text">{{ item.title || item.case_id }}</div>
                  <div class="case-meta-line">
                    <span class="case-id-mono">{{ item.case_id }}</span>
                    <span
                      class="role-badge"
                      :class="isControlRole(item.case_role) ? 'role-control' : isPositiveRole(item.case_role) ? 'role-positive' : 'role-unknown'"
                    >
                      {{ formatCaseRole(item.case_role) }}
                    </span>
                  </div>
                </td>

                <td>
                  <div class="logsource-primary">{{ item.incident_logsource || item.logsource_category || 'Not recorded' }}</div>
                  <div
                    v-if="item.compiled_logsource && item.compiled_logsource !== item.incident_logsource"
                    class="logsource-secondary"
                  >
                    Compiled: {{ item.compiled_logsource }}
                  </div>
                </td>

                <td class="cell-nowrap">
                  <span class="outcome-pill" :class="`outcome-${formatE2Outcome(item).tone}`" :title="item.overall_status">
                    {{ formatE2Outcome(item).label }}
                  </span>
                </td>

                <td>
                  <span class="prov-pill" :class="`prov-${formatProvisionalAlignment(item).tone}`">
                    {{ formatProvisionalAlignment(item).label }}
                  </span>
                  <div v-if="formatProvisionalAlignment(item).note" class="prov-subnote">
                    {{ formatProvisionalAlignment(item).note }}
                  </div>
                </td>

                <td>
                  <span class="prov-pill" :class="`prov-${formatProvisionalScope(item).tone}`">
                    {{ formatProvisionalScope(item).label }}
                  </span>
                </td>

                <td>
                  <template v-if="parseSiedValue(item.sied_tp_fp_tn_fn).kind === 'tuple'">
                    <div class="sied-pills">
                      <span class="sied-chip">TP <strong>{{ parseSiedValue(item.sied_tp_fp_tn_fn).tp }}</strong></span>
                      <span class="sied-chip">FP <strong>{{ parseSiedValue(item.sied_tp_fp_tn_fn).fp }}</strong></span>
                      <span class="sied-chip">TN <strong>{{ parseSiedValue(item.sied_tp_fp_tn_fn).tn }}</strong></span>
                      <span class="sied-chip">FN <strong>{{ parseSiedValue(item.sied_tp_fp_tn_fn).fn }}</strong></span>
                    </div>
                  </template>
                  <span
                    v-else-if="parseSiedValue(item.sied_tp_fp_tn_fn).kind === 'non_determinate'"
                    class="sied-neutral"
                  >
                    No determinate event outcomes
                  </span>
                  <span v-else class="sied-neutral">
                    {{ parseSiedValue(item.sied_tp_fp_tn_fn).rawText }}
                  </span>
                </td>

                <td class="cell-nowrap" @click.stop>
                  <div class="row-actions">
                    <PrimaryButton
                      size="sm"
                      :data-testid="`inspect-e2-${item.case_id}`"
                      @click="selectE2Case(item.case_id)"
                    >
                      View Details
                    </PrimaryButton>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <!-- Card View Presentation -->
        <div v-else class="e2-cards-grid">
          <div
            v-for="item in filteredE2Cases"
            :key="item.case_id"
            class="e2-grid-card"
            :class="{ 'is-selected': selectedE2CaseId === item.case_id }"
            tabindex="0"
            @click="selectE2Case(item.case_id)"
            @keydown.enter="selectE2Case(item.case_id)"
          >
            <div class="card-top-row">
              <span
                class="role-badge"
                :class="isControlRole(item.case_role) ? 'role-control' : isPositiveRole(item.case_role) ? 'role-positive' : 'role-unknown'"
              >
                {{ formatCaseRole(item.case_role) }}
              </span>
              <span class="outcome-pill" :class="`outcome-${formatE2Outcome(item).tone}`">
                {{ formatE2Outcome(item).label }}
              </span>
            </div>
            <h3 class="case-title-text mt-2">{{ item.title || item.case_id }}</h3>
            <div class="case-id-mono mt-1">{{ item.case_id }}</div>
            <div class="card-meta-pairs mt-3">
              <div><strong>Logsource:</strong> {{ item.incident_logsource || item.logsource_category || 'Not recorded' }}</div>
              <div><strong>Alignment:</strong> {{ formatProvisionalAlignment(item).label }}</div>
              <div><strong>Scope:</strong> {{ formatProvisionalScope(item).label }}</div>
            </div>
            <div class="row-actions mt-4" @click.stop>
              <PrimaryButton size="sm" @click="selectE2Case(item.case_id)">View Details</PrimaryButton>
            </div>
          </div>
        </div>
      </section>

      <!-- 6. Research Provenance & Scientific Limitations -->
      <section class="surface-card" aria-label="Research Provenance and Scientific Limitations">
        <div class="provenance-header">
          <div>
            <h2 class="section-heading">Research Provenance &amp; Scientific Limitations</h2>
            <p class="section-sub">Authoritative E2 benchmark framing and scope boundaries.</p>
          </div>
          <span class="context-pill context-pill-primary">RETAIN_E2_WITH_EXPLICIT_LIMITS</span>
        </div>

        <div class="provenance-grid">
          <div class="provenance-item">
            <span class="prov-kicker">Methodology</span>
            <span class="mono-text">{{ e2MethodologyVersion }}</span>
          </div>
          <div class="provenance-item">
            <span class="prov-kicker">Execution Mode</span>
            <span class="mono-text">{{ e2ExecutionMode }}</span>
          </div>
          <div class="provenance-item provenance-item-wide">
            <span class="prov-kicker">Manifest SHA-256</span>
            <span class="mono-text break-all">{{ e2ManifestFull || 'Not recorded' }}</span>
          </div>
        </div>

        <div class="authoritative-summary-box">
          <h3 class="subcard-title">Authoritative E2 Research Interpretation</h3>
          <ul class="limitations-list">
            <li>13/15 positive-case valid compilation (13/16 across the full cohort including the negative control).</li>
            <li>Provisional core alignment: 6/15 positive cases; provisional full completeness: 3/15 positive cases.</li>
            <li>Successful compilation does not imply complete behavioral coverage.</li>
            <li>12 BOTH-origin compiled predicate occurrences do not establish independent graph-only detection gains.</li>
            <li>Zero GRAPH_ONLY compiled predicate occurrences.</li>
            <li>Frozen replay does not perform new live LLM inference.</li>
          </ul>
        </div>

        <div v-if="e2Limitations.length > 0" class="mt-4">
          <div class="flex items-center gap-2 mb-2">
            <AlertTriangle class="w-4 h-4 text-amber-600" aria-hidden="true" />
            <h3 class="subcard-title mb-0">Recorded Manifest Limitations</h3>
          </div>
          <ul class="limitations-list">
            <li v-for="(lim, idx) in e2Limitations" :key="idx">{{ lim }}</li>
          </ul>
        </div>

        <details v-if="selectedE2Case" class="tech-details-box mt-4">
          <summary>Technical Details: Selected Case Manifest Record (JSON)</summary>
          <pre class="light-json-pre">{{ JSON.stringify(selectedE2Case, null, 2) }}</pre>
        </details>
      </section>
    </template>

    <!-- TAB 2: Legacy Frozen Demo -->
    <template v-else>
      <div class="legacy-notice-banner" role="note">
        <strong>Historical APP-4.4D Demonstration Data (f38dd00):</strong>
        These three legacy cases are historical demonstration fixtures and are kept strictly separate from the retained E2 research cohort.
      </div>

      <section class="summary-cards-grid" aria-label="Legacy Frozen Demo Summary">
        <div class="summary-card">
          <span class="card-kicker">Total Legacy Cases</span>
          <strong class="card-value">{{ casesStore.totalCases }}</strong>
          <span class="card-sub">Historical APP-4.4D fixtures</span>
        </div>
        <div class="summary-card">
          <span class="card-kicker">Fixture Checkpoint</span>
          <strong class="card-value mono-text">f38dd00</strong>
          <span class="card-sub">Frozen baseline commit</span>
        </div>
        <div class="summary-card">
          <span class="card-kicker">Selected Case</span>
          <strong class="card-value card-value-sm mono-text">{{ casesStore.selectedCaseId || '—' }}</strong>
          <span class="card-sub">Historical demonstration target</span>
        </div>
        <div class="summary-card">
          <span class="card-kicker">Projection Model</span>
          <strong class="card-value card-value-sm">IDEMPOTENT</strong>
          <span class="card-sub">Deterministic frozen projection</span>
        </div>
      </section>

      <div class="cases-layout">
        <section class="cases-list-column surface-card" aria-label="Legacy Benchmark Catalog">
          <div class="flex items-center justify-between mb-3">
            <h2 class="section-heading">Legacy Demo Catalog</h2>
            <span class="tab-count">{{ casesStore.totalCases }} Cases</span>
          </div>

          <div v-if="casesStore.listLoading && casesStore.items.length === 0">
            <LoadingSkeleton height="90px" count="3" />
          </div>
          <div v-else-if="casesStore.listError">
            <ErrorPanel
              :error="casesStore.listError"
              title="Failed to Load Legacy Benchmark Cases"
              retryable
              @retry="casesStore.loadCases()"
            />
          </div>
          <div v-else-if="casesStore.items.length === 0">
            <EmptyState
              title="No legacy benchmark cases available"
              description="The backend did not return any legacy demonstration fixtures."
              :icon="Inbox"
            />
          </div>
          <div v-else class="cases-stack" role="list">
            <div
              v-for="(item, idx) in casesStore.items"
              :key="item.case_id"
              class="case-card"
              :class="{ 'is-selected': item.case_id === casesStore.selectedCaseId }"
              role="listitem"
              tabindex="0"
              :aria-selected="item.case_id === casesStore.selectedCaseId"
              @click="casesStore.selectCase(item.case_id)"
              @keydown.enter="casesStore.selectCase(item.case_id)"
            >
              <div class="flex items-center justify-between gap-2 mb-1">
                <span class="case-id-mono">0{{ idx + 1 }} · {{ item.case_id }}</span>
                <StatusBadge :status="item.severity" size="sm" />
              </div>
              <div class="case-title-text">{{ item.title }}</div>
              <div class="text-xs text-[#64748B] mt-1 font-mono">{{ item.logical_rule_id }}</div>
            </div>
          </div>
        </section>

        <section class="cases-detail-column surface-card" aria-label="Legacy Case Detail">
          <div v-if="casesStore.detailLoading">
            <LoadingSkeleton height="160px" count="2" />
          </div>
          <div v-else-if="casesStore.detailError">
            <ErrorPanel
              :error="casesStore.detailError"
              title="Failed to Load Legacy Case Detail"
              retryable
              @retry="casesStore.selectedCaseId && casesStore.selectCase(casesStore.selectedCaseId)"
            />
          </div>
          <div v-else-if="!selectedCase">
            <EmptyState
              title="Select a Legacy Case"
              description="Choose a case from the list to inspect its historical APP-4.4D artifact."
              :icon="BookOpen"
            />
          </div>
          <div v-else class="space-y-4">
            <div class="inspector-header">
              <div>
                <span class="inspector-kicker">Historical APP-4.4D Demonstration Case</span>
                <h2 class="inspector-title">{{ selectedCase.title }}</h2>
                <span class="case-id-mono">{{ selectedCase.case_id }} · {{ selectedCase.logical_rule_id }}</span>
              </div>
              <div class="flex items-center gap-2">
                <SecondaryButton
                  size="sm"
                  :data-testid="`view-legacy-${selectedCase.case_id}`"
                  @click="openCaseModal(selectedCase.case_id, 'legacy', 'overview')"
                >
                  View Details
                </SecondaryButton>
                <PrimaryButton
                  :icon="PlayCircle"
                  :disabled="casesStore.openLoading"
                  @click="handleOpenCase"
                >
                  {{ casesStore.openLoading ? 'Projecting…' : 'Open Frozen Case' }}
                </PrimaryButton>
              </div>
            </div>

            <div v-if="casesStore.openError" class="space-y-2">
              <ErrorPanel :error="casesStore.openError" title="Failed to Project Legacy Case" />
              <SecondaryButton v-if="failedRunId" size="sm" :icon="Cpu" @click="navigateToRun(failedRunId)">
                Inspect Failed Generation Run
              </SecondaryButton>
            </div>

            <div v-if="casesStore.lastOpenResult && casesStore.lastOpenResult.case_id === selectedCase.case_id" class="legacy-open-success">
              <div class="font-semibold text-sm text-emerald-800 mb-2">
                Frozen Case Projected ({{ casesStore.lastOpenResult.generation_run.status }})
              </div>
              <div class="flex flex-wrap gap-2">
                <PrimaryButton size="sm" :icon="Cpu" @click="navigateToRun(casesStore.lastOpenResult.generation_run.id)">
                  Inspect Generation Run
                </PrimaryButton>
                <SecondaryButton
                  v-if="casesStore.lastOpenResult.rule"
                  size="sm"
                  :icon="FileCode"
                  @click="navigateToRule(casesStore.lastOpenResult.rule.id)"
                >
                  Inspect Compiled Rule
                </SecondaryButton>
              </div>
            </div>

            <div class="inspector-sections-grid">
              <div class="inspector-subcard">
                <h3 class="subcard-title">Case Metadata</h3>
                <dl class="kv-list">
                  <div><dt>Severity</dt><dd><StatusBadge :status="selectedCase.severity" size="sm" /></dd></div>
                  <div><dt>Ticket Reference</dt><dd class="mono-text">{{ selectedCase.ticket_id }}</dd></div>
                  <div><dt>Checkpoint</dt><dd class="mono-text">{{ selectedCase.research_checkpoint }}</dd></div>
                  <div><dt>Architecture</dt><dd class="mono-text">{{ selectedCase.generation_architecture || '—' }}</dd></div>
                </dl>
              </div>
              <div class="inspector-subcard">
                <h3 class="subcard-title">Evaluation &amp; Replay</h3>
                <dl class="kv-list">
                  <div>
                    <dt>Replay Status</dt>
                    <dd>
                      <StatusBadge v-if="selectedCase.replay_status" :status="selectedCase.replay_status" size="sm" />
                      <span v-else class="text-xs text-[#64748B]">Not recorded</span>
                    </dd>
                  </div>
                  <div>
                    <dt>Evaluation Status</dt>
                    <dd>
                      <StatusBadge v-if="selectedCase.evaluation_status" :status="selectedCase.evaluation_status" size="sm" />
                      <span v-else class="text-xs text-[#64748B]">Not recorded</span>
                    </dd>
                  </div>
                </dl>
                <div class="flex flex-wrap gap-2 mt-3">
                  <SecondaryButton
                    v-if="selectedCase.generation_run_id"
                    size="sm"
                    :icon="ExternalLink"
                    @click="navigateToRun(selectedCase.generation_run_id)"
                  >
                    Generation Run
                  </SecondaryButton>
                  <SecondaryButton
                    v-if="selectedCase.rule_id"
                    size="sm"
                    :icon="FileCode"
                    @click="navigateToRule(selectedCase.rule_id)"
                  >
                    Rule Detail
                  </SecondaryButton>
                  <SecondaryButton
                    size="sm"
                    :icon="Layers"
                    @click="navigateToTicket(selectedCase.ticket_id)"
                  >
                    Ticket
                  </SecondaryButton>
                </div>
              </div>
            </div>

            <div v-if="selectedCase.threat_behavior" class="inspector-subcard">
              <h3 class="subcard-title">Threat Behavior</h3>
              <p class="text-xs text-[#475569] leading-relaxed">{{ selectedCase.threat_behavior }}</p>
            </div>

            <FrozenResearchEvidencePanel
              v-if="effectiveEvidenceCaseId"
              :case-id="effectiveEvidenceCaseId"
            />
          </div>
        </section>
      </div>
    </template>

    <!-- Near-Full-Screen Benchmark Case Detail Modal -->
    <BenchmarkCaseDetailModal
      :open="modalOpen"
      :cohort="modalCohort"
      :case-id="modalCaseId"
      :active-tab="modalTab"
      :e2-cases="filteredE2Cases"
      :legacy-cases="casesStore.items"
      @close="closeCaseModal"
      @select-tab="updateModalTab"
      @navigate-case="navigateModalCase"
    />
  </div>
</template>

<style scoped>
.benchmark-library-page {
  padding: 24px;
  background: #f0f3fc;
  min-height: 100%;
  display: flex;
  flex-direction: column;
  gap: 24px;
  color: #475569;
  font-size: 13.5px;
}

.library-header-card,
.surface-card {
  background: #ffffff;
  border: 1px solid #dce3f5;
  border-radius: 12px;
  padding: 20px;
}

.header-main {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 16px;
}

.header-title-group {
  display: flex;
  align-items: center;
  gap: 12px;
}

.header-icon-box {
  width: 40px;
  height: 40px;
  border-radius: 10px;
  background: #e3e9ff;
  border: 1px solid #b4c4f0;
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.library-title {
  margin: 0;
  font-size: 20px;
  font-weight: 700;
  color: #303f69;
}

.library-subtitle {
  margin: 2px 0 0;
  font-size: 13px;
  color: #64748b;
}

.header-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.context-pill {
  font-size: 12px;
  font-weight: 600;
  padding: 5px 10px;
  border-radius: 8px;
  border: 1px solid #dce3f5;
}

.context-pill-primary {
  background: #e3e9ff;
  border-color: #b4c4f0;
  color: #303f69;
}

.context-pill-neutral {
  background: #f5f7fd;
  color: #475569;
}

.context-pill-warn {
  background: #fffbeb;
  border-color: #fde68a;
  color: #92400e;
}

.cohort-tabs {
  display: flex;
  gap: 8px;
  border-bottom: 1px solid #dce3f5;
  padding-bottom: 4px;
}

.cohort-tab-btn {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 8px 16px;
  border-radius: 8px;
  border: 1px solid transparent;
  background: transparent;
  color: #475569;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
}

.cohort-tab-btn.active {
  background: #ffffff;
  border-color: #dce3f5;
  color: #4f67d8;
}

.tab-count {
  font-size: 11px;
  font-weight: 600;
  padding: 2px 8px;
  border-radius: 999px;
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  color: #475569;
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
  padding: 18px 20px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.card-kicker {
  font-size: 11.5px;
  font-weight: 600;
  color: #64748b;
  text-transform: uppercase;
  letter-spacing: 0.04em;
}

.card-value {
  font-size: 24px;
  font-weight: 700;
  color: #303f69;
  line-height: 1.2;
}

.card-value-sm {
  font-size: 16px;
}

.card-sub {
  font-size: 12px;
  color: #64748b;
}

.charts-two-col {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 16px;
}

@media (max-width: 960px) {
  .charts-two-col {
    grid-template-columns: 1fr;
  }
}

.section-heading {
  margin: 0;
  font-size: 15px;
  font-weight: 700;
  color: #303f69;
}

.section-sub {
  margin: 4px 0 0;
  font-size: 12.5px;
  color: #64748b;
}

.bar-stack {
  display: flex;
  flex-direction: column;
  gap: 12px;
  margin-top: 14px;
}

.bar-label-row {
  display: flex;
  justify-content: space-between;
  font-size: 12.5px;
  font-weight: 600;
  color: #303f69;
  margin-bottom: 5px;
}

.mono-num {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
}

.bar-track {
  height: 8px;
  border-radius: 999px;
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  overflow: hidden;
}

.bar-fill {
  height: 100%;
  border-radius: 999px;
}

.bar-fill-green {
  background: #10b981;
}
.bar-fill-amber {
  background: #f59e0b;
}
.bar-fill-indigo {
  background: #4f67d8;
}
.bar-fill-slate {
  background: #94a3b8;
}

.role-sub-stats,
.chart-footnote {
  margin: 6px 0 0;
  font-size: 11.5px;
  color: #64748b;
}

.registry-header {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  margin-bottom: 16px;
}

.view-toggle-group {
  display: inline-flex;
  border: 1px solid #dce3f5;
  border-radius: 8px;
  background: #f5f7fd;
  padding: 2px;
}

.view-toggle-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 5px 10px;
  border-radius: 6px;
  border: none;
  background: transparent;
  color: #475569;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
}

.view-toggle-btn.active {
  background: #ffffff;
  color: #4f67d8;
  box-shadow: 0 1px 2px rgba(48, 63, 105, 0.08);
}

.filter-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  margin-bottom: 16px;
}

.search-input-wrap {
  position: relative;
  flex: 1 1 240px;
  min-width: 200px;
}

.search-icon {
  position: absolute;
  left: 10px;
  top: 50%;
  transform: translateY(-50%);
  pointer-events: none;
}

.light-input,
.light-select {
  background: #ffffff;
  border: 1px solid #dce3f5;
  border-radius: 8px;
  padding: 7px 12px;
  font-size: 13px;
  color: #303f69;
}

.search-input {
  width: 100%;
  padding-left: 32px;
}

.light-input:focus,
.light-select:focus {
  outline: none;
  border-color: #4f67d8;
}

/* Explicit Scoped Table Layout */
.e2-table-wrap {
  width: 100%;
  overflow-x: auto;
  border: 1px solid #dce3f5;
  border-radius: 10px;
}

.e2-cohort-table {
  width: 100%;
  min-width: 980px;
  border-collapse: separate;
  border-spacing: 0;
  text-align: left;
  font-size: 13px;
}

.e2-cohort-table col.col-case {
  width: 26%;
}
.e2-cohort-table col.col-logsource {
  width: 14%;
}
.e2-cohort-table col.col-outcome {
  width: 13%;
}
.e2-cohort-table col.col-align {
  width: 12%;
}
.e2-cohort-table col.col-scope {
  width: 11%;
}
.e2-cohort-table col.col-sied {
  width: 14%;
}
.e2-cohort-table col.col-action {
  width: 10%;
}

.e2-cohort-table thead th {
  padding: 12px 16px;
  background: #f5f7fd;
  border-bottom: 1px solid #dce3f5;
  font-size: 12px;
  font-weight: 700;
  color: #303f69;
  white-space: nowrap;
}

.e2-cohort-table tbody td {
  padding: 16px;
  line-height: 1.5;
  vertical-align: top;
  border-bottom: 1px solid #e8eefb;
  color: #475569;
}

.e2-cohort-table tbody tr:last-child td {
  border-bottom: none;
}

.e2-row {
  cursor: pointer;
  transition: background-color 0.15s ease;
}

.e2-row:hover {
  background: #f5f7fd;
}

.e2-row.is-selected {
  background: #e3e9ff;
}

.cell-nowrap {
  white-space: nowrap;
}

.case-title-text {
  font-size: 13.5px;
  font-weight: 600;
  color: #303f69;
  white-space: normal;
  word-break: break-word;
}

.case-meta-line {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  margin-top: 4px;
}

.case-id-mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 11.5px;
  color: #64748b;
  overflow-wrap: anywhere;
}

.role-badge {
  font-size: 11px;
  font-weight: 600;
  padding: 2px 7px;
  border-radius: 6px;
}

.role-positive {
  background: #e3e9ff;
  color: #303f69;
}
.role-control {
  background: #f1f5f9;
  color: #475569;
}
.role-unknown {
  background: #fef3c7;
  color: #92400e;
}

.logsource-primary {
  font-size: 13px;
  font-weight: 500;
  color: #303f69;
}

.logsource-secondary {
  font-size: 11.5px;
  color: #64748b;
  margin-top: 2px;
}

.outcome-pill {
  display: inline-block;
  font-size: 11.5px;
  font-weight: 600;
  padding: 3px 9px;
  border-radius: 999px;
  border: 1px solid transparent;
}

.outcome-compiled {
  background: #ecfdf5;
  border-color: #a7f3d0;
  color: #065f46;
}
.outcome-abstained {
  background: #fffbeb;
  border-color: #fde68a;
  color: #92400e;
}
.outcome-failed {
  background: #fef2f2;
  border-color: #fecaca;
  color: #991b1b;
}
.outcome-neutral {
  background: #f1f5f9;
  border-color: #cbd5e1;
  color: #475569;
}

.prov-pill {
  display: inline-block;
  font-size: 12px;
  font-weight: 600;
  padding: 2px 8px;
  border-radius: 6px;
}

.prov-ok {
  background: #ecfdf5;
  color: #065f46;
}
.prov-warn {
  background: #fffbeb;
  color: #92400e;
}
.prov-muted {
  background: #f1f5f9;
  color: #475569;
}

.prov-subnote {
  font-size: 11px;
  color: #64748b;
  margin-top: 2px;
}

.sied-pills {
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

.sied-neutral {
  font-size: 12px;
  color: #64748b;
}

.row-actions {
  display: flex;
  align-items: center;
  gap: 6px;
}

.e2-cards-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(300px, 1fr));
  gap: 16px;
}

.e2-grid-card {
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  border-radius: 10px;
  padding: 16px;
  cursor: pointer;
}

.e2-grid-card.is-selected {
  background: #e3e9ff;
  border-color: #4f67d8;
}

.card-top-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
}

.card-meta-pairs {
  display: flex;
  flex-direction: column;
  gap: 4px;
  font-size: 12px;
  color: #475569;
}

/* Selected Case Inspector */
.inspector-header {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
}

.inspector-kicker {
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: #4f67d8;
}

.inspector-title {
  margin: 2px 0 4px;
  font-size: 17px;
  font-weight: 700;
  color: #303f69;
}

.inspector-header-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

.replay-notice {
  margin: 12px 0 16px;
  padding: 10px 14px;
  border-radius: 8px;
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  font-size: 12.5px;
  color: #475569;
}

.inspector-sections-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 16px;
}

@media (max-width: 960px) {
  .inspector-sections-grid {
    grid-template-columns: 1fr;
  }
}

.inspector-subcard {
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  border-radius: 10px;
  padding: 16px;
}

.subcard-title {
  margin: 0 0 10px;
  font-size: 13px;
  font-weight: 700;
  color: #303f69;
}

.subcard-note {
  margin: 10px 0 0;
  font-size: 11.5px;
  color: #64748b;
}

.kv-list {
  margin: 0;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.kv-list > div {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.kv-list dt {
  font-size: 11px;
  font-weight: 600;
  color: #64748b;
}

.kv-list dd {
  margin: 0;
  font-size: 13px;
  color: #303f69;
}

.mono-text {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 12px;
}

/* Provenance & Limitations */
.provenance-header {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  margin-bottom: 14px;
}

.provenance-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
  margin-bottom: 16px;
}

@media (max-width: 900px) {
  .provenance-grid {
    grid-template-columns: 1fr;
  }
}

.provenance-item {
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  border-radius: 8px;
  padding: 10px 12px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.prov-kicker {
  font-size: 11px;
  font-weight: 600;
  color: #64748b;
}

.authoritative-summary-box {
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  border-radius: 10px;
  padding: 14px 16px;
}

.limitations-list {
  margin: 0;
  padding-left: 18px;
  display: flex;
  flex-direction: column;
  gap: 5px;
  font-size: 12.5px;
  color: #475569;
}

.tech-details-box {
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  border-radius: 8px;
  padding: 10px 14px;
  font-size: 12px;
}

.tech-details-box summary {
  cursor: pointer;
  font-weight: 600;
  color: #303f69;
}

.light-json-pre {
  margin: 10px 0 0;
  padding: 12px;
  border-radius: 8px;
  background: #ffffff;
  border: 1px solid #dce3f5;
  color: #303f69;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 11.5px;
  overflow-x: auto;
}

/* Legacy Frozen Demo Tab */
.legacy-notice-banner {
  padding: 12px 16px;
  border-radius: 10px;
  background: #fffbeb;
  border: 1px solid #fde68a;
  color: #92400e;
  font-size: 13px;
}

.cases-layout {
  display: grid;
  grid-template-columns: 36% 64%;
  gap: 16px;
}

@media (max-width: 960px) {
  .cases-layout {
    grid-template-columns: 1fr;
  }
}

.cases-stack {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.case-card {
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  border-radius: 10px;
  padding: 14px;
  cursor: pointer;
}

.case-card:hover {
  border-color: #b4c4f0;
}

.case-card.is-selected {
  background: #e3e9ff;
  border-color: #4f67d8;
}

.legacy-open-success {
  padding: 12px 14px;
  border-radius: 8px;
  background: #ecfdf5;
  border: 1px solid #a7f3d0;
}
</style>
