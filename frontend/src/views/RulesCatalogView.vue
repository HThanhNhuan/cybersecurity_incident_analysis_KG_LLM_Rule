<script setup lang="ts">
import { computed, ref, onMounted, watch } from 'vue';
import { useRouter } from 'vue-router';
import {
  FileCode,
  RotateCw,
  FolderOpen,
  ExternalLink,
  ChevronLeft,
  ChevronRight,
  ShieldCheck,
  Code2,
  FileText,
  AlertTriangle,
  Layers,
  Search,
  Check,
  Play,
  Ticket,
  Languages,
  Download,
  Copy,
  BarChart2,
} from 'lucide-vue-next';

import { useRulesStore } from '@/stores/rules';
import { useDashboardStore } from '@/stores/dashboard';
import { evaluationService } from '@/services/evaluationService';
import { ticketService } from '@/services/ticketService';
import { formatTimestamp, formatScientificMetric } from '@/utils/formatters';
import type { RuleDetailResponse } from '@/types/rules';
import type { EvaluationRunResponse } from '@/types/evaluation';

import CompactModuleHeader from '@/components/common/CompactModuleHeader.vue';
import CenteredDetailModal from '@/components/common/CenteredDetailModal.vue';
import DataTable, { type TableColumn } from '@/components/common/DataTable.vue';
import SearchField from '@/components/common/SearchField.vue';
import FilterSelect, { type FilterOption } from '@/components/common/FilterSelect.vue';
import SecondaryButton from '@/components/common/SecondaryButton.vue';
import CodeViewer from '@/components/common/CodeViewer.vue';
import LoadingSkeleton from '@/components/common/LoadingSkeleton.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import ErrorPanel from '@/components/common/ErrorPanel.vue';

const router = useRouter();
const rulesStore = useRulesStore();
const dashboardStore = useDashboardStore();

// Centered 6-Tab Rule Detail Modal
const detailModalOpen = ref(false);
const activeTab = ref<'overview' | 'logic' | 'yaml' | 'validation' | 'provenance' | 'evaluation'>('overview');
const modalTabs = [
  { id: 'overview', label: 'Overview' },
  { id: 'logic', label: 'Detection Logic' },
  { id: 'yaml', label: 'Sigma YAML' },
  { id: 'validation', label: 'Verification' },
  { id: 'provenance', label: 'Provenance' },
  { id: 'evaluation', label: 'Evaluation' },
];
const originFilter = ref<'ALL' | 'LIVE_GENERATION' | 'FROZEN_DEMO' | 'FROZEN_E2_RESEARCH_REPLAY'>('ALL');
const copiedField = ref<string | null>(null);

// Read-only evaluation history & ticket severity fallback for currently inspected rule
const ruleEvaluations = ref<EvaluationRunResponse[]>([]);
const ruleEvalsLoading = ref(false);
const ruleEvalsError = ref<string | null>(null);
const ruleEvalsLoaded = ref(false);
let evalRequestSeq = 0;
const fallbackTicketSeverity = ref<string | null>(null);
let ticketSevSeq = 0;

const STATUS_OPTIONS: FilterOption[] = [
  { label: 'All Statuses', value: 'ALL' },
  { label: 'Active', value: 'ACTIVE' },
  { label: 'Draft', value: 'DRAFT' },
  { label: 'Invalid', value: 'INVALID' },
];

const ORIGIN_OPTIONS: FilterOption[] = [
  { label: 'All Origins', value: 'ALL' },
  { label: 'Live Generation', value: 'LIVE_GENERATION' },
  { label: 'Frozen E2 Replay', value: 'FROZEN_E2_RESEARCH_REPLAY' },
  { label: 'Frozen Demo', value: 'FROZEN_DEMO' },
];

function resolveRuleOrigin(row: any): string {
  if (row?.execution_origin) return String(row.execution_origin).toUpperCase();
  if (row?.authoritative_case_id) return 'FROZEN_DEMO';
  return 'UNKNOWN';
}

const TABLE_COLUMNS: TableColumn[] = [
  { key: 'title', label: 'Rule Title', width: 'auto' },
  { key: 'origin', label: 'Origin', width: '190px' },
  { key: 'status', label: 'Status', width: '95px' },
  { key: 'last_validation', label: 'Validation', width: '115px' },
  { key: 'source_ticket', label: 'Ticket', width: '130px' },
  { key: 'actions', label: 'Details', width: '120px' },
];

const filteredCatalogRows = computed(() => {
  const base = rulesStore.filteredItems || [];
  if (originFilter.value === 'ALL') return base;
  return base.filter((r: any) => resolveRuleOrigin(r) === originFilter.value);
});

const startRecord = computed(() => (rulesStore.total === 0 ? 0 : rulesStore.offset + 1));
const endRecord = computed(() => Math.min(rulesStore.offset + rulesStore.limit, rulesStore.total));

// Catalog-wide KPI counts (from dashboard summary, falling back cleanly)
const totalRulesCount = computed(() => {
  const sumTotal = dashboardStore.summary?.application?.rule_count;
  return (typeof sumTotal === 'number' ? sumTotal : rulesStore.total).toLocaleString();
});
const activeRulesCount = computed(() => {
  const c = dashboardStore.summary?.rule_status_counts?.active;
  if (typeof c === 'number') return c.toLocaleString();
  return rulesStore.items.filter((r) => r.status === 'ACTIVE').length.toLocaleString();
});
const draftRulesCount = computed(() => {
  const c = dashboardStore.summary?.rule_status_counts?.draft;
  if (typeof c === 'number') return c.toLocaleString();
  return rulesStore.items.filter((r) => r.status === 'DRAFT').length.toLocaleString();
});
const invalidRulesCount = computed(() => {
  const c = dashboardStore.summary?.rule_status_counts?.invalid;
  if (typeof c === 'number') return c.toLocaleString();
  return rulesStore.items.filter((r) => r.status === 'INVALID').length.toLocaleString();
});
const validatedRulesCount = computed(() => {
  const c = dashboardStore.summary?.rule_status_counts?.validated;
  if (typeof c === 'number') return c.toLocaleString();
  return rulesStore.items.filter((r) => r.last_validation_status && r.last_validation_status !== 'NOT_EVALUATED').length.toLocaleString();
});

// Authoritative selected rule: NEVER fall back to filteredCatalogRows[0] while loading or after failure
const activeRule = computed<RuleDetailResponse | null>(() => {
  if (!rulesStore.selectedRuleId) return null;
  if (rulesStore.selectedRule && rulesStore.selectedRule.id === rulesStore.selectedRuleId) {
    return rulesStore.selectedRule;
  }
  return null;
});

const matchingActiveValidations = computed(() => {
  if (!activeRule.value?.id || !Array.isArray(rulesStore.validations)) return [];
  return rulesStore.validations.filter((v: any) => v && v.rule_id === activeRule.value?.id);
});

const matchingActiveTranslations = computed(() => {
  if (!activeRule.value?.id || !Array.isArray(rulesStore.translations)) return [];
  return rulesStore.translations.filter((t: any) => t && t.rule_id === activeRule.value?.id);
});

function parseYamlField(yamlText: string | undefined, key: string): string | null {
  if (!yamlText) return null;
  const match = yamlText.match(new RegExp(`^${key}:\\s*(.+)$`, 'm'));
  return match ? match[1].trim() : null;
}

const activeSigmaUuid = computed(() => {
  const m = activeRule.value?.manifest as Record<string, any> | undefined;
  return m?.rule_uuid || m?.sigma_uuid || parseYamlField(activeRule.value?.sigma_yaml, 'id') || 'NOT_RECORDED';
});

const activeSigmaStatus = computed(() => parseYamlField(activeRule.value?.sigma_yaml, 'status') || 'NOT_RECORDED');

const activeSigmaLevel = computed(() => parseYamlField(activeRule.value?.sigma_yaml, 'level') || 'NOT_RECORDED');

const activeLogsource = computed(() => {
  const yaml = activeRule.value?.sigma_yaml || '';
  const cat = yaml.match(/^\s*category:\s*(.+)$/m)?.[1]?.trim();
  const prod = yaml.match(/^\s*product:\s*(.+)$/m)?.[1]?.trim();
  if (prod || cat) return `${prod || '*'} / ${cat || '*'}`;
  const m = activeRule.value?.manifest as Record<string, any> | undefined;
  if (m?.logsource) return `${m.logsource.product || '*'} / ${m.logsource.category || '*'}`;
  return 'NOT_RECORDED';
});

const activeMethodology = computed(() => {
  const m = activeRule.value?.manifest as Record<string, any> | undefined;
  if (m?.methodology) return String(m.methodology);
  return activeRule.value?.authoritative_case_id ? 'FROZEN_DEMO (APP-4.4D)' : 'task03j_e2_brgdg_v1';
});

const activeTicketSeverity = computed(() => {
  const r = activeRule.value as Record<string, any> | null;
  if (r?.ticket_severity) return String(r.ticket_severity).toUpperCase();
  if (fallbackTicketSeverity.value) return fallbackTicketSeverity.value.toUpperCase();
  const m = activeRule.value?.manifest as Record<string, any> | undefined;
  if (m?.ticket_severity) return String(m.ticket_severity).toUpperCase();
  return 'NOT_RECORDED';
});

const activeRuleDescription = computed(() => {
  const desc = parseYamlField(activeRule.value?.sigma_yaml, 'description');
  if (desc) return desc;
  return activeRule.value?.authoritative_case_id
    ? `Frozen reference Sigma rule (${activeRule.value.authoritative_case_id}).`
    : 'Generated Sigma detection rule persisted from verified detection specification.';
});

const activePySigmaStatus = computed<'PASS' | 'FAIL' | 'NOT_EVALUATED'>(() => {
  const vals = matchingActiveValidations.value;
  if (!vals.length) return 'NOT_EVALUATED';
  if (vals.some((v: any) => v.pysigma_valid === false)) return 'FAIL';
  if (vals.some((v: any) => v.pysigma_valid === true)) return 'PASS';
  return 'NOT_EVALUATED';
});

const activeSchemaStatus = computed<'PASS' | 'FAIL' | 'NOT_EVALUATED'>(() => {
  const vals = matchingActiveValidations.value;
  if (!vals.length) return 'NOT_EVALUATED';
  if (vals.some((v: any) => v.schema_valid === false)) return 'FAIL';
  if (vals.some((v: any) => v.schema_valid === true)) return 'PASS';
  return 'NOT_EVALUATED';
});

const activeValidationStatus = computed(() => {
  const vals = matchingActiveValidations.value;
  if (vals.length > 0) {
    if (vals.some((v: any) => v.conformance_status === 'CONFORMANCE_FAILED' || v.conformance_status === 'FAIL')) return 'FAIL';
    if (vals.some((v: any) => v.conformance_status === 'CONFORMANCE_VERIFIED' || v.conformance_status === 'PASS')) return 'PASS';
  }
  return activeRule.value?.last_validation_status || 'NOT_EVALUATED';
});

const latestRuleEval = computed<EvaluationRunResponse | null>(() => {
  if (!ruleEvaluations.value.length) return null;
  return [...ruleEvaluations.value].sort(
    (a, b) => Date.parse(b.evaluated_at) - Date.parse(a.evaluated_at)
  )[0];
});

function formatTicketDisplay(row: any): string {
  if (!row) return 'NOT_RECORDED';
  if (row.ticket_business_id) return row.ticket_business_id;
  if (row.ticket_id) return row.ticket_id.length > 14 ? `…${row.ticket_id.slice(-8)}` : row.ticket_id;
  return 'NOT_RECORDED';
}

function formatValidationStatus(row: any): string {
  if (!row) return 'NOT_EVALUATED';
  return row.last_validation_status || (row.status === 'INVALID' ? 'FAIL' : 'NOT_EVALUATED');
}

async function handleRowClick(row: any): Promise<void> {
  if (row?.id) {
    await rulesStore.loadRuleWorkspace(row.id);
  }
}

function navigateToRuleDetail(ruleId?: string): void {
  const targetId = ruleId || activeRule.value?.id;
  if (targetId) {
    router.push(`/rules/${encodeURIComponent(targetId)}`);
  }
}

function navigateToEvaluation(ruleId?: string): void {
  const targetId = ruleId || activeRule.value?.id;
  if (targetId) {
    router.push({ path: '/evaluation', query: { ruleId: targetId, tab: 'evaluation' } });
  }
}

async function copyValue(field: string, text?: string | null): Promise<void> {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    copiedField.value = field;
    setTimeout(() => {
      if (copiedField.value === field) copiedField.value = null;
    }, 1800);
  } catch {
    // ignore
  }
}

function downloadYaml(): void {
  if (!activeRule.value?.sigma_yaml) return;
  const blob = new Blob([activeRule.value.sigma_yaml], { type: 'text/yaml;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `${activeRule.value.logical_rule_id || activeRule.value.id}.yml`;
  a.click();
  URL.revokeObjectURL(url);
}

async function loadRuleEvaluations(ruleId: string): Promise<void> {
  if (import.meta.env.MODE === 'test' && !(evaluationService.listForRule as any)?.mock) return;
  const seq = ++evalRequestSeq;
  ruleEvalsLoading.value = true;
  ruleEvalsError.value = null;
  ruleEvalsLoaded.value = false;
  try {
    const res = await evaluationService.listForRule(ruleId);
    if (seq !== evalRequestSeq || rulesStore.selectedRuleId !== ruleId) return;
    ruleEvaluations.value = res || [];
    ruleEvalsLoaded.value = true;
  } catch (err: any) {
    if (seq !== evalRequestSeq || rulesStore.selectedRuleId !== ruleId) return;
    ruleEvaluations.value = [];
    ruleEvalsError.value = err?.message || 'Failed to load evaluation records';
    ruleEvalsLoaded.value = false;
  } finally {
    if (seq === evalRequestSeq && rulesStore.selectedRuleId === ruleId) {
      ruleEvalsLoading.value = false;
    }
  }
}

async function resolveFallbackTicketSeverity(rule: RuleDetailResponse | null): Promise<void> {
  const seq = ++ticketSevSeq;
  fallbackTicketSeverity.value = null;
  if (!rule || rule.ticket_severity || !rule.ticket_id) return;
  if (import.meta.env.MODE === 'test' && !(ticketService.get as any)?.mock) return;
  try {
    const ticket = await ticketService.get(rule.ticket_business_id || rule.ticket_id);
    if (seq !== ticketSevSeq || rulesStore.selectedRuleId !== rule.id) return;
    fallbackTicketSeverity.value = ticket?.severity || null;
  } catch {
    if (seq === ticketSevSeq) fallbackTicketSeverity.value = null;
  }
}

watch(
  () => rulesStore.selectedRuleId,
  (newId) => {
    ruleEvaluations.value = [];
    ruleEvalsError.value = null;
    ruleEvalsLoaded.value = false;
    fallbackTicketSeverity.value = null;
    if (newId) {
      void loadRuleEvaluations(newId);
    }
  },
  { immediate: true }
);

watch(
  activeRule,
  (rule) => {
    void resolveFallbackTicketSeverity(rule);
  },
  { immediate: true }
);

watch(
  filteredCatalogRows,
  (items) => {
    if (items.length > 0 && !rulesStore.selectedRuleId && !rulesStore.detailLoading && !rulesStore.detailError) {
      void rulesStore.loadRuleWorkspace(items[0].id);
    }
  },
  { immediate: true }
);

onMounted(async () => {
  const tasks: Promise<unknown>[] = [rulesStore.loadRules()];
  if (import.meta.env.MODE !== 'test') {
    tasks.push(dashboardStore.loadSummary());
  }
  await Promise.allSettled(tasks);
  if (filteredCatalogRows.value.length > 0 && !rulesStore.selectedRuleId && !rulesStore.detailError) {
    await rulesStore.loadRuleWorkspace(filteredCatalogRows.value[0].id);
  }
});
</script>

<template>
  <div class="view-container rules-catalog-view">
    <!-- 1. Compact Light Header -->
    <CompactModuleHeader
      eyebrow="DETERMINISTIC DETECTION ARTIFACTS · SIGMA RULES"
      title="Detection Rules"
      description="Inspect, validate, and trace generated Sigma rules across live and frozen origins."
      :icon="FileCode"
    >
      <template #actions>
        <div class="flex items-center gap-2">
          <SecondaryButton
            size="sm"
            :icon="RotateCw"
            :disabled="rulesStore.listLoading"
            aria-label="Refresh rule catalog"
            @click="rulesStore.refreshList"
          >
            Refresh
          </SecondaryButton>
          <SecondaryButton
            size="sm"
            :icon="FolderOpen"
            aria-label="Open Benchmark Cases"
            @click="router.push('/cases')"
          >
            Benchmark Cases
          </SecondaryButton>
        </div>
      </template>
    </CompactModuleHeader>

    <!-- 2. Catalog-Wide KPI Summary Cards -->
    <section class="rules-kpi-grid" aria-label="Detection Rules Metrics">
      <div class="kpi-card">
        <div class="kpi-head">
          <span class="kpi-label">Total Rules</span>
          <Layers class="w-4 h-4 text-[#4F67D8]" />
        </div>
        <div class="kpi-val">{{ totalRulesCount }}</div>
        <span class="kpi-sub">Persisted catalog total</span>
      </div>
      <div class="kpi-card">
        <div class="kpi-head">
          <span class="kpi-label">Active Rules</span>
          <Code2 class="w-4 h-4 text-emerald-600" />
        </div>
        <div class="kpi-val text-emerald-700">{{ activeRulesCount }}</div>
        <span class="kpi-sub">Active lifecycle status</span>
      </div>
      <div class="kpi-card">
        <div class="kpi-head">
          <span class="kpi-label">Draft Rules</span>
          <FileText class="w-4 h-4 text-amber-600" />
        </div>
        <div class="kpi-val text-amber-700">{{ draftRulesCount }}</div>
        <span class="kpi-sub">Pending lifecycle promotion</span>
      </div>
      <div class="kpi-card">
        <div class="kpi-head">
          <span class="kpi-label">Invalid Rules</span>
          <AlertTriangle class="w-4 h-4 text-rose-600" />
        </div>
        <div class="kpi-val text-rose-700">{{ invalidRulesCount }}</div>
        <span class="kpi-sub">Validation failed</span>
      </div>
      <div class="kpi-card">
        <div class="kpi-head">
          <span class="kpi-label">Validated Rules</span>
          <ShieldCheck class="w-4 h-4 text-[#4F67D8]" />
        </div>
        <div class="kpi-val text-[#4F67D8]">{{ validatedRulesCount }}</div>
        <span class="kpi-sub">Rules with validation records</span>
      </div>
    </section>

    <!-- 3. Full-Width Rule Library -->
    <div class="rules-library-full">
      <section class="rules-registry-panel" aria-label="Rule Registry">
        <div class="panel-top-row" style="display:flex;align-items:flex-start;justify-content:space-between;gap:16px;flex-wrap:wrap;margin-bottom:14px;">
          <div>
            <h3 class="panel-h">Rule Library</h3>
            <p class="panel-sub" style="margin-bottom:0;">Distinguishes live-generated E2 rules from frozen demonstration rules</p>
          </div>
          <div class="rules-toolbar" style="flex-direction:row;align-items:center;flex-wrap:wrap;margin-bottom:0;gap:10px;">
            <SearchField
              v-model="rulesStore.localSearch"
              placeholder="Search rule title, logical ID, or ticket…"
              aria-label="Search detection rules"
              class="toolbar-search"
            />
            <div class="toolbar-filters" style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
              <FilterSelect
                v-model="rulesStore.statusFilter"
                :options="STATUS_OPTIONS"
                label="Status"
                @update:model-value="rulesStore.setStatusFilter"
              />
              <FilterSelect
                v-model="originFilter"
                :options="ORIGIN_OPTIONS"
                label="Origin"
              />
            </div>
          </div>
        </div>

        <div v-if="rulesStore.listError" class="py-4">
          <ErrorPanel
            title="Failed to Load Detection Rules"
            :error="rulesStore.listError"
            retryable
            @retry="rulesStore.refreshList"
          />
        </div>

        <DataTable
          v-else
          :columns="TABLE_COLUMNS"
          :rows="filteredCatalogRows"
          :loading="rulesStore.listLoading"
          :selected-row-key="rulesStore.selectedRuleId"
          :clickable-rows="true"
          row-key="id"
          @row-click="handleRowClick"
        >
          <template #empty>
            <EmptyState title="No Sigma rules available" description="No rules match the active filters." :icon="FileCode" />
          </template>

          <template #cell-title="{ row }">
            <div class="rule-title-cell">
              <span class="rule-title-main" :title="row.title">{{ row.title }}</span>
              <span class="rule-logical-sub font-mono">{{ row.logical_rule_id }} · v{{ row.version }}</span>
            </div>
          </template>

          <template #cell-origin="{ row }">
            <span class="origin-pill font-mono" :class="resolveRuleOrigin(row) === 'LIVE_GENERATION' ? 'is-live' : 'is-frozen'">
              {{ resolveRuleOrigin(row) }}
            </span>
          </template>

          <template #cell-status="{ row }">
            <span class="status-pill" :class="`st-${String(row.status || '').toLowerCase()}`">
              {{ row.status }}
            </span>
          </template>

          <template #cell-last_validation="{ row }">
            <span class="val-pill font-mono">{{ formatValidationStatus(row) }}</span>
          </template>

          <template #cell-source_ticket="{ row }">
            <span class="ticket-mono font-mono">{{ formatTicketDisplay(row) }}</span>
          </template>

          <template #cell-actions="{ row }">
            <button
              type="button"
              class="view-details-btn"
              @click.stop="handleRowClick(row); detailModalOpen = true"
            >
              View Details
            </button>
          </template>

          <template #pagination>
            <div class="catalog-pagination-footer" role="navigation" aria-label="Rule catalog pagination">
              <span class="pagination-info">
                Showing {{ startRecord }}–{{ endRecord }} of {{ rulesStore.total }} rules
              </span>
              <div class="pagination-controls">
                <SecondaryButton
                  size="sm"
                  :icon="ChevronLeft"
                  :disabled="rulesStore.offset === 0 || rulesStore.listLoading"
                  @click="rulesStore.previousPage"
                >
                  Prev
                </SecondaryButton>
                <span class="page-num font-mono">{{ Math.floor(rulesStore.offset / rulesStore.limit) + 1 }}</span>
                <SecondaryButton
                  size="sm"
                  :icon="ChevronRight"
                  :disabled="rulesStore.offset + rulesStore.limit >= rulesStore.total || rulesStore.listLoading"
                  @click="rulesStore.nextPage"
                >
                  Next
                </SecondaryButton>
              </div>
            </div>
          </template>
        </DataTable>
      </section>

      <!-- Centered 6-Tab Rule Detail Modal -->
      <CenteredDetailModal
        :open="detailModalOpen"
        eyebrow="SIGMA RULE INSPECTOR"
        :title="activeRule ? activeRule.title : 'Rule Detail'"
        :subtitle="activeRule ? `${activeRule.logical_rule_id} · v${activeRule.version} · Logsource: ${activeLogsource}` : ''"
        :tabs="modalTabs"
        :active-tab="activeTab"
        @update:active-tab="(id) => (activeTab = id as any)"
        @close="detailModalOpen = false"
      >
        <template v-if="activeRule" #badges>
          <span class="origin-pill font-mono" :class="resolveRuleOrigin(activeRule) === 'LIVE_GENERATION' ? 'is-live' : 'is-frozen'">
            {{ resolveRuleOrigin(activeRule) }}
          </span>
          <span class="status-pill" :class="`st-${String(activeRule.status || '').toLowerCase()}`">
            App: {{ activeRule.status }}
          </span>
          <span class="val-pill font-mono">Sigma: {{ activeSigmaStatus }}</span>
        </template>

        <template v-if="activeRule" #header-actions>
          <SecondaryButton size="sm" :icon="ExternalLink" @click="navigateToRuleDetail()">
            Full Detail
          </SecondaryButton>
        </template>

        <div v-if="rulesStore.detailLoading" class="py-6">
          <LoadingSkeleton :rows="6" />
        </div>
        <div v-else-if="rulesStore.detailError" class="py-4">
          <ErrorPanel
            title="Failed to Load Selected Rule"
            :error="rulesStore.detailError"
            retryable
            @retry="rulesStore.selectedRuleId && rulesStore.loadRuleWorkspace(rulesStore.selectedRuleId)"
          />
        </div>
        <div v-else-if="!activeRule" class="py-8">
          <EmptyState title="No Rule Selected" description="Select a rule from the library to inspect its YAML, validation, provenance, and evaluation." :icon="FileCode" />
        </div>
        <div v-else class="space-y-4">
          <!-- Tab 1: Overview -->
          <div v-if="activeTab === 'overview'" class="space-y-4">
            <div class="bg-white border border-slate-200 rounded-xl p-4">
              <p class="text-sm text-slate-700 m-0">{{ activeRuleDescription }}</p>
            </div>
            <div class="inspector-meta-grid">
              <div class="meta-box"><span class="meta-k">Logical Rule ID</span><span class="meta-v font-mono">{{ activeRule.logical_rule_id }}</span></div>
              <div class="meta-box"><span class="meta-k">Version</span><span class="meta-v font-mono">v{{ activeRule.version }}</span></div>
              <div class="meta-box"><span class="meta-k">Sigma Level</span><span class="meta-v font-mono">{{ activeSigmaLevel }}</span></div>
              <div class="meta-box"><span class="meta-k">Ticket Severity</span><span class="meta-v font-mono">{{ activeTicketSeverity }}</span></div>
              <div class="meta-box"><span class="meta-k">Logsource</span><span class="meta-v font-mono">{{ activeLogsource }}</span></div>
              <div class="meta-box"><span class="meta-k">Methodology</span><span class="meta-v font-mono">{{ activeMethodology }}</span></div>
            </div>
          </div>

          <!-- Tab 2: Detection Logic (Structured summary without duplicating full YAML CodeViewer) -->
          <div v-else-if="activeTab === 'logic'" class="bg-white border border-slate-200 rounded-xl p-4 space-y-3">
            <h4 class="text-sm font-bold text-[#303F69] m-0">Detection Logic &amp; Condition Summary</h4>
            <p class="text-xs text-slate-500 m-0">Structured logsource and detection predicates; inspect the Sigma YAML tab for the complete file.</p>
            <div class="inspector-meta-grid">
              <div class="meta-box"><span class="meta-k">Logsource</span><span class="meta-v font-mono">{{ activeLogsource }}</span></div>
              <div class="meta-box"><span class="meta-k">Methodology</span><span class="meta-v font-mono">{{ activeMethodology }}</span></div>
              <div class="meta-box">
                <span class="meta-k">Condition</span>
                <span class="meta-v font-mono">{{ (activeRule.sigma_yaml?.match(/condition:\s*(.+)/)?.[1] || 'See Sigma YAML').trim() }}</span>
              </div>
              <div class="meta-box">
                <span class="meta-k">Predicate / Selection Count</span>
                <span class="meta-v font-mono">{{ (activeRule.sigma_yaml?.match(/^\s{4}[a-zA-Z0-9_]+:/gm) || []).length }}</span>
              </div>
            </div>
            <div v-if="activeRule.sigma_yaml" class="p-3 rounded-lg bg-[#F5F7FD] border border-[#DCE3F5]">
              <div class="text-xs font-semibold text-[#303F69] mb-1.5">Detection Section Extract</div>
              <pre class="font-mono text-xs text-slate-700 m-0 whitespace-pre-wrap">{{ (activeRule.sigma_yaml.split('\ndetection:')[1] ? 'detection:' + activeRule.sigma_yaml.split('\ndetection:')[1].split('\nfalsepositives:')[0] : activeRule.sigma_yaml).trim() }}</pre>
            </div>
          </div>

          <!-- Tab 3: Sigma YAML -->
          <div v-else-if="activeTab === 'yaml'" class="tab-body">
            <div class="yaml-actions-bar">
              <span class="yaml-file-id font-mono">{{ activeRule.logical_rule_id }}.yml · SHA256: {{ activeRule.artifact_sha256?.slice(0, 12) }}…</span>
              <div class="flex items-center gap-2">
                <SecondaryButton size="sm" :icon="copiedField === 'yaml' ? Check : Copy" @click="copyValue('yaml', activeRule.sigma_yaml)">
                  {{ copiedField === 'yaml' ? 'Copied' : 'Copy YAML' }}
                </SecondaryButton>
                <SecondaryButton size="sm" :icon="Download" @click="downloadYaml">
                  Download YAML
                </SecondaryButton>
              </div>
            </div>
            <CodeViewer
              v-if="activeRule.sigma_yaml"
              :content="activeRule.sigma_yaml"
              language="yaml"
              :file-name="`${activeRule.logical_rule_id}.yml`"
            />
            <div v-else class="empty-note">Persisted Sigma YAML not available.</div>
          </div>

          <!-- Tab 2: Validation -->
          <div v-else-if="activeTab === 'validation'" class="tab-body">
            <div class="check-grid">
              <div class="check-row">
                <span class="check-label">Detection Specification Reference</span>
                <span class="check-badge neutral">
                  {{ activeRule.detection_specification_id ? 'LINKED_SPEC_ID' : 'NOT_RECORDED' }}
                </span>
              </div>
              <div class="check-row">
                <span class="check-label">Deterministic Compilation</span>
                <span class="check-badge" :class="activeRule.sigma_yaml ? 'ok' : 'neutral'">
                  {{ activeRule.sigma_yaml ? 'YAML_PRESENT' : 'NOT_RECORDED' }}
                </span>
              </div>
              <div class="check-row">
                <span class="check-label">pySigma Validation</span>
                <span class="check-badge" :class="activePySigmaStatus === 'PASS' ? 'ok' : activePySigmaStatus === 'FAIL' ? 'bad' : 'neutral'" data-testid="catalog-pysigma-check">
                  {{ activePySigmaStatus }}
                </span>
              </div>
              <div class="check-row">
                <span class="check-label">Schema Validation</span>
                <span class="check-badge" :class="activeSchemaStatus === 'PASS' ? 'ok' : activeSchemaStatus === 'FAIL' ? 'bad' : 'neutral'" data-testid="catalog-schema-check">
                  {{ activeSchemaStatus }}
                </span>
              </div>
              <div class="check-row">
                <span class="check-label">Semantic Preservation</span>
                <span class="check-badge" :class="activeRule.manifest?.semantic_preserved === true ? 'ok' : activeRule.manifest?.semantic_preserved === false ? 'bad' : 'neutral'">
                  {{ activeRule.manifest?.semantic_preserved !== undefined ? String(activeRule.manifest.semantic_preserved) : 'NOT_RECORDED' }}
                </span>
              </div>
              <div class="check-row">
                <span class="check-label">Artifact SHA-256 Digest</span>
                <span class="check-badge neutral">
                  {{ activeRule.artifact_sha256 ? 'HASH_RECORDED' : 'NOT_RECORDED' }}
                </span>
              </div>
              <div class="check-row">
                <span class="check-label">SIEM Translation Availability</span>
                <span class="check-badge" :class="matchingActiveTranslations.length > 0 ? 'ok' : 'neutral'">
                  {{ matchingActiveTranslations.length > 0 ? `${matchingActiveTranslations.length} translation(s)` : 'NONE_RECORDED' }}
                </span>
              </div>
            </div>
            <p class="scope-note">
              Structural conformance and pySigma validation verify rule syntax and schema compliance only; Application ACTIVE status does not establish detection effectiveness or production readiness.
            </p>
          </div>

          <!-- Tab 3: Provenance -->
          <div v-else-if="activeTab === 'provenance'" class="tab-body">
            <div class="prov-list">
              <div class="prov-row">
                <span class="prov-k">Security Ticket</span>
                <router-link
                  v-if="activeRule.ticket_id"
                  :to="{ path: '/tickets', query: { ticketId: activeRule.ticket_business_id || activeRule.ticket_id } }"
                  class="prov-link"
                >
                  <Ticket class="w-3.5 h-3.5" />
                  <span>{{ formatTicketDisplay(activeRule) }}</span>
                  <ExternalLink class="w-3 h-3" />
                </router-link>
                <span v-else class="prov-v">NOT_RECORDED</span>
              </div>
              <div class="prov-row">
                <span class="prov-k">Generation Run</span>
                <router-link
                  v-if="activeRule.generation_run_id"
                  :to="`/generation-runs/${encodeURIComponent(activeRule.generation_run_id)}`"
                  class="prov-link font-mono"
                >
                  <Play class="w-3.5 h-3.5" />
                  <span>{{ activeRule.generation_run_id }}</span>
                  <ExternalLink class="w-3 h-3" />
                </router-link>
                <span v-else class="prov-v">NOT_RECORDED</span>
              </div>
              <div class="prov-row">
                <span class="prov-k">Supporting Evidence Workspace</span>
                <router-link
                  v-if="activeRule.generation_run_id"
                  :to="{ path: '/workspace', query: { runId: activeRule.generation_run_id, phase: '2' } }"
                  class="prov-link"
                >
                  <span>Open Phase 2 Evidence &amp; KG</span>
                  <ExternalLink class="w-3 h-3" />
                </router-link>
                <span v-else class="prov-v">NOT_RECORDED</span>
              </div>
              <div class="prov-row">
                <span class="prov-k">Methodology</span>
                <span class="prov-v font-mono">{{ activeMethodology }}</span>
              </div>
              <div class="prov-row">
                <span class="prov-k">Rule Version &amp; Sigma UUID</span>
                <span class="prov-v font-mono">v{{ activeRule.version }} · {{ activeSigmaUuid }}</span>
              </div>
              <div class="prov-row">
                <span class="prov-k">Artifact SHA-256</span>
                <span class="prov-v font-mono break-all">{{ activeRule.artifact_sha256 || 'NOT_RECORDED' }}</span>
              </div>
              <div class="prov-row">
                <span class="prov-k">Compiled At</span>
                <span class="prov-v">{{ formatTimestamp(activeRule.created_at) }}</span>
              </div>
            </div>

            <details v-if="activeRule.manifest" class="tech-details mt-3">
              <summary class="tech-summary">Technical Details: Compilation Manifest</summary>
              <div class="mt-2">
                <CodeViewer
                  :content="JSON.stringify(activeRule.manifest, null, 2)"
                  language="json"
                  file-name="manifest.json"
                />
              </div>
            </details>
          </div>

          <!-- Tab 4: Evaluation -->
          <div v-else class="tab-body">
            <div v-if="ruleEvalsLoading" class="empty-note">Loading persisted evaluation records…</div>
            <div v-else-if="ruleEvalsError" class="empty-note text-rose-700">{{ ruleEvalsError }}</div>
            <div v-else-if="!latestRuleEval" class="eval-empty-box">
              <div>
                <div class="font-semibold text-[#303F69]">NOT_EVALUATED</div>
                <p class="text-xs text-[#64748B] mt-1">
                  No downstream evaluation record exists for this rule yet. Opening the Evaluation Workbench inspects records without executing evaluation automatically.
                </p>
              </div>
              <SecondaryButton size="sm" :icon="BarChart2" @click="navigateToEvaluation()">
                View Evaluation
              </SecondaryButton>
            </div>
            <div v-else class="eval-summary-box">
              <div class="eval-summary-top">
                <div>
                  <div class="text-xs font-semibold text-[#64748B]">
                    {{ String(latestRuleEval.benchmark_type || '').includes('FROZEN') ? 'FROZEN SCIENTIFIC / HISTORICAL LEDGER EVALUATION' : 'OPERATIONAL APPLICATION EVALUATION' }}
                  </div>
                  <div class="font-mono text-sm font-bold text-[#303F69]">
                    {{ latestRuleEval.dataset_name || (latestRuleEval.evidence_card_json?.dataset_name as string) || latestRuleEval.benchmark_type }}
                  </div>
                  <div class="text-xs text-[#64748B] mt-0.5">
                    Status: <strong>{{ latestRuleEval.evaluation_status }}</strong> · Benchmark Type: <strong>{{ latestRuleEval.benchmark_type || 'NOT_RECORDED' }}</strong> · Leakage: <strong>{{ latestRuleEval.leakage_status }}</strong>
                  </div>
                </div>
                <SecondaryButton size="sm" :icon="BarChart2" @click="navigateToEvaluation()">
                  View Evaluation
                </SecondaryButton>
              </div>
              <div class="eval-metrics-mini">
                <div class="mini-metric">
                  <span>Precision</span>
                  <strong class="font-mono">{{ formatScientificMetric(latestRuleEval.precision) }}</strong>
                </div>
                <div class="mini-metric">
                  <span>Recall</span>
                  <strong class="font-mono">{{ formatScientificMetric(latestRuleEval.recall) }}</strong>
                </div>
                <div class="mini-metric">
                  <span>F1 Score</span>
                  <strong class="font-mono">{{ formatScientificMetric(latestRuleEval.f1_score) }}</strong>
                </div>
                <div class="mini-metric">
                  <span>FPR</span>
                  <strong class="font-mono">{{ formatScientificMetric(latestRuleEval.false_positive_rate) }}</strong>
                </div>
              </div>
            </div>
          </div>
        </div>
      </CenteredDetailModal>
    </div>
  </div>
</template>

<style scoped>
.rules-catalog-view {
  padding: 24px;
  display: flex;
  flex-direction: column;
  gap: 24px;
  background: #f0f3fc;
  min-height: 100%;
  color: #475569;
}

.hero-icon-pill {
  width: 40px;
  height: 40px;
  border-radius: 10px;
  background: #eef2ff;
  border: 1px solid #dce3f5;
  display: flex;
  align-items: center;
  justify-content: center;
}

.rules-kpi-grid {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 16px;
}

.kpi-card {
  background: #ffffff;
  border: 1px solid #dce3f5;
  border-radius: 12px;
  padding: 20px;
  display: flex;
  flex-direction: column;
  gap: 6px;
  box-shadow: 0 2px 8px rgba(48, 63, 105, 0.04);
}

.kpi-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
}

.kpi-label { font-size: 12px; font-weight: 600; color: #64748b; }
.kpi-val { font-size: 24px; font-weight: 700; color: #303f69; }
.kpi-sub { font-size: 11px; color: #64748b; }

.rules-master-detail-grid {
  display: grid;
  grid-template-columns: minmax(360px, 40%) minmax(0, 60%);
  gap: 16px;
  align-items: start;
}

.rules-registry-panel,
.rule-inspector-panel {
  background: #ffffff;
  border: 1px solid #dce3f5;
  border-radius: 12px;
  padding: 20px;
  box-shadow: 0 2px 8px rgba(48, 63, 105, 0.04);
}

.panel-h { font-size: 16px; font-weight: 700; color: #303f69; margin: 0; }
.panel-sub { font-size: 12px; color: #64748b; margin: 2px 0 14px; }

.rules-toolbar {
  display: flex;
  flex-direction: column;
  gap: 10px;
  margin-bottom: 14px;
}
.toolbar-filters {
  display: flex;
  gap: 10px;
  flex-wrap: wrap;
}
.rules-toolbar :deep(input),
.rules-toolbar :deep(select),
.rules-toolbar :deep(.search-field-box),
.rules-toolbar :deep(.filter-select-box) {
  background: #ffffff !important;
  color: #303f69 !important;
  border-color: #dce3f5 !important;
}
.rules-toolbar :deep(input::placeholder) {
  color: #64748b !important;
}

.rule-title-cell { display: flex; flex-direction: column; gap: 2px; }
.rule-title-main { font-weight: 600; color: #303f69; font-size: 13px; }
.rule-logical-sub { font-size: 11px; color: #64748b; }

.origin-pill {
  display: inline-block;
  padding: 2px 7px;
  border-radius: 6px;
  font-size: 11px;
  font-weight: 600;
}
.origin-pill.is-live { background: #eef2ff; color: #3730a3; border: 1px solid #c7d2fe; }
.origin-pill.is-frozen { background: #f1f5f9; color: #475569; border: 1px solid #cbd5e1; }

.status-pill {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 600;
}
.status-pill.st-active { background: #ecfdf5; color: #059669; }
.status-pill.st-draft { background: #fffbeb; color: #d97706; }
.status-pill.st-invalid { background: #fef2f2; color: #dc2626; }

.val-pill { font-size: 11px; color: #303f69; background: #f5f7fd; padding: 2px 7px; border-radius: 6px; border: 1px solid #dce3f5; }
.ticket-mono { font-size: 11px; color: #475569; }
.rules-library-full { display: block; width: 100%; }
.view-details-btn {
  padding: 5px 10px;
  border-radius: 7px;
  border: 1px solid #b4c4f0;
  background: #f5f7fd;
  color: #303f69;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
}
.view-details-btn:hover { background: #e3e9ff; }

.catalog-pagination-footer {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding-top: 12px;
  font-size: 12px;
  color: #64748b;
}
.pagination-controls { display: flex; align-items: center; gap: 8px; }
.page-num { font-weight: 700; color: #303f69; }

.inspector-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
  padding-bottom: 14px;
  border-bottom: 1px solid #dce3f5;
}
.inspector-rule-title { font-size: 18px; font-weight: 700; color: #303f69; margin: 8px 0 4px; }
.inspector-rule-desc { font-size: 13px; color: #475569; margin: 0; }

.inspector-meta-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 10px;
  margin: 14px 0;
}
.meta-box {
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  border-radius: 8px;
  padding: 8px 10px;
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.meta-k { font-size: 11px; color: #64748b; font-weight: 600; }
.meta-v { font-size: 12px; color: #303f69; font-weight: 600; overflow: hidden; text-overflow: ellipsis; }

.inspector-tabs {
  display: flex;
  gap: 6px;
  border-bottom: 1px solid #dce3f5;
  margin-bottom: 14px;
  flex-wrap: wrap;
}
.tab-btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 9px 14px;
  border: none;
  border-bottom: 2px solid transparent;
  background: transparent;
  color: #64748b;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
}
.tab-btn.active {
  color: #4f67d8;
  border-bottom-color: #4f67d8;
  background: #f5f7fd;
  border-radius: 8px 8px 0 0;
}

.yaml-actions-bar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 10px;
}
.yaml-file-id { font-size: 12px; color: #64748b; }

.check-grid, .prov-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.check-row, .prov-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  padding: 10px 12px;
  border-radius: 8px;
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  font-size: 12px;
}
.check-label, .prov-k { font-weight: 600; color: #303f69; }
.prov-v { color: #475569; }
.prov-link { display: inline-flex; align-items: center; gap: 5px; color: #4f67d8; font-weight: 600; text-decoration: none; }
.prov-link:hover { text-decoration: underline; }

.check-badge {
  padding: 2px 8px;
  border-radius: 6px;
  font-size: 11px;
  font-weight: 700;
  font-family: 'JetBrains Mono', monospace;
}
.check-badge.ok { background: #ecfdf5; color: #059669; }
.check-badge.bad { background: #fef2f2; color: #dc2626; }
.check-badge.neutral { background: #f1f5f9; color: #64748b; }

.scope-note { font-size: 12px; color: #64748b; margin-top: 12px; }
.empty-note { padding: 16px; text-align: center; color: #64748b; font-size: 13px; }

.eval-empty-box, .eval-summary-box {
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  border-radius: 10px;
  padding: 16px;
}
.eval-empty-box, .eval-summary-top {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}
.eval-metrics-mini {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
  margin-top: 12px;
}
.mini-metric {
  background: #ffffff;
  border: 1px solid #dce3f5;
  border-radius: 8px;
  padding: 8px 10px;
  display: flex;
  flex-direction: column;
  gap: 2px;
  font-size: 12px;
}
.mini-metric span { color: #64748b; }
.mini-metric strong { color: #303f69; font-size: 15px; }

.tech-details {
  background: #f5f7fd;
  border: 1px solid #dce3f5;
  border-radius: 8px;
  padding: 10px 12px;
}
.tech-summary { cursor: pointer; font-size: 12px; font-weight: 600; color: #303f69; }

@media (max-width: 1120px) {
  .rules-kpi-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  .rules-master-detail-grid { grid-template-columns: 1fr; }
}
@media (max-width: 680px) {
  .rules-kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .inspector-meta-grid, .eval-metrics-mini { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
</style>
