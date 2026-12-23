<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { getActivePinia } from 'pinia';
import { caseService } from '@/services/caseService';
import { useResearchStore } from '@/stores/research';
import type { E2ResearchSummaryResponse } from '@/types/cases';
import ResearchHeader from '@/components/research/aw08/ResearchHeader.vue';
import ResearchTabNav from '@/components/research/aw08/ResearchTabNav.vue';
import ScientificEvidenceInspector from '@/components/research/aw08/ScientificEvidenceInspector.vue';
import E2OverviewTab from '@/components/research/e2/E2OverviewTab.vue';
import E2KnowledgeGraphTab from '@/components/research/e2/E2KnowledgeGraphTab.vue';
import E2LlmGroundingTab from '@/components/research/e2/E2LlmGroundingTab.vue';
import E2BaselinesAblationTab from '@/components/research/e2/E2BaselinesAblationTab.vue';
import E2RuleEvaluationTab from '@/components/research/e2/E2RuleEvaluationTab.vue';
import E2ReproducibilityTab from '@/components/research/e2/E2ReproducibilityTab.vue';
import ExperimentRegistryTab from '@/components/research/aw08/tabs/ExperimentRegistryTab.vue';
import KnowledgeGraphTab from '@/components/research/aw08/tabs/KnowledgeGraphTab.vue';
import LLMGroundingTab from '@/components/research/aw08/tabs/LLMGroundingTab.vue';
import BaselinesAblationTab from '@/components/research/aw08/tabs/BaselinesAblationTab.vue';
import RuleEngineeringTab from '@/components/research/aw08/tabs/RuleEngineeringTab.vue';
import EvidenceReproducibilityTab from '@/components/research/aw08/tabs/EvidenceReproducibilityTab.vue';
import { AW08_TABS } from '@/utils/aw08Formatting';
import { useAw08Research } from '@/composables/useAw08Research';

const {
  bundle,
  activeTab,
  uiState,
  inspectorOpen,
  inspectorTarget,
  liveRuntime,
  switchTab,
  openInspector,
  closeInspector,
  jumpToTabAndInspect,
  handleTabKeydown,
  refreshLiveRuntime,
} = useAw08Research();

const activeTabDef = computed(
  () => AW08_TABS.find((t) => t.id === activeTab.value) ?? AW08_TABS[0],
);

const researchStore = getActivePinia() ? useResearchStore() : null;
const localSummary = ref<E2ResearchSummaryResponse | null>(null);
const localSummaryError = ref<string | null>(null);
const localSummaryStatus = ref<'idle' | 'loading' | 'ready' | 'unavailable' | 'integrity_failed'>('idle');
const e2Summary = computed(() => (researchStore ? researchStore.e2Summary : localSummary.value));
const e2SummaryError = computed(() => (researchStore ? researchStore.e2SummaryError : localSummaryError.value));
const e2SummaryStatus = computed(() => (researchStore ? researchStore.e2SummaryStatus : localSummaryStatus.value));

onMounted(async () => {
  void refreshLiveRuntime();
  if (researchStore) {
    await researchStore.loadE2Summary();
  } else {
    localSummaryStatus.value = 'loading';
    try {
      localSummary.value = await caseService.getE2ResearchSummary();
      localSummaryStatus.value = 'ready';
    } catch (err: unknown) {
      localSummary.value = null;
      localSummaryError.value = err instanceof Error ? err.message : 'E2 summary API unavailable';
      localSummaryStatus.value = 'unavailable';
    }
  }
});
</script>

<template>
  <div class="research-experiment-root sf-page">
    <ResearchHeader
      :active-tab-def="activeTabDef"
      :total-observations="bundle.meta.total_observations"
      :thesis-title="bundle.meta.thesis_title"
      :live-runtime="liveRuntime"
      :e2-summary="e2Summary"
      @open-inspector="(target) => openInspector(target)"
      @switch-tab="(id) => switchTab(id)"
    />

    <ResearchTabNav
      :active-tab="activeTab"
      @select-tab="(id) => switchTab(id)"
      @tab-keydown="handleTabKeydown"
    />

    <div class="aw08-workspace-body">
      <div class="e2-status-strip" role="status" aria-live="polite">
        <div class="e2-status-left">
          <span class="e2-badge">PRIMARY RETAINED METHODOLOGY · {{ e2Summary?.methodology_version ?? 'task03j_e2_brgdg_v1' }}</span>
          <span class="e2-badge">DECISION · {{ e2Summary?.research_decision ?? 'RETAIN_E2_WITH_EXPLICIT_LIMITS' }}</span>
          <span class="e2-badge" :class="e2SummaryStatus === 'ready' ? 'e2-badge-ok' : 'e2-badge-warn'">
            E2 DATA · {{ e2SummaryStatus.toUpperCase() }}
          </span>
        </div>
        <span v-if="e2Summary" class="e2-manifest font-mono">Manifest: {{ e2Summary.manifest_sha256.slice(0, 12) }}...</span>
      </div>

      <div v-if="e2SummaryError" class="e2-error-note">
        Primary E2 Summary unavailable ({{ e2SummaryError }}). Stale E2 metrics cleared; showing preserved historical AW-08 archive below.
      </div>

      <template v-if="e2Summary">
        <E2OverviewTab
          v-if="activeTab === 'tab01'"
          :e2-summary="e2Summary"
          :bundle="bundle"
          :ui-state="uiState"
          @inspect="(target) => openInspector(target)"
          @cross-tab="(tab, target) => jumpToTabAndInspect(tab, target ?? { kind: 'default' })"
        />
        <E2KnowledgeGraphTab
          v-else-if="activeTab === 'tab02'"
          :e2-summary="e2Summary"
          :bundle="bundle"
          :ui-state="uiState"
          @inspect="(target) => openInspector(target)"
        />
        <E2LlmGroundingTab
          v-else-if="activeTab === 'tab03'"
          :e2-summary="e2Summary"
          :bundle="bundle"
          :ui-state="uiState"
          @inspect="(target) => openInspector(target)"
        />
        <E2BaselinesAblationTab
          v-else-if="activeTab === 'tab04'"
          :e2-summary="e2Summary"
          :bundle="bundle"
          :ui-state="uiState"
          @inspect="(target) => openInspector(target)"
        />
        <E2RuleEvaluationTab
          v-else-if="activeTab === 'tab05'"
          :e2-summary="e2Summary"
          :bundle="bundle"
          :ui-state="uiState"
          @inspect="(target) => openInspector(target)"
        />
        <E2ReproducibilityTab
          v-else-if="activeTab === 'tab06'"
          :e2-summary="e2Summary"
          :bundle="bundle"
          :ui-state="uiState"
          :live-runtime="liveRuntime"
          @inspect="(target) => openInspector(target)"
        />
      </template>

      <template v-else>
        <ExperimentRegistryTab
          v-if="activeTab === 'tab01'"
          :bundle="bundle"
          :ui-state="uiState"
          @inspect="(target) => openInspector(target)"
          @cross-tab="(tab, target) => jumpToTabAndInspect(tab, target ?? { kind: 'default' })"
        />
        <KnowledgeGraphTab
          v-else-if="activeTab === 'tab02'"
          :bundle="bundle"
          :ui-state="uiState"
          @inspect="(target) => openInspector(target)"
        />
        <LLMGroundingTab
          v-else-if="activeTab === 'tab03'"
          :bundle="bundle"
          :ui-state="uiState"
          @inspect="(target) => openInspector(target)"
        />
        <BaselinesAblationTab
          v-else-if="activeTab === 'tab04'"
          :bundle="bundle"
          :ui-state="uiState"
          @inspect="(target) => openInspector(target)"
        />
        <RuleEngineeringTab
          v-else-if="activeTab === 'tab05'"
          :bundle="bundle"
          :ui-state="uiState"
          @inspect="(target) => openInspector(target)"
        />
        <EvidenceReproducibilityTab
          v-else-if="activeTab === 'tab06'"
          :bundle="bundle"
          :ui-state="uiState"
          :live-runtime="liveRuntime"
          @inspect="(target) => openInspector(target)"
          @cross-tab="(tab, target) => jumpToTabAndInspect(tab, target ?? { kind: 'default' })"
          @refresh-runtime="refreshLiveRuntime"
        />
      </template>
    </div>

    <ScientificEvidenceInspector
      :open="inspectorOpen"
      :target="inspectorTarget"
      @close="closeInspector"
      @select-target="(t) => openInspector(t)"
      @cross-tab="(tab, target) => jumpToTabAndInspect(tab, target)"
    />
  </div>
</template>

<style scoped>
.e2-status-strip {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
  background: var(--color-surface, #FFFFFF);
  border: 1px solid var(--color-border, #DCE3F5);
  border-radius: 10px;
  padding: 10px 14px;
  margin-bottom: 16px;
}
.e2-status-left {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
}
.e2-badge-ok {
  background: #DCFCE7;
  color: #166534;
}
.e2-badge-warn {
  background: #FEF3C7;
  color: #92400E;
}
.e2-primary-panel {
  background: var(--color-surface, #FFFFFF);
  border: 1px solid var(--color-border-strong, #B4C4F0);
  border-radius: 12px;
  padding: 16px 20px;
  margin-bottom: 16px;
}
.e2-panel-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 8px;
}
.e2-badge {
  display: inline-block;
  font-size: 11px;
  font-weight: 700;
  color: var(--color-primary, #4F67D8);
  background: var(--color-active-surface, #E3E9FF);
  padding: 2px 8px;
  border-radius: 999px;
}
.e2-panel-title {
  margin: 4px 0 0;
  font-size: 16px;
  font-weight: 700;
  color: var(--color-text-primary, #303F69);
}
.e2-manifest {
  font-size: 12px;
  color: var(--color-text-muted, #64748B);
}
.e2-tab-summary {
  font-size: 13.5px;
  color: var(--color-text-secondary, #475569);
  line-height: 1.5;
}
.e2-table-wrap {
  overflow-x: auto;
  margin-top: 10px;
  border: 1px solid var(--color-border, #DCE3F5);
  border-radius: 8px;
}
.e2-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12.5px;
  text-align: left;
}
.e2-table th {
  background: var(--color-surface-subtle, #F5F7FD);
  padding: 8px 10px;
  border-bottom: 1px solid var(--color-border, #DCE3F5);
}
.e2-table td {
  padding: 8px 10px;
  border-bottom: 1px solid var(--color-border, #DCE3F5);
}
.e2-error-note {
  padding: 10px 14px;
  border-radius: 8px;
  background: var(--status-warning-bg, #FFFBEB);
  border: 1px solid var(--status-warning-border, #FDE68A);
  color: var(--status-warning, #B45309);
  font-size: 12.5px;
  margin-bottom: 14px;
}
</style>

<style scoped>
/* Native V05 Light Glassmorphism Styling — Locally scoped to .research-experiment-root */
.research-experiment-root {
  --aw08-surface: var(--bg-surface, rgba(255, 255, 255, 0.75));
  --aw08-surface-card: var(--bg-secondary, rgba(255, 255, 255, 0.82));
  --aw08-surface-subtle: var(--bg-surface-subtle, rgba(241, 245, 249, 0.75));
  --aw08-surface-elevated: var(--bg-surface-elevated, rgba(255, 255, 255, 0.94));
  --aw08-border-subtle: var(--glass-border, rgba(255, 255, 255, 0.85));
  --aw08-border-medium: var(--border-medium, #cbd5e1);
  --aw08-border-strong: rgba(37, 99, 235, 0.35);

  --aw08-text-primary: var(--text-primary, #0b1d43);
  --aw08-text-secondary: var(--text-secondary, #475569);
  --aw08-text-muted: var(--text-muted, #64748b);

  --aw08-accent-primary: var(--accent-primary, #2563eb);
  --aw08-accent-indigo: var(--accent-primary, #2563eb);
  --aw08-accent-cyan: var(--color-accent-cyan, #0ea5e9);
  --aw08-accent-sky: #0284c7;
  --aw08-accent-emerald: var(--status-success, #10b981);
  --aw08-accent-amber: var(--status-warning, #f59e0b);
  --aw08-accent-rose: var(--status-danger, #ef4444);

  color: var(--aw08-text-primary);
  font-family: var(--font-sans);
  line-height: 1.5;
  width: 100%;
  min-width: 0;
  gap: 16px;
}

.research-experiment-root :deep(*) {
  box-sizing: border-box;
}

.research-experiment-root :deep(.mono),
.research-experiment-root :deep(code) {
  font-family: var(--font-mono);
  overflow-wrap: anywhere;
  word-break: break-word;
}

/* Native V05 Page Intro Hero */
.research-experiment-root :deep(.aw08-page-intro) {
  padding: 20px 24px;
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 18px;
  flex-wrap: wrap;
}

.research-experiment-root :deep(.aw08-page-intro-main) {
  flex: 1 1 540px;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.research-experiment-root :deep(.aw08-eyebrow-row) {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.research-experiment-root :deep(.aw08-page-eyebrow) {
  font-size: 11.5px;
  font-weight: 700;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--aw08-accent-primary);
}

.research-experiment-root :deep(.aw08-page-title-row) {
  display: flex;
  align-items: center;
  gap: 12px;
}

.research-experiment-root :deep(.aw08-page-title) {
  margin: 0;
  font-size: 26px;
  font-weight: 700;
  letter-spacing: -0.02em;
  color: var(--aw08-text-primary);
}

.research-experiment-root :deep(.aw08-page-desc) {
  margin: 0;
  font-size: 14px;
  color: var(--aw08-text-secondary);
  max-width: 78ch;
}

.research-experiment-root :deep(.aw08-page-badges) {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 2px;
}

.research-experiment-root :deep(.aw08-page-intro-actions) {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-shrink: 0;
}

.research-experiment-root :deep(.aw08-thesis-meta) {
  margin-top: 2px;
  font-size: 12.5px;
  color: var(--aw08-text-muted);
}

.research-experiment-root :deep(.aw08-thesis-meta summary) {
  cursor: pointer;
  font-weight: 600;
  color: var(--aw08-accent-primary);
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.research-experiment-root :deep(.aw08-thesis-meta-body) {
  margin: 6px 0 0;
  padding: 8px 12px;
  border-radius: var(--radius-md, 8px);
  background: var(--aw08-surface-subtle);
  border: 1px solid rgba(203, 213, 225, 0.7);
  color: var(--aw08-text-secondary);
}

/* Native Horizontal Six-Tab Navigation */
.research-experiment-root :deep(.aw08-tabs-nav) {
  padding: 5px 8px;
  border-radius: var(--radius-xl, 16px);
  width: 100%;
  min-width: 0;
}

.research-experiment-root :deep(.aw08-tabs-list) {
  display: flex;
  flex-wrap: nowrap;
  align-items: center;
  gap: 4px;
  overflow-x: auto;
  overflow-y: hidden;
  -webkit-overflow-scrolling: touch;
  scrollbar-width: thin;
}

.research-experiment-root :deep(.aw08-tab-btn) {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  flex: 1 0 auto;
  justify-content: center;
  min-height: 38px;
  padding: 7px 9px;
  background: transparent;
  border: 1px solid transparent;
  border-bottom: 2px solid transparent;
  border-radius: var(--radius-md, 8px);
  color: var(--aw08-text-secondary);
  font-family: var(--font-sans);
  font-size: 12.5px;
  font-weight: 600;
  white-space: nowrap;
  cursor: pointer;
  transition: all var(--transition-fast, 150ms);
}

.research-experiment-root :deep(.aw08-tab-btn:hover:not(.is-active)) {
  color: var(--aw08-text-primary);
  background: rgba(255, 255, 255, 0.7);
  border-color: rgba(203, 213, 225, 0.7);
}

.research-experiment-root :deep(.aw08-tab-btn.is-active) {
  color: var(--aw08-accent-primary);
  background: rgba(255, 255, 255, 0.94);
  border-color: rgba(37, 99, 235, 0.25);
  border-bottom-color: var(--aw08-accent-primary);
  box-shadow: 0 2px 10px rgba(37, 99, 235, 0.10);
}

.research-experiment-root :deep(.aw08-tab-code) {
  font-size: 10px;
  font-weight: 700;
  padding: 1px 5px;
  border-radius: 999px;
  background: rgba(100, 116, 139, 0.12);
  color: var(--aw08-text-secondary);
}

.research-experiment-root :deep(.aw08-tab-btn.is-active .aw08-tab-code) {
  background: var(--aw08-accent-primary);
  color: #ffffff;
}

.research-experiment-root :deep(.aw08-workspace-body) {
  width: 100%;
  min-width: 0;
}

.research-experiment-root :deep(.aw08-tab-panel) {
  display: flex;
  flex-direction: column;
  gap: 16px;
  min-width: 0;
}

/* Section Hierarchy & Frosted Glass Cards */
.research-experiment-root :deep(.aw08-level-header) {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  border-bottom: 1px solid rgba(203, 213, 225, 0.75);
  padding-bottom: 10px;
}

.research-experiment-root :deep(.aw08-level-kicker) {
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.07em;
  color: var(--aw08-accent-primary);
}

.research-experiment-root :deep(.aw08-level-title) {
  margin: 2px 0 0;
  font-size: 20px;
  font-weight: 700;
  color: var(--aw08-text-primary);
}

.research-experiment-root :deep(.aw08-level-summary) {
  margin: 4px 0 0;
  font-size: 13.5px;
  color: var(--aw08-text-secondary);
  max-width: 880px;
}

.research-experiment-root :deep(.aw08-grid-2) {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
}

.research-experiment-root :deep(.aw08-grid-3) {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 14px;
}

.research-experiment-root :deep(.aw08-kpi-grid) {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 14px;
}

.research-experiment-root :deep(.aw08-kpi-card) {
  position: relative;
  overflow: hidden;
  background: var(--aw08-surface);
  backdrop-filter: blur(var(--glass-blur, 20px));
  -webkit-backdrop-filter: blur(var(--glass-blur, 20px));
  border: 1px solid var(--aw08-border-subtle);
  border-radius: var(--radius-lg, 12px);
  box-shadow: var(--glass-shadow-sm, 0 4px 16px rgba(24, 52, 109, 0.05));
  padding: 14px 16px;
  text-align: left;
  cursor: pointer;
  color: inherit;
  display: flex;
  flex-direction: column;
  gap: 5px;
  width: 100%;
  min-width: 0;
  transition: border-color var(--transition-fast, 150ms), transform var(--transition-fast, 150ms), box-shadow var(--transition-fast, 150ms);
}

.research-experiment-root :deep(.aw08-kpi-card::before) {
  content: '';
  position: absolute;
  top: 0;
  left: 0;
  right: 0;
  height: 2px;
  background: var(--aw08-accent-primary);
  opacity: 0.7;
}

.research-experiment-root :deep(.aw08-kpi-card.tone-success::before) {
  background: #10b981;
}

.research-experiment-root :deep(.aw08-kpi-card.tone-warning::before) {
  background: #f59e0b;
}

.research-experiment-root :deep(.aw08-kpi-card.tone-danger::before) {
  background: #ef4444;
}

.research-experiment-root :deep(.aw08-kpi-card:hover) {
  border-color: var(--aw08-border-strong);
  box-shadow: 0 8px 22px rgba(37, 99, 235, 0.10);
  transform: translateY(-1px);
}

.research-experiment-root :deep(.aw08-kpi-lbl) {
  font-size: 11.5px;
  font-weight: 600;
  color: var(--aw08-text-muted);
  overflow-wrap: anywhere;
}

.research-experiment-root :deep(.aw08-kpi-val) {
  font-size: 20px;
  font-weight: 700;
  color: var(--aw08-text-primary);
  line-height: 1.2;
  overflow-wrap: anywhere;
}

.research-experiment-root :deep(.aw08-kpi-card.tone-success .aw08-kpi-val) {
  color: #047857;
}

.research-experiment-root :deep(.aw08-kpi-card.tone-danger .aw08-kpi-val) {
  color: #b91c1c;
}

.research-experiment-root :deep(.aw08-kpi-card.tone-warning .aw08-kpi-val) {
  color: #b45309;
}

.research-experiment-root :deep(.aw08-kpi-sub) {
  font-size: 12px;
  color: var(--aw08-text-secondary);
  overflow-wrap: anywhere;
}

.research-experiment-root :deep(.aw08-kpi-grid-2) {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}

.research-experiment-root :deep(.aw08-card) {
  background: var(--aw08-surface);
  backdrop-filter: blur(var(--glass-blur, 20px));
  -webkit-backdrop-filter: blur(var(--glass-blur, 20px));
  border: 1px solid var(--aw08-border-subtle);
  border-radius: var(--radius-xl, 16px);
  box-shadow: var(--glass-shadow, 0 10px 28px rgba(24, 52, 109, 0.08));
  padding: 18px 20px;
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
  max-width: 100%;
  overflow-wrap: anywhere;
}

.research-experiment-root :deep(.aw08-subcard) {
  background: var(--aw08-surface-card);
  border: 1px solid rgba(203, 213, 225, 0.72);
  border-radius: var(--radius-lg, 12px);
  padding: 13px 15px;
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-width: 0;
  box-shadow: var(--shadow-sm);
}

.research-experiment-root :deep(.aw08-card-header) {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.research-experiment-root :deep(.aw08-card-title) {
  margin: 0;
  font-size: 16px;
  font-weight: 700;
  color: var(--aw08-text-primary);
}

.research-experiment-root :deep(.aw08-card-subtitle) {
  margin: 2px 0 0;
  font-size: 12.5px;
  color: var(--aw08-text-muted);
}

/* Status Pills & Buttons (WCAG AA on Light Surfaces) */
.research-experiment-root :deep(.aw08-pill) {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 3px 9px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 600;
  border: 1px solid transparent;
  white-space: nowrap;
  max-width: 100%;
}

.research-experiment-root :deep(.aw08-card-header .aw08-pill),
.research-experiment-root :deep(.aw08-subcard .aw08-pill) {
  white-space: normal;
  word-break: break-word;
  overflow-wrap: anywhere;
}

.research-experiment-root :deep(.aw08-data-table .aw08-pill) {
  white-space: nowrap;
  word-break: normal;
  overflow-wrap: normal;
}

.research-experiment-root :deep(.aw08-pill-clickable) {
  cursor: pointer;
}

.research-experiment-root :deep(.aw08-pill.ok) {
  background: rgba(16, 185, 129, 0.12);
  color: #047857;
  border-color: rgba(16, 185, 129, 0.35);
}

.research-experiment-root :deep(.aw08-pill.info) {
  background: rgba(37, 99, 235, 0.10);
  color: #1d4ed8;
  border-color: rgba(37, 99, 235, 0.30);
}

.research-experiment-root :deep(.aw08-pill.warn) {
  background: rgba(245, 158, 11, 0.12);
  color: #b45309;
  border-color: rgba(245, 158, 11, 0.35);
}

.research-experiment-root :deep(.aw08-pill.danger) {
  background: rgba(239, 68, 68, 0.12);
  color: #b91c1c;
  border-color: rgba(239, 68, 68, 0.35);
}

.research-experiment-root :deep(.aw08-pill.muted) {
  background: rgba(100, 116, 139, 0.11);
  color: var(--aw08-text-secondary);
  border-color: rgba(100, 116, 139, 0.28);
}

.research-experiment-root :deep(.aw08-btn) {
  border: 1px solid rgba(203, 213, 225, 0.90);
  background: rgba(255, 255, 255, 0.88);
  color: var(--aw08-text-primary);
  border-radius: var(--radius-md, 8px);
  padding: 6px 12px;
  font-size: 12.5px;
  font-weight: 600;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  box-shadow: var(--shadow-sm);
  transition: all var(--transition-fast, 150ms);
}

.research-experiment-root :deep(.aw08-btn:hover:not(:disabled)) {
  border-color: var(--aw08-accent-primary);
  background: #ffffff;
  color: var(--aw08-accent-primary);
}

.research-experiment-root :deep(.aw08-btn:disabled) {
  opacity: 0.45;
  cursor: not-allowed;
}

.research-experiment-root :deep(.aw08-btn-sm) {
  padding: 4px 9px;
  font-size: 11.5px;
}

.research-experiment-root :deep(.aw08-btn-primary) {
  background: var(--aw08-accent-primary);
  border-color: var(--accent-hover, #1d4ed8);
  color: #ffffff;
}

.research-experiment-root :deep(.aw08-btn-primary:hover:not(:disabled)) {
  background: var(--accent-hover, #1d4ed8);
  color: #ffffff;
}

/* Toolbars, Inputs & Segmented Controls (V05 Light Glass) */
.research-experiment-root :deep(.aw08-toolbar) {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.research-experiment-root :deep(.aw08-seg-group) {
  display: inline-flex;
  flex-wrap: wrap;
  border: 1px solid var(--aw08-border-medium);
  border-radius: var(--radius-md, 8px);
  overflow: hidden;
  background: rgba(241, 245, 249, 0.85);
}

.research-experiment-root :deep(.aw08-seg-btn) {
  border: 0;
  background: transparent;
  color: var(--aw08-text-secondary);
  padding: 6px 11px;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
}

.research-experiment-root :deep(.aw08-seg-btn.is-active) {
  background: var(--aw08-accent-primary);
  color: #ffffff;
}

.research-experiment-root :deep(.aw08-input),
.research-experiment-root :deep(.aw08-select) {
  background: rgba(255, 255, 255, 0.92);
  border: 1px solid var(--aw08-border-medium);
  color: var(--aw08-text-primary);
  border-radius: var(--radius-md, 8px);
  padding: 6px 10px;
  font-size: 12.5px;
}

.research-experiment-root :deep(.aw08-input:focus),
.research-experiment-root :deep(.aw08-select:focus) {
  border-color: var(--aw08-accent-primary);
  box-shadow: 0 0 0 2px rgba(37, 99, 235, 0.18);
}

/* Notices (Matches .sf-notice Light V05 Semantics) */
.research-experiment-root :deep(.aw08-notice) {
  border-radius: var(--radius-md, 8px);
  padding: 10px 14px;
  font-size: 13px;
  background: rgba(255, 255, 255, 0.86);
  border: 1px solid rgba(203, 213, 225, 0.85);
  border-left: 3px solid var(--aw08-accent-primary);
  color: var(--aw08-text-secondary);
}

.research-experiment-root :deep(.aw08-notice strong) {
  color: var(--aw08-text-primary);
}

.research-experiment-root :deep(.aw08-notice.info) {
  background: rgba(239, 246, 255, 0.88);
  border-left-color: var(--aw08-accent-primary);
}

.research-experiment-root :deep(.aw08-notice.warn) {
  background: rgba(255, 251, 235, 0.90);
  border-left-color: var(--aw08-accent-amber);
}

.research-experiment-root :deep(.aw08-notice.danger) {
  background: rgba(254, 242, 242, 0.90);
  border-left-color: var(--aw08-accent-rose);
}

/* Tables & Disclosures (Matches .sf-table & .sf-disclosure Light V05) */
.research-experiment-root :deep(.aw08-table-scroll) {
  width: 100%;
  min-width: 0;
  max-width: 100%;
  overflow-x: auto;
  -webkit-overflow-scrolling: touch;
  border: 1px solid rgba(203, 213, 225, 0.78);
  border-radius: var(--radius-md, 10px);
  background: rgba(255, 255, 255, 0.80);
}

.research-experiment-root :deep(.aw08-data-table) {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}

.research-experiment-root :deep(.aw08-data-table th) {
  text-align: left;
  padding: 10px 12px;
  background: rgba(241, 245, 249, 0.88);
  color: var(--aw08-text-secondary);
  font-size: 11.5px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  border-bottom: 1px solid rgba(203, 213, 225, 0.85);
}

.research-experiment-root :deep(.aw08-data-table td) {
  padding: 9px 12px;
  border-bottom: 1px solid rgba(226, 232, 240, 0.8);
  vertical-align: top;
  color: var(--aw08-text-primary);
}

.research-experiment-root :deep(.aw08-data-table tbody tr[tabindex]:hover) {
  background: rgba(37, 99, 235, 0.06);
  cursor: pointer;
}

.research-experiment-root :deep(.aw08-data-table tbody tr.is-highlighted) {
  background: rgba(37, 99, 235, 0.08);
}

.research-experiment-root :deep(.aw08-disclosure) {
  border: 1px solid rgba(203, 213, 225, 0.78);
  border-radius: var(--radius-md, 10px);
  background: rgba(255, 255, 255, 0.78);
}

.research-experiment-root :deep(.aw08-disclosure summary) {
  cursor: pointer;
  padding: 11px 16px;
  font-weight: 600;
  font-size: 13.5px;
  color: var(--aw08-text-primary);
  list-style: none;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.research-experiment-root :deep(.aw08-disclosure summary::after) {
  content: 'Expand +';
  font-size: 11.5px;
  color: var(--aw08-accent-primary);
  font-weight: 600;
  flex-shrink: 0;
}

.research-experiment-root :deep(.aw08-disclosure[open] summary::after) {
  content: 'Collapse −';
}

.research-experiment-root :deep(.aw08-disclosure-body) {
  padding: 4px 16px 16px;
}

/* Charts, Pipeline Steps & Knowledge Graph Explorer */
.research-experiment-root :deep(.aw08-svg-chart-wrap) {
  width: 100%;
  overflow-x: auto;
}

.research-experiment-root :deep(.aw08-svg-chart) {
  display: block;
  width: 100%;
  height: auto;
}

.research-experiment-root :deep(.aw08-process-grid) {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
}

.research-experiment-root :deep(.aw08-process-step) {
  background: var(--aw08-surface-card);
  border: 1px solid rgba(203, 213, 225, 0.8);
  border-radius: 10px;
  padding: 11px 12px;
  cursor: pointer;
  transition: border-color var(--transition-fast, 150ms);
}

.research-experiment-root :deep(.aw08-process-step:hover) {
  border-color: var(--aw08-accent-primary);
}

.research-experiment-root :deep(.aw08-process-step .n) {
  font-size: 10.5px;
  color: var(--aw08-accent-primary);
  font-weight: 700;
  text-transform: uppercase;
}

.research-experiment-root :deep(.aw08-process-step .v) {
  font-size: 18px;
  font-weight: 700;
  color: var(--aw08-text-primary);
  margin-top: 2px;
}

.research-experiment-root :deep(.aw08-process-step .u) {
  font-size: 11.5px;
  color: var(--aw08-text-secondary);
}

.research-experiment-root :deep(.aw08-mechanism-flow) {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
}

.research-experiment-root :deep(.aw08-mechanism-step) {
  flex: 1 1 220px;
  padding: 10px 12px;
  border-radius: 9px;
  background: var(--aw08-surface-subtle);
  border: 1px solid rgba(203, 213, 225, 0.78);
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.research-experiment-root :deep(.aw08-mechanism-step strong) {
  font-size: 12px;
  color: var(--aw08-accent-primary);
}

.research-experiment-root :deep(.aw08-mechanism-step span) {
  font-size: 12px;
  color: var(--aw08-text-secondary);
}

.research-experiment-root :deep(.aw08-graph-explorer-grid) {
  display: grid;
  grid-template-columns: minmax(0, 1.35fr) minmax(0, 1fr);
  gap: 14px;
}

.research-experiment-root :deep(.aw08-graph-svg-box) {
  background: rgba(248, 250, 252, 0.92);
  border: 1px solid rgba(203, 213, 225, 0.85);
  border-radius: 12px;
  padding: 10px;
  min-width: 0;
}

.research-experiment-root :deep(.aw08-graph-legend) {
  display: flex;
  flex-wrap: wrap;
  gap: 10px 14px;
  font-size: 11.5px;
  color: var(--aw08-text-secondary);
  margin-bottom: 6px;
}

.research-experiment-root :deep(.aw08-legend-item) {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}

.research-experiment-root :deep(.aw08-legend-dot) {
  width: 9px;
  height: 9px;
  border-radius: 999px;
  display: inline-block;
}

.research-experiment-root :deep(.aw08-legend-line) {
  width: 16px;
  height: 2px;
  display: inline-block;
}

.research-experiment-root :deep(.aw08-graph-hover-hud) {
  margin-top: 8px;
  padding: 6px 10px;
  border-radius: 7px;
  background: rgba(255, 255, 255, 0.90);
  border: 1px solid rgba(203, 213, 225, 0.8);
  font-size: 11.5px;
  color: var(--aw08-text-secondary);
  min-height: 30px;
}

/* Heatmap (Light WCAG AA Contrast) */
.research-experiment-root :deep(.aw08-heatmap-grid) {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
}

.research-experiment-root :deep(.aw08-heatmap-card) {
  background: var(--aw08-surface-card);
  border: 1px solid rgba(203, 213, 225, 0.8);
  border-radius: 10px;
  padding: 10px 12px;
}

.research-experiment-root :deep(.aw08-heatmap-card h4) {
  margin: 0 0 8px;
  font-size: 12.5px;
  color: var(--aw08-text-primary);
  display: flex;
  justify-content: space-between;
  gap: 6px;
}

.research-experiment-root :deep(.aw08-heatmap-row) {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 6px;
}

.research-experiment-root :deep(.aw08-heatmap-cell) {
  border-radius: 8px;
  padding: 7px 6px;
  text-align: center;
  border: 1px solid transparent;
  cursor: pointer;
  font-size: 11px;
  color: var(--aw08-text-primary);
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.research-experiment-root :deep(.aw08-heatmap-cell.ok) {
  background: rgba(16, 185, 129, 0.12);
  border-color: rgba(16, 185, 129, 0.42);
  color: #065f46;
}

.research-experiment-root :deep(.aw08-heatmap-cell.warn) {
  background: rgba(245, 158, 11, 0.14);
  border-color: rgba(245, 158, 11, 0.45);
  color: #92400e;
}

.research-experiment-root :deep(.aw08-heatmap-cell.err) {
  background: rgba(239, 68, 68, 0.12);
  border-color: rgba(239, 68, 68, 0.42);
  color: #991b1b;
}

.research-experiment-root :deep(.aw08-heatmap-cell .r) {
  font-weight: 700;
  font-size: 10.5px;
}

.research-experiment-root :deep(.aw08-heatmap-cell .s) {
  font-size: 10.5px;
  color: var(--aw08-text-secondary);
  line-height: 1.25;
  overflow-wrap: anywhere;
}

.research-experiment-root :deep(.aw08-heatmap-cell .l) {
  font-size: 10px;
  color: var(--aw08-text-muted);
}

.research-experiment-root :deep(.aw08-chip-list) {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.research-experiment-root :deep(.aw08-chip-btn) {
  border: 1px solid rgba(37, 99, 235, 0.30);
  background: rgba(37, 99, 235, 0.08);
  color: var(--aw08-accent-primary);
  border-radius: 6px;
  padding: 3px 8px;
  font-size: 11px;
  font-weight: 600;
  font-family: var(--font-mono);
  cursor: pointer;
}

.research-experiment-root :deep(.aw08-chip-btn:hover) {
  background: rgba(37, 99, 235, 0.16);
}

.research-experiment-root :deep(.aw08-pagination-bar) {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  font-size: 12.5px;
  color: var(--aw08-text-muted);
}

/* Responsive Breakpoints */
@media (max-width: 1200px) {
  .research-experiment-root :deep(.aw08-kpi-grid),
  .research-experiment-root :deep(.aw08-process-grid) {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .research-experiment-root :deep(.aw08-grid-3) {
    grid-template-columns: minmax(0, 1fr);
  }
  .research-experiment-root :deep(.aw08-graph-explorer-grid) {
    grid-template-columns: minmax(0, 1fr);
  }
}

@media (max-width: 1024px) {
  .research-experiment-root :deep(.aw08-grid-2),
  .research-experiment-root :deep(.aw08-heatmap-grid) {
    grid-template-columns: minmax(0, 1fr);
  }
}

@media (max-width: 640px) {
  .research-experiment-root :deep(.aw08-page-intro) {
    padding: 14px 16px;
  }
  .research-experiment-root :deep(.aw08-page-title) {
    font-size: 21px;
  }
  .research-experiment-root :deep(.aw08-kpi-grid),
  .research-experiment-root :deep(.aw08-kpi-grid-2),
  .research-experiment-root :deep(.aw08-process-grid) {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
