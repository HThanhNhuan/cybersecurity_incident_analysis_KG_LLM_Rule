import { reactive, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { AW08_TABS, isValidTabId } from '@/utils/aw08Formatting';
import {
  researchEvidenceService,
  type LiveBackendStatusSnapshot,
} from '@/services/researchEvidenceService';
import type { Aw08TabId, InspectorTarget } from '@/types/aw08Research';

export interface Aw08TabUiState {
  // Tab 01
  ctiMode: 'occurrence' | 'unique';
  lifecycleFilter: string;
  groupFilter: string;
  searchQuery: string;
  catalogPage: number;
  pageSize: number;
  // Tab 02
  kgDistView: 'nodes' | 'edges' | 'er_types';
  kgGraphTypeFilter: string;
  kgSelectedNodeId: string;
  kgZoom: number;
  kgPanX: number;
  kgPanY: number;
  kgHoverText: string;
  // Tab 03
  llmSelectedTicket: string;
  // Tab 04
  retMetric: 'mean_mrr' | 'mean_ndcg_at_10' | 'mean_r_at_10' | 'mean_p_at_5';
  kg4aFilter: 'ALL' | 'TRIGGERED';
  pairCohortFilter: string;
  // Tab 05
  robGroupFilter: string;
  robOutcomeFilter: string;
  // Tab 06
  manifestStatusFilter: string;
  manifestSearch: string;
  manifestPage: number;
  manifestOpen: boolean;
}

export function createDefaultTabUiState(): Aw08TabUiState {
  return {
    ctiMode: 'occurrence',
    lifecycleFilter: 'ALL',
    groupFilter: 'ALL',
    searchQuery: '',
    catalogPage: 1,
    pageSize: 11,
    kgDistView: 'nodes',
    kgGraphTypeFilter: 'ALL',
    kgSelectedNodeId: 'entity:attack_technique:T1059.001',
    kgZoom: 1.0,
    kgPanX: 0,
    kgPanY: 0,
    kgHoverText: 'Hover any node or edge to inspect ID, relation type, and graph scope.',
    llmSelectedTicket: 'ALL',
    retMetric: 'mean_mrr',
    kg4aFilter: 'ALL',
    pairCohortFilter: 'ALL',
    robGroupFilter: 'ALL',
    robOutcomeFilter: 'ALL',
    manifestStatusFilter: 'ALL',
    manifestSearch: '',
    manifestPage: 1,
    manifestOpen: false,
  };
}

export function useAw08Research() {
  const route = useRoute();
  const router = useRouter();
  const bundle = researchEvidenceService.getBundle();

  const initialTab = isValidTabId(route.query.tab) ? route.query.tab : 'tab01';
  const activeTab = ref<Aw08TabId>(initialTab);
  const uiState = reactive<Aw08TabUiState>(createDefaultTabUiState());

  const inspectorOpen = ref(false);
  const inspectorTarget = ref<InspectorTarget>({ kind: 'default' });
  const liveRuntime = ref<LiveBackendStatusSnapshot>({
    checked: false,
    reachable: false,
    healthStatus: null,
    databaseStatus: null,
    researchCheckpoint: null,
    capabilitiesStatus: null,
    errorNote: null,
  });

  function resetScrollPosition() {
    if (typeof window !== 'undefined' && typeof window.scrollTo === 'function') {
      try {
        window.scrollTo({ top: 0, behavior: 'auto' });
      } catch {
        // jsdom/happy-dom fallback
      }
    }
    if (typeof document !== 'undefined') {
      const mainViewport = document.getElementById('main-content');
      if (mainViewport) {
        mainViewport.scrollTop = 0;
      }
    }
  }

  function switchTab(
    tabId: Aw08TabId,
    opts: { syncUrl?: boolean; preserveInspector?: boolean; skipScrollReset?: boolean } = {},
  ) {
    if (!isValidTabId(tabId)) return;
    activeTab.value = tabId;
    if (!opts.preserveInspector && inspectorOpen.value) {
      closeInspector();
    }
    if (!opts.skipScrollReset) {
      resetScrollPosition();
    }
    if (opts.syncUrl !== false && route.query.tab !== tabId) {
      void router.push({
        path: route.path,
        query: { ...route.query, tab: tabId },
      });
    }
  }

  function openInspector(target: InspectorTarget) {
    inspectorTarget.value = target;
    inspectorOpen.value = true;
  }

  function closeInspector() {
    inspectorOpen.value = false;
  }

  function jumpToTabAndInspect(
    targetTab: Aw08TabId,
    target: InspectorTarget,
  ) {
    if (isValidTabId(targetTab) && targetTab !== activeTab.value) {
      switchTab(targetTab, { preserveInspector: true, skipScrollReset: false });
    }
    openInspector(target);
  }

  function handleTabKeydown(event: KeyboardEvent, currentIdx: number) {
    const len = AW08_TABS.length;
    let nextIdx: number | null = null;
    if (event.key === 'ArrowRight') {
      nextIdx = (currentIdx + 1) % len;
    } else if (event.key === 'ArrowLeft') {
      nextIdx = (currentIdx - 1 + len) % len;
    } else if (event.key === 'Home') {
      nextIdx = 0;
    } else if (event.key === 'End') {
      nextIdx = len - 1;
    }
    if (nextIdx !== null) {
      event.preventDefault();
      const nextTab = AW08_TABS[nextIdx];
      switchTab(nextTab.id);
      const btn =
        typeof document !== 'undefined'
          ? (document.getElementById(`aw08-nav-btn-${nextTab.id}`) as HTMLElement | null)
          : null;
      btn?.focus();
    }
  }

  async function refreshLiveRuntime() {
    liveRuntime.value = await researchEvidenceService.probeLiveRuntimeStatus();
  }

  watch(
    () => [route.path, route.query.tab] as const,
    ([newPath, newTab]) => {
      if (isValidTabId(newTab)) {
        if (newTab !== activeTab.value) {
          activeTab.value = newTab;
          resetScrollPosition();
        }
      } else if (newPath === '/research' && activeTab.value !== 'tab01') {
        // Ordinary re-entry to /research without an explicit tab query immediately displays T01.
        activeTab.value = 'tab01';
        resetScrollPosition();
      }
    },
  );

  return {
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
  };
}
