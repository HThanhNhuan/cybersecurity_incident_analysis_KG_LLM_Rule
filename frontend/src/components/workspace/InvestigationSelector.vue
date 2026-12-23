<script setup lang="ts">
/**
 * InvestigationSelector.vue (AW-01 V06 Research-Centric Pipeline Workspace)
 * Implements the approved SigmaGen Research Pipeline Workspace layout:
 *   1. Compact Analysis Workspace Hero (with Evidence Selector & Compact Status)
 *   2. Research Pillar Pipeline (CTI Analysis → Knowledge Graph → LLM Engineering)
 *   3. Five-phase Investigation Methodology
 *   4. Investigation Run Registry (Moved directly above benchmark cases)
 *   5. Authoritative Benchmark Cases (3 horizontal cards in 1 row)
 */
import { ref, computed, onMounted } from 'vue';
import { useRouter } from 'vue-router';
import { useActiveInvestigationStore } from '@/stores/activeInvestigation';
import { useDashboardStore } from '@/stores/dashboard';
import { caseService } from '@/services/caseService';
import type { GenerationRunResponse } from '@/types/generation';

// Modular AW-01 presentation components
import InvestigationHero from '@/components/workspace/landing/InvestigationHero.vue';
import ResearchPillarPipeline from '@/components/workspace/landing/ResearchPillarPipeline.vue';
import IncidentWorkflowMap from '@/components/workspace/landing/IncidentWorkflowMap.vue';
import InvestigationRunRegistry from '@/components/workspace/landing/InvestigationRunRegistry.vue';
import AuthoritativeBenchmarkCards from '@/components/workspace/landing/AuthoritativeBenchmarkCards.vue';

export interface AuthoritativeCaseItem {
  caseId: string;
  backendCaseId: string;
  ticketId: string;
  title: string;
  technique: string;
  arm: string;
  desc: string;
  sampleRunId: string;
  ruleId?: string;
  replayStatus?: string | null;
  evaluationStatus?: string | null;
  isLiveApi?: boolean;
}

const props = withDefaults(
  defineProps<{
    runs: GenerationRunResponse[];
    runsLoading: boolean;
    runsError: string | null;
    activeTicketBusinessId?: string | null;
    runsTotal?: number;
  }>(),
  {
    activeTicketBusinessId: null,
    runsTotal: 0,
  }
);

const emit = defineEmits<{
  (e: 'select-run', run: GenerationRunResponse): void;
  (e: 'load-runs'): void;
}>();

const router = useRouter();
const store = useActiveInvestigationStore();
const dashboardStore = useDashboardStore();

// Evidence scope state: 'corpus' | 'kg' | 'no' | 'selected'
const evidenceScope = ref<'corpus' | 'kg' | 'no' | 'selected'>('corpus');

// Curated Fallback Benchmark Cases Catalog
const AUTHORITATIVE_CASES: AuthoritativeCaseItem[] = [
  {
    caseId: 'CASE-01',
    backendCaseId: 'case_01_powershell_encoded',
    ticketId: 'TICKET-LLM-001',
    title: 'Suspicious Encoded PowerShell Execution',
    technique: 'T1059.001',
    arm: 'Arm A0 (Baseline Direct LLM)',
    desc: 'Encoded command cradle downloading remote payload via System.Net.WebClient.',
    sampleRunId: '929c6443-8db6-5804-89a3-3ca218182632',
    ruleId: '6cb694b7-535c-5461-a920-b51bdeebd822',
    replayStatus: 'NO_MATCH',
    evaluationStatus: 'EVALUATED',
    isLiveApi: false,
  },
  {
    caseId: 'CASE-02',
    backendCaseId: 'case_02_scheduled_task',
    ticketId: 'TICKET-ST2-002',
    title: 'Scheduled Task Persistence via Schtasks',
    technique: 'T1053.005',
    arm: 'Arm A1 (Knowledge Graph)',
    desc: 'Creation of persistent recurring task executing masqueraded system binaries.',
    sampleRunId: 'dace2d6f-1f7c-544e-88d2-3c9a496c8052',
    ruleId: '86978a21-bc70-5f69-9558-fb74db23993e',
    replayStatus: 'PASS',
    evaluationStatus: 'EVALUATED',
    isLiveApi: false,
  },
  {
    caseId: 'CASE-03',
    backendCaseId: 'case_03_c2_network_connection',
    ticketId: 'TICKET-DS-003',
    title: 'Suspicious Outbound C2 Network Connection',
    technique: 'T1071.001',
    arm: 'Arm A2 (DigitalSide Threat Feed)',
    desc: 'Outbound network communication to known malicious IP/domain IOC with evasive beaconing.',
    sampleRunId: '1ba250ec-51af-5e46-b16b-9f112e4ccfc8',
    ruleId: '640bd46d-e4c3-539e-8534-b9b511db43e2',
    replayStatus: 'TOOL_ERROR',
    evaluationStatus: 'PARTIALLY_EVALUATED',
    isLiveApi: false,
  },
];

const displayCases = ref<AuthoritativeCaseItem[]>([...AUTHORITATIVE_CASES]);
const casesLoading = ref<boolean>(false);

onMounted(async () => {
  // Load authoritative benchmark cases
  try {
    casesLoading.value = true;
    const liveList = await caseService.listAuthoritative();
    if (Array.isArray(liveList) && liveList.length > 0) {
      displayCases.value = liveList.map((live, idx) => {
        const fallback = AUTHORITATIVE_CASES.find((f) => f.backendCaseId === live.case_id) || AUTHORITATIVE_CASES[idx];
        const mitreSource = live.cti_sources?.find((s) => s.startsWith('MITRE_ATTACK_'));
        const tech = mitreSource ? mitreSource.replace('MITRE_ATTACK_', '') : fallback?.technique || 'N/A';
        return {
          caseId: fallback?.caseId || `CASE-0${idx + 1}`,
          backendCaseId: live.case_id,
          ticketId: live.ticket_id || fallback?.ticketId || '',
          title: live.title || fallback?.title || '',
          technique: tech,
          arm: fallback?.arm || live.generation_architecture || 'Research Benchmark',
          desc: fallback?.desc || live.logical_rule_id,
          sampleRunId: live.generation_run_id || fallback?.sampleRunId || '',
          ruleId: live.rule_id || fallback?.ruleId || '',
          replayStatus: live.replay_status,
          evaluationStatus: live.evaluation_status,
          isLiveApi: true,
        };
      });
    }
  } catch (err) {
    // Keep fallback list gracefully if API is offline or mocked
  } finally {
    casesLoading.value = false;
  }
});

function runUrl(run: GenerationRunResponse): string {
  const qs = new URLSearchParams();
  if (run.authoritative_case_id) qs.set('caseId', run.authoritative_case_id);
  if (run.ticket_business_id) qs.set('ticketId', run.ticket_business_id);
  const q = qs.toString();
  return `/generation-runs/${encodeURIComponent(run.id)}${q ? `?${q}` : ''}`;
}

function openRun(run: GenerationRunResponse): void {
  router.push(runUrl(run));
}

function selectRun(run: GenerationRunResponse): void {
  emit('select-run', run);
  evidenceScope.value = 'selected';
}

async function launchCase(c: AuthoritativeCaseItem): Promise<void> {
  await store.beginInvestigation({
    caseId: c.backendCaseId || c.caseId,
    ticketId: c.ticketId,
    runId: c.sampleRunId || undefined,
  });
  if (c.sampleRunId) {
    router
      .push({
        path: '/workspace',
        query: {
          caseId: c.backendCaseId || c.caseId,
          ticketId: c.ticketId,
          runId: c.sampleRunId,
          phase: '1',
        },
      })
      .catch(() => {});
    const run = props.runs.find((r) => r.id === c.sampleRunId);
    if (run) {
      emit('select-run', run);
      evidenceScope.value = 'selected';
    }
  }
}

function scrollToRegistry(): void {
  const el = document.getElementById('registry');
  if (el) {
    el.scrollIntoView({ behavior: 'smooth' });
  }
}

function resumeInvestigation(): void {
  if (store.hints.runId) {
    router
      .push({
        path: '/workspace',
        query: {
          caseId: store.hints.caseId || undefined,
          ticketId: store.hints.ticketId || undefined,
          runId: store.hints.runId,
          phase: '1',
        },
      })
      .catch(() => {});
  }
}

function clearInvestigation(): void {
  store.clearActive();
  if (evidenceScope.value === 'selected') {
    evidenceScope.value = 'corpus';
  }
}

const activeRunObj = computed(() => {
  if (!store.facts.runId) return null;
  return props.runs.find((r) => r.id === store.facts.runId) || null;
});

const kpiTotal = computed(() => {
  return props.runsTotal || props.runs.length;
});

const kpiCompleted = computed(() => {
  return props.runs.filter((r) => r.status === 'COMPLETED').length;
});
const liveTicketTotal = computed(() => dashboardStore.summary?.application?.ticket_count ?? null);
const liveRulesTotal = computed(() => dashboardStore.summary?.application?.rule_count ?? null);
const liveSpecsTotal = computed(() => dashboardStore.summary?.application?.completed_generation_count ?? null);

onMounted(() => {
  if (import.meta.env.MODE !== 'test' && !dashboardStore.summary && !dashboardStore.summaryLoading) {
    void dashboardStore.loadSummary();
  }
});
</script>

<template>
  <div class="aw01-hub-container" data-testid="aw01-investigation-hub">
    <!-- 1. Compact Analysis Workspace Hero with Evidence Selector -->
    <InvestigationHero
      :evidence-scope="evidenceScope"
      :active-ticket-id="store.hints.ticketId || activeTicketBusinessId"
      :active-run-id="store.hints.runId"
      :active-stage="store.facts.currentStage"
      :active-resolution="store.resolution"
      @update:evidence-scope="evidenceScope = $event"
      @browse-runs="scrollToRegistry"
      @resume-investigation="resumeInvestigation"
      @clear-investigation="clearInvestigation"
    />

    <!-- 2. Research Pillar Pipeline (Dominant visual center) -->
    <ResearchPillarPipeline
      :evidence-scope="evidenceScope"
      :active-run="activeRunObj"
      :tickets-total="liveTicketTotal"
      :runs-total="kpiTotal"
      :completed-runs="kpiCompleted"
      :rules-total="liveRulesTotal"
      :specs-total="liveSpecsTotal"
    />

    <!-- 3. Five-phase Investigation Methodology -->
    <IncidentWorkflowMap />

    <!-- 4. Investigation Run Registry Table & Filters (Moved directly above benchmark cases) -->
    <InvestigationRunRegistry
      :runs="runs"
      :runs-loading="runsLoading"
      :runs-error="runsError"
      :runs-total="runsTotal"
      :active-ticket-filter="activeTicketBusinessId"
      :selected-run-id="store.facts.runId"
      @select-run="selectRun"
      @open-run="openRun"
      @refresh="emit('load-runs')"
    />

    <!-- 5. Authoritative Benchmark Cases (3 horizontal cards in 1 row) -->
    <AuthoritativeBenchmarkCards
      :cases="displayCases"
      :cases-loading="casesLoading"
      @investigate="launchCase"
    />
  </div>
</template>

<style scoped>
.aw01-hub-container {
  display: flex;
  flex-direction: column;
  width: 100%;
}
</style>
