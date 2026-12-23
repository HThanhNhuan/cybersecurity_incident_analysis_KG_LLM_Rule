<script setup lang="ts">
import { computed } from 'vue';
import type { GenerationRunResponse, GenerationStepResponse } from '@/types/generation';
import { CANONICAL_STAGES, normalizeStageName } from '@/utils/canonicalStages';
import { formatTimestamp, formatDuration } from '@/utils/formatters';
import { getExecutionOriginPresentation, getRunStatusPresentation } from '@/utils/executionPresentation';
import StatusBadge from '@/components/common/StatusBadge.vue';

export type RunDetailTabId = 'overview' | 'stages' | 'artifacts' | 'diagnostics';

const props = defineProps<{
  run: GenerationRunResponse;
  activeTab: RunDetailTabId;
}>();

const STAGE_GROUPS = [
  {
    id: 'intake',
    range: '01–03',
    title: 'Intake & Enrichment',
    stageNames: ['CREATED', 'TICKET_INGESTED', 'ENRICHMENT_COMPLETED'],
  },
  {
    id: 'evidence',
    range: '04–07',
    title: 'Evidence & Context',
    stageNames: ['RETRIEVAL_COMPLETED', 'KG_COMPLETED', 'FUSION_COMPLETED', 'CONTEXT_BUILT'],
  },
  {
    id: 'proposal',
    range: '08',
    title: 'Detection Proposal',
    stageNames: ['DRAFT_GENERATED'],
  },
  {
    id: 'compilation',
    range: '09–12',
    title: 'Verification & Compilation',
    stageNames: ['SPEC_VERIFIED', 'RULE_COMPILED', 'RULE_VALIDATED', 'RULE_READY'],
  },
];

const stepsByStage = computed(() => {
  const map = new Map<string, GenerationStepResponse>();
  for (const s of props.run.steps || []) {
    const norm = normalizeStageName(s.stage_name);
    map.set(norm, s);
  }
  return map;
});

const canonicalStagesView = computed(() =>
  CANONICAL_STAGES.map((stage) => {
    const step = stepsByStage.value.get(stage.name) || null;
    if (!step) {
      return {
        stepNumber: stage.order,
        name: stage.name,
        label: stage.label,
        status: 'NOT_RECORDED',
        durationFormatted: '—',
        step: null,
      };
    }
    const rawStatus = String(step.status || 'NOT_RECORDED').toUpperCase();
    const status =
      rawStatus === 'SUCCESS' || rawStatus === 'COMPLETED' || rawStatus === 'PASSED'
        ? 'SUCCESS'
        : rawStatus === 'FAILED' || rawStatus === 'ERROR'
          ? 'FAILED'
          : rawStatus === 'SKIPPED'
            ? 'SKIPPED'
            : rawStatus;
    const durMs = typeof step.duration_ms === 'number' ? step.duration_ms : null;
    return {
      stepNumber: stage.order,
      name: stage.name,
      label: stage.label,
      status,
      durationFormatted: durMs !== null ? formatDuration(durMs) : '—',
      step,
    };
  })
);

const stageGroupsView = computed(() =>
  STAGE_GROUPS.map((grp) => ({
    ...grp,
    stages: grp.stageNames
      .map((name) => canonicalStagesView.value.find((s) => s.name === name))
      .filter((s): s is NonNullable<typeof s> => Boolean(s)),
  }))
);

const executedSuccessCount = computed(
  () => canonicalStagesView.value.filter((s) => s.status === 'SUCCESS').length
);
const skippedCount = computed(
  () => canonicalStagesView.value.filter((s) => s.status === 'SKIPPED').length
);
const failedCount = computed(
  () => canonicalStagesView.value.filter((s) => s.status === 'FAILED').length
);

const lastExecutedStage = computed(() => {
  const executed = canonicalStagesView.value.filter(
    (s) => s.status === 'SUCCESS' || s.status === 'FAILED'
  );
  return executed[executed.length - 1] ?? null;
});

const lastSuccessfulStage = computed(() => {
  const succeeded = canonicalStagesView.value.filter((s) => s.status === 'SUCCESS');
  return succeeded[succeeded.length - 1] ?? null;
});

const durationText = computed(() => {
  if (props.run.started_at && props.run.completed_at) {
    const diff = new Date(props.run.completed_at).getTime() - new Date(props.run.started_at).getTime();
    if (!Number.isNaN(diff) && diff >= 0) return formatDuration(diff);
  }
  return 'Not recorded';
});

const statusPres = computed(() => getRunStatusPresentation(props.run.status));
const originPres = computed(() => getExecutionOriginPresentation(props.run.mode));
</script>

<template>
  <div class="run-detail-tabs-panel">
    <!-- 1. Overview -->
    <div v-if="activeTab === 'overview'" class="bg-white border border-slate-200 rounded-xl p-4 space-y-3 text-sm">
      <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
        <div><strong>Run ID:</strong> <span class="font-mono text-xs">{{ run.id }}</span></div>
        <div><strong>Ticket:</strong> {{ run.ticket_title || run.ticket_business_id || run.ticket_id }}</div>
        <div><strong>Origin (Mode):</strong> {{ originPres.label }} <span class="font-mono text-xs text-slate-500">({{ originPres.raw }}<template v-if="originPres.isFrozenResearch || originPres.isFrozenDemo"> · Historical Projection</template>)</span></div>
        <div><strong>Lifecycle Status:</strong> {{ statusPres.label }} <span class="font-mono text-xs text-slate-500">({{ run.status }})</span></div>
        <div><strong>Recorded Terminal Stage:</strong> <span class="font-mono text-xs">{{ run.current_stage || 'NOT_RECORDED' }}</span></div>
        <div><strong>Last Executed Stage:</strong> <span class="font-mono text-xs">{{ lastExecutedStage ? `${String(lastExecutedStage.stepNumber).padStart(2, '0')} · ${lastExecutedStage.name}` : 'NOT_RECORDED' }}</span></div>
        <div><strong>Last Successful Stage:</strong> <span class="font-mono text-xs">{{ lastSuccessfulStage ? `${String(lastSuccessfulStage.stepNumber).padStart(2, '0')} · ${lastSuccessfulStage.name}` : 'NONE' }}</span></div>
        <div><strong>Actual Rule Availability:</strong> <span class="font-mono text-xs">{{ run.rule_id ? `RULE_AVAILABLE (${run.rule_id})` : 'NO_RULE_GENERATED' }}</span></div>
        <div><strong>Started / Completed:</strong> {{ formatTimestamp(run.started_at) }} / {{ formatTimestamp(run.completed_at) }}</div>
        <div><strong>Duration:</strong> {{ durationText }}</div>
      </div>
      <div class="pt-2 border-t border-slate-100 flex flex-wrap gap-3 text-xs font-mono">
        <span class="text-emerald-700">Executed Success: {{ executedSuccessCount }}/12</span>
        <span class="text-amber-700">Skipped: {{ skippedCount }}/12</span>
        <span class="text-rose-700">Failed: {{ failedCount }}/12</span>
      </div>
    </div>

    <!-- 2. Stage Trace (Grouped into 4 Phases; SKIPPED != success) -->
    <div v-else-if="activeTab === 'stages'" class="space-y-3">
      <div
        v-for="grp in stageGroupsView"
        :key="grp.id"
        class="bg-white border border-slate-200 rounded-xl p-4"
      >
        <div class="flex items-center justify-between mb-2">
          <h4 class="text-xs font-bold uppercase tracking-wide text-slate-700">
            Stages {{ grp.range }} · {{ grp.title }}
          </h4>
        </div>
        <div class="space-y-1.5">
          <div
            v-for="st in grp.stages"
            :key="st.name"
            class="flex items-center justify-between gap-2 text-xs py-1.5 px-2.5 rounded border border-slate-100 bg-slate-50/70"
          >
            <div class="flex items-center gap-2 min-w-0">
              <span class="font-mono font-bold text-slate-500">{{ String(st.stepNumber).padStart(2, '0') }}</span>
              <span class="font-semibold text-slate-800">{{ st.label }}</span>
              <span class="font-mono text-[11px] text-slate-500 truncate">{{ st.name }}</span>
            </div>
            <div class="flex items-center gap-2 flex-shrink-0">
              <span class="font-mono text-[11px] text-slate-500">{{ st.durationFormatted }}</span>
              <StatusBadge
                :status="st.status === 'SUCCESS' ? 'pass' : st.status === 'FAILED' ? 'fail' : st.status === 'SKIPPED' ? 'warn' : 'neutral'"
                :label="st.status"
                size="sm"
              />
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- 3. Rule & Artifacts -->
    <div v-else-if="activeTab === 'artifacts'" class="bg-white border border-slate-200 rounded-xl p-4 text-sm space-y-2.5">
      <div><strong>Persisted Rule ID:</strong> <span class="font-mono text-xs">{{ run.rule_id || 'NONE (No rule compiled)' }}</span></div>
      <div><strong>Logical Rule ID:</strong> <span class="font-mono text-xs">{{ run.logical_rule_id || 'N/A' }}</span></div>
      <div><strong>Architecture:</strong> <span class="font-mono text-xs">{{ run.generation_architecture || 'N/A' }}</span></div>
      <div><strong>Research Checkpoint:</strong> <span class="font-mono text-xs">{{ run.research_checkpoint || 'N/A' }}</span></div>
    </div>

    <!-- 4. Diagnostics -->
    <div v-else class="bg-white border border-slate-200 rounded-xl p-4 text-sm space-y-2.5">
      <div><strong>Error Code:</strong> <span class="font-mono text-xs">{{ run.error_code || 'NONE' }}</span></div>
      <div><strong>Message:</strong> {{ run.safe_error_message || 'No error message recorded.' }}</div>
      <div v-if="statusPres.isAbstained" class="p-3 rounded-lg bg-amber-50 border border-amber-200 text-xs text-amber-900">
        This run abstained deterministically ({{ run.safe_error_message || 'INSUFFICIENT_EVIDENCE' }}). Skipped downstream stages are expected and are not counted as successful completions.
      </div>
    </div>
  </div>
</template>
