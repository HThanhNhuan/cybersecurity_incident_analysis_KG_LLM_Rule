<script setup lang="ts">
/**
 * TechnicalAuditDrawer.vue (AW-02 V06 Research Analysis Studio)
 * Collapsible technical inspector preserving all 12 canonical stages with metadata,
 * execution duration (ms), execution status, and raw stage payload inspector JSON viewer.
 * Redesigned as a sleek right-side glass inspector (~340px width docked / overlay).
 */
import { ref, computed, watch, onMounted, onUnmounted } from 'vue';
import { 
  X,
  Copy, 
  Check, 
  Clock, 
  CheckCircle2, 
  XCircle, 
  AlertTriangle,
  Code2, 
  ExternalLink,
  Layers
} from 'lucide-vue-next';
import type { GenerationRunResponse, GenerationStepResponse } from '@/types/generation';
import { CANONICAL_STAGES, normalizeStageName } from '@/utils/canonicalStages';

const props = defineProps<{
  run: GenerationRunResponse | null;
  isOpen?: boolean;
}>();

const emit = defineEmits<{
  (e: 'toggle'): void;
  (e: 'close'): void;
}>();

const isExpanded = ref(props.isOpen ?? false);
const selectedStageIndex = ref(0);
const copiedJson = ref(false);

watch(
  () => props.isOpen,
  (val) => {
    if (typeof val === 'boolean') {
      isExpanded.value = val;
    }
  }
);

watch(
  () => props.run?.id,
  () => {
    selectedStageIndex.value = 0;
    copiedJson.value = false;
  }
);

function handleClose(): void {
  isExpanded.value = false;
  emit('close');
}

function handleGlobalKeydown(e: KeyboardEvent): void {
  if (e.key === 'Escape' && isExpanded.value) {
    handleClose();
  }
}

onMounted(() => {
  window.addEventListener('keydown', handleGlobalKeydown);
});

onUnmounted(() => {
  window.removeEventListener('keydown', handleGlobalKeydown);
});

function deepSemanticEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a !== typeof b) return false;
  if (a === null || b === null || a === undefined || b === undefined) return a === b;
  if (typeof a !== 'object') {
    if (typeof a === 'number' && typeof b === 'number') {
      return Number.isNaN(a) && Number.isNaN(b);
    }
    return false;
  }
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
      if (!deepSemanticEqual(a[i], b[i])) return false;
    }
    return true;
  }
  const aKeys = Object.keys(a as Record<string, unknown>).sort();
  const bKeys = Object.keys(b as Record<string, unknown>).sort();
  if (aKeys.length !== bKeys.length) return false;
  for (let i = 0; i < aKeys.length; i++) {
    const k = aKeys[i];
    if (k !== bKeys[i]) return false;
    if (!deepSemanticEqual((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k])) {
      return false;
    }
  }
  return true;
}

function canonicalizeForComparison(val: unknown): string {
  if (val === null) return '__null__';
  if (val === undefined) return '__undefined__';
  if (typeof val === 'number') return `__num:${val}__`;
  if (typeof val === 'boolean') return `__bool:${val}__`;
  if (typeof val === 'string') return `__str:${val}__`;
  if (Array.isArray(val)) {
    return `[${val.map(canonicalizeForComparison).join(',')}]`;
  }
  if (typeof val === 'object') {
    const keys = Object.keys(val as Record<string, unknown>).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeForComparison((val as Record<string, unknown>)[k])}`).join(',')}}`;
  }
  return String(val);
}

function sortStepsDeterministically(steps: GenerationStepResponse[]): GenerationStepResponse[] {
  return [...steps].sort((a, b) => {
    const orderA = a.step_order ?? (a as any).stage_order ?? 0;
    const orderB = b.step_order ?? (b as any).stage_order ?? 0;
    if (orderA !== orderB) return orderA - orderB;

    const nameA = String(a.stage_name || '');
    const nameB = String(b.stage_name || '');
    if (nameA !== nameB) return nameA.localeCompare(nameB);

    const statA = String(a.status || '');
    const statB = String(b.status || '');
    if (statA !== statB) return statA.localeCompare(statB);

    const durA = a.duration_ms ?? -1;
    const durB = b.duration_ms ?? -1;
    if (durA !== durB) return durA - durB;

    const idA = String(a.id || '');
    const idB = String(b.id || '');
    if (idA !== idB) return idA.localeCompare(idB);

    const modeA = String(a.execution_mode || '');
    const modeB = String(b.execution_mode || '');
    if (modeA !== modeB) return modeA.localeCompare(modeB);

    const pathA = String(a.source_artifact_path || '');
    const pathB = String(b.source_artifact_path || '');
    if (pathA !== pathB) return pathA.localeCompare(pathB);

    const hashA = String(a.source_artifact_sha256 || '');
    const hashB = String(b.source_artifact_sha256 || '');
    if (hashA !== hashB) return hashA.localeCompare(hashB);

    const timeA = String(a.created_at || '');
    const timeB = String(b.created_at || '');
    if (timeA !== timeB) return timeA.localeCompare(timeB);

    const runA = String(a.generation_run_id || '');
    const runB = String(b.generation_run_id || '');
    if (runA !== runB) return runA.localeCompare(runB);

    const metaA = canonicalizeForComparison(a.step_metadata);
    const metaB = canonicalizeForComparison(b.step_metadata);
    if (metaA !== metaB) return metaA.localeCompare(metaB);

    const fullA = canonicalizeForComparison(a);
    const fullB = canonicalizeForComparison(b);
    return fullA.localeCompare(fullB);
  });
}

interface MappedStageItem {
  index: number;
  order: number;
  name: string;
  label: string;
  phaseGroup: string;
  step: GenerationStepResponse | null;
  status: string;
  duration_ms: number | null;
  hasConflict: boolean;
  conflictWarning: string | null;
  conflictingSteps?: GenerationStepResponse[];
}

function getPhaseGroup(order: number): string {
  if (order <= 3) return 'Intake';
  if (order <= 7) return 'Intelligence';
  if (order === 8) return 'Proposal';
  return 'Verification';
}

const mappedStages = computed<MappedStageItem[]>(() => {
  const steps: GenerationStepResponse[] = props.run?.steps || [];

  return CANONICAL_STAGES.map((canonical, idx) => {
    const validMatches: GenerationStepResponse[] = [];
    const collisionRecords: GenerationStepResponse[] = [];

    for (const s of steps) {
      const rawName = s.stage_name;
      const normalized = normalizeStageName(rawName);
      const stepOrder = s.step_order ?? (s as any).stage_order;

      const hasName = Boolean(normalized);
      const hasOrder = stepOrder != null && typeof stepOrder === 'number';

      const nameMatches = hasName && normalized === canonical.name;
      const orderMatches = hasOrder && stepOrder === canonical.order;

      if (nameMatches && hasOrder && orderMatches) {
        validMatches.push(s);
      } else if (nameMatches && hasOrder && !orderMatches) {
        collisionRecords.push(s);
      } else if (!nameMatches && hasName && orderMatches) {
        collisionRecords.push(s);
      } else if (nameMatches && !hasOrder) {
        collisionRecords.push(s);
      } else if (orderMatches && !hasName) {
        collisionRecords.push(s);
      }
    }

    if (collisionRecords.length > 0) {
      return {
        index: idx,
        order: canonical.order,
        name: canonical.name,
        label: canonical.label,
        phaseGroup: getPhaseGroup(canonical.order),
        step: null,
        status: 'CONFLICT',
        duration_ms: null,
        hasConflict: true,
        conflictWarning: `Contradictory persisted stage identity or order mismatch for ${canonical.name}`,
        conflictingSteps: sortStepsDeterministically([...collisionRecords, ...validMatches]),
      };
    }

    if (validMatches.length === 0) {
      return {
        index: idx,
        order: canonical.order,
        name: canonical.name,
        label: canonical.label,
        phaseGroup: getPhaseGroup(canonical.order),
        step: null,
        status: 'PENDING',
        duration_ms: null,
        hasConflict: false,
        conflictWarning: null,
      };
    }

    if (validMatches.length === 1) {
      return {
        index: idx,
        order: canonical.order,
        name: canonical.name,
        label: canonical.label,
        phaseGroup: getPhaseGroup(canonical.order),
        step: validMatches[0],
        status: validMatches[0].status || 'COMPLETED',
        duration_ms: validMatches[0].duration_ms,
        hasConflict: false,
        conflictWarning: null,
      };
    }

    // Multiple duplicate matches: inspect conflicts
    const distinctStatuses = Array.from(new Set(validMatches.map((s) => s.status || 'COMPLETED')));
    if (distinctStatuses.length > 1) {
      return {
        index: idx,
        order: canonical.order,
        name: canonical.name,
        label: canonical.label,
        phaseGroup: getPhaseGroup(canonical.order),
        step: null,
        status: 'CONFLICT',
        duration_ms: null,
        hasConflict: true,
        conflictWarning: `Conflicting statuses detected across duplicate records: ${distinctStatuses.join(', ')}`,
        conflictingSteps: sortStepsDeterministically(validMatches),
      };
    }

    const hasDurationConflict = validMatches.some(
      (s) => (s.duration_ms ?? null) !== (validMatches[0].duration_ms ?? null)
    );
    if (hasDurationConflict) {
      return {
        index: idx,
        order: canonical.order,
        name: canonical.name,
        label: canonical.label,
        phaseGroup: getPhaseGroup(canonical.order),
        step: null,
        status: 'CONFLICT',
        duration_ms: null,
        hasConflict: true,
        conflictWarning: 'Conflicting durations detected across duplicate records',
        conflictingSteps: sortStepsDeterministically(validMatches),
      };
    }

    const hasArtifactConflict = validMatches.some(
      (s) =>
        (s.source_artifact_path ?? null) !== (validMatches[0].source_artifact_path ?? null) ||
        (s.source_artifact_sha256 ?? null) !== (validMatches[0].source_artifact_sha256 ?? null)
    );
    if (hasArtifactConflict) {
      return {
        index: idx,
        order: canonical.order,
        name: canonical.name,
        label: canonical.label,
        phaseGroup: getPhaseGroup(canonical.order),
        step: null,
        status: 'CONFLICT',
        duration_ms: null,
        hasConflict: true,
        conflictWarning: 'Conflicting artifact provenance detected across duplicate records',
        conflictingSteps: sortStepsDeterministically(validMatches),
      };
    }

    const hasMetadataConflict = validMatches.some(
      (s) => !deepSemanticEqual(s.step_metadata, validMatches[0].step_metadata)
    );
    if (hasMetadataConflict) {
      return {
        index: idx,
        order: canonical.order,
        name: canonical.name,
        label: canonical.label,
        phaseGroup: getPhaseGroup(canonical.order),
        step: null,
        status: 'CONFLICT',
        duration_ms: null,
        hasConflict: true,
        conflictWarning: 'Conflicting metadata detected across duplicate records',
        conflictingSteps: sortStepsDeterministically(validMatches),
      };
    }

    return {
      index: idx,
      order: canonical.order,
      name: canonical.name,
      label: canonical.label,
      phaseGroup: getPhaseGroup(canonical.order),
      step: validMatches[0],
      status: distinctStatuses[0],
      duration_ms: validMatches[0].duration_ms,
      hasConflict: false,
      conflictWarning: null,
    };
  });
});

interface DurationSummary {
  text: string;
  tooltip?: string;
  numericTotal: number | null;
  isAuthoritative: boolean;
  isPartial: boolean;
  hasConflict: boolean;
}

interface PipelineStatusInfo {
  status: string;
  label: string;
  isFullyCompleted: boolean;
  tooltip: string;
}

const pipelineStatusInfo = computed<PipelineStatusInfo>(() => {
  if (!props.run) {
    return {
      status: 'NOT_RECORDED',
      label: 'NOT_RECORDED',
      isFullyCompleted: false,
      tooltip: 'No run record provided',
    };
  }

  if (mappedStages.value.some((stg) => stg.hasConflict)) {
    return {
      status: 'CONFLICT',
      label: 'CONFLICT',
      isFullyCompleted: false,
      tooltip: 'Contradictory persisted stage records detected',
    };
  }

  const anyFailed = mappedStages.value.some((stg) => stg.status === 'FAILED');
  const anyRunning = mappedStages.value.some((stg) => stg.status === 'RUNNING');
  const anySkipped = mappedStages.value.some((stg) => stg.status === 'SKIPPED');
  const anyPending = mappedStages.value.some((stg) => stg.status === 'PENDING');

  const runStatus = props.run.status ? String(props.run.status).toUpperCase() : null;

  if (anyFailed || runStatus === 'FAILED') {
    return {
      status: 'FAILED',
      label: 'FAILED',
      isFullyCompleted: false,
      tooltip: 'Pipeline execution failed at one or more stages',
    };
  }

  if (anyRunning || runStatus === 'RUNNING') {
    return {
      status: 'RUNNING',
      label: 'RUNNING',
      isFullyCompleted: false,
      tooltip: 'Pipeline is currently executing',
    };
  }

  const all12Success =
    mappedStages.value.length === 12 &&
    mappedStages.value.every((stg) => stg.status === 'SUCCESS' || stg.status === 'COMPLETED');

  if (all12Success) {
    return {
      status: 'COMPLETED',
      label: 'COMPLETED',
      isFullyCompleted: true,
      tooltip: 'All 12 canonical stages completed successfully',
    };
  }

  if (anySkipped) {
    return {
      status: 'PARTIAL',
      label: 'PARTIAL',
      isFullyCompleted: false,
      tooltip: 'Pipeline execution contains skipped stages',
    };
  }

  if (anyPending) {
    return {
      status: 'IN_PROGRESS',
      label: 'IN_PROGRESS',
      isFullyCompleted: false,
      tooltip: 'Pipeline has pending stages remaining',
    };
  }

  return {
    status: runStatus || 'UNKNOWN',
    label: runStatus || 'UNKNOWN',
    isFullyCompleted: false,
    tooltip: 'Pipeline execution status',
  };
});

interface WallClockInfo {
  display: string;
  numericMs: number | null;
  tooltip: string;
}

const wallClockInfo = computed<WallClockInfo>(() => {
  if (!props.run) {
    return { display: '—', numericMs: null, tooltip: 'No run record provided' };
  }
  const started = props.run.started_at ? new Date(props.run.started_at).getTime() : null;
  const completed = props.run.completed_at ? new Date(props.run.completed_at).getTime() : null;

  if (started === null || completed === null || Number.isNaN(started) || Number.isNaN(completed)) {
    return { display: '—', numericMs: null, tooltip: 'Wall-clock timestamps not recorded' };
  }

  if (completed < started) {
    return {
      display: 'N/A (Reversed)',
      numericMs: null,
      tooltip: 'Invalid wall-clock interval: completed_at precedes started_at',
    };
  }

  const diffMs = completed - started;
  return {
    display: `${diffMs}ms`,
    numericMs: diffMs,
    tooltip: `Started: ${props.run.started_at} → Completed: ${props.run.completed_at}`,
  };
});

const durationSummary = computed<DurationSummary>(() => {
  if (!props.run || mappedStages.value.length === 0) {
    return {
      text: '—',
      numericTotal: null,
      isAuthoritative: false,
      isPartial: false,
      hasConflict: false,
      tooltip: 'No run record or stages loaded',
    };
  }

  let sumMs = 0;
  let countWithDuration = 0;

  for (const stg of mappedStages.value) {
    if (stg.hasConflict) {
      return {
        text: 'N/A (Conflict)',
        numericTotal: null,
        isAuthoritative: false,
        isPartial: false,
        hasConflict: true,
        tooltip: 'Contradictory durations detected across duplicate records',
      };
    }
    if (typeof stg.duration_ms === 'number' && Number.isFinite(stg.duration_ms) && stg.duration_ms >= 0) {
      sumMs += stg.duration_ms;
      countWithDuration++;
    } else if (typeof stg.duration_ms === 'number' && (!Number.isFinite(stg.duration_ms) || stg.duration_ms < 0)) {
      return {
        text: 'N/A (Conflict)',
        numericTotal: null,
        isAuthoritative: false,
        isPartial: false,
        hasConflict: true,
        tooltip: 'Invalid or negative duration detected in execution trace',
      };
    }
  }

  if (countWithDuration === 0) {
    return {
      text: '—',
      numericTotal: null,
      isAuthoritative: false,
      isPartial: false,
      hasConflict: false,
      tooltip: 'No stage durations recorded in execution trace',
    };
  }

  if (countWithDuration === 12) {
    return {
      text: `${sumMs}ms`,
      numericTotal: sumMs,
      isAuthoritative: true,
      isPartial: false,
      hasConflict: false,
      tooltip: 'Authoritative sum across all 12 canonical stages',
    };
  }

  return {
    text: `~${sumMs}ms (Partial · ${countWithDuration}/12 stages)`,
    numericTotal: sumMs,
    isAuthoritative: false,
    isPartial: true,
    hasConflict: false,
    tooltip: `Partial recorded sum across ${countWithDuration} of 12 stages. Missing stage durations are not treated as zero.`,
  };
});

const currentStage = computed(() => {
  return mappedStages.value[selectedStageIndex.value] || mappedStages.value[0];
});

const currentPayloadJson = computed(() => {
  const cur = currentStage.value;
  if (!cur) return '{}';

  if (cur.hasConflict) {
    return JSON.stringify(
      {
        stage_name: cur.name,
        step_order: cur.order,
        status: 'CONFLICT',
        warning: cur.conflictWarning,
        conflicting_records: cur.conflictingSteps || [],
      },
      null,
      2
    );
  }

  const s = cur.step;
  if (!s) {
    return JSON.stringify(
      {
        stage_name: cur.name,
        step_order: cur.order,
        status: 'PENDING_OR_NOT_RECORDED',
        note: 'No individual step payload persisted for this canonical stage.',
      },
      null,
      2
    );
  }
  return JSON.stringify(
    {
      stage_name: s.stage_name,
      step_order: s.step_order ?? (s as any).stage_order ?? cur.order,
      status: s.status,
      duration_ms: s.duration_ms,
      execution_mode: s.execution_mode,
      source_artifact_path: s.source_artifact_path,
      source_artifact_sha256: s.source_artifact_sha256,
      step_metadata: s.step_metadata || null,
      created_at: s.created_at,
    },
    null,
    2
  );
});

async function copyPayload(): Promise<void> {
  try {
    await navigator.clipboard.writeText(currentPayloadJson.value);
    copiedJson.value = true;
    setTimeout(() => { copiedJson.value = false; }, 2000);
  } catch (err) {
    console.error('Failed to copy JSON:', err);
  }
}
</script>

<template>
  <aside
    v-show="isExpanded"
    id="inspector"
    class="technical-inspector-glass"
    data-testid="technical-audit-drawer"
    aria-label="Technical Evidence Inspector"
  >
    <!-- Inspector Header -->
    <div class="inspecthead">
      <div>
        <h3 class="inspector-title">Canonical 12-Stage Persisted Trace</h3>
        <small class="inspector-sub">Execution trace & provenance</small>
      </div>
      <button
        type="button"
        id="close"
        class="close-btn"
        data-testid="close-audit-drawer"
        aria-label="Close Technical Audit"
        @click="handleClose"
      >
        <X class="w-4 h-4" />
      </button>
    </div>

    <!-- Summary Stats Strip -->
    <div class="inspector-stats-strip">
      <div class="stat-item">
        <span class="stat-label">STATUS</span>
        <span
          class="stat-val font-mono"
          :class="{
            'text-emerald': pipelineStatusInfo.status === 'COMPLETED',
            'text-rose': pipelineStatusInfo.status === 'FAILED',
            'text-amber': pipelineStatusInfo.status === 'CONFLICT',
          }"
          data-testid="pipeline-status-display"
        >
          {{ pipelineStatusInfo.label }}
        </span>
      </div>
      <div class="stat-item">
        <span class="stat-label">TOTAL TIME</span>
        <span class="stat-val font-mono" data-testid="run-duration-display" :title="durationSummary.tooltip">
          {{ durationSummary.text }}
        </span>
      </div>
      <div v-if="wallClockInfo.numericMs !== null" class="stat-item">
        <span class="stat-label">WALL-CLOCK</span>
        <span class="stat-val font-mono" data-testid="wall-clock-duration-display" :title="wallClockInfo.tooltip">
          {{ wallClockInfo.display }}
        </span>
      </div>
      <div v-if="run?.id" class="stat-item">
        <RouterLink
          :to="`/generation-runs/${run.id}`"
          class="run-detail-link font-mono"
          title="Open complete run detail"
        >
          <span>Run Detail</span>
          <ExternalLink class="w-3 h-3 inline-icon" />
        </RouterLink>
      </div>
    </div>

    <!-- Diagnostic Notice -->
    <div class="notice">
      Canonical 12-stage persisted execution trace. Select any stage to inspect payload fields and evidence provenance.
    </div>

    <!-- 12 Canonical Stages List (Grouped) -->
    <div class="stages-list-wrap" id="stages">
      <template v-for="(groupName, gIdx) in ['Intake', 'Intelligence', 'Proposal', 'Verification']" :key="groupName">
        <div class="stage-group-header font-mono">{{ groupName }}</div>
        <div class="stage-group-items">
          <button
            v-for="stg in mappedStages.filter(s => s.phaseGroup === groupName)"
            :key="stg.order"
            type="button"
            class="stage-row-btn stage-step-btn"
            :class="{
              active: selectedStageIndex === stg.index,
              'is-completed': stg.status === 'COMPLETED' || stg.status === 'SUCCESS',
              'is-failed': stg.status === 'FAILED',
              'is-conflict': stg.status === 'CONFLICT',
            }"
            :data-testid="`stage-btn-${stg.order}`"
            @click="selectedStageIndex = stg.index"
          >
            <span class="stage-indicator">
              {{ stg.status === 'COMPLETED' || stg.status === 'SUCCESS' ? '●' : (stg.status === 'FAILED' ? '✕' : '○') }}
            </span>
            <span class="stage-order font-mono">{{ String(stg.order).padStart(2, '0') }}</span>
            <span class="stage-name font-mono">{{ stg.name }}</span>
            <span class="stage-dur font-mono">
              {{ stg.duration_ms !== null && stg.duration_ms !== undefined ? `${stg.duration_ms}ms` : '—' }}
            </span>
          </button>
        </div>
      </template>
    </div>

    <!-- Selected Stage Evidence & JSON Payload Info -->
    <div class="stageinfo" id="stageinfo">
      <div class="stageinfo-top">
        <div class="stageinfo-title-wrap">
          <Code2 class="w-4 h-4 text-accent" />
          <strong class="font-mono text-xs">Stage {{ currentStage.order }}: {{ currentStage.name }}</strong>
          <span
            class="stage-chip font-mono text-xs"
            :class="currentStage.status.toLowerCase()"
            data-testid="stage-status-chip"
          >
            {{ currentStage.status }}
          </span>
        </div>
        <button
          type="button"
          class="copy-json-btn"
          data-testid="copy-stage-json-btn"
          @click="copyPayload"
        >
          <component :is="copiedJson ? Check : Copy" class="w-3 h-3 inline-icon" />
          <span>{{ copiedJson ? 'Copied' : 'Copy' }}</span>
        </button>
      </div>

      <div v-if="currentStage.hasConflict" class="conflict-alert" data-testid="stage-conflict-warning">
        <AlertTriangle class="w-3.5 h-3.5 text-amber-500 inline-icon" />
        <span>CONTRADICTION: {{ currentStage.conflictWarning }}</span>
      </div>

      <div class="raw-json-viewer">
        <pre class="json-code font-mono text-xs"><code>{{ currentPayloadJson }}</code></pre>
      </div>
    </div>
  </aside>
</template>

<style scoped>
.technical-inspector-glass {
  background: rgba(249, 251, 255, 0.96);
  backdrop-filter: blur(24px);
  -webkit-backdrop-filter: blur(24px);
  border: 1px solid rgba(255, 255, 255, 0.95);
  border-radius: 16px;
  box-shadow: 0 10px 30px rgba(39, 60, 120, 0.12);
  padding: 16px;
  color: #0b1d43;
  display: flex;
  flex-direction: column;
  position: sticky;
  top: 12px;
  height: fit-content;
  max-height: calc(100vh - 120px);
  overflow-y: auto;
  z-index: 20;
}

.inspecthead {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 12px;
}

.inspector-title {
  margin: 0;
  font-size: 16px;
  font-weight: 700;
  color: #0b1d43;
}

.inspector-sub {
  display: block;
  color: #65758b;
  font-size: 11px;
}

.close-btn {
  border: 1px solid #d4deee;
  border-radius: 8px;
  background: #ffffff;
  color: #65758b;
  width: 28px;
  height: 28px;
  display: grid;
  place-items: center;
  cursor: pointer;
  transition: all 0.15s ease;
}

.close-btn:hover {
  background: #fee2e2;
  border-color: #fca5a5;
  color: #ef4444;
}

.inspector-stats-strip {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 8px 10px;
  background: #ffffff;
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  margin-bottom: 10px;
  font-size: 11px;
}

.stat-item {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.stat-label {
  color: #65758b;
  font-size: 9px;
  font-weight: 700;
  letter-spacing: 0.5px;
}

.stat-val {
  font-weight: 700;
}

.run-detail-link {
  color: #2f6bdb;
  display: inline-flex;
  align-items: center;
  gap: 3px;
  text-decoration: none;
  font-weight: 600;
  margin-top: 6px;
}

.run-detail-link:hover {
  text-decoration: underline;
}

.notice {
  background: #edf2fa;
  color: #536782;
  padding: 8px 10px;
  border-radius: 8px;
  font-size: 11px;
  line-height: 1.4;
  margin-bottom: 12px;
}

.stages-list-wrap {
  display: flex;
  flex-direction: column;
  gap: 2px;
  margin-bottom: 14px;
}

.stage-group-header {
  font-size: 10.5px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.6px;
  color: #64748b;
  margin: 10px 0 4px 4px;
}

.stage-group-items {
  display: flex;
  flex-direction: column;
  gap: 1px;
}

.stage-row-btn {
  display: flex;
  align-items: center;
  gap: 8px;
  width: 100%;
  text-align: left;
  border: 1px solid transparent;
  border-radius: 6px;
  padding: 6px 8px;
  background: transparent;
  color: #30486b;
  font-size: 11px;
  cursor: pointer;
  transition: all 0.15s ease;
}

.stage-row-btn:hover {
  background: #f1f5f9;
}

.stage-row-btn.active {
  background: #eef4ff;
  border-color: #c7dbfc;
  color: #1e40af;
  font-weight: 600;
}

.stage-row-btn.is-completed .stage-indicator {
  color: #059669;
}

.stage-row-btn.is-failed .stage-indicator {
  color: #dc2626;
}

.stage-row-btn.is-conflict .stage-indicator {
  color: #d97706;
}

.stage-order {
  color: #94a3b8;
  font-size: 10.5px;
}

.stage-name {
  flex: 1;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  font-size: 11px;
}

.stage-dur {
  color: #64748b;
  font-size: 10px;
}

.stageinfo {
  background: #edf2fa;
  border: 1px solid #dce5f2;
  border-radius: 10px;
  padding: 10px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.stageinfo-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.stageinfo-title-wrap {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.text-accent {
  color: #2f6bdb;
}

.stage-chip {
  padding: 1px 6px;
  border-radius: 4px;
  font-size: 10px;
  font-weight: 700;
}

.stage-chip.completed,
.stage-chip.success {
  background: #dcfce7;
  color: #15803d;
}

.stage-chip.failed {
  background: #fee2e2;
  color: #b91c1c;
}

.stage-chip.conflict {
  background: #fef3c7;
  color: #b45309;
}

.stage-chip.pending {
  background: #f1f5f9;
  color: #64748b;
}

.copy-json-btn {
  font: inherit;
  font-size: 10.5px;
  padding: 2px 8px;
  border: 1px solid #d4deee;
  border-radius: 6px;
  background: #ffffff;
  color: #30486b;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 4px;
}

.copy-json-btn:hover {
  background: #edf4ff;
  border-color: #2f6bdb;
}

.conflict-alert {
  background: #fffbeb;
  border: 1px solid #fde68a;
  padding: 6px 8px;
  border-radius: 6px;
  font-size: 10.5px;
  color: #b45309;
  display: flex;
  align-items: center;
  gap: 6px;
}

.raw-json-viewer {
  max-height: 220px;
  overflow-y: auto;
  overflow-x: auto;
  background: #ffffff;
  border: 1px solid #e2e8f0;
  border-radius: 6px;
  padding: 8px;
}

.json-code {
  margin: 0;
  font-size: 11px;
  line-height: 1.45;
  color: #0b1d43;
}

.inline-icon {
  flex-shrink: 0;
}

.text-emerald {
  color: #059669;
}

.text-rose {
  color: #dc2626;
}

.text-amber {
  color: #d97706;
}

@media (max-width: 1200px) {
  .technical-inspector-glass {
    position: fixed;
    right: 12px;
    top: 76px;
    bottom: 12px;
    width: min(380px, calc(100vw - 24px));
    max-height: calc(100vh - 88px);
    z-index: 50;
    box-shadow: 0 12px 60px rgba(20, 44, 88, 0.3);
  }
}
</style>