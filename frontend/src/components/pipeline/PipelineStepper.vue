<script lang="ts">
export interface PipelineStage {
  stageName: string;
  status: 'SUCCESS' | 'FAILED' | 'SKIPPED' | 'NOT_AVAILABLE' | 'RUNNING' | 'PENDING' | 'CONFLICT' | string;
  durationMs?: number | null;
  metadata?: Record<string, unknown> | null;
  stepOrder?: number;
  step_order?: number;
  hasConflict?: boolean;
  conflictWarning?: string | null;
}

export interface ResolvedStage {
  index: number;
  canonicalName: string;
  label: string;
  status: string;
  durationMs?: number | null;
  metadata?: Record<string, unknown> | null;
  rawStage?: PipelineStage;
  hasConflict: boolean;
  conflictWarning: string | null;
}

export { CANONICAL_STAGES, normalizeStageName } from '@/utils/canonicalStages';
</script>

<script setup lang="ts">
import { computed } from 'vue';
import {
  Check,
  CheckCircle2,
  AlertOctagon,
  AlertTriangle,
  MinusCircle,
  Clock,
  Loader2,
  FileText,
  Inbox,
  Search,
  Layers,
  Network,
  Workflow,
  Copy,
  Sparkles,
  CheckSquare,
  Code2,
  ShieldCheck,
  Flag,
  Activity,
} from 'lucide-vue-next';
import { formatDuration } from '@/utils/formatters';
import { CANONICAL_STAGES, normalizeStageName } from '@/utils/canonicalStages';

const props = withDefaults(
  defineProps<{
    stages?: PipelineStage[];
    activeStageName?: string | null;
    interactive?: boolean;
  }>(),
  {
    stages: () => [],
    activeStageName: null,
    interactive: false,
  }
);

const emit = defineEmits<{
  (e: 'select', stage: PipelineStage): void;
}>();

function deepSemanticEqual(a: unknown, b: unknown): boolean {
  if (a === b) {
    return true;
  }
  if (typeof a !== typeof b) {
    return false;
  }
  if (a === null || b === null || a === undefined || b === undefined) {
    return a === b;
  }
  if (typeof a !== 'object') {
    if (typeof a === 'number' && typeof b === 'number') {
      return Number.isNaN(a) && Number.isNaN(b);
    }
    return false;
  }
  if (Array.isArray(a) !== Array.isArray(b)) {
    return false;
  }
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
      if (!deepSemanticEqual(a[i], b[i])) return false;
    }
    return true;
  }
  const aKeys = Object.keys(a as Record<string, unknown>).sort();
  const bKeys = Object.keys(b as Record<string, unknown>).sort();
  if (aKeys.length !== bKeys.length) {
    return false;
  }
  for (let i = 0; i < aKeys.length; i++) {
    const k = aKeys[i];
    if (k !== bKeys[i]) return false;
    if (!deepSemanticEqual((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k])) {
      return false;
    }
  }
  return true;
}

// Map caller-provided stages by canonical name with deterministic duplicate & conflict resolution
const resolvedStages = computed<ResolvedStage[]>(() => {
  const provided = props.stages || [];

  return CANONICAL_STAGES.map((canonical, idx) => {
    // 1. Partition records into: matching, and order/name mismatch collisions
    const validMatches: PipelineStage[] = [];
    const collisionRecords: PipelineStage[] = [];

    for (const s of provided) {
      const rawName = s.stageName;
      const normalized = normalizeStageName(rawName);
      const stepOrder = s.stepOrder ?? (s as any).step_order;

      const hasName = Boolean(normalized);
      const hasOrder = stepOrder != null && typeof stepOrder === 'number';

      const nameMatches = hasName && normalized === canonical.name;
      const orderMatches = hasOrder && stepOrder === canonical.order;

      if (nameMatches && hasOrder && orderMatches) {
        // Valid canonical step or alias matching both canonical name and order
        validMatches.push(s);
      } else if (nameMatches && !hasOrder) {
        // Valid stage matching by name when caller did not pass order
        validMatches.push(s);
      } else if (nameMatches && hasOrder && !orderMatches) {
        // Name matches, but explicit order contradicts canonical order!
        collisionRecords.push(s);
      } else if (!nameMatches && hasName && orderMatches) {
        // Order matches, but explicit name contradicts canonical name!
        collisionRecords.push(s);
      } else if (orderMatches && !hasName) {
        // Order given without valid name
        collisionRecords.push(s);
      }
    }

    // If contradictory records collide with this canonical stage
    if (collisionRecords.length > 0) {
      return {
        index: idx + 1,
        canonicalName: canonical.name,
        label: canonical.label,
        status: 'CONFLICT',
        durationMs: null,
        metadata: null,
        rawStage: undefined,
        hasConflict: true,
        conflictWarning: `Contradictory persisted stage identity or order mismatch for ${canonical.name}`,
      };
    }

    // If no records at all
    if (validMatches.length === 0) {
      return {
        index: idx + 1,
        canonicalName: canonical.name,
        label: canonical.label,
        status: 'PENDING',
        durationMs: null,
        metadata: null,
        rawStage: undefined,
        hasConflict: false,
        conflictWarning: null,
      };
    }

    // If exactly 1 valid record
    if (validMatches.length === 1) {
      const s = validMatches[0];
      return {
        index: idx + 1,
        canonicalName: canonical.name,
        label: canonical.label,
        status: s.status || 'PENDING',
        durationMs: s.durationMs,
        metadata: s.metadata,
        rawStage: s,
        hasConflict: false,
        conflictWarning: null,
      };
    }

    // If 2 or more duplicate records resolving to this canonical stage
    // Deterministic resolution: invariant to array order
    // 1. Status conflict check (sorted deterministic list)
    const distinctStatuses = Array.from(new Set(validMatches.map((s) => s.status))).sort();
    if (distinctStatuses.length > 1) {
      return {
        index: idx + 1,
        canonicalName: canonical.name,
        label: canonical.label,
        status: 'CONFLICT',
        durationMs: null,
        metadata: null,
        rawStage: undefined,
        hasConflict: true,
        conflictWarning: `Conflicting duplicate statuses detected: ${distinctStatuses.join(', ')}`,
      };
    }

    // 2. Duration conflict check (preserves explicit null vs zero vs number differences)
    const hasDurationConflict = validMatches.some((s) => s.durationMs !== validMatches[0].durationMs);
    if (hasDurationConflict) {
      return {
        index: idx + 1,
        canonicalName: canonical.name,
        label: canonical.label,
        status: 'CONFLICT',
        durationMs: null,
        metadata: null,
        rawStage: undefined,
        hasConflict: true,
        conflictWarning: 'Conflicting durations detected across duplicate records',
      };
    }

    // 3. Step order conflict check (if provided)
    const hasOrderConflict = validMatches.some(
      (s) => (s.stepOrder ?? (s as any).step_order ?? null) !== (validMatches[0].stepOrder ?? (validMatches[0] as any).step_order ?? null)
    );
    if (hasOrderConflict) {
      return {
        index: idx + 1,
        canonicalName: canonical.name,
        label: canonical.label,
        status: 'CONFLICT',
        durationMs: null,
        metadata: null,
        rawStage: undefined,
        hasConflict: true,
        conflictWarning: 'Conflicting step orders detected across duplicate records',
      };
    }

    // 4. Metadata conflict check (deep semantic equivalence independent of key order)
    const hasMetadataConflict = validMatches.some(
      (s) => !deepSemanticEqual(s.metadata, validMatches[0].metadata)
    );
    if (hasMetadataConflict) {
      return {
        index: idx + 1,
        canonicalName: canonical.name,
        label: canonical.label,
        status: 'CONFLICT',
        durationMs: null,
        metadata: null,
        rawStage: undefined,
        hasConflict: true,
        conflictWarning: 'Conflicting metadata detected across duplicate records',
      };
    }

    // All duplicates are demonstrated to be semantically equivalent
    return {
      index: idx + 1,
      canonicalName: canonical.name,
      label: canonical.label,
      status: distinctStatuses[0],
      durationMs: validMatches[0].durationMs,
      metadata: validMatches[0].metadata,
      rawStage: validMatches[0],
      hasConflict: false,
      conflictWarning: null,
    };
  });
});

function handleStageClick(stage: (typeof resolvedStages.value)[number]) {
  if (props.interactive) {
    if (stage.hasConflict) {
      emit('select', {
        stageName: stage.canonicalName,
        status: 'CONFLICT',
        durationMs: null,
        metadata: null,
        hasConflict: true,
        conflictWarning: stage.conflictWarning,
      });
      return;
    }

    // Emit canonical stage identity: invariant to alias or input ordering
    const payload: PipelineStage = {
      stageName: stage.canonicalName,
      status: stage.status,
    };
    if (stage.durationMs !== undefined && stage.durationMs !== null) {
      payload.durationMs = stage.durationMs;
    }
    if (stage.metadata !== undefined && stage.metadata !== null) {
      payload.metadata = stage.metadata;
    }
    if (stage.rawStage?.stepOrder !== undefined) {
      payload.stepOrder = stage.rawStage.stepOrder;
    } else if ((stage.rawStage as any)?.step_order !== undefined) {
      payload.stepOrder = (stage.rawStage as any).step_order;
    }

    emit('select', payload);
  }
}

function getStatusIcon(status: string) {
  switch (status) {
    case 'SUCCESS':
      return CheckCircle2;
    case 'FAILED':
      return AlertOctagon;
    case 'CONFLICT':
      return AlertTriangle;
    case 'RUNNING':
      return Loader2;
    case 'SKIPPED':
    case 'NOT_AVAILABLE':
      return MinusCircle;
    case 'PENDING':
    default:
      return Clock;
  }
}

function getStageIcon(canonicalName: string) {
  switch (canonicalName) {
    case 'CREATED':
      return FileText;
    case 'TICKET_INGESTED':
      return Inbox;
    case 'TICKET_ENRICHED':
    case 'ENRICHMENT_COMPLETED':
      return Search;
    case 'RETRIEVAL_COMPLETED':
      return Layers;
    case 'KG_COMPLETED':
      return Network;
    case 'FUSION_COMPLETED':
      return Workflow;
    case 'CONTEXT_BUILT':
      return Copy;
    case 'DRAFT_GENERATED':
    case 'DETECTION_DRAFT_GENERATED':
      return Sparkles;
    case 'SPEC_VERIFIED':
      return CheckSquare;
    case 'RULE_COMPILED':
      return Code2;
    case 'RULE_VALIDATED':
      return ShieldCheck;
    case 'RULE_READY':
      return Flag;
    default:
      return Activity;
  }
}

function renderDuration(stage: (typeof resolvedStages.value)[number]): string {
  if (stage.durationMs === null || stage.durationMs === undefined) return '—';
  if (stage.durationMs === 0) return '0ms';
  return formatDuration(stage.durationMs);
}
</script>

<template>
  <div class="pipeline-stepper-container">
    <div class="stepper-scroll-wrap">
      <div class="stepper-track-wrap">
        <!-- Connecting glowing neon green rail -->
        <div class="stepper-rail" aria-hidden="true"></div>

        <ol class="stepper-track" role="list">
          <li
            v-for="(stage, idx) in resolvedStages"
            :key="stage.canonicalName"
            class="stepper-step"
            :class="[
              `status-${stage.status.toLowerCase()}`,
              {
                'is-active': normalizeStageName(props.activeStageName) === stage.canonicalName,
                'is-interactive': props.interactive,
                'has-conflict': stage.hasConflict,
              }
            ]"
            :aria-current="normalizeStageName(props.activeStageName) === stage.canonicalName ? 'step' : undefined"
            @click="handleStageClick(stage)"
          >
            <!-- 1. Top Category Icon Box (Purple square with category icon) -->
            <div class="stage-icon-box" aria-hidden="true">
              <component :is="getStageIcon(stage.canonicalName)" class="w-4 h-4 text-violet" />
            </div>

            <!-- 2. Step Node on Rail (Neon green circle with checkmark or status icon) -->
            <div class="step-node-wrap">
              <div class="step-node" aria-hidden="true">
                <Check v-if="stage.status === 'SUCCESS'" class="step-status-icon w-3 h-3 text-white stroke-[2.5]" />
                <component
                  :is="getStatusIcon(stage.status)"
                  v-else
                  class="step-status-icon w-3 h-3"
                  :class="{ 'animate-spin': stage.status === 'RUNNING' }"
                />
                <!-- Hidden numeric marker for unit tests -->
                <span class="step-num sr-only">{{ stage.index }}</span>
              </div>
            </div>

            <!-- 3. Stage Info (Canonical name & duration) -->
            <div class="step-info">
              <div class="step-title-row">
                <span class="step-raw-name font-mono">{{ stage.canonicalName }}</span>
                <span class="step-label sr-only">{{ stage.label }}</span>
                <span
                  v-if="stage.hasConflict"
                  class="conflict-badge text-[10px] font-mono text-amber-400 bg-amber-500/20 px-1 rounded ml-1"
                  :title="stage.conflictWarning || 'Conflict detected'"
                  data-testid="stepper-conflict-warning"
                >
                  CONFLICT
                </span>
              </div>
              <div class="step-meta-row font-mono">
                <span class="step-duration text-dim">
                  {{ renderDuration(stage) }}
                </span>
              </div>
            </div>
          </li>
        </ol>
      </div>
    </div>
  </div>
</template>

<style scoped>
.pipeline-stepper-container {
  width: 100%;
  padding: 6px 0 10px 0;
  position: relative;
}

.stepper-scroll-wrap {
  width: 100%;
  position: relative;
  overflow: visible;
}

.stepper-track-wrap {
  position: relative;
  width: 100%;
}

.stepper-rail {
  position: absolute;
  top: 55px;
  left: 4%;
  right: 4%;
  height: 3px;
  background: #10b981;
  box-shadow: 0 0 10px rgba(16, 185, 129, 0.85), 0 0 4px rgba(16, 185, 129, 1);
  border-radius: 2px;
  z-index: 1;
}

.stepper-track {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  width: 100%;
  margin: 0;
  padding: 0;
  list-style: none;
  position: relative;
  z-index: 2;
}

.stepper-step {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  align-items: center;
  position: relative;
  text-align: center;
  padding: 0 2px;
  cursor: pointer;
  transition: all 0.2s ease;
}

.stage-icon-box {
  width: 34px;
  height: 34px;
  border-radius: 8px;
  background: rgba(139, 92, 246, 0.12);
  border: 1px solid rgba(139, 92, 246, 0.35);
  display: flex;
  align-items: center;
  justify-content: center;
  margin-bottom: 9px;
  transition: all 0.2s ease;
}

.stepper-step:hover .stage-icon-box {
  background: rgba(139, 92, 246, 0.25);
  border-color: rgba(168, 85, 247, 0.65);
  transform: translateY(-2px);
  box-shadow: 0 0 12px rgba(168, 85, 247, 0.4);
}

.stepper-step.is-active .stage-icon-box {
  background: rgba(34, 211, 238, 0.18);
  border-color: rgba(34, 211, 238, 0.8);
  box-shadow: 0 0 14px rgba(34, 211, 238, 0.5);
}

.step-node-wrap {
  margin-bottom: 8px;
  position: relative;
  z-index: 3;
}

.step-node {
  width: 22px;
  height: 22px;
  border-radius: 50%;
  display: flex;
  align-items: center;
  justify-content: center;
  transition: all 0.2s ease;
  background: #0f172a;
}

/* Status variants */
.status-success .step-node {
  background: #10b981;
  border: 2px solid #059669;
  box-shadow: 0 0 8px rgba(16, 185, 129, 0.9);
  color: white;
}

.status-running .step-node {
  background: #06b6d4;
  border: 2px solid #0891b2;
  box-shadow: 0 0 12px rgba(6, 182, 212, 0.95);
  color: white;
}

.status-failed .step-node {
  background: #ef4444;
  border: 2px solid #dc2626;
  box-shadow: 0 0 10px rgba(239, 68, 68, 0.9);
  color: white;
}

.status-pending .step-node {
  background: #1e293b;
  border: 2px solid #475569;
  color: #64748b;
}

.step-info {
  display: flex;
  flex-direction: column;
  align-items: center;
  width: 100%;
}

.step-raw-name {
  font-family: var(--font-mono);
  font-size: 8px;
  font-weight: 700;
  color: #cbd5e1;
  letter-spacing: 0.02em;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: 100%;
  display: block;
}

.step-duration {
  font-family: var(--font-mono);
  font-size: 10px;
  color: #64748b;
  margin-top: 2px;
  white-space: nowrap;
}

.stepper-step.is-active .step-raw-name {
  color: #22d3ee;
}

.status-conflict .step-node {
  background: rgba(245, 158, 11, 0.2);
  border: 2px solid #f59e0b;
  color: #f59e0b;
}

.stepper-step.status-conflict .step-raw-name {
  color: #fbbf24;
}

.conflict-badge {
  font-size: 8px;
  line-height: 1;
}

.animate-spin {
  animation: spin 1s linear infinite;
}

@keyframes spin {
  from {
    transform: rotate(0deg);
  }
  to {
    transform: rotate(360deg);
  }
}
</style>
