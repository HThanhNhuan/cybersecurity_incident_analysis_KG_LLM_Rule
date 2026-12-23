<script setup lang="ts">
import { ref, computed, watch } from 'vue';
import { Play, AlertTriangle, CheckCircle2, Clock, FileText, Database, Terminal } from 'lucide-vue-next';
import type { ReplayRunResponse } from '@/types/replay';
import type { RuleDetailResponse } from '@/types/rules';
import { deriveReplayNonMatches, validateRawMatches } from '@/utils/replayAccounting';

const props = defineProps<{
  replays: ReplayRunResponse[] | null;
  loading?: boolean;
  rule: RuleDetailResponse | null;
}>();

const selectedReplayId = ref<string | null>(null);

// Watch for changes in replays list to set default selected ID
watch(
  () => props.replays,
  (newReplays) => {
    if (newReplays && newReplays.length > 0) {
      if (!selectedReplayId.value || !newReplays.some((r) => r.id === selectedReplayId.value)) {
        selectedReplayId.value = newReplays[0].id;
      }
    } else {
      selectedReplayId.value = null;
    }
  },
  { immediate: true }
);

const selectedReplay = computed<ReplayRunResponse | null>(() => {
  if (!props.replays || props.replays.length === 0) return null;
  if (!selectedReplayId.value) return props.replays[0];
  return props.replays.find((r) => r.id === selectedReplayId.value) || props.replays[0];
});

// Non-match accounting with canonical helper (B3)
const nonMatches = computed<number | string>(() => {
  if (!selectedReplay.value) return 'NOT_RECORDED';
  const derived = deriveReplayNonMatches(selectedReplay.value);
  return derived !== null ? derived : 'NOT_RECORDED';
});

// Authoritative replay diagnostics without unsupported inferences (B1)
const diagnosticBanner = computed<{ text: string; cls: string; title: string } | null>(() => {
  if (!selectedReplay.value) return null;
  const { replay_status, match_count, execution_error_count } = selectedReplay.value;
  const normStatus = (replay_status || '').trim().toUpperCase();

  if (normStatus === 'TOOL_ERROR') {
    const errorDetails = (selectedReplay.value as any).error_message;
    if (typeof errorDetails === 'string' && errorDetails.trim() !== '') {
      return {
        cls: 'fail',
        title: 'Replay Tool Error (Recorded Details)',
        text: errorDetails.trim(),
      };
    }
    const errCountMsg = typeof execution_error_count === 'number' && execution_error_count > 0
      ? ` (execution error count: ${execution_error_count})`
      : '';
    return {
      cls: 'fail',
      title: 'Replay Tool Error',
      text: `Replay status recorded as TOOL_ERROR${errCountMsg}. Root execution cause is NOT_RECORDED in authoritative telemetry metadata. Review execution engine logs for trace details.`,
    };
  }

  if (normStatus === 'NO_MATCH') {
    return {
      cls: 'info',
      title: 'Zero Replay Matches Detected',
      text: 'Zero condition triggers matched against background telemetry events. Indicates absence of trigger in evaluated stream; does not establish specificity or benignness.',
    };
  }

  if (normStatus === 'PASS') {
    const mc = typeof match_count === 'number' && Number.isSafeInteger(match_count) ? match_count : 'Recorded';
    return {
      cls: 'ok',
      title: 'Empirical Telemetry Matches Recorded',
      text: `${mc} raw alert triggers matched rule condition syntax. Raw AST predicate match only; does not establish true positive or false positive classification without authoritative ground truth.`,
    };
  }

  return null;
});

// Strict raw matches validation and evidence states (B2)
const rawValidation = computed(() => {
  return validateRawMatches(selectedReplay.value?.raw_matches);
});

function formatSafeCount(val: unknown): string {
  if (typeof val === 'number' && Number.isSafeInteger(val) && val >= 0) {
    return val.toLocaleString();
  }
  return 'NOT_RECORDED';
}

function formatWhen(iso?: string | null): string {
  if (!iso) return 'NOT_RECORDED';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? 'NOT_RECORDED' : d.toLocaleString();
}
</script>

<template>
  <div class="tab-replay-execution" data-testid="tab-replay-execution">
    <!-- Loading State -->
    <div v-if="loading" class="sf-card p-8 text-center" role="status">
      <Clock class="w-6 h-6 animate-spin text-cyan mx-auto mb-2" />
      <p class="text-sm text-dim">Loading empirical telemetry replay records…</p>
    </div>

    <!-- Empty Replays State -->
    <div v-else-if="!replays || replays.length === 0" class="sf-card p-8 text-center" data-testid="replay-empty-state">
      <Terminal class="w-8 h-8 text-amber mx-auto mb-2" />
      <h4 class="text-base font-semibold text-slate-800 mb-1">No Replay Runs Recorded</h4>
      <p class="text-sm text-dim max-w-md mx-auto mb-4">
        No background telemetry replay execution has been recorded for this rule. Launch empirical telemetry replay in Evaluation Lab to test rule AST against event streams.
      </p>
      <RouterLink :to="`/evaluation?ruleId=${encodeURIComponent(rule?.id || '')}`" class="sf-btn-primary inline-flex items-center gap-2">
        <Play class="w-4 h-4" />
        <span>Open Replay Lab</span>
      </RouterLink>
    </div>

    <!-- Populated Replays State -->
    <div v-else-if="selectedReplay" class="space-y-4">
      <!-- Replay Record Selector & Scope Pill -->
      <div class="replay-selector-bar sf-card flex items-center justify-between flex-wrap gap-3 p-3">
        <div class="flex items-center gap-2">
          <Database class="w-4 h-4 text-cyan" />
          <span class="text-xs font-semibold text-slate-700">Replay Run:</span>
          <select
            v-if="replays.length > 1"
            v-model="selectedReplayId"
            class="sf-select text-xs font-mono py-1 px-2 border rounded border-slate-300 bg-white"
            data-testid="replay-run-select"
          >
            <option v-for="r in replays" :key="r.id" :value="r.id">
              {{ r.telemetry_source }} — Status: {{ r.replay_status }} ({{ r.events_evaluated }} evts) [{{ r.id.slice(0, 8) }}]
            </option>
          </select>
          <span v-else class="text-xs font-mono font-semibold text-slate-800">
            {{ selectedReplay.telemetry_source }} [{{ selectedReplay.id.slice(0, 8) }}]
          </span>
        </div>

        <div class="flex items-center gap-2">
          <span class="sf-chip ok font-mono text-xs">SELECTED_RECORD_EXECUTION</span>
          <span class="text-xs text-slate-500 font-mono">{{ formatWhen(selectedReplay.executed_at) }}</span>
        </div>
      </div>

      <!-- Diagnostic Alert Banner -->
      <div v-if="diagnosticBanner" class="eval-alert p-3 rounded-lg border text-xs flex items-start gap-2.5" :class="diagnosticBanner.cls">
        <AlertTriangle v-if="diagnosticBanner.cls === 'fail' || diagnosticBanner.cls === 'warn'" class="w-4 h-4 flex-shrink-0 mt-0.5" />
        <CheckCircle2 v-else class="w-4 h-4 flex-shrink-0 mt-0.5 text-cyan" />
        <div>
          <strong class="block font-semibold mb-0.5">{{ diagnosticBanner.title }}</strong>
          <span>{{ diagnosticBanner.text }}</span>
        </div>
      </div>

      <!-- Replay Metric Cards (4 Cards) -->
      <div class="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <div class="sf-card p-3 text-center">
          <span class="text-xs font-mono text-slate-500 block">EVENTS EVALUATED</span>
          <span class="text-lg font-bold font-mono text-cyan" data-testid="replay-events-evaluated">
            {{ formatSafeCount(selectedReplay.events_evaluated) }}
          </span>
          <span class="text-[10px] text-slate-400 block font-mono">AST Stream Target</span>
        </div>

        <div class="sf-card p-3 text-center">
          <span class="text-xs font-mono text-slate-500 block">MATCHES DETECTED</span>
          <span class="text-lg font-bold font-mono" :class="(selectedReplay.match_count || 0) > 0 ? 'text-amber-600' : 'text-slate-700'" data-testid="replay-matches-detected">
            {{ formatSafeCount(selectedReplay.match_count) }}
          </span>
          <span class="text-[10px] text-slate-400 block font-mono">Condition Triggers</span>
        </div>

        <div class="sf-card p-3 text-center">
          <span class="text-xs font-mono text-slate-500 block">NON-MATCHES</span>
          <span class="text-lg font-bold font-mono text-slate-700" data-testid="replay-non-matches">
            {{ typeof nonMatches === 'number' ? nonMatches.toLocaleString() : nonMatches }}
          </span>
          <span class="text-[10px] text-slate-400 block font-mono">Binary Partition Derived</span>
        </div>

        <div class="sf-card p-3 text-center">
          <span class="text-xs font-mono text-slate-500 block">EXECUTION ERRORS</span>
          <span class="text-lg font-bold font-mono" :class="(selectedReplay.execution_error_count || 0) > 0 ? 'text-rose-600' : 'text-emerald-600'" data-testid="replay-execution-errors">
            {{ formatSafeCount(selectedReplay.execution_error_count) }}
          </span>
          <span class="text-[10px] text-slate-400 block font-mono">AST Parser / Stream</span>
        </div>
      </div>

      <!-- Raw Matches Inspector -->
      <div class="sf-card p-4">
        <div class="flex items-center justify-between mb-3">
          <div class="flex items-center gap-2">
            <FileText class="w-4 h-4 text-cyan" />
            <h4 class="text-sm font-semibold text-slate-800">Selected-Record Matched Alerts</h4>
            <!-- Evidence State Badge (B2) -->
            <span
              v-if="rawValidation.state === 'RECORDED'"
              class="sf-chip info font-mono text-[11px]"
              data-testid="raw-matches-state"
            >
              {{ rawValidation.matches.length }} Records
            </span>
            <span
              v-else-if="rawValidation.state === 'RECORDED_EMPTY'"
              class="sf-chip font-mono text-[11px] bg-slate-100 text-slate-600"
              data-testid="raw-matches-state"
            >
              0 Records (RECORDED_EMPTY)
            </span>
            <span
              v-else-if="rawValidation.state === 'NOT_RECORDED'"
              class="sf-chip warn font-mono text-[11px]"
              data-testid="raw-matches-state"
            >
              NOT_RECORDED
            </span>
            <span
              v-else
              class="sf-chip bad font-mono text-[11px]"
              data-testid="raw-matches-state"
            >
              MALFORMED
            </span>
          </div>
          <span class="text-xs text-slate-400 font-mono">Source: SQLite raw_matches</span>
        </div>

        <!-- Populated Table (RECORDED) -->
        <div v-if="rawValidation.state === 'RECORDED'" class="overflow-x-auto max-h-96 border rounded border-slate-200">
          <table class="w-full text-xs text-left">
            <thead class="bg-slate-100 text-slate-600 font-mono uppercase text-[11px] sticky top-0 border-b border-slate-200">
              <tr>
                <th class="p-2.5">Event ID</th>
                <th class="p-2.5">Timestamp</th>
                <th class="p-2.5">CommandLine / Image</th>
                <th class="p-2.5">Matched Predicates</th>
                <th class="p-2.5">Notice</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-200 bg-white font-mono">
              <tr v-for="(m, idx) in rawValidation.matches" :key="m.event_id || idx" class="hover:bg-slate-50">
                <td class="p-2.5 text-cyan font-semibold truncate max-w-[140px]" :title="m.event_id">
                  {{ m.event_id }}
                </td>
                <td class="p-2.5 text-slate-600 whitespace-nowrap">
                  {{ m.timestamp }}
                </td>
                <td class="p-2.5 text-slate-800 max-w-[280px] truncate" :title="m.command_or_image">
                  {{ m.command_or_image }}
                </td>
                <td class="p-2.5 text-violet-700">
                  <span v-if="m.predicate_state === 'RECORDED'">
                    {{ m.matched_predicates?.join(', ') }}
                  </span>
                  <span v-else-if="m.predicate_state === 'RECORDED_EMPTY'" class="text-slate-400 italic">
                    EMPTY
                  </span>
                  <span v-else class="text-amber-600 italic">
                    NOT_RECORDED
                  </span>
                </td>
                <td class="p-2.5 text-[11px] text-slate-500 max-w-[200px] truncate" :title="m.notice">
                  {{ m.notice }}
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <!-- Explicit Empty (RECORDED_EMPTY) -->
        <div v-else-if="rawValidation.state === 'RECORDED_EMPTY'" class="p-6 text-center text-slate-500 bg-slate-50/50 rounded border border-dashed border-slate-200 text-xs">
          Explicitly empty raw matches: Replay executed successfully with zero condition triggers recorded.
        </div>

        <!-- Not Recorded State -->
        <div v-else-if="rawValidation.state === 'NOT_RECORDED'" class="p-6 text-center text-amber-700 bg-amber-50/50 rounded border border-dashed border-amber-200 text-xs">
          Raw matches evidence is NOT_RECORDED for this replay run.
        </div>

        <!-- Malformed State -->
        <div v-else class="p-6 text-center text-rose-700 bg-rose-50/50 rounded border border-dashed border-rose-200 text-xs">
          Raw matches payload is MALFORMED or invalid data type.
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.eval-alert.fail {
  background: rgba(244, 63, 94, 0.08);
  border-color: rgba(244, 63, 94, 0.25);
  color: #BE123C;
}

.eval-alert.warn {
  background: rgba(245, 158, 11, 0.08);
  border-color: rgba(245, 158, 11, 0.25);
  color: #B45309;
}

.eval-alert.info {
  background: rgba(14, 165, 233, 0.08);
  border-color: rgba(14, 165, 233, 0.25);
  color: #0369A1;
}

.eval-alert.ok {
  background: rgba(16, 185, 129, 0.08);
  border-color: rgba(16, 185, 129, 0.25);
  color: #047857;
}
</style>
