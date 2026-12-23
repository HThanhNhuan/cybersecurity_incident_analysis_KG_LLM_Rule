<script setup lang="ts">
import { computed } from 'vue';
import ResearchMetricCard from '@/components/research/aw08/ResearchMetricCard.vue';
import ResearchChartPanel from '@/components/research/aw08/ResearchChartPanel.vue';
import ResearchDetailSection from '@/components/research/aw08/ResearchDetailSection.vue';
import ScientificBoundary from '@/components/research/aw08/ScientificBoundary.vue';
import {
  badgeClass,
  fmtInt,
  fmtNum,
  fmtPct,
  safeRatio,
} from '@/utils/aw08Formatting';
import type { Aw08TabUiState } from '@/composables/useAw08Research';
import type {
  Aw08ChartBarItem,
  Aw08GroupedBarGroup,
  Aw08LlmTrialRow,
  Aw08ResearchBundle,
  InspectorTarget,
} from '@/types/aw08Research';

const props = defineProps<{
  bundle: Aw08ResearchBundle;
  uiState: Aw08TabUiState;
}>();

const emit = defineEmits<{
  (e: 'inspect', target: InspectorTarget, triggerEl?: HTMLElement | null): void;
}>();

const stab = computed(() => props.bundle.llm_detail.stability);
const ctrl = computed(() => props.bundle.llm_detail.controlled_grounding);
const revSuites = computed(() => props.bundle.llm_detail.app44c_revision);
const prosp = computed(() => props.bundle.experiments.find((e) => e.qualified_id === 'EXP-PROSP-PREFLIGHT'));

const verifiedCount = computed(() => stab.value.overall_status_distribution.VERIFIED ?? 0);
const needsRevisionCount = computed(() => stab.value.overall_status_distribution.NEEDS_REVISION ?? 0);

const respRate = computed(() => safeRatio(stab.value.successful_provider_responses, stab.value.total_attempted_calls));
const schemaRate = computed(() => safeRatio(stab.value.schema_valid_model_responses, stab.value.successful_provider_responses));
const condVerRate = computed(() => safeRatio(verifiedCount.value, stab.value.schema_valid_model_responses));
const overallYield = computed(() => safeRatio(verifiedCount.value, stab.value.total_attempted_calls));

const allMeanSec = computed(() => {
  const m = stab.value.latency_summary.all_attempts?.mean;
  return m !== null && m !== undefined ? `${(m / 1000).toFixed(1)}s` : fmtNum(null);
});
const okMeanSec = computed(() => {
  const m = stab.value.latency_summary.successful_generations?.mean;
  return m !== null && m !== undefined ? `${(m / 1000).toFixed(1)}s` : fmtNum(null);
});
const errMeanSec = computed(() => {
  const m = stab.value.latency_summary.failed_attempts?.mean;
  return m !== null && m !== undefined ? `${(m / 1000).toFixed(1)}s` : fmtNum(null);
});

const funnelBars = computed<Aw08ChartBarItem[]>(() => [
  { id: 'f1', label: '1. Attempted API Calls', value: stab.value.total_attempted_calls, displayValue: `${fmtInt(stab.value.total_attempted_calls)} calls (100%)`, color: '#6366f1', target: { kind: 'observation', id: 'STAB-ATTEMPTS' } },
  { id: 'f2', label: '2. Provider Responses', value: stab.value.successful_provider_responses, displayValue: `${fmtInt(stab.value.successful_provider_responses)} / 15 (${respRate.value.ok && respRate.value.value !== null ? `${(respRate.value.value * 100).toFixed(1)}%` : respRate.value.display})`, color: '#06b6d4', target: { kind: 'observation', id: 'STAB-PROVIDER-SUCCESS-RATE' } },
  { id: 'f3', label: '3. Schema-Valid Responses', value: stab.value.schema_valid_model_responses, displayValue: `${fmtInt(stab.value.schema_valid_model_responses)} / 9 cond. (${schemaRate.value.ok && schemaRate.value.value !== null ? `${(schemaRate.value.value * 100).toFixed(1)}%` : schemaRate.value.display})`, color: '#38bdf8', target: { kind: 'observation', id: 'STAB-SCHEMA-VALID-RATE' } },
  { id: 'f4a', label: '4a. Needs Revision', value: needsRevisionCount.value, displayValue: `${fmtInt(needsRevisionCount.value)} / 9 cond.`, color: '#f59e0b', target: { kind: 'observation', id: 'STAB-UNSUPPORTED-LOG-SERVICES' } },
  { id: 'f4b', label: '4b. Clean VERIFIED', value: verifiedCount.value, displayValue: `${fmtInt(verifiedCount.value)} / 15 overall (${overallYield.value.ok && overallYield.value.value !== null ? `${(overallYield.value.value * 100).toFixed(1)}%` : overallYield.value.display})`, color: '#10b981', target: { kind: 'observation', id: 'STAB-VERIFIED-YIELD-OVERALL' } },
  { id: 'ferr', label: 'Infrastructure Failed', value: stab.value.failed_api_calls, displayValue: `${fmtInt(stab.value.failed_api_calls)} (3 timeouts, 3 HTTP 429)`, color: '#f43f5e', target: { kind: 'observation', id: 'STAB-TIMEOUTS' } },
]);

const agreementBars = computed<Aw08ChartBarItem[]>(() => {
  const sm = stab.value.structural_metrics;
  return [
    { id: 'sm1', label: 'Required Field Jaccard', value: sm.mean_field_jaccard, displayValue: fmtNum(sm.mean_field_jaccard), color: '#10b981', maxAllowed: 1, target: { kind: 'observation', id: 'STAB-JACCARD-REQUIRED-FIELDS' } },
    { id: 'sm2', label: 'ATT&CK Technique Jaccard', value: sm.mean_attack_jaccard, displayValue: fmtNum(sm.mean_attack_jaccard), color: '#10b981', maxAllowed: 1, target: { kind: 'detail', id: 'DETAIL-STAB-FUNNEL' } },
    { id: 'sm3', label: 'Selection Fields Jaccard', value: sm.mean_selection_fields_jaccard, displayValue: fmtNum(sm.mean_selection_fields_jaccard), color: '#10b981', maxAllowed: 1, target: { kind: 'detail', id: 'DETAIL-STAB-FUNNEL' } },
    { id: 'sm4', label: 'Condition Agreement', value: sm.mean_condition_agreement, displayValue: fmtNum(sm.mean_condition_agreement), color: '#38bdf8', maxAllowed: 1, target: { kind: 'detail', id: 'DETAIL-STAB-FUNNEL' } },
    { id: 'sm5', label: 'Selection Values Jaccard', value: sm.mean_selection_values_jaccard, displayValue: fmtNum(sm.mean_selection_values_jaccard), color: '#f59e0b', maxAllowed: 1, target: { kind: 'observation', id: 'STAB-JACCARD-SELECTION-VALUES' } },
    { id: 'sm6', label: 'Log Source Agreement', value: sm.mean_log_source_agreement, displayValue: fmtNum(sm.mean_log_source_agreement), color: '#f43f5e', maxAllowed: 1, target: { kind: 'detail', id: 'DETAIL-STAB-FUNNEL' } },
  ];
});

const tickets = ['TICKET-LLM-001', 'TICKET-LIVE-E2E-002', 'TICKET-LIVE-E2E-003'] as const;
const trialsByKey = computed(() => {
  const map = new Map<string, Aw08LlmTrialRow>();
  for (const t of stab.value.trials) {
    map.set(`${t.ticket_id}#${t.repetition_index}`, t);
  }
  return map;
});

function formatFullFailureReason(t: Aw08LlmTrialRow | undefined): string {
  if (!t) return 'MISSING';
  if (t.error_categories && t.error_categories !== 'NONE') {
    return t.error_categories.replace(/;/g, ' + ');
  }
  if (t.generation_error_class && t.generation_error_class !== 'NONE') {
    return t.generation_error_class.replace(/_/g, ' ');
  }
  if (t.validation_status === 'VERIFIED') return 'CLEAN VERIFIED';
  return 'NONE';
}

function cellStateClass(t: Aw08LlmTrialRow | undefined): string {
  if (!t) return 'err';
  if (t.validation_status === 'VERIFIED') return 'ok';
  if (t.validation_status === 'NEEDS_REVISION') return 'warn';
  return 'err';
}

function trialStatusBadge(t: Aw08LlmTrialRow): string {
  return t.provider_call_status === 'FAILED' ? t.generation_error_class : t.validation_status;
}

const filteredTrials = computed(() =>
  props.uiState.llmSelectedTicket === 'ALL'
    ? stab.value.trials
    : stab.value.trials.filter((t) => t.ticket_id === props.uiState.llmSelectedTicket),
);

const app44cGroups = computed<Aw08GroupedBarGroup[]>(() =>
  revSuites.value.map((s) => {
    const r0 = s.policies.find((p) => p.policy === 'R0_NO_REVISION');
    const r1 = s.policies.find((p) => p.policy === 'R1_SINGLE_REVISION');
    const r0Rate = safeRatio(r0?.final_verified, r0?.n);
    const r1Rate = safeRatio(r1?.final_verified, r1?.n);
    return {
      label: s.version.split(' ')[0],
      subLabel: `N=${s.policies[0]?.n ?? 27} · ${r0?.initial_rejected ?? 0} init rejected`,
      bars: [
        { name: 'R0 No Revision', value: r0Rate.ok ? r0Rate.value : null, color: '#6366f1', target: { kind: 'observation', id: s.obs_id } },
        { name: 'R1 Single Revision', value: r1Rate.ok ? r1Rate.value : null, color: '#10b981', target: { kind: 'observation', id: s.obs_id } },
      ],
    };
  }),
);
</script>

<template>
  <section
    id="aw08-panel-tab03"
    role="tabpanel"
    aria-labelledby="aw08-nav-btn-tab03"
    class="aw08-tab-panel"
  >
    <div class="aw08-level-header">
      <div>
        <div class="aw08-level-kicker">Level 1 · External Pilot, Grounding &amp; Revision</div>
        <h2 class="aw08-level-title">LLM Pilot &amp; Grounding Verification</h2>
        <p class="aw08-level-summary">
          Separates external Gemini pilot availability (9/15 responses, 1/9 conditional verified, 1/15 overall yield) from controlled deterministic testing (26/28 verified) and bounded repair suites V1–V3.
        </p>
      </div>
      <span class="aw08-pill warn">COHORTS_SEPARATED</span>
    </div>

    <div class="aw08-kpi-grid">
      <ResearchMetricCard
        label="Provider Response Rate"
        :value="`${fmtInt(stab.successful_provider_responses)} / ${fmtInt(stab.total_attempted_calls)} (${respRate.ok && respRate.value !== null ? `${(respRate.value * 100).toFixed(1)}%` : respRate.display})`"
        subtext="6 failed calls (3 read timeouts, 3 HTTP 429)"
        @inspect="(el) => emit('inspect', { kind: 'observation', id: 'STAB-PROVIDER-SUCCESS-RATE' }, el)"
      />
      <ResearchMetricCard
        label="Conditional Schema Validity"
        :value="`${fmtInt(stab.schema_valid_model_responses)} / ${fmtInt(stab.successful_provider_responses)} (${schemaRate.ok && schemaRate.value !== null ? `${(schemaRate.value * 100).toFixed(1)}%` : schemaRate.display})`"
        subtext="9/9 responses schema-valid; does not imply grounding"
        @inspect="(el) => emit('inspect', { kind: 'observation', id: 'STAB-SCHEMA-VALID-RATE' }, el)"
      />
      <ResearchMetricCard
        label="Conditional Grounding Pass"
        :value="`${fmtInt(verifiedCount)} / ${fmtInt(stab.schema_valid_model_responses)} (${condVerRate.ok && condVerRate.value !== null ? `${(condVerRate.value * 100).toFixed(1)}%` : condVerRate.display})`"
        subtext="8 NEEDS_REVISION (LOG_SOURCE_GROUNDING & OPERATOR_VALIDITY)"
        tone="warning"
        @inspect="(el) => emit('inspect', { kind: 'observation', id: 'STAB-GROUNDING-PASS-RATE-CONDITIONAL' }, el)"
      />
      <ResearchMetricCard
        label="Overall End-to-End Yield"
        :value="`${fmtInt(verifiedCount)} / ${fmtInt(stab.total_attempted_calls)} (${overallYield.ok && overallYield.value !== null ? `${(overallYield.value * 100).toFixed(1)}%` : overallYield.display})`"
        :subtext="`Latency N=${fmtInt(stab.total_attempted_calls)}: ${allMeanSec} (N=9 OK: ${okMeanSec} · N=6 Err: ${errMeanSec})`"
        tone="warning"
        @inspect="(el) => emit('inspect', { kind: 'observation', id: 'STAB-VERIFIED-YIELD-OVERALL' }, el)"
      />
    </div>

    <div class="aw08-grid-2">
      <div class="aw08-card">
        <div class="aw08-card-header">
          <div>
            <h3 class="aw08-card-title">EXP-STAB-01 · Branching Execution Funnel</h3>
            <p class="aw08-card-subtitle">Separates infrastructure dropouts (6/15) from validator rejections (8/9)</p>
          </div>
          <button
            type="button"
            class="aw08-btn aw08-btn-sm"
            @click="(ev) => emit('inspect', { kind: 'experiment', id: 'EXP-STAB-01' }, ev.currentTarget as HTMLElement)"
          >
            Inspect EXP-STAB-01
          </button>
        </div>
        <ResearchChartPanel
          mode="horizontal"
          :bars="funnelBars"
          :width="530"
          :max-val="15"
          :row-h="29"
          :label-w="185"
          :val-w="155"
          aria-label="External LLM execution funnel"
          @inspect="(t, el) => emit('inspect', t, el)"
        />
      </div>

      <div class="aw08-card">
        <div class="aw08-card-header">
          <div>
            <h3 class="aw08-card-title">Repeatability Consistency (2 Evaluable Tickets)</h3>
            <p class="aw08-card-subtitle">TICKET-LIVE-E2E-003 had 0/5 responses; excluded from Jaccard denominator (kept in all-attempt 15)</p>
          </div>
          <button
            type="button"
            class="aw08-btn aw08-btn-sm"
            @click="(ev) => emit('inspect', { kind: 'observation', id: 'STAB-EVALUABLE-TICKETS' }, ev.currentTarget as HTMLElement)"
          >
            Inspect Tickets
          </button>
        </div>
        <ResearchChartPanel
          mode="horizontal"
          :bars="agreementBars"
          :width="530"
          :max-val="1.0"
          :max-allowed="1.0"
          :row-h="29"
          :label-w="195"
          :val-w="72"
          aria-label="Repeatability structural similarity"
          @inspect="(t, el) => emit('inspect', t, el)"
        />
      </div>
    </div>

    <!-- Heatmap & Trials -->
    <div class="aw08-card">
      <div class="aw08-card-header">
        <div>
          <h3 class="aw08-card-title">3 × 5 Repeatability Heatmap ({{ fmtInt(stab.total_trials) }} Trials · Full Failure Taxonomy Labels)</h3>
          <p class="aw08-card-subtitle">Explicit separation of attempted calls vs. provider responses vs. validation status across 3 tickets</p>
        </div>
        <select v-model="uiState.llmSelectedTicket" class="aw08-select" aria-label="Filter stability trials by ticket">
          <option value="ALL">All Tickets (15 trials / 9 responses)</option>
          <option value="TICKET-LLM-001">TICKET-LLM-001 (5 trials / 5 responses)</option>
          <option value="TICKET-LIVE-E2E-002">TICKET-LIVE-E2E-002 (5 trials / 4 responses)</option>
          <option value="TICKET-LIVE-E2E-003">TICKET-LIVE-E2E-003 (5 trials / 0 responses)</option>
        </select>
      </div>

      <div class="aw08-heatmap-grid">
        <div v-for="tid in tickets" :key="tid" class="aw08-heatmap-card">
          <h4>
            {{ tid }}
            <span>{{ [1, 2, 3, 4, 5].filter((r) => trialsByKey.get(`${tid}#${r}`)?.provider_call_status === 'SUCCESS').length }}/5 responses</span>
          </h4>
          <div class="aw08-heatmap-row">
            <button
              v-for="rep in [1, 2, 3, 4, 5]"
              :key="rep"
              type="button"
              class="aw08-heatmap-cell"
              :class="cellStateClass(trialsByKey.get(`${tid}#${rep}`))"
              :title="`${trialsByKey.get(`${tid}#${rep}`)?.trial_id || ''}: ${formatFullFailureReason(trialsByKey.get(`${tid}#${rep}`))}`"
              @click="(ev) => emit('inspect', { kind: 'observation', id: trialsByKey.get(`${tid}#${rep}`)?.validation_status === 'VERIFIED' ? 'STAB-VERIFIED-YIELD-OVERALL' : trialsByKey.get(`${tid}#${rep}`)?.provider_call_status === 'FAILED' ? 'STAB-TIMEOUTS' : 'STAB-UNSUPPORTED-LOG-SERVICES' }, ev.currentTarget as HTMLElement)"
            >
              <div class="r mono">Rep {{ rep }}</div>
              <div class="s">{{ formatFullFailureReason(trialsByKey.get(`${tid}#${rep}`)) }}</div>
              <div class="l mono">
                {{ trialsByKey.get(`${tid}#${rep}`)?.latency_ms != null ? `${(trialsByKey.get(`${tid}#${rep}`)!.latency_ms! / 1000).toFixed(1)}s` : fmtNum(null) }}
              </div>
            </button>
          </div>
        </div>
      </div>

      <ResearchDetailSection :title="`Level 2 Details: Full Trial Explorer (${filteredTrials.length} shown)`">
        <div class="aw08-table-scroll" style="max-height:290px;">
          <table class="aw08-data-table">
            <thead>
              <tr><th>Trial ID</th><th>Ticket (Rep)</th><th>Provider</th><th>Outcome</th><th>Failure Class / Category</th><th>Latency</th></tr>
            </thead>
            <tbody>
              <tr
                v-for="t in filteredTrials"
                :key="t.trial_id"
                tabindex="0"
                @click="(ev) => emit('inspect', { kind: 'experiment', id: 'EXP-STAB-01' }, ev.currentTarget as HTMLElement)"
              >
                <td class="mono"><strong>{{ t.trial_id }}</strong></td>
                <td class="mono">{{ t.ticket_id }} #{{ t.repetition_index }}</td>
                <td><span class="aw08-pill" :class="badgeClass(t.provider_call_status === 'SUCCEEDED' ? 'COMPLETED' : 'FAILED')">{{ t.provider_call_status }}</span></td>
                <td><span class="aw08-pill" :class="badgeClass(trialStatusBadge(t))">{{ trialStatusBadge(t) }}</span></td>
                <td style="font-size:11.5px;">{{ formatFullFailureReason(t) }}</td>
                <td class="mono">{{ t.latency_ms != null ? `${(t.latency_ms / 1000).toFixed(2)}s` : fmtNum(null) }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </ResearchDetailSection>
    </div>

    <!-- Controlled Grounding & Revision Recovery -->
    <div class="aw08-card">
      <div class="aw08-card-header">
        <div>
          <h3 class="aw08-card-title">Controlled Grounding ({{ ctrl.verified_count }}/{{ ctrl.evaluated_drafts }}) &amp; APP-4.4C-SUP Revision Recovery (V1–V3)</h3>
          <p class="aw08-card-subtitle">
            Strict controlled deterministic test provider (<code>{{ ctrl.provider_model }}</code>) · Zero live LLM claims
          </p>
        </div>
        <button
          type="button"
          class="aw08-btn aw08-btn-sm"
          @click="(ev) => emit('inspect', { kind: 'experiment', id: 'EXP-APP44C-SUP' }, ev.currentTarget as HTMLElement)"
        >
          Inspect APP-4.4C-SUP
        </button>
      </div>

      <div class="aw08-grid-2">
        <div class="aw08-subcard">
          <strong>Controlled Validator Gate (EXP-LLM-1 · N={{ ctrl.evaluated_drafts }} Drafts across {{ ctrl.unique_tickets }} Tickets)</strong>
          <div class="aw08-kpi-grid-2">
            <ResearchMetricCard
              label="Controlled Verified"
              :value="`${ctrl.verified_count}/${ctrl.evaluated_drafts} (${fmtPct(ctrl.verified_rate, 1)})`"
              :subtext="`${ctrl.excluded_runs} ungrounded/non-eval runs excluded`"
              tone="success"
              @inspect="(el) => emit('inspect', { kind: 'detail', id: 'DETAIL-GRD-COUNTS' }, el)"
            />
            <ResearchMetricCard
              label="Intercepted Violations"
              :value="String(ctrl.needs_revision_count)"
              subtext="1 ATT&CK violation, 1 unsupported claim"
              tone="warning"
              @inspect="(el) => emit('inspect', { kind: 'observation', id: 'GRD-PASS-COUNT' }, el)"
            />
          </div>
          <ScientificBoundary kind="info" title="Controlled Test Provider Boundary">
            {{ ctrl.scientific_notice }}
          </ScientificBoundary>
        </div>

        <div class="aw08-subcard">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap;">
            <strong>APP-4.4C-SUP Final Verified Rate: R0 (Indigo) vs R1 (Emerald)</strong>
            <span style="font-size:11px;color:var(--aw08-text-muted);">True initial_rejected denoms: 18, 21, 21</span>
          </div>
          <ResearchChartPanel
            mode="vertical"
            :groups="app44cGroups"
            :width="470"
            :height="205"
            :max-val="1.0"
            :is-pct="true"
            aria-label="APP-4.4C-SUP V1 to V3 R0 vs R1 final verified rate"
            @inspect="(t, el) => emit('inspect', t, el)"
          />
          <div class="aw08-table-scroll">
            <table class="aw08-data-table">
              <thead><tr><th>Suite (N)</th><th>R0 Verif</th><th>R1 Final</th><th>Recovered / Init Rej</th><th>R2 Max 3</th></tr></thead>
              <tbody>
                <tr
                  v-for="s in revSuites"
                  :key="s.version"
                  tabindex="0"
                  @click="(ev) => emit('inspect', { kind: 'observation', id: s.obs_id }, ev.currentTarget as HTMLElement)"
                >
                  <td><strong>{{ s.version.split(' ')[0] }}</strong> (N={{ s.policies[0]?.n }})</td>
                  <td>{{ s.policies[0]?.final_verified }}/{{ s.policies[0]?.n }}</td>
                  <td><strong>{{ s.policies[1]?.final_verified }}/{{ s.policies[1]?.n }}</strong></td>
                  <td>{{ s.policies[1]?.recovered }}/{{ s.policies[1]?.initial_rejected }} ({{ fmtPct(s.policies[1]?.recovery_rate, 2) }})</td>
                  <td>{{ s.policies[2]?.final_verified }}/{{ s.policies[2]?.n }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <ResearchDetailSection title="Level 2 Details: Provider Attribution Limitations & Deferred Prospective Protocol (EXP-PROSP-PREFLIGHT)">
        <div class="aw08-grid-2">
          <ScientificBoundary kind="warn" title="Provider Attribution">
            Pilot requests logged <code>gemini-3.6-flash</code> (<code>{{ stab.source_trials }}</code>); independent server runtime model identity remains unverified from artifacts alone (<code>STAB-REQUESTED-VS-RUNTIME-MODEL</code> = <code>NOT_RECORDED</code>).
          </ScientificBoundary>
          <ScientificBoundary
            kind="info"
            title="Prospective Multi-Model Protocol (EXP-PROSP-PREFLIGHT)"
          >
            {{ prosp?.execution_lifecycle || 'DEFERRED' }} — Zero live calls executed in this milestone; protocol and preflight manifest remain preserved.
            <button
              type="button"
              class="aw08-chip-btn"
              style="margin-left:6px;"
              @click="(ev) => emit('inspect', { kind: 'experiment', id: 'EXP-PROSP-PREFLIGHT' }, ev.currentTarget as HTMLElement)"
            >
              Inspect Protocol
            </button>
          </ScientificBoundary>
        </div>
      </ResearchDetailSection>
    </div>
  </section>
</template>
