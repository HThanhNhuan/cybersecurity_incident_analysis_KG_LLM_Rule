<script setup lang="ts">
import { computed } from 'vue';
import type { GenerationRunResponse } from '@/types/generation';
import CodeViewer from '@/components/common/CodeViewer.vue';

const props = defineProps<{
  run?: GenerationRunResponse | null;
  e2Investigation?: Record<string, any> | null;
}>();

const telemetry = computed<Record<string, any> | null>(() => props.e2Investigation?.provider_telemetry ?? null);
const observations = computed<any[] | null>(() =>
  Array.isArray(props.e2Investigation?.observed_facts) ? props.e2Investigation!.observed_facts : null
);
const requirements = computed<any[] | null>(() => {
  const r = props.e2Investigation?.behavioral_requirements ?? props.e2Investigation?.requirements;
  return Array.isArray(r) ? r : null;
});
const candidates = computed<any[] | null>(() => {
  const c = props.e2Investigation?.canonical_candidates ?? props.e2Investigation?.canonical_candidate_registry;
  return Array.isArray(c) ? c : null;
});
const selectedCandidateIds = computed<Set<string> | null>(() => {
  const resp = props.e2Investigation?.structured_selection_response;
  if (!resp || typeof resp !== 'object') return null;
  const sel = resp.selected_candidate_ids ?? resp.selected_candidates;
  if (!Array.isArray(sel)) return null;
  return new Set(sel.map(String));
});

const dispatchCount = computed<number | null>(() => {
  const dc = telemetry.value?.dispatch_count;
  return typeof dc === 'number' ? dc : null;
});

const responseCount = computed<number | null>(() => {
  const rc = telemetry.value?.response_count;
  return typeof rc === 'number' ? rc : null;
});

const stage8Meta = computed<Record<string, any> | null>(() => {
  const step = props.run?.steps?.find((s) => s.stage_name === 'DRAFT_GENERATED');
  return (step?.step_metadata as Record<string, any> | undefined) ?? null;
});

const abstentionOrigin = computed<string | null>(
  () =>
    (telemetry.value?.abstention_origin as string | undefined) ??
    (stage8Meta.value?.abstention_origin as string | undefined) ??
    null
);

const feasibilityStatus = computed<string | null>(
  () => (props.e2Investigation?.feasibility?.feasibility_status as string | undefined) ?? null
);

const providerExecuted = computed<boolean | null>(() => {
  if (typeof telemetry.value?.provider_executed === 'boolean') return telemetry.value.provider_executed;
  if (typeof stage8Meta.value?.provider_executed === 'boolean') return stage8Meta.value.provider_executed;
  return null;
});

export type ExplicitExecutionState =
  | 'CONFIRMED_PREFLIGHT_ABSTENTION'
  | 'PROVIDER_FAILURE'
  | 'POST_RESPONSE_VERIFICATION_REJECTED'
  | 'COMPILATION_BLOCKED_OR_INELIGIBLE'
  | 'COMPILATION_SKIPPED'
  | 'COMPILATION_FAILURE'
  | 'COMPILATION_SUCCESS'
  | 'CONFIRMED_PROVIDER_EXECUTION'
  | 'CONTRADICTORY_EXECUTION_EVIDENCE'
  | 'UNKNOWN_EXECUTION_STATE';

const stage10Step = computed<Record<string, any> | null>(() => {
  return (props.run?.steps?.find((s) => s.stage_name === 'RULE_COMPILED') as Record<string, any> | undefined) ?? null;
});

const verificationPassedExplicit = computed<boolean | null>(() => {
  const c0 = props.e2Investigation?.c0_verification;
  const bv = props.e2Investigation?.behavioral_verification;
  if (c0?.passed === true && bv?.passed === true) return true;
  if (
    c0?.passed === false ||
    bv?.passed === false ||
    String(c0?.status || '').toUpperCase() === 'REJECTED' ||
    String(bv?.status || '').toUpperCase() === 'REJECTED'
  ) {
    return false;
  }
  return null;
});

const executionContradictions = computed<string[]>(() => {
  const issues: string[] = [];
  const hasResp = Boolean(props.e2Investigation?.structured_selection_response);
  const s10Status = String(stage10Step.value?.status || '').toUpperCase();
  if (providerExecuted.value === false && (dispatchCount.value !== null && dispatchCount.value > 0)) {
    issues.push('provider_executed=false contradicts dispatch_count > 0');
  }
  const isFrozenReplay = telemetry.value?.execution_origin === 'FROZEN_E2_RESEARCH_REPLAY';
  if (providerExecuted.value === false && hasResp && !isFrozenReplay) {
    issues.push('provider_executed=false contradicts recorded structured_selection_response');
  }
  if (providerExecuted.value === true && dispatchCount.value === 0) {
    issues.push('provider_executed=true contradicts dispatch_count=0');
  }
  if (stage8Meta.value?.abstained === true && (providerExecuted.value === true || hasResp)) {
    issues.push('Stage 8 abstained=true contradicts recorded provider execution/response');
  }
  if (props.e2Investigation?.rule_id && (s10Status === 'FAILED' || props.e2Investigation?.compilation_eligibility?.eligible === false)) {
    issues.push('persisted rule_id contradicts failed or ineligible compilation state');
  }
  if (props.e2Investigation?.rule_id && verificationPassedExplicit.value === false) {
    issues.push('persisted rule_id contradicts verification rejection');
  }
  return issues;
});

const executionState = computed<ExplicitExecutionState>(() => {
  if (executionContradictions.value.length > 0) {
    return 'CONTRADICTORY_EXECUTION_EVIDENCE';
  }
  const hasResp = Boolean(props.e2Investigation?.structured_selection_response);
  const s10Status = String(stage10Step.value?.status || '').toUpperCase();
  const errCode = String(props.run?.error_code || '').toUpperCase();
  const explicitCompilerError =
    s10Status === 'FAILED' ||
    Boolean(props.e2Investigation?.compilation_error) ||
    errCode === 'SIGMA_COMPILATION_FAILED' ||
    errCode === 'COMPILATION_FAILED';

  if (
    abstentionOrigin.value === 'PREFLIGHT_FEASIBILITY' ||
    (providerExecuted.value === false && props.e2Investigation?.feasibility?.deterministic_feasible === false) ||
    (stage8Meta.value?.abstained === true && providerExecuted.value === false)
  ) {
    return 'CONFIRMED_PREFLIGHT_ABSTENTION';
  }
  if (hasResp && verificationPassedExplicit.value === false) {
    return 'POST_RESPONSE_VERIFICATION_REJECTED';
  }
  if (explicitCompilerError) {
    return 'COMPILATION_FAILURE';
  }
  if (props.e2Investigation?.compilation_eligibility?.eligible === false) {
    return 'COMPILATION_BLOCKED_OR_INELIGIBLE';
  }
  if (s10Status === 'SKIPPED') {
    return 'COMPILATION_SKIPPED';
  }
  if (s10Status === 'SUCCESS' || Boolean(props.e2Investigation?.rule_id)) {
    return 'COMPILATION_SUCCESS';
  }
  if (
    providerExecuted.value === true &&
    !hasResp &&
    (Boolean(telemetry.value?.error) || errCode === 'PROVIDER_ERROR' || errCode === 'PROVIDER_FAILURE')
  ) {
    return 'PROVIDER_FAILURE';
  }
  if (providerExecuted.value === true || (dispatchCount.value !== null && dispatchCount.value > 0) || hasResp) {
    return 'CONFIRMED_PROVIDER_EXECUTION';
  }
  return 'UNKNOWN_EXECUTION_STATE';
});
</script>

<template>
  <section v-if="e2Investigation" class="e2-mech-card" aria-label="Grounded LLM Detection Proposal Mechanism">
    <div class="e2-mech-head">
      <div>
        <span class="e2-mech-eyebrow font-mono">E2 MECHANISM WALKTHROUGH · {{ e2Investigation.generation_architecture || run?.generation_architecture || 'task03j_e2_brgdg_v1' }}</span>
        <h3 class="e2-mech-title">Grounded LLM Detection Proposal</h3>
      </div>
      <span class="e2-mech-status font-mono">{{ e2Investigation.run_status || run?.status || 'UNKNOWN' }}</span>
    </div>

    <div class="e2-mech-flow">
      <div class="e2-mech-step"><span>1. Authorized Observations</span><strong>{{ observations ? observations.length : 'NOT_RECORDED' }}</strong></div>
      <div class="e2-mech-arrow">→</div>
      <div class="e2-mech-step"><span>2. Behavioral Requirements</span><strong>{{ requirements ? requirements.length : 'NOT_RECORDED' }}</strong></div>
      <div class="e2-mech-arrow">→</div>
      <div class="e2-mech-step"><span>3. Canonical Candidates</span><strong>{{ candidates ? candidates.length : 'NOT_RECORDED' }}</strong></div>
      <div class="e2-mech-arrow">→</div>
      <div class="e2-mech-step"><span>4. Model Selection</span><strong>{{ selectedCandidateIds ? selectedCandidateIds.size : 'NOT_RECORDED' }}</strong></div>
      <div class="e2-mech-arrow">→</div>
      <div class="e2-mech-step">
        <span>5. Detection Spec</span>
        <strong>{{
          executionState === 'CONTRADICTORY_EXECUTION_EVIDENCE'
            ? 'Contradictory Evidence'
            : executionState === 'COMPILATION_SUCCESS'
              ? 'Compiled'
              : executionState === 'CONFIRMED_PREFLIGHT_ABSTENTION'
                ? 'Preflight Abstained'
                : executionState === 'POST_RESPONSE_VERIFICATION_REJECTED'
                  ? 'Verification Rejected'
                  : executionState === 'COMPILATION_BLOCKED_OR_INELIGIBLE'
                    ? 'Compilation Ineligible'
                    : executionState === 'COMPILATION_SKIPPED'
                      ? 'Compilation Skipped'
                      : executionState === 'PROVIDER_FAILURE'
                        ? 'Provider Failure'
                        : executionState === 'COMPILATION_FAILURE'
                          ? 'Compilation Failure'
                          : 'NOT_RECORDED'
        }}</strong>
      </div>
    </div>

    <div class="e2-mech-telemetry">
      <div><span>Configured / Executed Model:</span> <strong>{{ telemetry?.configured_model ?? 'NOT_RECORDED' }} / {{ telemetry?.actual_model ?? telemetry?.response_model ?? 'NOT_RECORDED' }}</strong></div>
      <div><span>Dispatch / Response Count:</span> <strong>{{ dispatchCount ?? 'NOT_RECORDED' }} / {{ responseCount ?? 'NOT_RECORDED' }}</strong></div>
      <div><span>Feasibility / Abstention Origin:</span> <strong>{{ feasibilityStatus ?? 'NOT_RECORDED' }} / {{ abstentionOrigin ?? 'NOT_RECORDED' }}</strong></div>
      <div><span>Digest:</span> <strong class="font-mono">{{ telemetry?.model_digest ? `${String(telemetry.model_digest).slice(0, 14)}...` : 'NOT_RECORDED' }}</strong></div>
    </div>

    <div v-if="executionState === 'CONTRADICTORY_EXECUTION_EVIDENCE'" class="e2-mech-notice" style="background: #fef2f2; border-color: #fecaca; color: #991b1b;">
      Contradictory execution telemetry detected: {{ executionContradictions.join('; ') }}.
    </div>
    <div v-else-if="executionState === 'CONFIRMED_PREFLIGHT_ABSTENTION'" class="e2-mech-notice">
      Confirmed preflight abstention ({{ abstentionOrigin ?? 'NOT_RECORDED' }} · {{ feasibilityStatus ?? 'NOT_RECORDED' }}). Provider executed: false.
    </div>
    <div v-else-if="executionState === 'POST_RESPONSE_VERIFICATION_REJECTED'" class="e2-mech-notice" style="background: #fef2f2; border-color: #fecaca; color: #991b1b;">
      Post-response verification rejected the model candidate selection.
    </div>
    <div v-else-if="executionState === 'PROVIDER_FAILURE'" class="e2-mech-notice" style="background: #fef2f2; border-color: #fecaca; color: #991b1b;">
      Provider execution failed before returning a structured candidate selection.
    </div>
    <div v-else-if="executionState === 'COMPILATION_BLOCKED_OR_INELIGIBLE'" class="e2-mech-notice" style="background: #fffbeb; border-color: #fde68a; color: #92400e;">
      Sigma compilation blocked or ineligible (compilation_eligibility.eligible=false). Verification status: {{ verificationPassedExplicit === true ? 'PASSED' : verificationPassedExplicit === false ? 'REJECTED' : 'NOT_RECORDED' }}.
    </div>
    <div v-else-if="executionState === 'COMPILATION_SKIPPED'" class="e2-mech-notice" style="background: #f8fafc; border-color: #cbd5e1; color: #475569;">
      Sigma compilation stage (Stage 10) was skipped. Verification status: {{ verificationPassedExplicit === true ? 'PASSED' : verificationPassedExplicit === false ? 'REJECTED' : 'NOT_RECORDED' }}.
    </div>
    <div v-else-if="executionState === 'COMPILATION_FAILURE'" class="e2-mech-notice" style="background: #fef2f2; border-color: #fecaca; color: #991b1b;">
      Explicit Sigma compilation failure recorded. Verification status: {{ verificationPassedExplicit === true ? 'PASSED' : verificationPassedExplicit === false ? 'REJECTED' : 'NOT_RECORDED' }}.
    </div>
    <div v-else-if="executionState === 'UNKNOWN_EXECUTION_STATE'" class="e2-mech-notice" style="background: #f8fafc; border-color: #cbd5e1; color: #475569;">
      Execution state is NOT_RECORDED in persisted provider telemetry or feasibility artifacts.
    </div>

    <div v-if="candidates && candidates.length > 0" class="e2-cand-table-wrap">
      <table class="e2-cand-table">
        <thead>
          <tr>
            <th>Candidate</th>
            <th>Field / Operator / Value</th>
            <th>Origin</th>
            <th>Selection</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="cand in candidates" :key="cand.candidate_id || cand.alias">
            <td class="font-mono">{{ cand.alias || cand.candidate_id }}</td>
            <td class="font-mono">{{ cand.field }} {{ cand.operator }} {{ cand.value }}</td>
            <td>{{ cand.retrieval_origin || cand.origin || 'NOT_RECORDED' }}</td>
            <td>
              <span class="e2-sel-pill" :class="selectedCandidateIds?.has(String(cand.candidate_id || cand.alias)) ? 'sel-yes' : 'sel-no'">
                {{ selectedCandidateIds ? (selectedCandidateIds.has(String(cand.candidate_id || cand.alias)) ? 'SELECTED' : 'UNSELECTED') : 'NOT_RECORDED' }}
              </span>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <details v-if="e2Investigation.effective_model_request || e2Investigation.structured_selection_response" class="e2-mech-raw">
      <summary>Collapsed Technical Request / Response Inspection (JSON)</summary>
      <div class="e2-raw-grid">
        <CodeViewer
          v-if="e2Investigation.effective_model_request"
          :content="JSON.stringify(e2Investigation.effective_model_request, null, 2)"
          language="json"
          file-name="effective_model_request.json"
        />
        <CodeViewer
          v-if="e2Investigation.structured_selection_response"
          :content="JSON.stringify(e2Investigation.structured_selection_response, null, 2)"
          language="json"
          file-name="structured_selection_response.json"
        />
      </div>
    </details>
  </section>
</template>

<style scoped>
.e2-mech-card { background: #FFFFFF; border: 1px solid #B4C4F0; border-radius: 12px; padding: 18px; margin-bottom: 16px; display: flex; flex-direction: column; gap: 12px; }
.e2-mech-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; flex-wrap: wrap; }
.e2-mech-eyebrow { display: block; font-size: 11px; font-weight: 700; color: #4F67D8; margin-bottom: 2px; }
.e2-mech-title { margin: 0; font-size: 16px; font-weight: 700; color: #303F69; }
.e2-mech-status { font-size: 11px; font-weight: 700; padding: 4px 10px; border-radius: 999px; background: #E3E9FF; color: #303F69; }
.e2-mech-flow { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.e2-mech-step { background: #F5F7FD; border: 1px solid #DCE3F5; border-radius: 8px; padding: 8px 12px; flex: 1 1 130px; display: flex; flex-direction: column; }
.e2-mech-step span { font-size: 11px; color: #64748B; }
.e2-mech-step strong { font-size: 15px; color: #303F69; }
.e2-mech-arrow { color: #4F67D8; font-weight: 700; }
.e2-mech-telemetry { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 8px; background: #F8F9FF; border: 1px solid #DCE3F5; border-radius: 8px; padding: 10px 12px; font-size: 12.5px; color: #475569; }
.e2-mech-telemetry strong { color: #303F69; }
.e2-mech-notice { background: #FEF3C7; border: 1px solid #FDE68A; border-radius: 8px; padding: 10px 12px; font-size: 12.5px; color: #92400E; }
.e2-cand-table-wrap { overflow-x: auto; }
.e2-cand-table { width: 100%; border-collapse: collapse; font-size: 12px; }
.e2-cand-table th, .e2-cand-table td { padding: 7px 10px; border-bottom: 1px solid #DCE3F5; text-align: left; color: #303F69; }
.e2-cand-table th { font-size: 11px; text-transform: uppercase; color: #64748B; background: #F5F7FD; }
.e2-sel-pill { font-size: 10.5px; font-weight: 700; padding: 2px 7px; border-radius: 999px; }
.sel-yes { background: #DCFCE7; color: #166534; }
.sel-no { background: #F1F5F9; color: #475569; }
.e2-mech-raw summary { cursor: pointer; font-size: 12.5px; font-weight: 600; color: #4F67D8; }
.e2-raw-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 12px; margin-top: 10px; }
</style>
