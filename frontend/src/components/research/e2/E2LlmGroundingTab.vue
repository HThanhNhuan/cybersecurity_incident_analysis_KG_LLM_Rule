<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { caseService } from '@/services/caseService';
import type { E2ResearchSummaryResponse, FrozenE2CaseDetail } from '@/types/cases';
import type { Aw08ResearchBundle, InspectorTarget } from '@/types/aw08Research';
import type { Aw08TabUiState } from '@/composables/useAw08Research';
import LLMGroundingTab from '@/components/research/aw08/tabs/LLMGroundingTab.vue';

defineProps<{
  e2Summary: E2ResearchSummaryResponse;
  bundle: Aw08ResearchBundle;
  uiState: Aw08TabUiState;
}>();

const emit = defineEmits<{
  (e: 'inspect', target: InspectorTarget): void;
}>();

const exampleCaseIds = [
  'pub_01_otrf_bitsadmin_download',
  'pub_02_otrf_netsh_firewall',
  'pub_05_splunk_schtasks',
];
const selectedCaseId = ref('pub_01_otrf_bitsadmin_download');
const caseDetail = ref<FrozenE2CaseDetail | null>(null);
const caseLoading = ref(false);
const caseError = ref<string | null>(null);
let caseRequestSeq = 0;

async function loadFrozenCaseExample(caseId: string) {
  const seq = ++caseRequestSeq;
  selectedCaseId.value = caseId;
  caseDetail.value = null;
  caseLoading.value = true;
  caseError.value = null;
  try {
    const result = await caseService.getFrozenE2Detail(caseId);
    if (seq !== caseRequestSeq) return;
    caseDetail.value = result;
  } catch (err: unknown) {
    if (seq !== caseRequestSeq) return;
    caseDetail.value = null;
    caseError.value = err instanceof Error ? err.message : 'Frozen case detail unavailable';
  } finally {
    if (seq === caseRequestSeq) {
      caseLoading.value = false;
    }
  }
}

function fmtCount(arr: unknown[] | undefined | null): string {
  return Array.isArray(arr) ? String(arr.length) : 'N/A';
}

function fmtTokens(val: number | undefined | null): string {
  return typeof val === 'number' ? val.toLocaleString() : 'N/A';
}

function behavioralStatusLabel(detail: FrozenE2CaseDetail): string {
  const bv = detail.behavioral_verification as Record<string, unknown> | undefined;
  const status = bv?.behavioral_status ?? bv?.status;
  return typeof status === 'string' && status.length > 0 ? status : 'N/A';
}

onMounted(() => {
  void loadFrozenCaseExample(selectedCaseId.value);
});

const mechanismSteps = [
  'Authorized Observations',
  'Behavioral Requirements',
  'Canonical Candidate Registry',
  'Constrained Model Selection',
  'Independent Verification',
  'Canonical Specification',
];
</script>

<template>
  <section id="aw08-panel-tab03" class="e2-tab-section" aria-label="T03 LLM & Grounding">
    <!-- 1. E2 Inference Accounting -->
    <div class="e2-card">
      <span class="e2-eyebrow">T03 · LLM &amp; Grounding</span>
      <h2 class="e2-h2">E2 Closure Inference Accounting (gpt-oss:20b)</h2>
      <div class="e2-stats-grid">
        <div class="e2-stat-box">
          <span>Total LLM Cells</span>
          <strong>{{ e2Summary.llm_closure_accounting.total_llm_cells }}</strong>
        </div>
        <div class="e2-stat-box e2-stat-primary">
          <span>Response-Backed Cells</span>
          <strong>{{ e2Summary.llm_closure_accounting.response_backed_cells }}</strong>
          <small>{{ e2Summary.llm_closure_accounting.new_live_requests ?? 'N/A' }} NEW_LIVE_REQUEST + {{ e2Summary.llm_closure_accounting.reused_identical_batch_responses ?? 'N/A' }} REUSED</small>
        </div>
        <div class="e2-stat-box">
          <span>Preflight Abstentions</span>
          <strong>{{ e2Summary.llm_closure_accounting.deterministic_abstention_cells }}</strong>
          <small>Deterministic (0 LLM calls)</small>
        </div>
        <div class="e2-stat-box">
          <span>Unique Persisted Responses</span>
          <strong>{{ e2Summary.llm_closure_accounting.unique_persisted_responses }}</strong>
          <small>{{ e2Summary.llm_closure_accounting.migrated_e1_responses ?? 'N/A' }} E1 migrated + {{ e2Summary.llm_closure_accounting.newly_executed_e2_responses ?? 'N/A' }} E2 new</small>
        </div>
      </div>
      <p class="e2-caption">
        Unique persisted responses represent deduplicated stored outputs across <code>M2_A</code>, <code>M2_B</code>, and <code>M3</code>
        (including 2 reused identical-input batch cells), not raw HTTP transport attempt counts.
      </p>
    </div>

    <!-- 2. Grounded Generation Mechanism & Frozen Case Walkthrough -->
    <div class="e2-card">
      <div class="e2-card-head">
        <div>
          <h3 class="e2-h3" style="margin-bottom:4px;">Grounded Generation Mechanism (Read-Only Frozen Example)</h3>
          <p class="e2-caption">Inspects persisted M3 frozen case artifacts without invoking benchmark projection.</p>
        </div>
        <label class="e2-select-wrap">
          <span>Frozen Case:</span>
          <select :value="selectedCaseId" aria-label="Select frozen E2 case example" @change="loadFrozenCaseExample(($event.target as HTMLSelectElement).value)">
            <option v-for="cid in exampleCaseIds" :key="cid" :value="cid">{{ cid }}</option>
          </select>
        </label>
      </div>

      <div class="e2-seq-row">
        <div v-for="(step, idx) in mechanismSteps" :key="step" class="e2-seq-step">
          <span class="e2-seq-num">{{ idx + 1 }}</span>
          <span>{{ step }}</span>
        </div>
      </div>

      <div v-if="caseLoading" class="e2-note-banner">Loading frozen case detail...</div>
      <div v-else-if="caseError" class="e2-note-banner">{{ caseError }}</div>
      <div v-else-if="caseDetail" class="e2-case-grid">
        <div class="e2-subcard">
          <strong>Observed Facts &amp; Requirements</strong>
          <span>{{ fmtCount(caseDetail.observed_facts) }} authorized observations</span>
          <span>{{ fmtCount(caseDetail.requirements) }} behavioral requirements</span>
          <span>{{ fmtCount(caseDetail.canonical_candidates) }} canonical candidates</span>
        </div>
        <div class="e2-subcard">
          <strong>Verification &amp; Compilation</strong>
          <span>Outcome: {{ caseDetail.overall_status }}</span>
          <span>C0 Accepted: {{ caseDetail.c0_accepted ?? 'N/A' }}</span>
          <span>Behavioral: {{ behavioralStatusLabel(caseDetail) }}</span>
        </div>
      </div>
    </div>

    <!-- 3. Computational Cost -->
    <div class="e2-card">
      <h3 class="e2-h3">Computational Cost (37 Unique Persisted Responses Aggregate)</h3>
      <div class="e2-stats-grid">
        <div class="e2-stat-box">
          <span>Total Closure Latency</span>
          <strong>{{ e2Summary.llm_closure_accounting.total_inference_latency_seconds ?? 'N/A' }}s</strong>
          <small>All 37 unique responses (not M3-only)</small>
        </div>
        <div class="e2-stat-box">
          <span>Mean / Median Latency</span>
          <strong>{{ e2Summary.llm_closure_accounting.mean_latency_seconds ?? 'N/A' }}s / {{ e2Summary.llm_closure_accounting.median_latency_seconds ?? 'N/A' }}s</strong>
          <small>Per unique persisted response</small>
        </div>
        <div class="e2-stat-box">
          <span>Prompt / Output Tokens</span>
          <strong>{{ fmtTokens(e2Summary.llm_closure_accounting.total_prompt_tokens) }} / {{ fmtTokens(e2Summary.llm_closure_accounting.total_output_tokens) }}</strong>
          <small>Source: {{ e2Summary.llm_closure_accounting.cost_source }}</small>
        </div>
        <div class="e2-stat-box">
          <span>Total Tokens</span>
          <strong>{{ fmtTokens(e2Summary.llm_closure_accounting.total_tokens) }}</strong>
          <small>Across 37 unique responses</small>
        </div>
      </div>
    </div>

    <!-- 4. Expandable Historical Supporting Evidence (Gemini Pilot & Controlled Grounding) -->
    <details class="e2-historical-archive">
      <summary>
        <span>Historical Supporting Evidence: Gemini Repeatability Pilot (5/5, 4/5, 0/5) &amp; APP-4.4C-SUP</span>
        <span class="e2-chip">Supporting Archive</span>
      </summary>
      <div class="e2-historical-body">
        <LLMGroundingTab
          :bundle="bundle"
          :ui-state="uiState"
          @inspect="(target) => emit('inspect', target)"
        />
      </div>
    </details>
  </section>
</template>

<style scoped>
.e2-tab-section { display: flex; flex-direction: column; gap: 20px; }
.e2-card { background: #FFFFFF; border: 1px solid #DCE3F5; border-radius: 12px; padding: 20px; }
.e2-card-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; flex-wrap: wrap; margin-bottom: 12px; }
.e2-eyebrow { display: block; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: #4F67D8; margin-bottom: 4px; }
.e2-h2 { margin: 0 0 12px 0; font-size: 18px; font-weight: 700; color: #303F69; }
.e2-h3 { margin: 0 0 12px 0; font-size: 15px; font-weight: 700; color: #303F69; }
.e2-stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 12px; }
.e2-stat-box { background: #F5F7FD; border: 1px solid #DCE3F5; border-radius: 8px; padding: 12px; display: flex; flex-direction: column; gap: 2px; }
.e2-stat-primary { background: #E3E9FF; border-color: #B4C4F0; }
.e2-stat-box span { font-size: 11px; color: #64748B; }
.e2-stat-box strong { font-size: 18px; color: #303F69; }
.e2-stat-box small { font-size: 11px; color: #475569; }
.e2-caption { margin: 0; font-size: 13px; color: #475569; }
.e2-select-wrap { display: inline-flex; align-items: center; gap: 8px; font-size: 13px; font-weight: 600; color: #303F69; }
.e2-select-wrap select { border: 1px solid #B4C4F0; border-radius: 8px; padding: 6px 10px; background: #FFFFFF; color: #303F69; }
.e2-seq-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 8px; margin-bottom: 14px; }
.e2-seq-step { display: flex; align-items: center; gap: 8px; background: #F5F7FD; border: 1px solid #DCE3F5; border-radius: 8px; padding: 8px 10px; font-size: 12px; font-weight: 600; color: #303F69; }
.e2-seq-num { width: 20px; height: 20px; border-radius: 999px; background: #4F67D8; color: #FFFFFF; display: inline-flex; align-items: center; justify-content: center; font-size: 11px; flex-shrink: 0; }
.e2-case-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
.e2-subcard { background: #F5F7FD; border: 1px solid #DCE3F5; border-radius: 8px; padding: 12px; display: flex; flex-direction: column; gap: 4px; font-size: 13px; color: #475569; }
.e2-subcard strong { color: #303F69; }
.e2-note-banner { background: #F5F7FD; border: 1px solid #DCE3F5; border-radius: 8px; padding: 10px 14px; font-size: 13px; color: #475569; }
.e2-historical-archive { background: #F8F9FF; border: 1px solid #DCE3F5; border-radius: 12px; padding: 14px 18px; }
.e2-historical-archive summary { display: flex; justify-content: space-between; align-items: center; cursor: pointer; font-weight: 600; font-size: 14px; color: #303F69; gap: 12px; }
.e2-chip { font-size: 12px; font-weight: 600; padding: 4px 10px; border-radius: 999px; background: #F5F7FD; color: #475569; border: 1px solid #DCE3F5; }
.e2-historical-body { margin-top: 16px; }
</style>
