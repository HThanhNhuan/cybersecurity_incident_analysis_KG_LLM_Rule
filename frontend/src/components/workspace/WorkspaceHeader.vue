<script setup lang="ts">
/**
 * WorkspaceHeader.vue (AW-02 V06 Research Analysis Studio)
 * Persistent Context Header (Light Glassmorphism V05 / V06 theme).
 * Provides continuous grounding of the active incident, ticket, run, architecture, provider, and rule.
 */
import { ref, computed } from 'vue';
import { useRouter } from 'vue-router';
import { useActiveInvestigationStore } from '@/stores/activeInvestigation';
import { ArrowLeft, Copy, Check, ExternalLink } from 'lucide-vue-next';

const props = withDefaults(
  defineProps<{
    incidentTitle?: string | null;
    ticketBusinessId?: string | null;
    runId?: string | null;
    generationArchitecture?: string | null;
    executionMode?: string | null;
    providerModel?: string | null;
    status?: string | null;
    currentStage?: string | null;
    ruleId?: string | null;
    lineageStatus?: string | null;
    showAuditToggle?: boolean;
    isAuditOpen?: boolean;
  }>(),
  {
    incidentTitle: null,
    ticketBusinessId: null,
    runId: null,
    generationArchitecture: null,
    executionMode: null,
    providerModel: null,
    status: null,
    currentStage: null,
    ruleId: null,
    lineageStatus: null,
    showAuditToggle: true,
    isAuditOpen: false,
  }
);

const emit = defineEmits<{
  (e: 'switch-investigation'): void;
  (e: 'toggle-audit-drawer'): void;
  (e: 'toggle-audit'): void;
}>();

const router = useRouter();
const store = useActiveInvestigationStore();
const copiedRunId = ref(false);

const effectiveTitle = computed(() => {
  if (props.lineageStatus === 'VERIFYING') return 'Verifying active investigation lineage…';
  return props.incidentTitle || store.displayTitle || 'Unverified investigation context';
});

const effectiveTicket = computed(() => {
  if (props.lineageStatus === 'VERIFYING') return 'VERIFYING';
  return props.ticketBusinessId || store.facts.ticketBusinessId || null;
});

const effectiveRunId = computed(() => {
  if (props.lineageStatus === 'VERIFYING') return 'VERIFYING';
  return props.runId || store.facts.runId || null;
});

const effectiveProvider = computed(() => {
  if (props.lineageStatus === 'VERIFYING') return 'VERIFYING';
  return props.providerModel || store.facts.providerModel || 'NOT_RECORDED';
});

const conciseCaseId = computed<string | null>(() => {
  if (props.lineageStatus === 'INVALID' || store.resolution === 'INVALID') return null;
  const raw = store.hints.caseId;
  if (!raw) return null;
  const lower = raw.toLowerCase();
  if (lower.includes('case_01') || lower.includes('case-01') || lower.includes('powershell')) return 'CASE-01';
  if (lower.includes('case_02') || lower.includes('case-02') || lower.includes('scheduled')) return 'CASE-02';
  if (lower.includes('case_03') || lower.includes('case-03') || lower.includes('network') || lower.includes('c2')) return 'CASE-03';
  return raw.toUpperCase();
});

const referenceArch = computed<string | null>(() => {
  const cid = conciseCaseId.value;
  if (cid === 'CASE-01') return 'A0 · Baseline Direct LLM';
  if (cid === 'CASE-02') return 'A1 · Knowledge Graph';
  if (cid === 'CASE-03') return 'A2 · DigitalSide Threat Feed';
  return null;
});

const effectiveMode = computed(() => {
  if (props.lineageStatus === 'VERIFYING') return 'VERIFYING';
  return props.executionMode || store.facts.executionMode || 'NOT_RECORDED';
});

const runtimeArch = computed<string>(() => {
  if (props.lineageStatus === 'VERIFYING') return 'VERIFYING';
  const val = props.generationArchitecture || store.facts.generationArchitecture;
  if (!val || val === 'NOT_RECORDED') return 'NOT_RECORDED';
  const upper = val.toUpperCase();
  // Filter out legacy execution mode values stored in generation_architecture column
  if (upper === 'FROZEN_DEMO' || upper === 'LIVE_GENERATION' || upper === effectiveMode.value.toUpperCase()) {
    return 'NOT_RECORDED';
  }
  return val;
});

const runtimeArchFormatted = computed<string>(() => {
  const r = runtimeArch.value;
  if (r === 'NOT_RECORDED') return 'Arch: NOT_RECORDED';
  const upper = r.toUpperCase();
  if (upper === 'KG_ASSISTED') return 'Runtime: KG_ASSISTED';
  if (upper.includes('A0') || upper === 'BASELINE' || upper === 'A0_BASELINE') return 'A0 · Baseline Direct LLM';
  if (upper.includes('A1') || upper === 'KG' || upper === 'A1_KG') return 'A1 · Knowledge Graph';
  if (upper.includes('A2') || upper === 'FEEDS' || upper === 'A2_FEEDS') return 'A2 · DigitalSide Threat Feed';
  return r;
});

const effectiveArchDisplay = computed<string>(() => {
  if (referenceArch.value) {
    return referenceArch.value;
  }
  return runtimeArchFormatted.value;
});

const effectiveStatus = computed(() => {
  if (props.lineageStatus === 'VERIFYING') return 'VERIFYING';
  if (props.status) return props.status;
  if (props.currentStage) return props.currentStage;
  return store.facts.currentStage || store.facts.runStatus || store.resolution || 'NOT_RECORDED';
});

const effectiveRuleId = computed(() => {
  if (props.lineageStatus === 'VERIFYING') return 'VERIFYING';
  return props.ruleId || store.facts.ruleId || null;
});

const isControlled = computed(() => {
  const m = effectiveMode.value.toUpperCase();
  const a = runtimeArch.value.toUpperCase();
  return m.includes('CONTROLLED') || m.includes('FROZEN') || a.includes('CONTROLLED') || a.includes('FROZEN');
});

const evidenceSourceText = computed(() => {
  const m = (effectiveMode.value || '').toUpperCase();
  if (m === 'FROZEN_DEMO') return 'FROZEN RESEARCH BENCHMARK';
  if (m === 'LIVE_GENERATION') return 'RECORDED RUNTIME EXECUTION';
  return 'UNKNOWN / NOT_RECORDED';
});

const evidenceSourceClass = computed(() => {
  const m = (effectiveMode.value || '').toUpperCase();
  if (m === 'FROZEN_DEMO') return 'tag-frozen';
  if (m === 'LIVE_GENERATION') return 'tag-live';
  return 'tag-unrecorded';
});

async function copyRunId(): Promise<void> {
  const idToCopy = effectiveRunId.value;
  if (!idToCopy || idToCopy === 'VERIFYING' || idToCopy === 'NOT_RECORDED') return;
  try {
    await navigator.clipboard.writeText(idToCopy);
    copiedRunId.value = true;
    setTimeout(() => {
      copiedRunId.value = false;
    }, 2000);
  } catch (err) {
    console.error('Failed to copy run ID:', err);
  }
}
</script>

<template>
  <header class="context-glass-header" data-testid="workspace-context-header">
    <!-- Top Navigation & Action Row -->
    <div class="topline">
      <button
        type="button"
        id="back"
        class="back-btn"
        data-testid="ws-back-btn"
        aria-label="Return to All Investigations"
        @click="router.push('/workspace')"
      >
        <ArrowLeft class="w-4 h-4 inline-icon" aria-hidden="true" />
        <span>All investigations</span>
      </button>

      <span
        class="eyebrow-case"
        data-testid="ws-case-badge"
        :title="store.hints.caseId || 'Active Investigation'"
      >
        {{ (props.lineageStatus === 'INVALID' || store.resolution === 'INVALID')
            ? 'INVALID LINEAGE CONTEXT'
            : (conciseCaseId ? `REFERENCE CASE / ${conciseCaseId}` : 'ACTIVE INVESTIGATION') }}
      </span>

      <div class="spacer"></div>

      <button
        type="button"
        id="switch"
        class="switch-btn"
        data-testid="ws-switch-btn"
        @click="emit('switch-investigation')"
      >
        <span class="btn-text-desktop">Switch Investigation</span>
        <span class="btn-text-mobile">Switch</span>
      </button>

      <button
        v-if="showAuditToggle"
        type="button"
        id="audit"
        class="audit-btn"
        :class="{ 'is-active': isAuditOpen }"
        data-testid="ws-audit-toggle"
        :aria-expanded="isAuditOpen"
        @click="emit('toggle-audit-drawer')"
      >
        <span class="audit-icon font-mono">▤</span>
        <span class="btn-text-desktop">Technical Audit</span>
        <span class="btn-text-mobile">Audit</span>
      </button>
    </div>

    <!-- Identity & Execution Ribbon Row -->
    <div class="identity">
      <div class="identity-info">
        <div class="eyebrow" id="caseid">
          <span data-testid="ws-ticket-badge">
            {{ effectiveTicket ? (effectiveTicket.startsWith('#') || effectiveTicket === 'VERIFYING' ? effectiveTicket : '#' + effectiveTicket) : 'INVESTIGATION / NOT_RECORDED' }}
          </span>
        </div>
        <h1 class="incident-title" id="title" :title="effectiveTitle">{{ effectiveTitle }}</h1>
        <div class="tags">
          <!-- Architecture Pill -->
          <span
            class="tag tag-arch"
            id="arm"
            data-testid="ws-arch-val"
            :title="referenceArch ? `Reference Architecture: ${referenceArch} (Runtime: ${runtimeArch})` : `Runtime Architecture: ${runtimeArch}`"
          >
            {{ effectiveArchDisplay }}
          </span>

          <!-- Status Pill -->
          <span
            class="tag tag-status font-mono"
            :class="{
              'tag-ok': effectiveStatus === 'COMPLETED' || effectiveStatus === 'RULE_READY' || effectiveStatus === 'VERIFIED',
              'tag-bad': effectiveStatus === 'FAILED' || effectiveStatus === 'INVALID' || effectiveStatus === 'ERROR',
              'tag-warn': effectiveStatus === 'VERIFYING' || effectiveStatus === 'PARTIAL',
            }"
            data-testid="ws-status-pill"
          >
            Run status: {{ effectiveStatus }}
          </span>

          <!-- Mode / Source Pill -->
          <span
            class="tag tag-mode font-mono"
            :class="evidenceSourceClass"
            data-testid="ws-mode-val"
          >
            Mode: {{ effectiveMode }}
          </span>

          <!-- Provider Pill -->
          <span
            class="tag tag-provider font-mono"
            data-testid="ws-provider-pill"
            :title="effectiveProvider === 'NOT_RECORDED' ? 'Provider identity not recorded in execution metadata' : isControlled ? 'Controlled Demonstration Provider' : 'External Generation Provider'"
          >
            Provider: {{ effectiveProvider }}
          </span>

          <!-- Lineage Status Pill -->
          <span
            class="tag tag-lineage font-mono"
            :class="{
              'tag-lineage-ok': props.lineageStatus === 'VERIFIED',
              'tag-lineage-warn': props.lineageStatus === 'PARTIAL' || props.lineageStatus === 'VERIFYING',
              'tag-lineage-bad': props.lineageStatus === 'INVALID' || props.lineageStatus === 'ERROR',
            }"
            data-testid="ws-lineage-badge"
          >
            Lineage: {{ props.lineageStatus || 'UNRESOLVED' }}
          </span>

          <!-- Linked Rule Badge -->
          <RouterLink
            v-if="effectiveRuleId && effectiveRuleId !== 'VERIFYING' && effectiveRuleId !== 'NOT_RECORDED'"
            :to="`/rules/${effectiveRuleId}`"
            class="tag tag-rule font-mono"
            data-testid="ws-rule-badge"
            title="Open compiled Sigma rule detail"
          >
            <span class="rule-dot" aria-hidden="true"></span>
            <span>#{{ effectiveRuleId.slice(0, 8) }}</span>
          </RouterLink>
        </div>
      </div>

      <!-- Run ID / Copy Box -->
      <div class="run-box">
        <small class="run-label font-mono">RUN ID · SOURCE REFERENCE</small>
        <div class="run-val font-mono" id="runid" data-testid="ws-run-badge">
          <RouterLink
            v-if="effectiveRunId && effectiveRunId !== 'VERIFYING' && effectiveRunId !== 'NOT_RECORDED'"
            :to="`/generation-runs/${effectiveRunId}`"
            class="run-link font-mono"
            :title="`Open canonical generation run inspector (${effectiveRunId})`"
          >
            #{{ effectiveRunId.slice(0, 8) }}…
          </RouterLink>
          <span v-else>{{ effectiveRunId || 'NOT_RECORDED' }}</span>
        </div>
        <button
          type="button"
          id="copy"
          class="copy-btn"
          data-testid="ws-copy-run-btn"
          :disabled="!effectiveRunId || effectiveRunId === 'VERIFYING' || effectiveRunId === 'NOT_RECORDED'"
          @click="copyRunId"
        >
          <component :is="copiedRunId ? Check : Copy" class="w-3 h-3 inline-icon" aria-hidden="true" />
          <span>{{ copiedRunId ? 'Copied' : 'Copy ID' }}</span>
        </button>
      </div>
    </div>
  </header>
</template>

<style scoped>
.context-glass-header {
  background: rgba(249, 251, 255, 0.94);
  backdrop-filter: blur(20px);
  -webkit-backdrop-filter: blur(20px);
  border: 1px solid rgba(255, 255, 255, 0.9);
  border-radius: 16px;
  box-shadow: 0 8px 24px rgba(39, 60, 120, 0.08);
  padding: 16px 20px;
  margin-bottom: 0;
  color: #0b1d43;
}

.topline,
.identity,
.tags {
  display: flex;
  align-items: center;
  gap: 10px;
}

.topline {
  margin-bottom: 12px;
}

.back-btn {
  border: 0;
  background: transparent;
  padding: 4px 8px 4px 0;
  color: #2f6bdb;
  font-weight: 600;
  font-size: 13px;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  cursor: pointer;
  border-radius: 6px;
  transition: opacity 0.15s ease;
}

.back-btn:hover {
  opacity: 0.8;
}

.spacer {
  flex: 1;
}

.switch-btn {
  font: inherit;
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
  border: 1px solid #d4deee;
  border-radius: 8px;
  padding: 6px 14px;
  background: #ffffff;
  color: #30486b;
  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
  transition: all 0.15s ease;
}

.switch-btn:hover {
  background: #edf4ff;
  border-color: #2f6bdb;
}

.audit-btn {
  font: inherit;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
  border: 1px solid #285fc3;
  border-radius: 8px;
  padding: 6px 14px;
  background: #285fc3;
  color: #ffffff;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  box-shadow: 0 2px 6px rgba(40, 95, 195, 0.25);
  transition: all 0.15s ease;
}

.audit-btn:hover {
  background: #174cae;
  border-color: #174cae;
}

.audit-btn.is-active {
  background: #103b8e;
  border-color: #103b8e;
  box-shadow: inset 0 2px 4px rgba(0, 0, 0, 0.2);
}

.audit-icon {
  font-size: 14px;
}

.identity {
  justify-content: space-between;
  align-items: flex-end;
  gap: 20px;
}

.identity-info {
  min-width: 0;
  flex: 1;
}

.eyebrow {
  font-size: 11px;
  font-weight: 800;
  letter-spacing: 1.1px;
  color: #2f6bdb;
  text-transform: uppercase;
  margin-bottom: 4px;
}

.incident-title {
  font-size: 22px;
  font-weight: 700;
  line-height: 1.25;
  margin: 2px 0 10px 0;
  color: #0b1d43;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: 820px;
}

.tags {
  flex-wrap: wrap;
  gap: 6px 8px;
}

.tag {
  font-size: 11px;
  background: #e8edf6;
  border: 1px solid #dce4f0;
  padding: 3px 8px;
  border-radius: 6px;
  color: #52647e;
  display: inline-flex;
  align-items: center;
  gap: 4px;
  line-height: 1.4;
}

.eyebrow-case {
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.08em;
  color: #2f6bdb;
}

.tag-arch {
  background: #f3eefc;
  border-color: #dfcefa;
  color: #6d28d9;
  font-weight: 600;
}

.tag-provider {
  background: #eef2ff;
  border-color: #c7d2fe;
  color: #4338ca;
}

.tag-ok {
  background: #ebfbf5;
  border-color: #a7f3d0;
  color: #047857;
  font-weight: 600;
}

.tag-warn {
  background: #fffbeb;
  border-color: #fde68a;
  color: #b45309;
  font-weight: 600;
}

.tag-bad {
  background: #fef2f2;
  border-color: #fecaca;
  color: #b91c1c;
  font-weight: 600;
}

.tag-frozen {
  background: #f1f5f9;
  border-color: #cbd5e1;
  color: #475569;
}

.tag-live {
  background: #eef2ff;
  border-color: #c7d2fe;
  color: #4338ca;
}

.tag-lineage-ok {
  background: #ecfdf5;
  border-color: #a7f3d0;
  color: #059669;
  font-weight: 600;
}

.tag-lineage-warn {
  background: #fffbeb;
  border-color: #fde68a;
  color: #b45309;
}

.tag-lineage-bad {
  background: #fef2f2;
  border-color: #fecaca;
  color: #dc2626;
}

.tag-rule {
  background: #ecfdf5;
  border-color: #a7f3d0;
  color: #047857;
  text-decoration: none;
  font-weight: 600;
}

.tag-rule:hover {
  text-decoration: underline;
}

.rule-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background-color: #059669;
  display: inline-block;
  box-shadow: 0 0 4px #059669;
}

.run-box {
  max-width: 280px;
  text-align: right;
  flex-shrink: 0;
  display: flex;
  flex-direction: column;
  align-items: flex-end;
  gap: 2px;
}

.run-label {
  display: block;
  color: #65758b;
  font-size: 10px;
  letter-spacing: 0.5px;
}

.run-val {
  font-size: 11px;
  line-height: 1.4;
  word-break: break-all;
  color: #0b1d43;
  margin-bottom: 4px;
}

.run-link {
  color: #2f6bdb;
  text-decoration: none;
}

.run-link:hover {
  text-decoration: underline;
}

.copy-btn {
  font: inherit;
  font-size: 11px;
  padding: 3px 8px;
  border: 1px solid #d4deee;
  border-radius: 6px;
  background: #ffffff;
  color: #30486b;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 4px;
  transition: all 0.15s ease;
}

.copy-btn:hover:not(:disabled) {
  background: #edf4ff;
  border-color: #2f6bdb;
  color: #2f6bdb;
}

.copy-btn:disabled {
  opacity: 0.45;
  cursor: default;
}

.inline-icon {
  flex-shrink: 0;
}

.btn-text-mobile {
  display: none;
}

@media (max-width: 900px) {
  .identity {
    flex-direction: column;
    align-items: flex-start;
  }
  .run-box {
    text-align: left;
    align-items: flex-start;
    max-width: 100%;
  }
  .topline {
    flex-wrap: wrap;
  }
}

@media (max-width: 640px) {
  .btn-text-desktop {
    display: none;
  }
  .btn-text-mobile {
    display: inline;
  }
  .incident-title {
    font-size: 18px;
    white-space: normal;
  }
  .tags {
    flex-wrap: wrap;
  }
}
</style>