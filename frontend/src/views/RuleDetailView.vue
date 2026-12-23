<script setup lang="ts">
import { ref, computed, watch, onMounted } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  FileCode,
  RotateCw,
  ArrowLeft,
  Copy,
  Check,
  Download,
  ShieldCheck,
  CheckCircle2,
  AlertOctagon,
  AlertTriangle,
  Terminal,
  Layers,
  Activity,
  Cpu,
  FolderOpen,
  Info,
  Network,
} from 'lucide-vue-next';

import { useRulesStore } from '@/stores/rules';
import { formatTimestamp } from '@/utils/formatters';
import { ApiError } from '@/api/client';

import PageHero from '@/components/common/PageHero.vue';
import PanelCard from '@/components/common/PanelCard.vue';
import MetricCard from '@/components/common/MetricCard.vue';
import StatusBadge from '@/components/common/StatusBadge.vue';
import CodeViewer from '@/components/common/CodeViewer.vue';
import SecondaryButton from '@/components/common/SecondaryButton.vue';
import LoadingSkeleton from '@/components/common/LoadingSkeleton.vue';
import ErrorPanel from '@/components/common/ErrorPanel.vue';

const route = useRoute();
const router = useRouter();
const rulesStore = useRulesStore();

const copiedYaml = ref(false);
const copiedSha = ref(false);
const copiedRuleId = ref(false);

const ruleId = computed(() => (route.params.ruleId as string) || '');
const selectedRule = computed(() => rulesStore.selectedRule);
const latestValidation = computed(() => rulesStore.latestValidation);
const sortedValidations = computed(() => rulesStore.sortedValidations);
const sortedTranslations = computed(() => rulesStore.sortedTranslations);

// ---------------------------------------------------------------------------
// THREE INDEPENDENT SCIENTIFIC VERIFICATION LEVELS (APP-4.4E / E3-B2)
// ---------------------------------------------------------------------------

// Matching validations explicitly linked to this rule
const matchingValidations = computed(() => {
  const vals = sortedValidations.value;
  if (!vals || !Array.isArray(vals)) return [];
  const targetId = selectedRule.value?.id;
  if (!targetId || typeof targetId !== 'string' || !targetId.trim()) return [];
  return vals.filter((v: any) => Boolean(v && typeof v.rule_id === 'string' && v.rule_id.trim() === targetId));
});

// Level 1: Specification Verification
export type SpecVerificationLevel = 'ACCEPTED' | 'REJECTED' | 'NEEDS_REVISION' | 'NOT_RECORDED';

const specVerificationLevel = computed<SpecVerificationLevel>(() => {
  const manifest = selectedRule.value?.manifest as Record<string, any> | undefined;
  const raw = (selectedRule.value as any)?.spec_verification_status || manifest?.spec_verification_status || manifest?.validation_status;
  if (!raw || raw === 'NOT_RECORDED' || raw === 'NOT_AVAILABLE' || raw === 'DRAFT' || raw === 'UNKNOWN') {
    return 'NOT_RECORDED';
  }
  const upper = String(raw).toUpperCase();
  if (upper === 'VERIFIED' || upper === 'ACCEPTED') return 'ACCEPTED';
  if (upper === 'REJECTED') return 'REJECTED';
  if (upper === 'NEEDS_REVISION') return 'NEEDS_REVISION';
  return 'NOT_RECORDED';
});

// Level 2: Sigma Validation (pySigma AST Parser Conformance)
export type SigmaValidationLevel = 'PASS' | 'FAIL' | 'NOT_EVALUATED';

const sigmaValidationLevel = computed<SigmaValidationLevel>(() => {
  const vals = matchingValidations.value;
  if (vals.length === 0) return 'NOT_EVALUATED';

  const anyPass = vals.some((v: any) => v && v.pysigma_valid === true);
  const anyFail = vals.some((v: any) => v && v.pysigma_valid === false);

  if (anyPass && !anyFail) return 'PASS';
  if (anyFail) return 'FAIL';
  return 'NOT_EVALUATED';
});

const hasContradictionNotice = computed<boolean>(() => {
  return matchingValidations.value.some(
    (v: any) =>
      v &&
      v.pysigma_valid === false &&
      (v.conformance_status === 'PASS' || v.conformance_status === 'CONFORMANCE_VERIFIED')
  );
});

// Level 3: Deployment Readiness
export type DeploymentReadinessLevel = 'NOT_DEPLOYMENT_READY';
const deploymentReadinessLevel: DeploymentReadinessLevel = 'NOT_DEPLOYMENT_READY';
const deploymentReadinessExplanation =
  'Deployment readiness has not been established. Specification verification and pySigma validation do not constitute production deployment approval or demonstrated detection effectiveness.';

const isNotFoundError = computed(() => {
  const err = rulesStore.detailError;
  if (!err) return false;
  if (err instanceof ApiError && err.status === 404) return true;
  if (typeof err === 'object' && (err as any).status === 404) return true;
  return false;
});

const manifestFormattedJson = computed(() => {
  if (!selectedRule.value?.manifest) return '';
  try {
    return JSON.stringify(selectedRule.value.manifest, null, 2);
  } catch {
    return String(selectedRule.value.manifest);
  }
});

// Copy YAML to clipboard
async function handleCopyYaml(): Promise<void> {
  const yamlContent = selectedRule.value?.sigma_yaml;
  if (!yamlContent) return;
  try {
    if (navigator?.clipboard?.writeText) {
      await navigator.clipboard.writeText(yamlContent);
      copiedYaml.value = true;
      setTimeout(() => {
        copiedYaml.value = false;
      }, 2000);
    }
  } catch {
    // Clipboard failsafe
  }
}

// Download YAML as safe filename
function handleDownloadYaml(): void {
  const yamlContent = selectedRule.value?.sigma_yaml;
  if (!yamlContent) return;
  const rawId = selectedRule.value?.logical_rule_id || selectedRule.value?.id || 'sigma_rule';
  // Sanitize filename: replace invalid characters and directory separators
  const safeName = rawId.replace(/[/\\?%*:|"<>]/g, '_');
  const filename = `${safeName}.yml`;

  const blob = new Blob([yamlContent], { type: 'text/yaml;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

// Copy Artifact SHA256
async function handleCopySha(): Promise<void> {
  const sha = selectedRule.value?.artifact_sha256;
  if (!sha) return;
  try {
    if (navigator?.clipboard?.writeText) {
      await navigator.clipboard.writeText(sha);
      copiedSha.value = true;
      setTimeout(() => {
        copiedSha.value = false;
      }, 2000);
    }
  } catch {
    // Clipboard failsafe
  }
}

// Copy Rule UUID
async function handleCopyRuleId(): Promise<void> {
  const id = selectedRule.value?.id;
  if (!id) return;
  try {
    if (navigator?.clipboard?.writeText) {
      await navigator.clipboard.writeText(id);
      copiedRuleId.value = true;
      setTimeout(() => {
        copiedRuleId.value = false;
      }, 2000);
    }
  } catch {
    // Clipboard failsafe
  }
}

function handleRetryDetail(): void {
  if (ruleId.value) {
    rulesStore.loadRuleWorkspace(ruleId.value);
  }
}

// Watch route parameter changes to reload rule workspace safely
watch(
  () => route.params.ruleId,
  (newId) => {
    if (typeof newId === 'string' && newId.trim()) {
      rulesStore.loadRuleWorkspace(newId.trim());
    }
  }
);

onMounted(() => {
  if (ruleId.value) {
    rulesStore.loadRuleWorkspace(ruleId.value);
  }
});
</script>

<template>
  <div class="view-container rule-detail-view">
    <!-- 1. Hero Header -->
    <PageHero
      eyebrow="COMPILED SIGMA ARTIFACT • READ-ONLY INSPECTOR"
      :title="selectedRule?.title || 'Sigma Rule Detail'"
      :subtitle="
        selectedRule?.logical_rule_id
          ? `Authoritative detection rule specification for ${selectedRule.logical_rule_id}`
          : 'Inspect compiled Sigma YAML and validation conformance.'
      "
    >
      <template #icon>
        <div class="hero-icon-pill" aria-hidden="true">
          <FileCode class="w-6 h-6 text-teal" />
        </div>
      </template>

      <template #metadata>
        <div class="hero-badge-group">
          <!-- Logical Rule ID Badge -->
          <div class="hero-badge font-mono">
            <span class="badge-label">LOGICAL ID:</span>
            <span class="badge-value text-cyan">{{ selectedRule?.logical_rule_id || '—' }}</span>
          </div>

          <!-- Version Badge -->
          <div class="hero-badge font-mono">
            <span class="badge-label">VERSION:</span>
            <span class="badge-value text-dim">
              {{ selectedRule ? `v${selectedRule.version}` : '—' }}
            </span>
          </div>

          <!-- Sigma YAML Level Badge -->
          <div class="hero-badge font-mono">
            <span class="badge-label">SIGMA LEVEL:</span>
            <span class="badge-value text-teal">
              {{ (selectedRule?.sigma_yaml?.match(/^level:\s*(.+)$/m)?.[1]?.trim() || selectedRule?.level || '—').toUpperCase() }}
            </span>
          </div>
          <div v-if="selectedRule?.ticket_severity" class="hero-badge font-mono">
            <span class="badge-label">TICKET SEVERITY:</span>
            <span class="badge-value text-amber-700">{{ selectedRule.ticket_severity.toUpperCase() }}</span>
          </div>

          <!-- Status Badge -->
          <div v-if="selectedRule" class="hero-badge">
            <span class="badge-label font-mono">STATUS:</span>
            <StatusBadge :status="selectedRule.status" size="sm" />
          </div>

          <!-- Level 1: Specification Verification -->
          <div class="hero-badge font-mono" data-testid="rule-detail-spec-badge">
            <span class="badge-label">SPEC:</span>
            <span
              class="badge-value font-bold"
              :class="
                specVerificationLevel === 'ACCEPTED'
                  ? 'text-teal'
                  : specVerificationLevel === 'REJECTED'
                  ? 'text-rose'
                  : specVerificationLevel === 'NEEDS_REVISION'
                  ? 'text-amber'
                  : 'text-dim'
              "
            >
              {{ specVerificationLevel }}
            </span>
          </div>

          <!-- Level 2: Sigma Validation -->
          <div class="hero-badge font-mono" data-testid="rule-detail-sigma-badge">
            <span class="badge-label">SIGMA:</span>
            <span
              class="badge-value font-bold"
              :class="
                sigmaValidationLevel === 'PASS'
                  ? 'text-teal'
                  : sigmaValidationLevel === 'FAIL'
                  ? 'text-rose'
                  : 'text-dim'
              "
            >
              {{ sigmaValidationLevel }}
            </span>
          </div>

          <!-- Level 3: Deployment Readiness -->
          <div class="hero-badge font-mono" data-testid="rule-detail-deploy-badge" :title="deploymentReadinessExplanation">
            <span class="badge-label">DEPLOY:</span>
            <span class="badge-value text-amber font-bold">
              {{ deploymentReadinessLevel }}
            </span>
          </div>
        </div>
      </template>

      <template #actions>
        <SecondaryButton
          v-if="selectedRule"
          :icon="Activity"
          aria-label="Replay Against Telemetry"
          @click="router.push(`/evaluation?rule_id=${encodeURIComponent(selectedRule.id)}&tab=replay`)"
        >
          Replay Telemetry
        </SecondaryButton>

        <SecondaryButton
          v-if="selectedRule"
          :icon="ShieldCheck"
          aria-label="Benchmark Evaluation"
          @click="router.push(`/evaluation?rule_id=${encodeURIComponent(selectedRule.id)}&tab=evaluation`)"
        >
          Benchmark Evaluation
        </SecondaryButton>

        <SecondaryButton
          :icon="ArrowLeft"
          aria-label="Back to Sigma Rules catalog"
          @click="router.push('/rules')"
        >
          Rules Catalog
        </SecondaryButton>

        <SecondaryButton
          :icon="RotateCw"
          :disabled="rulesStore.detailLoading"
          aria-label="Refresh rule detail"
          @click="rulesStore.refreshDetail"
        >
          Refresh
        </SecondaryButton>
      </template>
    </PageHero>

    <!-- 2. Loading State -->
    <div v-if="rulesStore.detailLoading && !selectedRule" class="loading-wrap">
      <LoadingSkeleton height="110px" count="1" />
      <LoadingSkeleton height="400px" count="1" />
      <LoadingSkeleton height="200px" count="1" />
    </div>

    <!-- 3. Error State (Including 404 Not Found) -->
    <div v-else-if="rulesStore.detailError" class="error-wrap">
      <ErrorPanel
        :error="rulesStore.detailError"
        :title="isNotFoundError ? 'Sigma Rule Not Found' : 'Failed to Load Sigma Rule'"
        retryable
        @retry="handleRetryDetail"
      />
      <div v-if="isNotFoundError" class="not-found-hint glass-panel">
        <h4 class="not-found-heading font-mono text-cyan">RULE CATALOG GUIDANCE</h4>
        <p class="not-found-text">
          No compiled Sigma rule artifact exists for identifier <code>{{ ruleId }}</code>.
          Rules are compiled during deterministic generation runs and registered in SQLite.
        </p>
        <div class="not-found-actions">
          <SecondaryButton
            :icon="FileCode"
            aria-label="Return to Sigma Rules catalog"
            @click="router.push('/rules')"
          >
            Open Rules Catalog
          </SecondaryButton>
          <SecondaryButton
            :icon="FolderOpen"
            aria-label="Open Benchmark Cases"
            @click="router.push('/cases')"
          >
            Benchmark Cases
          </SecondaryButton>
        </div>
      </div>
    </div>

    <!-- 4. Populated Rule Detail Inspector -->
    <div v-else-if="selectedRule" class="rule-workspace">
      <!-- Top 4 Status MetricCards: Three Independent Verification Levels -->
      <section class="status-cards-grid" aria-label="Rule Status Metrics">
        <MetricCard
          label="Rule Status"
          :value="selectedRule.status"
          :status="selectedRule.status"
          helper="Authoritative artifact status"
          :icon="Activity"
          :accent="selectedRule.status === 'ACTIVE' ? 'teal' : 'amber'"
          data-testid="status-card-status"
        />

        <MetricCard
          label="Specification Verification"
          :value="specVerificationLevel"
          :status="specVerificationLevel"
          helper="Stage 9 Detection Spec decision"
          :icon="ShieldCheck"
          :accent="
            specVerificationLevel === 'ACCEPTED'
              ? 'teal'
              : specVerificationLevel === 'REJECTED'
              ? 'amber'
              : specVerificationLevel === 'NEEDS_REVISION'
              ? 'amber'
              : 'default'
          "
          data-testid="status-card-spec"
        />

        <MetricCard
          label="Sigma Validation (pySigma)"
          :value="sigmaValidationLevel"
          :status="sigmaValidationLevel"
          helper="pySigma AST & Schema conformance"
          :icon="CheckCircle2"
          :accent="
            sigmaValidationLevel === 'PASS'
              ? 'teal'
              : sigmaValidationLevel === 'FAIL'
              ? 'amber'
              : 'default'
          "
          data-testid="status-card-sigma"
        />

        <MetricCard
          label="Deployment Readiness"
          :value="deploymentReadinessLevel"
          :status="deploymentReadinessLevel"
          helper="No operational deployment evidence"
          :icon="AlertOctagon"
          accent="amber"
          data-testid="status-card-deploy"
        />
      </section>

      <!-- Defense Demonstration Quick Actions Bar -->
      <section class="defense-action-bar glass-panel" aria-label="Downstream Verification Actions">
        <div class="defense-bar-info">
          <div class="defense-bar-title font-mono">
            <span class="text-teal font-bold">NEXT DEMO STEP:</span>
            <span class="text-secondary ml-2">Downstream Empirical Telemetry Verification</span>
          </div>
          <p class="defense-bar-desc text-dim font-mono text-xs">
            Syntactic validation verifies pySigma AST conformance. Downstream detection efficacy (TP / FP / Recall) must be evaluated separately against telemetry replay logs or authoritative benchmark cases.
          </p>
        </div>
        <div class="defense-bar-actions">
          <SecondaryButton
            :icon="Activity"
            size="sm"
            aria-label="Replay Against Telemetry"
            @click="router.push(`/evaluation?rule_id=${encodeURIComponent(selectedRule.id)}&tab=replay`)"
          >
            Replay Against Telemetry
          </SecondaryButton>
          <SecondaryButton
            :icon="ShieldCheck"
            size="sm"
            aria-label="Benchmark Evaluation"
            @click="router.push(`/evaluation?rule_id=${encodeURIComponent(selectedRule.id)}&tab=evaluation`)"
          >
            Benchmark Evaluation
          </SecondaryButton>
          <SecondaryButton
            v-if="selectedRule.generation_run_id"
            :icon="Network"
            size="sm"
            aria-label="Audit Research Trace"
            @click="router.push(`/research/trace/${encodeURIComponent(selectedRule.generation_run_id)}`)"
          >
            Audit Research Trace
          </SecondaryButton>
        </div>
      </section>

      <!-- Main Dual-Column Layout: Left (YAML & Manifest ~62%), Right (Lineage & Histories ~38%) -->
      <div class="rule-workspace-grid">
        <!-- LEFT COLUMN: Authoritative Sigma YAML & Manifest -->
        <div class="rule-main-column">
          <!-- Focal Authoritative Sigma YAML Panel -->
          <PanelCard
            title="Authoritative Sigma YAML"
            subtitle="Compiled immutable detection rule specification"
            :icon="FileCode"
            highlight="cyan"
            class="yaml-focal-card"
          >
            <!-- Panel Header Actions -->
            <template #actions>
              <div class="panel-action-buttons">
                <SecondaryButton
                  size="sm"
                  :icon="copiedYaml ? Check : Copy"
                  aria-label="Copy Sigma YAML"
                  @click="handleCopyYaml"
                >
                  {{ copiedYaml ? 'Copied' : 'Copy YAML' }}
                </SecondaryButton>

                <SecondaryButton
                  size="sm"
                  :icon="Download"
                  aria-label="Download Sigma YAML"
                  @click="handleDownloadYaml"
                >
                  Download YAML
                </SecondaryButton>
              </div>
            </template>

            <!-- SHA256 Monospace Banner -->
            <div class="sha-banner glass-panel">
              <div class="sha-label-row">
                <span class="sha-title font-mono text-dim">ARTIFACT SHA256</span>
                <button
                  class="sha-copy-btn"
                  title="Copy SHA256 hash"
                  aria-label="Copy Artifact SHA"
                  @click="handleCopySha"
                >
                  <Check v-if="copiedSha" class="w-3.5 h-3.5 text-teal" />
                  <Copy v-else class="w-3.5 h-3.5 text-dim" />
                </button>
              </div>
              <span class="sha-value font-mono text-cyan" :title="selectedRule.artifact_sha256">
                {{ selectedRule.artifact_sha256 }}
              </span>
            </div>

            <!-- Read-Only CodeViewer for Sigma YAML -->
            <div class="code-viewer-wrap">
              <CodeViewer
                v-if="selectedRule.sigma_yaml"
                :content="selectedRule.sigma_yaml"
                language="yaml"
                :file-name="`${selectedRule.logical_rule_id}.yml`"
                :copyable="false"
                :downloadable="false"
              />
              <div v-else class="yaml-empty-state glass-panel font-mono text-dim">
                <AlertTriangle class="w-5 h-5 text-amber" />
                <span>YAML artifact unavailable</span>
              </div>
            </div>
          </PanelCard>

          <!-- Compilation Manifest Panel -->
          <PanelCard
            title="Compilation Manifest"
            subtitle="Compiler metadata and AST build provenance"
            :icon="Layers"
            highlight="default"
          >
            <div class="manifest-wrap">
              <CodeViewer
                v-if="manifestFormattedJson"
                :content="manifestFormattedJson"
                language="json"
                file-name="manifest.json"
                :copyable="true"
                :downloadable="false"
              />
              <div v-else class="yaml-empty-state glass-panel font-mono text-dim">
                <span>Compilation manifest unavailable</span>
              </div>
            </div>
          </PanelCard>
        </div>

        <!-- RIGHT COLUMN: Provenance, Conformance, Translations -->
        <div class="rule-sidebar-column">
          <!-- 1. Artifact Lineage Metadata Card -->
          <PanelCard
            title="Artifact Lineage Metadata"
            subtitle="Direct identifiers exposed by RuleDetailResponse"
            :icon="ShieldCheck"
            highlight="violet"
          >
            <div class="provenance-grid">
              <!-- Rule UUID -->
              <div class="meta-field glass-panel">
                <span class="field-label font-mono">RULE UUID</span>
                <div class="field-val-row">
                  <span class="field-val font-mono text-cyan" :title="selectedRule.id">
                    {{ selectedRule.id }}
                  </span>
                  <button
                    class="copy-icon-btn"
                    title="Copy Rule ID"
                    aria-label="Copy Rule ID"
                    @click="handleCopyRuleId"
                  >
                    <Check v-if="copiedRuleId" class="w-3 h-3 text-teal" />
                    <Copy v-else class="w-3 h-3 text-dim" />
                  </button>
                </div>
              </div>

              <!-- Relative Artifact Path -->
              <div class="meta-field glass-panel">
                <span class="field-label font-mono">ARTIFACT PATH</span>
                <span class="field-val font-mono text-secondary" :title="selectedRule.artifact_path || '—'">
                  {{ selectedRule.artifact_path || '—' }}
                </span>
              </div>

              <!-- Detection Specification ID (Read-only) -->
              <div class="meta-field glass-panel">
                <span class="field-label font-mono">DETECTION SPEC ID</span>
                <span class="field-val font-mono text-dim" :title="selectedRule.detection_specification_id || '—'">
                  {{ selectedRule.detection_specification_id || '—' }}
                </span>
              </div>

              <!-- Generation Run Cross-Link -->
              <div v-if="selectedRule.generation_run_id" class="meta-field cross-link-field glass-panel">
                <div class="field-info">
                  <span class="field-label font-mono">GENERATION RUN ID</span>
                  <span class="field-val font-mono text-violet">
                    {{ selectedRule.generation_run_id }}
                  </span>
                </div>
                <div class="cross-link-buttons">
                  <SecondaryButton
                    size="sm"
                    :icon="Cpu"
                    aria-label="Inspect Generation Run"
                    @click="router.push(`/generation-runs/${encodeURIComponent(selectedRule.generation_run_id!)}`)"
                  >
                    Inspect Run
                  </SecondaryButton>
                  <SecondaryButton
                    size="sm"
                    :icon="Network"
                    aria-label="Audit Research Trace"
                    @click="router.push(`/research/trace/${encodeURIComponent(selectedRule.generation_run_id!)}`)"
                  >
                    Audit Trace
                  </SecondaryButton>
                </div>
              </div>

              <!-- Authoritative Benchmark Case Cross-Link -->
              <div v-if="selectedRule.authoritative_case_id" class="meta-field cross-link-field glass-panel">
                <div class="field-info">
                  <span class="field-label font-mono">AUTHORITATIVE CASE</span>
                  <span class="field-val font-mono text-teal">
                    {{ selectedRule.authoritative_case_id }}
                  </span>
                </div>
                <SecondaryButton
                  size="sm"
                  :icon="FolderOpen"
                  aria-label="Open Benchmark Cases"
                  @click="router.push('/cases')"
                >
                  Open Benchmark Cases
                </SecondaryButton>
              </div>
            </div>
          </PanelCard>

          <!-- 2. External Sigma Conformance Panel -->
          <PanelCard
            title="External Sigma Conformance"
            subtitle="Level 2: pySigma AST & JSON schema verification"
            :icon="CheckCircle2"
            highlight="teal"
          >
            <!-- Loading -->
            <div v-if="rulesStore.validationsLoading" class="sub-loading">
              <LoadingSkeleton height="80px" count="2" />
            </div>

            <!-- Error -->
            <div v-else-if="rulesStore.validationsError" class="sub-error">
              <ErrorPanel
                title="Validation Records Unavailable"
                :error="rulesStore.validationsError"
                retryable
                @retry="rulesStore.loadRuleWorkspace(ruleId)"
              />
            </div>

            <!-- Empty Validations -->
            <div v-else-if="matchingValidations.length === 0" class="sub-empty glass-panel">
              <div class="not-eval-badge font-mono">NOT_EVALUATED</div>
              <p class="sub-empty-msg font-mono text-dim">
                No conformance validation records recorded for this rule.
              </p>
            </div>

            <!-- Populated Validations List -->
            <div v-else class="validations-list">
              <div
                v-for="val in matchingValidations"
                :key="val.id"
                class="validation-card glass-panel"
              >
                <div class="validation-card-header">
                  <div class="flex items-center gap-2">
                    <StatusBadge :status="val.conformance_status" size="sm" />
                    <span class="val-status-code font-mono text-dim text-xs">{{ val.conformance_status }}</span>
                  </div>
                  <span class="val-timestamp font-mono text-dim">
                    {{ formatTimestamp(val.evaluated_at) }}
                  </span>
                </div>

                <!-- Checked items: pySigma AST & Schema -->
                <div class="validation-checks-row">
                  <div
                    class="check-pill"
                    :class="
                      val.pysigma_valid === true
                        ? 'check-pass'
                        : val.pysigma_valid === false
                        ? 'check-fail'
                        : 'check-unrecorded'
                    "
                    data-testid="pysigma-check-pill"
                  >
                    <span class="check-label font-mono">pySigma AST:</span>
                    <span class="check-val font-mono font-bold">{{
                      val.pysigma_valid === true
                        ? 'PASS'
                        : val.pysigma_valid === false
                        ? 'FAIL'
                        : 'NOT_EVALUATED'
                    }}</span>
                  </div>

                  <div
                    class="check-pill"
                    :class="
                      val.schema_valid === true
                        ? 'check-pass'
                        : val.schema_valid === false
                        ? 'check-fail'
                        : 'check-unrecorded'
                    "
                    data-testid="schema-check-pill"
                  >
                    <span class="check-label font-mono">JSON Schema:</span>
                    <span class="check-val font-mono font-bold">{{
                      val.schema_valid === true
                        ? 'PASS'
                        : val.schema_valid === false
                        ? 'FAIL'
                        : 'NOT_EVALUATED'
                    }}</span>
                  </div>
                </div>

                <!-- Contradiction Notice if pySigma failed but overall conformance claimed pass -->
                <div
                  v-if="val.pysigma_valid === false && (val.conformance_status === 'PASS' || val.conformance_status === 'CONFORMANCE_VERIFIED')"
                  class="contradiction-notice font-mono text-xs text-amber mt-2 p-2 glass-panel flex items-center gap-1.5"
                  data-testid="validation-contradiction-notice"
                >
                  <AlertTriangle class="w-3.5 h-3.5 text-amber shrink-0" />
                  <span>Contradiction: pySigma validation failed (pysigma_valid: false) despite recorded conformance_status '{{ val.conformance_status }}'.</span>
                </div>

                <!-- Validation Issues -->
                <div class="val-issues-wrap">
                  <div v-if="val.issues.length === 0" class="no-issues-line font-mono text-dim">
                    <Check class="w-3.5 h-3.5 text-teal" />
                    <span>No validation issues recorded</span>
                  </div>
                  <div v-else class="issues-list">
                    <span class="issues-header font-mono text-amber">
                      Recorded Issues ({{ val.issues.length }}):
                    </span>
                    <div
                      v-for="(issue, idx) in val.issues"
                      :key="idx"
                      class="issue-item glass-panel font-mono"
                    >
                      <pre class="issue-json">{{ JSON.stringify(issue, null, 2) }}</pre>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </PanelCard>

          <!-- 3. Deployment Readiness Panel -->
          <PanelCard
            title="Deployment Readiness"
            subtitle="Level 3: Operational deployment status & boundaries"
            :icon="AlertOctagon"
            highlight="warning"
            data-testid="rule-detail-deployment-panel"
          >
            <div class="deployment-box glass-panel p-3 font-mono">
              <div class="flex items-center justify-between mb-2">
                <span class="font-bold text-amber">STATUS: NOT_DEPLOYMENT_READY</span>
                <span class="sf-chip text-xs text-dim">LEVEL 03</span>
              </div>
              <p class="text-xs text-dim m-0">
                {{ deploymentReadinessExplanation }}
              </p>
            </div>
          </PanelCard>

          <!-- 3. SIEM Translation History Panel -->
          <PanelCard
            title="SIEM Translation History"
            subtitle="Target backend query generation logs"
            :icon="Terminal"
            highlight="cyan"
          >
            <!-- Loading -->
            <div v-if="rulesStore.translationsLoading" class="sub-loading">
              <LoadingSkeleton height="90px" count="2" />
            </div>

            <!-- Error -->
            <div v-else-if="rulesStore.translationsError" class="sub-error">
              <ErrorPanel
                title="Translation Records Unavailable"
                :error="rulesStore.translationsError"
                retryable
                @retry="rulesStore.loadRuleWorkspace(ruleId)"
              />
            </div>

            <!-- Empty Translations -->
            <div v-else-if="sortedTranslations.length === 0" class="sub-empty glass-panel">
              <p class="sub-empty-msg font-mono text-dim">
                No translation records available for this rule.
              </p>
            </div>

            <!-- Populated Translations List -->
            <div v-else class="translations-list">
              <div
                v-for="trans in sortedTranslations"
                :key="trans.id"
                class="translation-card glass-panel"
              >
                <div class="translation-header">
                  <div class="target-title-wrap">
                    <span class="target-backend font-mono text-cyan">
                      {{ (trans.target_backend || '').toUpperCase() }}
                    </span>
                    <span v-if="trans.pipeline" class="pipeline-tag font-mono text-dim">
                      pipeline: {{ trans.pipeline }}
                    </span>
                  </div>
                  <StatusBadge :status="trans.conversion_status" size="sm" />
                </div>

                <div class="trans-meta-row font-mono text-dim">
                  <span>Translated: {{ formatTimestamp(trans.translated_at) }}</span>
                </div>

                <!-- Query Text Block -->
                <div v-if="trans.query_text" class="query-block-wrap">
                  <CodeViewer
                    :content="trans.query_text"
                    language="text"
                    :file-name="`${trans.target_backend}_query.txt`"
                    :copyable="true"
                    :downloadable="false"
                  />
                </div>

                <!-- Error Message Callout -->
                <div v-if="trans.error_message" class="trans-error-callout glass-panel">
                  <AlertOctagon class="w-4 h-4 text-red flex-shrink-0" />
                  <span class="trans-error-text font-mono text-red">
                    {{ trans.error_message }}
                  </span>
                </div>

                <!-- Field Compatibility JSON -->
                <div v-if="trans.field_compatibility" class="compat-wrap">
                  <span class="compat-title font-mono text-dim">Field Compatibility:</span>
                  <CodeViewer
                    :content="JSON.stringify(trans.field_compatibility, null, 2)"
                    language="json"
                    file-name="field_compat.json"
                    :copyable="false"
                  />
                </div>

                <!-- Pipeline Field Compatibility JSON -->
                <div v-if="trans.pipeline_field_compatibility" class="compat-wrap">
                  <span class="compat-title font-mono text-dim">Pipeline Field Compatibility:</span>
                  <CodeViewer
                    :content="JSON.stringify(trans.pipeline_field_compatibility, null, 2)"
                    language="json"
                    file-name="pipeline_field_compat.json"
                    :copyable="false"
                  />
                </div>
              </div>
            </div>
          </PanelCard>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.rule-detail-view {
  display: flex;
  flex-direction: column;
  gap: var(--space-xl);
  max-width: 1560px;
  margin: 0 auto;
  width: 100%;
}

/* PageHero Elements */
.hero-icon-pill {
  width: 48px;
  height: 48px;
  border-radius: var(--radius-md);
  background: rgba(20, 184, 166, 0.12);
  border: 1px solid rgba(20, 184, 166, 0.35);
  box-shadow: 0 0 16px rgba(20, 184, 166, 0.25);
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.hero-badge-group {
  display: flex;
  align-items: center;
  gap: var(--space-md);
  flex-wrap: wrap;
}

.hero-badge {
  display: inline-flex;
  align-items: center;
  gap: var(--space-xs);
  padding: 4px 10px;
  border-radius: var(--radius-full);
  background: rgba(18, 25, 58, 0.6);
  border: 1px solid var(--border-color);
  font-size: 11px;
}

.badge-label {
  color: var(--color-text-muted);
  font-weight: 500;
}

.badge-value {
  font-weight: 600;
}

/* Loading & Error States */
.loading-wrap,
.error-wrap {
  display: flex;
  flex-direction: column;
  gap: var(--space-lg);
  width: 100%;
}

.not-found-hint {
  padding: var(--space-lg);
  border-radius: var(--radius-lg);
  display: flex;
  flex-direction: column;
  gap: var(--space-sm);
  background: #F5F7FD;
}

.not-found-heading {
  font-size: 12px;
  letter-spacing: 0.05em;
}

.not-found-text {
  font-size: 13px;
  color: var(--color-text-secondary);
  line-height: 1.5;
}

.not-found-actions {
  display: flex;
  gap: var(--space-md);
  margin-top: var(--space-xs);
  flex-wrap: wrap;
}

/* Status Cards Grid */
.status-cards-grid {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: var(--space-md);
  margin-bottom: var(--space-md);
}

/* Defense Demonstration Action Bar */
.defense-action-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-lg);
  padding: var(--space-md) var(--space-lg);
  border-radius: var(--radius-lg);
  background: #F5F7FD;
  border: 1px solid rgba(20, 184, 166, 0.3);
  margin-bottom: var(--space-lg);
  flex-wrap: wrap;
}

.defense-bar-info {
  display: flex;
  flex-direction: column;
  gap: 4px;
  max-width: 65%;
}

.defense-bar-title {
  font-size: 13px;
  display: flex;
  align-items: center;
}

.defense-bar-desc {
  line-height: 1.4;
}

.defense-bar-actions {
  display: flex;
  align-items: center;
  gap: var(--space-sm);
  flex-wrap: wrap;
}

.cross-link-buttons {
  display: flex;
  align-items: center;
  gap: var(--space-xs);
  flex-wrap: wrap;
}

/* Workspace Grid: Left Main ~62%, Right Sidebar ~38% */
.rule-workspace-grid {
  display: grid;
  grid-template-columns: minmax(0, 1.6fr) minmax(0, 1fr);
  gap: var(--space-lg);
  align-items: start;
}

.rule-main-column,
.rule-sidebar-column {
  display: flex;
  flex-direction: column;
  gap: var(--space-lg);
  min-width: 0;
}

/* Panel Action Buttons */
.panel-action-buttons {
  display: flex;
  align-items: center;
  gap: var(--space-sm);
}

/* SHA256 Monospace Banner */
.sha-banner {
  padding: var(--space-sm) var(--space-md);
  border-radius: var(--radius-md);
  margin-bottom: var(--space-md);
  display: flex;
  flex-direction: column;
  gap: 4px;
  background: #F5F7FD;
  border: 1px solid rgba(34, 211, 238, 0.2);
}

.sha-label-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.sha-title {
  font-size: 10px;
  letter-spacing: 0.05em;
}

.sha-copy-btn {
  background: transparent;
  border: none;
  cursor: pointer;
  padding: 2px;
  display: flex;
  align-items: center;
  border-radius: var(--radius-sm);
}

.sha-value {
  font-size: 12px;
  word-break: break-all;
}

/* Code Viewer & Empty States */
.code-viewer-wrap,
.manifest-wrap {
  width: 100%;
}

.yaml-empty-state {
  padding: var(--space-xl);
  text-align: center;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: var(--space-sm);
  font-size: 13px;
}

/* Provenance Card */
.provenance-grid {
  display: flex;
  flex-direction: column;
  gap: var(--space-sm);
}

.meta-field {
  padding: var(--space-sm) var(--space-md);
  border-radius: var(--radius-md);
  display: flex;
  flex-direction: column;
  gap: 2px;
  background: #F5F7FD;
}

.field-label {
  font-size: 10px;
  color: var(--color-text-muted);
  letter-spacing: 0.05em;
}

.field-val-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-sm);
}

.field-val {
  font-size: 12px;
  word-break: break-all;
}

.copy-icon-btn {
  background: transparent;
  border: none;
  cursor: pointer;
  padding: 2px;
  display: flex;
  align-items: center;
  border-radius: var(--radius-sm);
  flex-shrink: 0;
}

.cross-link-field {
  display: flex;
  flex-direction: row;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-md);
  flex-wrap: wrap;
}

.field-info {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

/* Validations List */
.sub-loading,
.sub-error {
  display: flex;
  flex-direction: column;
  gap: var(--space-sm);
}

.sub-empty {
  padding: var(--space-lg);
  text-align: center;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: var(--space-xs);
  border-radius: var(--radius-md);
}

.not-eval-badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: var(--radius-full);
  background: rgba(148, 163, 184, 0.12);
  border: 1px solid rgba(148, 163, 184, 0.3);
  color: var(--color-text-muted);
  font-size: 11px;
}

.sub-empty-msg {
  font-size: 12px;
}

.validations-list,
.translations-list {
  display: flex;
  flex-direction: column;
  gap: var(--space-md);
}

.validation-card,
.translation-card {
  padding: var(--space-md);
  border-radius: var(--radius-md);
  display: flex;
  flex-direction: column;
  gap: var(--space-sm);
  background: #F5F7FD;
}

.validation-card-header,
.translation-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-sm);
}

.val-timestamp,
.trans-meta-row {
  font-size: 11px;
}

.validation-checks-row {
  display: flex;
  gap: var(--space-sm);
  flex-wrap: wrap;
}

.check-pill {
  display: inline-flex;
  align-items: center;
  gap: var(--space-xs);
  padding: 2px 8px;
  border-radius: var(--radius-sm);
  font-size: 11px;
}

.check-pass {
  background: rgba(34, 197, 94, 0.12);
  border: 1px solid rgba(34, 197, 94, 0.35);
  color: #4ADE80;
}

.check-fail {
  background: rgba(239, 68, 68, 0.12);
  border: 1px solid rgba(239, 68, 68, 0.35);
  color: #F87171;
}

.check-unrecorded {
  background: rgba(148, 163, 184, 0.08);
  border: 1px solid rgba(148, 163, 184, 0.25);
  color: var(--color-text-muted);
}

.contradiction-notice {
  background: rgba(245, 158, 11, 0.1);
  border: 1px solid rgba(245, 158, 11, 0.3);
  border-radius: var(--radius-sm);
}

.check-label {
  color: var(--color-text-muted);
}

.no-issues-line {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 11px;
}

.issues-list {
  display: flex;
  flex-direction: column;
  gap: var(--space-xs);
}

.issues-header {
  font-size: 11px;
}

.issue-item {
  padding: var(--space-xs) var(--space-sm);
  border-radius: var(--radius-sm);
  background: #FFFFFF;
  overflow-x: auto;
}

.issue-json {
  font-size: 11px;
  margin: 0;
}

/* Translations Card */
.target-title-wrap {
  display: flex;
  align-items: center;
  gap: var(--space-sm);
}

.target-backend {
  font-weight: 700;
  font-size: 13px;
}

.pipeline-tag {
  font-size: 11px;
}

.query-block-wrap {
  width: 100%;
}

.trans-error-callout {
  display: flex;
  align-items: center;
  gap: var(--space-sm);
  padding: var(--space-sm) var(--space-md);
  border-radius: var(--radius-md);
  background: rgba(239, 68, 68, 0.12);
  border: 1px solid rgba(239, 68, 68, 0.35);
}

.trans-error-text {
  font-size: 12px;
}

.compat-wrap {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.compat-title {
  font-size: 10px;
}

/* Responsive */
@media (max-width: 1200px) {
  .status-cards-grid {
    grid-template-columns: repeat(2, 1fr);
  }

  .rule-workspace-grid {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 768px) {
  .status-cards-grid {
    grid-template-columns: 1fr;
  }
}
</style>
