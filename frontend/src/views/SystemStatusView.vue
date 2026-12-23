<script setup lang="ts">
import { onMounted, computed, ref } from 'vue';
import {
  Settings,
  Shield,
  RefreshCw,
  Database,
  Cpu,
  GitBranch,
  Radio,
  Network,
  Search,
  CheckCircle2,
  AlertTriangle,
  FileCode,
  Layers,
  Info,
  Clock,
  Eye,
  X,
} from 'lucide-vue-next';

import { useSystemStore } from '@/stores/system';
import PageHero from '@/components/common/PageHero.vue';
import PanelCard from '@/components/common/PanelCard.vue';
import StatusBadge from '@/components/common/StatusBadge.vue';
import LoadingSkeleton from '@/components/common/LoadingSkeleton.vue';
import ErrorPanel from '@/components/common/ErrorPanel.vue';
import SecondaryButton from '@/components/common/SecondaryButton.vue';
import TechnicalDrawer from '@/components/common/TechnicalDrawer.vue';
import CodeViewer from '@/components/common/CodeViewer.vue';

const systemStore = useSystemStore();

const isDrawerOpen = ref(false);
const selectedComponentKey = ref<string | null>(null);

onMounted(() => {
  if (!systemStore.health && !systemStore.healthLoading) {
    systemStore.loadHealth();
  }
  if (!systemStore.capabilities && !systemStore.capabilitiesLoading) {
    systemStore.loadCapabilities();
  }
});

const isRefreshing = computed(() => {
  return systemStore.healthLoading || systemStore.capabilitiesLoading;
});

const COMPONENT_LABELS: Record<string, { label: string; icon: any }> = {
  retrieval: { label: 'Hybrid Retrieval Engine', icon: Search },
  knowledge_graph: { label: 'CTI Knowledge Graph', icon: Network },
  grounding_adapter: { label: 'Telemetry Grounding Adapter', icon: Layers },
  llm_drafting: { label: 'LLM Drafting Provider', icon: Cpu },
  webhooks: { label: 'Outbound SIEM Webhooks', icon: Radio },
};

function getComponentLabel(key: string): string {
  return COMPONENT_LABELS[key]?.label ?? key;
}

function getComponentIcon(key: string): any {
  return COMPONENT_LABELS[key]?.icon ?? Cpu;
}

function getComponentDisplayStatus(key: string, status: string | undefined): string {
  if (!status) return 'UNKNOWN';
  if (/secret|token|password|key|auth|bearer/i.test(key) || /secret|token|password|key|auth|bearer/i.test(status)) {
    return 'SECRET_REDACTED';
  }
  if (status === 'AVAILABLE_CONTROLLED') return 'AVAILABLE_CONTROLLED';
  return status;
}

function getComponentHelper(key: string, status: string | undefined): string {
  if (/secret|token|password|key|auth|bearer/i.test(key) || (status && /secret|token|password|key|auth|bearer/i.test(status))) {
    return 'Sensitive credential redacted for security';
  }
  if (key === 'llm_drafting' && status === 'AVAILABLE_CONTROLLED') {
    return 'Controlled Deterministic (Bounded process telemetry)';
  }
  switch (status) {
    case 'AVAILABLE':
      return 'Operational in active runtime';
    case 'AVAILABLE_CONTROLLED':
      return 'Controlled Deterministic provider active';
    case 'LIMITED':
      return 'Configuration constraints apply';
    case 'NOT_CONFIGURED':
      return 'Adapter environment unconfigured';
    case 'DISABLED':
      return 'Adapter disabled by policy';
    default:
      return 'Status unverified';
  }
}

function openDiagnosticDrawer(key: string) {
  selectedComponentKey.value = key;
  isDrawerOpen.value = true;
}

function closeDiagnosticDrawer() {
  isDrawerOpen.value = false;
  selectedComponentKey.value = null;
}

const selectedComponentStatus = computed(() => {
  if (!selectedComponentKey.value || !systemStore.capabilities?.components) return 'UNKNOWN';
  return String(systemStore.capabilities.components[selectedComponentKey.value] ?? 'UNKNOWN');
});

const redactedCapabilitiesJson = computed(() => {
  if (!systemStore.capabilities) return '{\n  "status": "UNAVAILABLE"\n}';
  const clone = JSON.parse(JSON.stringify(systemStore.capabilities));
  // Security protection: ensure no secrets are exposed
  const redact = (obj: any) => {
    if (!obj || typeof obj !== 'object') return;
    for (const k of Object.keys(obj)) {
      if (/secret|token|password|key|auth/i.test(k) && typeof obj[k] === 'string') {
        obj[k] = 'SECRET_REDACTED';
      } else if (typeof obj[k] === 'object') {
        redact(obj[k]);
      }
    }
  };
  redact(clone);
  return JSON.stringify(clone, null, 2);
});

function formatObservationTime(isoString: string | null): string {
  if (!isoString) return '—';
  try {
    const d = new Date(isoString);
    return d.toISOString().replace('T', ' ').substring(0, 19) + ' UTC';
  } catch {
    return isoString;
  }
}

const alertTitle = computed(() => {
  if (systemStore.isDatabaseError) {
    const statusPart = systemStore.healthStatusCode === 503
      ? ' (HTTP 503)'
      : (systemStore.healthStatusCode && systemStore.healthStatusCode >= 400 ? ` (HTTP ${systemStore.healthStatusCode})` : '');
    return `CRITICAL HEALTH ALERT: SQLite Database Unavailable${statusPart}`;
  }
  if (systemStore.isTimeoutError) {
    return 'GATEWAY TIMEOUT: Health Probe Timed Out';
  }
  if (systemStore.healthStatusCode) {
    return `HEALTH PROBE FAILED: HTTP ${systemStore.healthStatusCode} Response`;
  }
  return `GATEWAY UNREACHABLE: Network error connecting to ${systemStore.gatewayOrigin}`;
});

const alertDescription = computed(() => {
  if (systemStore.healthError) {
    return systemStore.healthError;
  }
  if (systemStore.health && systemStore.health.database !== 'CONNECTED') {
    return 'Could not execute SELECT 1 against SQLite store at data/app.db. Database connection degraded.';
  }
  return 'Gateway health status could not be verified.';
});
</script>

<template>
  <div class="system-status-view view-container">
    <PageHero
      eyebrow="RUNTIME ARCHITECTURE & DIAGNOSTICS"
      title="System Status & Runtime Diagnostics"
      subtitle="Read-only inspection of application health, runtime adapters, and research checkpoints."
      :icon="Settings"
    >
      <template #metadata>
        <div class="hero-badge-group">
          <div class="hero-badge" data-testid="b10-gateway-badge">
            <span class="badge-label font-mono">GATEWAY</span>
            <span class="badge-value text-emerald font-mono">{{ systemStore.gatewayOrigin }}</span>
          </div>
          <div class="hero-badge" data-testid="b10-checkpoint-badge">
            <span class="badge-label font-mono">CHECKPOINT</span>
            <span class="badge-value text-cyan font-mono">{{ systemStore.health?.research_checkpoint ?? '—' }}</span>
          </div>
          <div class="hero-badge" data-testid="b10-baseline-badge">
            <span class="badge-label font-mono">APP BASELINE</span>
            <span class="badge-value text-violet font-mono">{{ systemStore.health?.app_checkpoint ?? '—' }}</span>
          </div>
        </div>
      </template>

      <template #actions>
        <SecondaryButton
          :icon="RefreshCw"
          :disabled="isRefreshing"
          aria-label="Run System Health Probe"
          data-testid="b10-health-probe-btn"
          @click="systemStore.refreshSystem()"
        >
          Run Health Probe
        </SecondaryButton>
      </template>
    </PageHero>

    <!-- Critical Health Alert Banner if DB or Health Unavailable (Blueprint §6) -->
    <div
      v-if="systemStore.healthError || (systemStore.health && systemStore.health.database !== 'CONNECTED')"
      class="health-alert-banner glass-panel"
      role="alert"
      data-testid="b10-critical-alert"
    >
      <AlertTriangle class="w-5 h-5 text-error flex-shrink-0" />
      <div class="alert-content">
        <span class="alert-title font-semibold text-error">
          {{ alertTitle }}
        </span>
        <span class="alert-desc text-xs text-dim">
          {{ alertDescription }}
        </span>
      </div>
      <button
        type="button"
        class="alert-retry-btn font-mono text-xs"
        @click="systemStore.loadHealth()"
      >
        Retry Probe
      </button>
    </div>

    <!-- Overall Connectivity & Quick Health Cards -->
    <div class="health-summary-grid" data-testid="b10-summary-grid">
      <!-- Connectivity -->
      <div class="summary-card glass-panel" data-testid="b10-connectivity-card">
        <div class="summary-header">
          <span class="summary-label">System Connectivity</span>
          <span class="status-dot" :class="systemStore.connectivity.toLowerCase()"></span>
        </div>
        <span
          class="summary-value font-mono"
          :class="{
            'text-success': systemStore.connectivity === 'CONNECTED',
            'text-warning': systemStore.connectivity === 'DEGRADED',
            'text-error': systemStore.connectivity === 'DISCONNECTED',
          }"
        >
          {{ systemStore.connectivity }}
        </span>
        <span class="summary-sub text-dim">
          {{
            systemStore.connectivity === 'CONNECTED'
              ? 'FastAPI reachable & database connected'
              : systemStore.connectivity === 'DEGRADED'
              ? 'Connectivity degraded (database lock or partial response)'
              : 'Database unreachable or locked'
          }}
        </span>
      </div>

      <!-- Database -->
      <div class="summary-card glass-panel" data-testid="b10-database-card">
        <div class="summary-header">
          <span class="summary-label">SQLite Database</span>
          <Database class="w-4 h-4 text-cyan" />
        </div>
        <span class="summary-value font-mono text-cyan">
          {{ systemStore.health?.database ?? (systemStore.healthLoading ? 'PROBING…' : 'DISCONNECTED') }}
        </span>
        <span class="summary-sub text-dim">Local store: data/app.db</span>
      </div>

      <!-- Research Invariant Checkpoint -->
      <div class="summary-card glass-panel" data-testid="b10-research-checkpoint-card">
        <div class="summary-header">
          <span class="summary-label">Research Checkpoint</span>
          <GitBranch class="w-4 h-4 text-cyan" />
        </div>
        <span class="summary-value font-mono text-cyan">
          {{ systemStore.health?.research_checkpoint ?? '—' }}
        </span>
        <span class="summary-sub text-dim">Frozen research baseline</span>
      </div>

      <!-- App Checkpoint -->
      <div class="summary-card glass-panel" data-testid="b10-app-checkpoint-card">
        <div class="summary-header">
          <span class="summary-label">Application Baseline</span>
          <GitBranch class="w-4 h-4 text-violet" />
        </div>
        <span class="summary-value font-mono text-violet">
          {{ systemStore.health?.app_checkpoint ?? '—' }}
        </span>
        <span class="summary-sub text-dim">Persistence / API baseline</span>
      </div>
    </div>

    <!-- Section 1: Detailed Health Inspection Panel -->
    <section class="section-container" aria-label="Health Inspection Panel">
      <PanelCard
        title="Application Health Probe"
        subtitle="Authoritative response from GET /api/v1/health"
        :icon="Shield"
      >
        <!-- Health Error Isolation (when no previous observation exists) -->
        <div v-if="systemStore.healthError && !systemStore.health" class="health-error-wrap">
          <ErrorPanel
            title="Health Check Failed"
            :error="systemStore.healthError"
            retryable
            @retry="systemStore.loadHealth()"
          />
        </div>

        <!-- Health Loading Skeleton -->
        <div v-else-if="systemStore.healthLoading && !systemStore.health" class="health-loading">
          <LoadingSkeleton variant="card" />
        </div>

        <!-- Health Data Matrix (rendered when health exists, preserves stale observation if error occurred) -->
        <div v-else-if="systemStore.health" class="health-matrix" data-testid="b10-health-matrix">
          <div v-if="systemStore.healthError" class="stale-refresh-warning font-mono text-xs text-amber mb-2" data-testid="b10-stale-warning">
            ⚠️ Last health refresh failed: {{ systemStore.healthError }}. Retaining previous observation.
          </div>
          <div class="matrix-row">
            <span class="matrix-label">Application Name</span>
            <span class="matrix-value font-semibold">{{ systemStore.health.application }}</span>
          </div>

          <div class="matrix-row">
            <span class="matrix-label">API Version</span>
            <span class="matrix-value font-mono text-cyan">{{ systemStore.health.api_version }}</span>
          </div>

          <div class="matrix-row">
            <span class="matrix-label">Health Status</span>
            <div class="matrix-value">
              <StatusBadge :status="systemStore.health.status" size="sm" />
            </div>
          </div>

          <div class="matrix-row">
            <span class="matrix-label">Database Connection</span>
            <div class="matrix-value">
              <StatusBadge :status="systemStore.health.database" size="sm" />
            </div>
          </div>

          <div class="matrix-row">
            <span class="matrix-label">Research Baseline Checkpoint</span>
            <div class="matrix-value-group">
              <span class="matrix-value font-mono text-cyan">{{ systemStore.health.research_checkpoint }}</span>
              <span class="matrix-helper text-dim">Frozen research baseline</span>
            </div>
          </div>

          <div class="matrix-row">
            <span class="matrix-label">App Persistence Checkpoint</span>
            <div class="matrix-value-group">
              <span class="matrix-value font-mono text-violet">{{ systemStore.health.app_checkpoint }}</span>
              <span class="matrix-helper text-dim">Persistence/API baseline</span>
            </div>
          </div>

          <div class="matrix-row">
            <span class="matrix-label">Frozen Demo Cases</span>
            <div class="matrix-value-group">
              <StatusBadge :status="systemStore.health.frozen_demo_available ? 'AVAILABLE' : 'UNAVAILABLE'" size="sm" />
              <span class="matrix-helper text-dim">Authoritative Benchmark Cases (Cases 01, 02, 03)</span>
            </div>
          </div>

          <!-- Temporal Observation Integrity Chips (§2.2) -->
          <div class="matrix-observation-bar font-mono text-xs">
            <div class="obs-item">
              <span class="obs-label text-dim">OBSERVATION TYPE:</span>
              <span class="obs-val text-cyan">HOST_LIVE_OBSERVATION</span>
            </div>
            <div class="obs-item">
              <span class="obs-label text-dim">ENDPOINT:</span>
              <span class="obs-val">GET /api/v1/health</span>
            </div>
            <div class="obs-item">
              <span class="obs-label text-dim">CAPTURED AT:</span>
              <span class="obs-val">{{ formatObservationTime(systemStore.healthCapturedAt) }}</span>
            </div>
            <div class="obs-item">
              <span class="obs-label text-dim">FRESHNESS:</span>
              <span
                class="obs-val font-semibold"
                :class="systemStore.isHealthStale ? 'text-amber' : 'text-emerald'"
              >
                {{ systemStore.isHealthStale ? 'STALE_RETAINED' : 'FRESH_OBSERVATION' }}
              </span>
            </div>
          </div>
        </div>
      </PanelCard>
    </section>

    <!-- Section 2: Core Capabilities Grid -->
    <section class="section-container" aria-label="Core Capabilities">
      <div class="section-header-row">
        <div>
          <h2 class="section-heading">Core Pipeline Capabilities</h2>
          <p class="section-desc">
            Runtime capabilities reported by <code>GET /api/v1/capabilities</code> reflecting current application and adapter states.
          </p>
        </div>
        <div v-if="systemStore.capabilitiesCapturedAt" class="obs-badge font-mono text-xs text-dim">
          <span>PROBED: {{ formatObservationTime(systemStore.capabilitiesCapturedAt) }}</span>
        </div>
      </div>

      <!-- Capabilities Error Isolation (preserve stale data if previously loaded) -->
      <div v-if="systemStore.capabilitiesError && !systemStore.capabilities" class="capabilities-error-wrap">
        <ErrorPanel
          title="Capabilities Probe Failed"
          :error="systemStore.capabilitiesError"
          retryable
          @retry="systemStore.loadCapabilities()"
        />
      </div>

      <!-- Capabilities Loading -->
      <div v-else-if="systemStore.capabilitiesLoading && !systemStore.capabilities" class="capabilities-loading">
        <LoadingSkeleton variant="card" />
      </div>

      <div v-else-if="systemStore.capabilities" class="capabilities-grid" data-testid="b10-capabilities-grid">
        <div v-if="systemStore.capabilitiesError" class="stale-warning-banner glass-panel col-span-full">
          <AlertTriangle class="w-4 h-4 text-amber" />
          <span class="font-mono text-xs text-amber">
            Capabilities refresh failed; showing last known snapshot.
          </span>
        </div>
        <!-- Frozen Demo -->
        <div class="capability-card glass-panel" data-testid="b10-cap-frozen-demo">
          <div class="cap-header">
            <div class="cap-title-wrap">
              <Shield class="w-4 h-4 text-cyan" />
              <h3 class="cap-title">Frozen Demo</h3>
            </div>
            <StatusBadge :status="systemStore.capabilities.frozen_demo.status" size="sm" />
          </div>
          <p class="cap-desc">{{ systemStore.capabilities.frozen_demo.description }}</p>
        </div>

        <!-- Live Generation -->
        <div class="capability-card glass-panel" data-testid="b10-cap-live-gen">
          <div class="cap-header">
            <div class="cap-title-wrap">
              <Cpu class="w-4 h-4 text-violet" />
              <h3 class="cap-title">Live Generation</h3>
            </div>
            <StatusBadge :status="systemStore.capabilities.live_generation.status" size="sm" />
          </div>
          <p class="cap-desc">{{ systemStore.capabilities.live_generation.description }}</p>
        </div>

        <!-- Replay -->
        <div class="capability-card glass-panel" data-testid="b10-cap-replay">
          <div class="cap-header">
            <div class="cap-title-wrap">
              <FileCode class="w-4 h-4 text-teal" />
              <h3 class="cap-title">Telemetry Replay</h3>
            </div>
            <StatusBadge :status="systemStore.capabilities.replay.status" size="sm" />
          </div>
          <p class="cap-desc">{{ systemStore.capabilities.replay.description }}</p>
        </div>

        <!-- Controlled Evaluation -->
        <div class="capability-card glass-panel" data-testid="b10-cap-eval">
          <div class="cap-header">
            <div class="cap-title-wrap">
              <CheckCircle2 class="w-4 h-4 text-cyan" />
              <h3 class="cap-title">Controlled Evaluation</h3>
            </div>
            <StatusBadge :status="systemStore.capabilities.controlled_evaluation.status" size="sm" />
          </div>
          <p class="cap-desc">{{ systemStore.capabilities.controlled_evaluation.description }}</p>
          <div v-if="systemStore.capabilities.controlled_evaluation.scope" class="cap-scope font-mono text-dim">
            Scope: {{ systemStore.capabilities.controlled_evaluation.scope }}
          </div>
        </div>
      </div>
    </section>

    <!-- Section 3: Component Adapter Matrix (Clickable Rows -> Drawer) -->
    <section v-if="systemStore.capabilities?.components" class="section-container" aria-label="Component Adapters">
      <div class="section-header-row">
        <div>
          <h2 class="section-heading">Runtime Component Adapters</h2>
          <p class="section-desc">
            Operational status of individual pipeline subsystems. Select any row to inspect deep diagnostic telemetry in the Technical Drawer.
          </p>
        </div>
      </div>

      <div class="components-matrix glass-panel" data-testid="b10-components-matrix">
        <div
          v-for="(status, compKey) in systemStore.capabilities.components"
          :key="compKey"
          class="component-row"
          :data-testid="`b10-comp-row-${compKey}`"
          role="button"
          tabindex="0"
          :aria-label="`Inspect ${getComponentLabel(String(compKey))} diagnostics`"
          @click="openDiagnosticDrawer(String(compKey))"
          @keydown.enter="openDiagnosticDrawer(String(compKey))"
        >
          <div class="comp-info">
            <component :is="getComponentIcon(String(compKey))" class="w-5 h-5 text-cyan flex-shrink-0" />
            <div class="comp-text">
              <span class="comp-name font-semibold">{{ getComponentLabel(String(compKey)) }}</span>
              <span class="comp-key font-mono text-dim">{{ compKey }}</span>
            </div>
          </div>

          <div class="comp-meta">
            <span class="comp-helper text-dim">{{ getComponentHelper(String(compKey), String(status)) }}</span>
            <div class="comp-status-badge">
              <StatusBadge :status="getComponentDisplayStatus(String(compKey), String(status))" size="sm" />
            </div>
            <Eye class="w-4 h-4 text-dim comp-inspect-icon" />
          </div>
        </div>
      </div>
    </section>

    <!-- Section 4: Technical Diagnostic Drawer (Blueprint §4.6) -->
    <TechnicalDrawer
      :is-open="isDrawerOpen"
      :title="`Runtime Adapter — ${selectedComponentKey ? getComponentLabel(selectedComponentKey) : 'Diagnostic'}`"
      subtitle="Deep diagnostic telemetry, adapter invariants, and verified response schema"
      @close="closeDiagnosticDrawer"
      @update:is-open="isDrawerOpen = $event"
    >
      <div v-if="selectedComponentKey" class="diagnostic-drawer-body p-4 flex flex-col gap-4">
        <!-- Component Header Summary -->
        <div class="diag-header-card glass-panel">
          <div class="diag-header-row">
            <div class="flex items-center gap-2">
              <component :is="getComponentIcon(selectedComponentKey)" class="w-5 h-5 text-cyan" />
              <span class="font-mono text-sm font-semibold text-cyan">{{ selectedComponentKey }}</span>
            </div>
            <StatusBadge :status="getComponentDisplayStatus(selectedComponentKey, selectedComponentStatus)" size="sm" />
          </div>
          <p class="text-xs text-dim mt-2">
            {{ getComponentHelper(selectedComponentKey, selectedComponentStatus) }}
          </p>
        </div>

        <!-- Telemetry Invariants & Specifications (§4.6) -->
        <div class="diag-specs-card glass-panel">
          <h4 class="specs-title font-mono text-xs text-dim">TELEMETRY INVARIANTS & POLICIES</h4>
          <div class="specs-grid">
            <div class="spec-row">
              <span class="spec-label">Execution Policy</span>
              <span class="spec-val font-mono text-xs">
                {{ systemStore.capabilities?.live_generation?.execution_policy || 'NOT_RECORDED' }}
              </span>
            </div>
            <div class="spec-row">
              <span class="spec-label">Live LLM Readiness</span>
              <span class="spec-val font-mono text-xs text-cyan">
                {{ systemStore.capabilities?.live_generation?.readiness_state || 'NOT_RECORDED' }}
              </span>
            </div>
            <div class="spec-row">
              <span class="spec-label">Host Telemetry Metrics</span>
              <span class="spec-val font-mono text-xs text-dim">NOT_RECORDED (No Host Telemetry Source)</span>
            </div>
            <div class="spec-row">
              <span class="spec-label">Repository Invariant</span>
              <span class="spec-val font-mono text-xs text-cyan">
                {{ systemStore.health?.research_checkpoint ?? 'NOT_RECORDED' }} (Application-reported SHA)
              </span>
            </div>
            <div class="spec-row">
              <span class="spec-label">Observation Source</span>
              <span class="spec-val font-mono text-xs">GET /api/v1/capabilities</span>
            </div>
            <div class="spec-row">
              <span class="spec-label">Captured Timestamp</span>
              <span class="spec-val font-mono text-xs text-dim">
                {{ formatObservationTime(systemStore.capabilitiesCapturedAt) }}
              </span>
            </div>
          </div>
        </div>

        <!-- Formatted Capabilities JSON Viewer (Secret Redacted) -->
        <div class="diag-json-section">
          <div class="json-header-row">
            <span class="font-mono text-xs text-dim">CAPABILITIES PAYLOAD (REDACTED)</span>
            <span class="font-mono text-xs text-cyan">application/json</span>
          </div>
          <CodeViewer
            :content="redactedCapabilitiesJson"
            language="json"
            file-name="capabilities.json"
            :copyable="true"
            :downloadable="true"
            download-name="capabilities-diagnostics.json"
          />
        </div>

        <!-- Drawer Actions -->
        <div class="diag-drawer-actions">
          <SecondaryButton
            aria-label="Close Diagnostic Drawer"
            @click="closeDiagnosticDrawer"
          >
            Close Drawer
          </SecondaryButton>
        </div>
      </div>
    </TechnicalDrawer>
  </div>
</template>

<style scoped>
.system-status-view {
  display: flex;
  flex-direction: column;
  gap: var(--space-xl);
}

/* Critical Health Alert Banner */
.health-alert-banner {
  display: flex;
  align-items: center;
  gap: var(--space-md);
  padding: var(--space-md) var(--space-lg);
  border: 1px solid var(--color-status-error, #dc2626);
  background: rgba(220, 38, 38, 0.08);
  border-radius: var(--radius-md);
}

.alert-content {
  display: flex;
  flex-direction: column;
  gap: 2px;
  flex: 1;
}

.alert-retry-btn {
  padding: 6px 12px;
  border-radius: var(--radius-sm);
  background: rgba(220, 38, 38, 0.15);
  border: 1px solid var(--color-status-error, #dc2626);
  color: var(--color-status-error, #dc2626);
  cursor: pointer;
  font-weight: 600;
  transition: all var(--transition-fast);
}

.alert-retry-btn:hover {
  background: rgba(220, 38, 38, 0.25);
}

/* Summary Grid */
.health-summary-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: var(--space-lg);
}

.summary-card {
  padding: var(--space-lg);
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.summary-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.summary-label {
  font-size: 12px;
  font-weight: 500;
  color: var(--color-text-muted);
}

.summary-value {
  font-size: 18px;
  font-weight: 700;
}

.summary-sub {
  font-size: 11px;
  margin-top: 2px;
}

.status-dot {
  width: 8px;
  height: 8px;
  border-radius: var(--radius-full);
}

.status-dot.connected {
  background: var(--color-status-success);
  box-shadow: 0 0 8px var(--color-status-success);
}

.status-dot.degraded {
  background: var(--color-status-warning);
  box-shadow: 0 0 8px var(--color-status-warning);
}

.status-dot.disconnected {
  background: var(--color-status-error);
  box-shadow: 0 0 8px var(--color-status-error);
}

/* Section Containers */
.section-container {
  display: flex;
  flex-direction: column;
  gap: var(--space-sm);
}

.section-header-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-md);
  flex-wrap: wrap;
}

.section-heading {
  font-size: 16px;
  font-weight: 600;
  color: var(--color-text-primary);
  margin: 0;
}

.section-desc {
  font-size: 13px;
  color: var(--color-text-muted);
  margin-bottom: var(--space-sm);
  margin-top: 2px;
}

/* Health Matrix */
.health-matrix {
  display: flex;
  flex-direction: column;
  divide-y: 1px solid var(--border-default);
}

.matrix-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 10px 0;
  gap: var(--space-md);
}

.matrix-label {
  font-size: 13px;
  color: var(--color-text-secondary);
  font-weight: 500;
}

.matrix-value {
  font-size: 13px;
  color: var(--color-text-primary);
}

.matrix-value-group {
  display: flex;
  align-items: center;
  gap: var(--space-md);
}

.matrix-helper {
  font-size: 11px;
}

.matrix-observation-bar {
  display: flex;
  align-items: center;
  gap: var(--space-lg);
  flex-wrap: wrap;
  padding-top: 12px;
  margin-top: 6px;
  border-top: 1px dashed var(--border-default);
}

.obs-item {
  display: flex;
  align-items: center;
  gap: 6px;
}

.obs-label {
  font-size: 11px;
}

.obs-val {
  font-size: 11px;
}

/* Capabilities Grid */
.capabilities-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
  gap: var(--space-md);
}

.capability-card {
  padding: var(--space-md) var(--space-lg);
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.cap-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.cap-title-wrap {
  display: flex;
  align-items: center;
  gap: 8px;
}

.cap-title {
  font-size: 14px;
  font-weight: 600;
  color: var(--color-text-primary);
  margin: 0;
}

.cap-desc {
  font-size: 12px;
  color: var(--color-text-secondary);
  line-height: 1.5;
  margin: 0;
}

.cap-scope {
  font-size: 11px;
  margin-top: 4px;
}

/* Components Matrix */
.components-matrix {
  display: flex;
  flex-direction: column;
  padding: var(--space-sm) var(--space-lg);
}

.component-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 12px 0;
  border-bottom: 1px solid var(--border-default);
  gap: var(--space-md);
  cursor: pointer;
  transition: background var(--transition-fast);
}

.component-row:last-child {
  border-bottom: none;
}

.component-row:hover {
  background: rgba(148, 163, 184, 0.06);
}

.comp-info {
  display: flex;
  align-items: center;
  gap: var(--space-md);
}

.comp-text {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.comp-name {
  font-size: 13px;
  color: var(--color-text-primary);
}

.comp-key {
  font-size: 11px;
}

.comp-meta {
  display: flex;
  align-items: center;
  gap: var(--space-lg);
}

.comp-helper {
  font-size: 12px;
}

.comp-inspect-icon {
  opacity: 0.6;
  transition: opacity var(--transition-fast);
}

.component-row:hover .comp-inspect-icon {
  opacity: 1;
  color: var(--color-accent-cyan);
}

/* Diagnostic Drawer Content */
.diagnostic-drawer-body {
  display: flex;
  flex-direction: column;
  gap: var(--space-lg);
}

.diag-header-card,
.diag-specs-card {
  padding: var(--space-md);
  border-radius: var(--radius-md);
}

.diag-header-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.specs-title {
  margin-bottom: var(--space-sm);
}

.specs-grid {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.spec-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-md);
}

.spec-label {
  font-size: 12px;
  color: var(--color-text-secondary);
}

.spec-val {
  color: var(--color-text-primary);
}

.diag-json-section {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.json-header-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.diag-drawer-actions {
  display: flex;
  justify-content: flex-end;
  padding-top: var(--space-md);
  border-top: 1px solid var(--border-default);
}

.text-violet { color: var(--color-primary-violet); }
.text-cyan { color: var(--color-accent-cyan); }
.text-teal { color: var(--color-accent-teal); }
.text-dim { color: var(--color-text-dim); }
.text-success { color: var(--color-status-success); }
.text-warning { color: var(--color-status-warning); }
.text-error { color: var(--color-status-error); }

@media (max-width: 768px) {
  .comp-meta {
    flex-direction: column;
    align-items: flex-end;
    gap: 4px;
  }
  .matrix-row {
    flex-direction: column;
    align-items: flex-start;
    gap: 4px;
  }
  .matrix-observation-bar {
    flex-direction: column;
    align-items: flex-start;
    gap: 6px;
  }
}
</style>
