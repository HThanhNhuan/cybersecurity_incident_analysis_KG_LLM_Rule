<script setup lang="ts">
import { computed } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { useSystemStore } from '@/stores/system';
import { useActiveInvestigationStore } from '@/stores/activeInvestigation';
import {
  Search,
  Bell,
  Menu,
  LayoutGrid,
  User,
  ArrowRight,
  Shield,
  Layers,
  X,
} from 'lucide-vue-next';

defineProps<{
  isMobileViewport: boolean;
}>();

const emit = defineEmits<{
  (e: 'open-command-palette'): void;
  (e: 'open-mobile-sidebar'): void;
}>();

const route = useRoute();
const router = useRouter();
const systemStore = useSystemStore();
const activeStore = useActiveInvestigationStore();

const isWorkspace = computed(() => route.path.startsWith('/workspace'));

const currentPageTitle = computed(() => {
  if (route.name === 'rules' || route.name === 'rule-detail') {
    return 'Rules';
  }
  if (route.name === 'generation-run-detail' || route.name === 'generation-runs') {
    return 'Generation Runs';
  }
  const meta = route.meta?.breadcrumb as string;
  if (!meta || meta === 'Analyst Workspace') return 'Dashboard';
  return meta;
});

const connectivityLabel = computed(() => {
  if (systemStore.isHealthStale && systemStore.connectivity === 'CONNECTED') {
    return 'Connected (Retained)';
  }
  switch (systemStore.connectivity) {
    case 'CONNECTED':
      return 'Connected (FastAPI)';
    case 'DEGRADED':
      return 'Degraded (FastAPI)';
    case 'DISCONNECTED':
    default:
      return 'Disconnected';
  }
});

const connectivityTitle = computed(() => {
  const base = connectivityLabel.value;
  if (systemStore.healthCapturedAt) {
    return `${base} — Last observed: ${systemStore.healthCapturedAt}`;
  }
  return base;
});

function handleActivityClick() {
  router.push('/activity');
}

function handleResumeInvestigation() {
  // Direct resume is only offered for a VERIFIED investigation (see template).
  router.push(activeStore.workspaceUrl);
}

function handleReviewContext() {
  router.push('/workspace');
}

function handleClearContext() {
  activeStore.clearActive();
}

const resolutionLabel = computed(() => {
  switch (activeStore.resolution) {
    case 'VERIFIED':
      return 'Verified';
    case 'VERIFYING':
      return 'Verifying…';
    case 'PARTIAL':
      return 'Partially verified';
    case 'INVALID':
      return 'Invalid context';
    case 'ERROR':
      return 'Verification failed';
    default:
      return 'Unverified';
  }
});
</script>

<template>
  <header class="app-header">
    <!-- Left Zone: Page Title & Breadcrumbs -->
    <div class="header-left">
      <button
        v-if="isMobileViewport"
        type="button"
        class="mobile-menu-btn"
        aria-label="Open Navigation Menu"
        @click="emit('open-mobile-sidebar')"
      >
        <Menu class="w-5 h-5" />
      </button>

      <div class="page-title-badge-block">
        <div class="page-title-icon-wrap" aria-hidden="true">
          <LayoutGrid class="w-5 h-5 text-violet" />
        </div>
        <div class="page-title-text-wrap">
          <div class="header-page-title">{{ currentPageTitle }}</div>
          <nav class="breadcrumbs-sub-nav" aria-label="Breadcrumb Trail">
            <span class="crumb-home" @click="router.push('/dashboard')">Home</span>
            <span class="crumb-sep">></span>
            <template v-if="route.name === 'generation-run-detail'">
              <span class="crumb-mid" @click="router.push('/generation-runs')">Generation Runs</span>
              <span class="crumb-sep">></span>
              <span class="crumb-curr">Run Detail</span>
            </template>
            <template v-else-if="route.name === 'research-trace-detail'">
              <span class="crumb-mid" @click="router.push('/generation-runs')">Generation Runs</span>
              <span class="crumb-sep">></span>
              <span
                v-if="route.params.runId"
                class="crumb-mid"
                @click="router.push(`/generation-runs/${encodeURIComponent(String(route.params.runId))}`)"
              >
                Run Detail
              </span>
              <span v-if="route.params.runId" class="crumb-sep">></span>
              <span class="crumb-curr">12-Stage Research Trace</span>
            </template>
            <template v-else-if="route.name === 'rule-detail'">
              <span class="crumb-mid" @click="router.push('/rules')">Sigma Rules</span>
              <span class="crumb-sep">></span>
              <span class="crumb-curr">Rule Detail</span>
            </template>
            <template v-else-if="route.name === 'tickets'">
              <span class="crumb-curr">Tickets</span>
            </template>
            <template v-else-if="route.name === 'cases'">
              <span class="crumb-curr">Benchmark Cases</span>
            </template>
            <template v-else>
              <span class="crumb-curr">{{ currentPageTitle }}</span>
            </template>
          </nav>
        </div>
      </div>
    </div>

    <!-- Center Zone: Command Palette & Active Investigation Context -->
    <div class="header-center">
      <!-- Active Investigation Context Banner (Persistent Across Navigation) -->
      <div
        class="active-investigation-badge"
        :class="[
          { 'has-context': activeStore.hasHints },
          `state-${activeStore.resolution.toLowerCase()}`,
        ]"
        role="group"
        aria-label="Active Investigation Context"
      >
        <template v-if="activeStore.hasHints">
          <span class="context-state-label font-mono" data-testid="header-resolution">{{ resolutionLabel }}</span>
          <div class="context-text-block">
            <span v-if="!isWorkspace" class="context-title" :title="activeStore.displayTitle">{{ activeStore.displayTitle }}</span>
            <span v-else class="context-title ws-compact-title">Active Workspace</span>
            <span v-if="activeStore.facts.ticketBusinessId || activeStore.hints.ticketId" class="context-pill font-mono">#{{ activeStore.facts.ticketBusinessId || activeStore.hints.ticketId }}</span>
            <span v-if="!isWorkspace && activeStore.isVerified && activeStore.facts.generationArchitecture" class="arch-pill provider-pill font-mono" title="Architecture">{{ activeStore.facts.generationArchitecture }}</span>
          </div>
          <button
            v-if="activeStore.isVerified && !isWorkspace"
            type="button"
            class="context-action-btn"
            title="Resume verified investigation"
            @click="handleResumeInvestigation"
          >
            <span>Resume</span>
            <ArrowRight class="w-3.5 h-3.5" aria-hidden="true" />
          </button>
          <button
            v-else-if="!isWorkspace"
            type="button"
            class="context-action-btn"
            title="Review or select an investigation"
            @click="handleReviewContext"
          >
            <span>Review</span>
            <ArrowRight class="w-3.5 h-3.5" aria-hidden="true" />
          </button>
          <button
            type="button"
            class="context-clear-btn"
            title="Clear active investigation context"
            aria-label="Clear active investigation context"
            @click="handleClearContext"
          >
            <X class="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        </template>
        <template v-else>
          <span class="idle-label font-mono">No active investigation</span>
        </template>
      </div>

      <!-- Quick Search Trigger -->
      <button
        type="button"
        class="command-palette-trigger"
        aria-label="Open Command Palette (Ctrl+K)"
        @click="emit('open-command-palette')"
      >
        <div class="search-icon-wrap">
          <Search class="search-icon" aria-hidden="true" />
        </div>
        <span class="search-placeholder">Search tickets, rules, runs...</span>
        <kbd class="shortcut-pill font-mono">
          <span class="cmd-symbol">⌘</span> K
        </kbd>
      </button>
    </div>

    <!-- Right Zone: Activity & System Connectivity & Avatar -->
    <div class="header-right">
      <!-- Notification / Activity Shortcut with Counter Badge -->
      <button
        type="button"
        class="icon-action-btn bell-action-btn"
        aria-label="Operational Activity Feed"
        title="Operational Activity Feed & Notifications"
        @click="handleActivityClick"
      >
        <Bell class="action-icon text-violet" aria-hidden="true" />
      </button>

      <!-- Connectivity Indicator -->
      <div
        class="connectivity-pill"
        :class="systemStore.connectivity.toLowerCase()"
        :title="connectivityTitle"
        role="status"
        aria-live="polite"
      >
        <span class="status-dot pulse-indicator"></span>
        <span class="status-text font-mono">{{ connectivityLabel }}</span>
      </div>

      <!-- Analyst Avatar -->
      <div class="analyst-avatar" title="Security Analyst / Thesis Evaluator">
        <User class="w-4 h-4 text-cyan" />
      </div>
    </div>
  </header>
</template>

<style scoped>
.app-header {
  height: var(--header-height);
  position: sticky;
  top: 0;
  z-index: var(--z-header);
  background: var(--color-surface, #FFFFFF);
  border-bottom: 1px solid var(--color-border, #DCE3F5);
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 var(--space-xl);
  gap: var(--space-md);
  transition: height var(--transition-fast);
}

/* Left */
.header-left {
  display: flex;
  align-items: center;
  gap: var(--space-sm);
  min-width: 0;
  flex-shrink: 0;
}

.mobile-menu-btn {
  min-width: 44px;
  min-height: 44px;
  display: flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--radius-sm);
  color: var(--text-secondary);
  background: transparent;
  border: 1px solid transparent;
  flex-shrink: 0;
  cursor: pointer;
}

.mobile-menu-btn:hover {
  background: var(--bg-secondary);
  color: var(--text-primary);
  border-color: var(--border-subtle);
}

.mobile-menu-btn:focus-visible {
  outline: 2px solid var(--accent-primary);
  outline-offset: 2px;
}

.page-title-badge-block {
  display: flex;
  align-items: center;
  gap: var(--space-sm);
}

.page-title-icon-wrap {
  width: 32px;
  height: 32px;
  border-radius: var(--radius-sm);
  background: rgba(37, 99, 235, 0.10);
  border: 1px solid rgba(37, 99, 235, 0.35);
  display: flex;
  align-items: center;
  justify-content: center;
}

.page-title-icon-wrap svg {
  color: var(--accent-primary, #2563EB) !important;
}

.page-title-text-wrap {
  display: flex;
  flex-direction: column;
}

.header-page-title {
  font-size: 16px;
  font-weight: 800;
  color: var(--text-primary, #0B1D43);
  line-height: 1.2;
}

.breadcrumbs-sub-nav {
  display: flex;
  align-items: center;
  gap: 5px;
  font-size: 11px;
  color: var(--text-muted);
}

.crumb-home,
.crumb-mid {
  color: var(--text-muted);
  cursor: pointer;
  transition: color var(--transition-fast);
}

.crumb-home:hover,
.crumb-mid:hover {
  color: var(--accent-primary);
}

.crumb-sep {
  color: var(--border-strong);
  font-size: 10px;
}

.crumb-curr {
  color: var(--accent-primary);
  font-weight: 600;
}

/* Center */
.header-center {
  flex: 1;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: var(--space-md);
  min-width: 0;
  max-width: 780px;
}

/* Active Investigation Context Banner */
.active-investigation-badge {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 4px 10px;
  border-radius: var(--radius-full);
  background: var(--bg-secondary);
  border: 1px solid var(--border-subtle);
  font-size: 11.5px;
  transition: all var(--transition-fast);
  white-space: nowrap;
}

.active-investigation-badge.has-context {
  background: var(--bg-surface);
  border-color: var(--border-strong);
}

.active-investigation-badge.state-verified {
  border-color: rgba(16, 185, 129, 0.45);
  background: rgba(16, 185, 129, 0.10);
}

.active-investigation-badge.state-verified .context-state-label {
  color: #047857;
  border-color: rgba(16, 185, 129, 0.45);
  background: rgba(16, 185, 129, 0.15);
}

.active-investigation-badge.state-invalid,
.active-investigation-badge.state-error {
  border-color: rgba(239, 68, 68, 0.45);
  background: rgba(239, 68, 68, 0.10);
}

.active-investigation-badge.state-invalid .context-state-label,
.active-investigation-badge.state-error .context-state-label {
  color: #B91C1C;
  border-color: rgba(239, 68, 68, 0.45);
  background: rgba(239, 68, 68, 0.15);
}

.active-investigation-badge.state-partial,
.active-investigation-badge.state-verifying {
  border-color: rgba(245, 158, 11, 0.45);
  background: rgba(245, 158, 11, 0.10);
}

.active-investigation-badge.state-partial .context-state-label,
.active-investigation-badge.state-verifying .context-state-label {
  color: #B45309;
  border-color: rgba(245, 158, 11, 0.45);
  background: rgba(245, 158, 11, 0.15);
}

/* Status is always conveyed with text, not color alone */
.context-state-label {
  font-size: 11px;
  font-weight: 700;
  color: var(--text-primary);
  padding: 1px 6px;
  border-radius: var(--radius-xs);
  border: 1px solid var(--border-subtle);
}

.context-text-block {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.context-title {
  color: var(--text-primary);
  font-weight: 600;
  max-width: 170px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.context-pill {
  font-size: 11.5px;
  padding: 1px 5px;
  border-radius: var(--radius-xs);
  background: var(--accent-subtle);
  border: 1px solid rgba(14, 165, 233, 0.35);
  color: var(--accent-primary);
  font-weight: 600;
}

.arch-pill,
.provider-pill {
  font-size: 11.5px;
  padding: 1px 5px;
  border-radius: var(--radius-xs);
  background: rgba(14, 165, 233, 0.08);
  border: 1px solid rgba(14, 165, 233, 0.30);
  color: var(--accent-primary);
  font-weight: 600;
}

.context-action-btn {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 10px;
  border-radius: var(--radius-full);
  background: var(--accent-subtle);
  border: 1px solid rgba(14, 165, 233, 0.40);
  color: var(--accent-primary);
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
  transition: all var(--transition-fast);
}

.context-action-btn:hover {
  background: rgba(14, 165, 233, 0.18);
  border-color: var(--accent-primary);
}

.context-action-btn:focus-visible,
.context-clear-btn:focus-visible {
  outline: 2px solid var(--accent-primary);
  outline-offset: 2px;
}

.context-clear-btn {
  color: var(--text-muted);
  background: transparent;
  border: none;
  cursor: pointer;
  display: flex;
  align-items: center;
  padding: 1px;
}

.context-clear-btn:hover {
  color: var(--status-danger);
}

.idle-label {
  font-size: 12px;
  color: var(--text-muted);
}

.command-palette-trigger {
  width: 220px;
  height: 34px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-xs);
  padding: 0 var(--space-sm);
  border-radius: var(--radius-full, 9999px);
  background: rgba(255, 255, 255, 0.75);
  border: 1px solid rgba(255, 255, 255, 0.90);
  color: var(--text-muted);
  font-size: 12px;
  transition: all var(--transition-fast);
  flex-shrink: 0;
  cursor: pointer;
}

.command-palette-trigger:hover {
  border-color: var(--accent-primary, #2563EB);
  color: var(--text-primary, #0B1D43);
  background: #FFFFFF;
}

.command-palette-trigger:focus-visible {
  outline: 2px solid var(--accent-primary, #2563EB);
  outline-offset: 2px;
}

.search-icon-wrap {
  display: flex;
  align-items: center;
  justify-content: center;
}

.search-icon {
  width: 14px;
  height: 14px;
  color: var(--accent-primary, #2563EB);
}

.search-placeholder {
  flex: 1;
  text-align: left;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.shortcut-pill {
  display: flex;
  align-items: center;
  gap: 2px;
  padding: 1px 5px;
  border-radius: var(--radius-xs);
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  color: var(--text-secondary);
  font-size: 10px;
  font-weight: 600;
}

/* Right */
.header-right {
  display: flex;
  align-items: center;
  gap: var(--space-md);
  flex-shrink: 0;
}

.icon-action-btn {
  position: relative;
  width: 36px;
  height: 36px;
  display: flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--radius-full, 9999px);
  color: var(--text-secondary);
  background: rgba(255, 255, 255, 0.75);
  border: 1px solid rgba(255, 255, 255, 0.90);
  transition: all var(--transition-fast);
  cursor: pointer;
}

.icon-action-btn:hover {
  background: #FFFFFF;
  border-color: var(--accent-primary, #2563EB);
  color: var(--accent-primary, #2563EB);
}

.icon-action-btn:focus-visible {
  outline: 2px solid var(--accent-primary, #2563EB);
  outline-offset: 2px;
}

.action-icon {
  width: 18px;
  height: 18px;
  color: var(--accent-primary, #2563EB);
}

.connectivity-pill {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  border-radius: var(--radius-full);
  background: var(--bg-secondary);
  border: 1px solid var(--border-subtle);
  font-size: 11px;
}

.status-dot {
  width: 8px;
  height: 8px;
  border-radius: var(--radius-full);
}

.connectivity-pill.connected .status-dot {
  background: var(--status-success);
}

.connectivity-pill.connected {
  border-color: rgba(16, 185, 129, 0.35);
  color: #047857;
  background: rgba(16, 185, 129, 0.08);
}

.connectivity-pill.degraded .status-dot {
  background: var(--status-warning);
}

.connectivity-pill.degraded {
  border-color: rgba(245, 158, 11, 0.35);
  color: #B45309;
  background: rgba(245, 158, 11, 0.08);
}

.connectivity-pill.disconnected .status-dot {
  background: var(--status-danger);
}

.connectivity-pill.disconnected {
  border-color: rgba(239, 68, 68, 0.35);
  color: #B91C1C;
  background: rgba(239, 68, 68, 0.08);
}

.analyst-avatar {
  width: 34px;
  height: 34px;
  border-radius: var(--radius-full);
  background: rgba(255, 255, 255, 0.75);
  display: flex;
  align-items: center;
  justify-content: center;
  border: 1px solid rgba(255, 255, 255, 0.90);
  color: var(--accent-primary, #2563EB);
  cursor: pointer;
  transition: all var(--transition-fast);
}

.analyst-avatar:hover {
  background: #FFFFFF;
  border-color: var(--accent-primary, #2563EB);
}

@media (max-width: 1279px) {
  .app-header {
    height: var(--header-height-tablet, 64px);
  }
  .command-palette-trigger {
    width: auto;
    padding: 0 var(--space-xs);
  }
  .command-palette-trigger .search-placeholder {
    display: none;
  }
  .active-investigation-badge .context-title {
    max-width: 100px;
  }
}

@media (max-width: 767px) {
  .app-header {
    height: var(--header-height-mobile, 56px);
    padding: 0 var(--space-md);
  }
  .connectivity-pill .status-text {
    display: none;
  }
  .active-investigation-badge .arch-pill,
  .active-investigation-badge .provider-pill {
    display: none;
  }
  .command-palette-trigger {
    display: none;
  }
  .icon-action-btn {
    min-width: 44px;
    min-height: 44px;
  }
}

@media (max-width: 640px) {
  .app-header {
    padding: 0 10px;
    gap: 6px;
  }
  .page-title-badge-block .page-title-icon-wrap {
    display: none;
  }
  .breadcrumbs-sub-nav {
    display: none;
  }
  .header-page-title {
    font-size: 14px;
  }
  .header-center {
    gap: 4px;
  }
  .active-investigation-badge {
    padding: 2px 8px;
    font-size: 11px;
    max-width: 190px;
  }
  .active-investigation-badge .context-title {
    max-width: 80px;
  }
  .header-right {
    gap: 6px;
  }
  .analyst-avatar {
    width: 32px;
    height: 32px;
  }
}

.ws-compact-title {
  color: var(--accent-primary);
  font-weight: 600;
  font-size: 12px;
}

@media (max-width: 480px) {
  .app-header {
    padding: 0 8px;
    gap: 4px;
  }
  .active-investigation-badge {
    max-width: 145px;
    padding: 2px 6px;
    gap: 4px;
  }
  .active-investigation-badge .context-title {
    display: none;
  }
  .active-investigation-badge .context-pill {
    font-size: 10px;
    padding: 1px 4px;
  }
  .context-state-label {
    font-size: 9.5px;
    padding: 1px 3px;
  }
  .context-action-btn {
    padding: 1px 6px;
    font-size: 11px;
  }
  .icon-action-btn {
    display: none;
  }
  .connectivity-pill {
    padding: 3px;
    background: transparent;
    border: none;
  }
  .analyst-avatar {
    width: 28px;
    height: 28px;
  }
}
</style>
