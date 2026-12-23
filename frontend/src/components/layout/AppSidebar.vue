<script setup lang="ts">
import { computed } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { useSystemStore } from '@/stores/system';
import {
  LayoutDashboard,
  Bell,
  Ticket,
  Layers,
  PlayCircle,
  Code2,
  BarChart3,
  Network,
  Radio,
  Settings,
  Shield,
  ChevronLeft,
  ChevronRight,
  FlaskConical,
  BookMarked,
} from 'lucide-vue-next';
import SigmaGenLogo from '@/components/common/SigmaGenLogo.vue';

interface NavItem {
  name: string;
  label: string;
  path: string;
  icon: any;
  /** Path prefixes that mark this item as the current location. */
  match: string[];
  /** Indented sub-navigation entry. */
  child?: boolean;
}

interface NavGroup {
  id: string;
  heading: string;
  items: NavItem[];
}

const props = withDefaults(
  defineProps<{
    collapsed: boolean;
    isMobileOverlay?: boolean;
    canToggleCollapse?: boolean;
  }>(),
  {
    isMobileOverlay: false,
    canToggleCollapse: true,
  }
);

const emit = defineEmits<{
  (e: 'toggle-collapse'): void;
  (e: 'close-overlay'): void;
}>();

const route = useRoute();
const router = useRouter();
const systemStore = useSystemStore();

/**
 * Story-First information hierarchy (APP-4.3 Batch 1A).
 * Every original route stays reachable:
 *   /dashboard /tickets /workspace (+ /generation-runs, /generation-runs/:id)
 *   /rules /evaluation /cases /research (+ /research/trace/:id)
 *   /activity (/notifications redirects) /webhooks /system
 */
const navGroups: NavGroup[] = [
  {
    id: 'detection-workspace',
    heading: 'Detection Workspace',
    items: [
      { name: 'dashboard', label: 'Overview', path: '/dashboard', icon: LayoutDashboard, match: ['/dashboard', '/'] },
      { name: 'tickets', label: 'ST (Security Ticket)', path: '/tickets', icon: Ticket, match: ['/tickets'] },
      { name: 'workspace', label: 'Analysis Workspace', path: '/workspace', icon: Layers, match: ['/workspace'] },
      { name: 'generation-runs', label: 'Generation Runs', path: '/generation-runs', icon: PlayCircle, match: ['/generation-runs'], child: true },
      { name: 'rules', label: 'Detection Rules', path: '/rules', icon: Code2, match: ['/rules'], child: true },
      { name: 'evaluation', label: 'Evaluation', path: '/evaluation', icon: BarChart3, match: ['/evaluation'], child: true },
    ],
  },
  {
    id: 'research',
    heading: 'Research',
    items: [
      { name: 'cases', label: 'Benchmark Library', path: '/cases', icon: BookMarked, match: ['/cases'] },
      { name: 'research', label: 'Research Experiment', path: '/research', icon: Network, match: ['/research'] },
    ],
  },
  {
    id: 'system',
    heading: 'Systems',
    items: [
      { name: 'activity', label: 'Activity & Notification', path: '/activity', icon: Bell, match: ['/activity', '/notifications'] },
      { name: 'webhooks', label: 'Webhooks', path: '/webhooks', icon: Radio, match: ['/webhooks'] },
      { name: 'system', label: 'Settings & Setting Status', path: '/system', icon: Settings, match: ['/system'] },
    ],
  },
];

function isItemActive(item: NavItem): boolean {
  const p = route.path;
  if (item.name === 'dashboard') return p === '/dashboard' || p === '/';
  // A run inspector page is part of the Analysis Workspace; the run list belongs to its sub-item.
  if (item.name === 'workspace') {
    return p === '/workspace' || /^\/generation-runs\/[^/]+/.test(p);
  }
  if (item.name === 'generation-runs') return p === '/generation-runs';
  return item.match.some((m) => m !== '/' && (p === m || p.startsWith(`${m}/`)));
}

function handleNavClick(path: string) {
  router.push(path);
  if (props.isMobileOverlay) {
    emit('close-overlay');
  }
}
</script>

<template>
  <aside
    class="app-sidebar"
    :class="{
      collapsed: props.collapsed && !props.isMobileOverlay,
      'mobile-overlay': props.isMobileOverlay,
    }"
    aria-label="Main Application Navigation"
  >
    <!-- Brand Header -->
    <div class="sidebar-header">
      <button type="button" class="brand-link" aria-label="SigmaGen overview" @click="handleNavClick('/dashboard')">
        <SigmaGenLogo
          :variant="props.collapsed && !props.isMobileOverlay ? 'compact' : 'horizontal'"
          :show-tagline="true"
        />
      </button>
    </div>

    <!-- Navigation: grouped by story phase -->
    <nav class="sidebar-nav" aria-label="Primary">
      <div
        v-for="group in navGroups"
        :key="group.id"
        class="nav-group"
        role="group"
        :aria-labelledby="`nav-group-${group.id}`"
      >
        <p
          :id="`nav-group-${group.id}`"
          class="nav-group-heading"
          :class="{ 'heading-collapsed': props.collapsed && !props.isMobileOverlay }"
        >
          <span v-if="!props.collapsed || props.isMobileOverlay">{{ group.heading }}</span>
          <span v-else class="sr-only">{{ group.heading }}</span>
        </p>
        <ul class="nav-list">
          <li v-for="item in group.items" :key="item.path" class="nav-item-wrapper">
            <button
              type="button"
              class="nav-link"
              :class="{ active: isItemActive(item), 'nav-child': item.child }"
              :aria-current="isItemActive(item) ? 'page' : undefined"
              :aria-label="props.collapsed && !props.isMobileOverlay ? item.label : undefined"
              :title="props.collapsed && !props.isMobileOverlay ? item.label : undefined"
              @click="handleNavClick(item.path)"
            >
              <div class="nav-icon-box">
                <component :is="item.icon" class="nav-icon" aria-hidden="true" />
              </div>
              <span v-if="!props.collapsed || props.isMobileOverlay" class="nav-label">
                {{ item.label }}
              </span>
            </button>
          </li>
        </ul>
      </div>
    </nav>

    <!-- Sidebar Footer -->
    <div class="sidebar-footer">
      <div v-if="!props.collapsed || props.isMobileOverlay" class="footer-research-block">
        <!-- Subtle Vector Accent -->
        <div class="footer-wave-wrap" aria-hidden="true">
          <svg viewBox="0 0 200 24" class="footer-wave" fill="none" preserveAspectRatio="none">
            <path
              d="M0 12 C 40 4, 80 20, 120 10 C 160 2, 180 18, 200 12"
              stroke="url(#sidebarWave1)"
              stroke-width="1.5"
              stroke-linecap="round"
              opacity="0.8"
            />
            <defs>
              <linearGradient id="sidebarWave1" x1="0%" y1="0%" x2="100%" y2="0%">
                <stop offset="0%" stop-color="#8B5CF6" stop-opacity="0.85" />
                <stop offset="50%" stop-color="#22D3EE" stop-opacity="0.95" />
                <stop offset="100%" stop-color="#EC4899" stop-opacity="0.85" />
              </linearGradient>
            </defs>
          </svg>
        </div>

        <div class="footer-title-row">
          <FlaskConical class="w-3.5 h-3.5 text-violet" aria-hidden="true" />
          <span class="footer-title font-mono">RESEARCH DEMONSTRATOR</span>
          <span class="hidden-prov" style="display: none;">{{ systemStore.researchCheckpoint }}</span>
        </div>
        <p class="footer-desc">
          Cyber-Threat Analysis &<br />Sigma Rule Generation (Vue 3)
        </p>

        <div class="footer-version-row">
          <span class="version-badge font-mono">v0.1.0</span>
          <span class="checkpoint-badge font-mono">#{{ systemStore.researchCheckpoint !== 'NOT_RECORDED' ? systemStore.researchCheckpoint : '—' }}</span>
        </div>
      </div>

      <!-- Collapse Toggle Button (Retained for Desktop/Unit Test Compatibility) -->
      <button
        v-if="props.canToggleCollapse && !props.isMobileOverlay"
        type="button"
        class="collapse-btn"
        :aria-label="props.collapsed ? 'Expand Sidebar (240px)' : 'Collapse Sidebar (72px)'"
        :title="props.collapsed ? 'Expand Sidebar' : 'Collapse Sidebar'"
        @click="emit('toggle-collapse')"
      >
        <ChevronRight v-if="props.collapsed" class="collapse-icon" />
        <ChevronLeft v-else class="collapse-icon" />
        <span v-if="!props.collapsed" class="collapse-label">Collapse Sidebar</span>
      </button>
    </div>
  </aside>
</template>

<style scoped>
.app-sidebar {
  width: var(--sidebar-width-expanded);
  height: 100vh;
  position: fixed;
  top: 0;
  left: 0;
  bottom: 0;
  z-index: var(--z-sidebar);
  background: var(--color-sidebar, #F8F9FF);
  border-right: 1px solid var(--color-border, #DCE3F5);
  display: flex;
  flex-direction: column;
  transition: width var(--transition-fast);
  user-select: none;
}

.app-sidebar.collapsed {
  width: var(--sidebar-width-collapsed);
}

.app-sidebar.mobile-overlay {
  width: var(--sidebar-width-expanded);
  box-shadow: 4px 0 24px rgba(48, 63, 105, 0.14);
  background: var(--color-sidebar, #F8F9FF);
}

/* Brand Header */
.sidebar-header {
  height: var(--header-height);
  padding: 0 var(--space-md);
  display: flex;
  align-items: center;
  border-bottom: 1px solid var(--color-border, #DCE3F5);
  background: var(--color-sidebar, #F8F9FF);
}

.brand-link {
  display: flex;
  align-items: center;
  gap: var(--space-sm);
  cursor: pointer;
  width: 100%;
  background: transparent;
  border: none;
  padding: 0;
  text-align: left;
  color: inherit;
}

.brand-logo-wrapper {
  position: relative;
  width: 38px;
  height: 38px;
  border-radius: var(--radius-md);
  background: rgba(37, 99, 235, 0.10);
  border: 1px solid rgba(37, 99, 235, 0.35);
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.logo-inner-glow {
  position: absolute;
  inset: 0;
  border-radius: inherit;
  background: radial-gradient(circle at center, rgba(37, 99, 235, 0.15) 0%, transparent 70%);
  pointer-events: none;
}

.brand-icon {
  width: 20px;
  height: 20px;
  color: var(--accent-primary, #2563EB);
}

.brand-text {
  display: flex;
  flex-direction: column;
  overflow: hidden;
}

.brand-title {
  font-size: 16px;
  font-weight: 800;
  color: var(--text-primary, #0B1D43);
  line-height: 1.2;
  letter-spacing: -0.02em;
}

.brand-accent {
  color: var(--accent-primary, #2563EB);
}

.brand-subtext {
  font-size: 11px;
  color: var(--text-muted);
  letter-spacing: -0.01em;
  margin-top: 1px;
}

/* Nav */
.sidebar-nav {
  flex: 1;
  padding: var(--space-md) 0;
  overflow-y: auto;
  overflow-x: hidden;
}

.nav-list {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: 0 var(--space-xs);
  margin: 0;
  list-style: none;
}

.nav-item-wrapper {
  width: 100%;
}

.nav-link {
  width: 100%;
  height: 38px;
  display: flex;
  align-items: center;
  gap: var(--space-md);
  padding: 0 var(--space-md);
  border-radius: var(--radius-md);
  color: var(--text-secondary);
  font-size: 13px;
  font-weight: 500;
  background: transparent;
  position: relative;
  transition: all var(--transition-fast);
  border: 1px solid transparent;
}

.mobile-overlay .nav-link {
  min-height: 44px;
}

.app-sidebar.collapsed .nav-link {
  justify-content: center;
  padding: 0;
}

.nav-icon-box {
  display: flex;
  align-items: center;
  justify-content: center;
  width: 22px;
  height: 22px;
  flex-shrink: 0;
}

.nav-icon {
  width: 18px;
  height: 18px;
  color: var(--text-muted);
  transition: all var(--transition-fast);
}

.nav-label {
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  letter-spacing: -0.01em;
}

.nav-link:hover:not(.active) {
  background: rgba(255, 255, 255, 0.65);
  color: var(--text-primary, #0B1D43);
  border-color: rgba(255, 255, 255, 0.85);
}

.nav-link:hover:not(.active) .nav-icon {
  color: var(--accent-primary, #2563EB);
}

/* Active Nav State */
.nav-link.active {
  background: rgba(255, 255, 255, 0.88);
  color: var(--accent-primary, #2563EB);
  font-weight: 700;
  border-color: rgba(255, 255, 255, 0.95);
  box-shadow: 0 4px 14px rgba(37, 99, 235, 0.12);
}

.nav-link.active .nav-icon {
  color: var(--accent-primary, #2563EB);
}

.nav-link:focus-visible,
.collapse-btn:focus-visible,
.brand-link:focus-visible {
  outline: 2px solid var(--accent-primary, #2563EB);
  outline-offset: 2px;
}

.nav-link.nav-child {
  height: 34px;
  padding-left: calc(var(--space-md) + 20px);
  font-size: 12.5px;
}

.mobile-overlay .nav-link.nav-child {
  min-height: 44px;
}

.app-sidebar.collapsed .nav-link.nav-child {
  padding-left: 0;
}

.nav-group {
  margin-bottom: 14px;
}

.nav-group-heading {
  margin: 0 0 4px;
  padding: 0 calc(var(--space-xs) + var(--space-md));
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.05em;
  text-transform: uppercase;
  color: var(--text-muted);
}

.nav-group-heading.heading-collapsed {
  height: 1px;
  margin: 6px var(--space-sm) 8px;
  padding: 0;
  background: rgba(255, 255, 255, 0.45);
}

.sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  padding: 0;
  margin: -1px;
  overflow: hidden;
  clip: rect(0, 0, 0, 0);
  white-space: nowrap;
  border: 0;
}

/* Left Active Indicator */
.nav-link.active::before {
  content: '';
  position: absolute;
  left: 0;
  top: 6px;
  bottom: 6px;
  width: 3px;
  border-radius: 0 var(--radius-sm) var(--radius-sm) 0;
  background: var(--accent-primary, #2563EB);
  box-shadow: 0 0 8px rgba(37, 99, 235, 0.4);
}

/* Footer */
.sidebar-footer {
  padding: var(--space-sm) var(--space-md);
  border-top: 1px solid rgba(255, 255, 255, 0.45);
  display: flex;
  flex-direction: column;
  gap: var(--space-xs);
  background: rgba(255, 255, 255, 0.35);
}

.app-sidebar.collapsed .sidebar-footer {
  padding: var(--space-xs);
  align-items: center;
}

.footer-research-block {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.footer-wave-wrap {
  margin: 0 0 4px 0;
  overflow: hidden;
  height: 16px;
}

.footer-wave {
  width: 100%;
  height: 16px;
}

.footer-title-row {
  display: flex;
  align-items: center;
  gap: 6px;
}

.footer-title {
  font-size: 10px;
  font-weight: 700;
  color: var(--accent-primary, #2563EB);
  letter-spacing: 0.08em;
}

.footer-desc {
  font-size: 10px;
  line-height: 1.35;
  color: var(--text-muted);
  margin: 0;
}

.footer-version-row {
  display: flex;
  align-items: center;
  gap: 6px;
  margin-top: 4px;
}

.version-badge {
  display: inline-block;
  font-size: 9.5px;
  font-weight: 700;
  color: var(--accent-primary, #2563EB);
  background: var(--accent-subtle, rgba(37, 99, 235, 0.08));
  border: 1px solid rgba(37, 99, 235, 0.35);
  padding: 1px 7px;
  border-radius: var(--radius-full);
  letter-spacing: 0.05em;
}

.checkpoint-badge {
  display: inline-block;
  font-size: 9.5px;
  font-weight: 600;
  color: var(--text-secondary);
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  padding: 1px 6px;
  border-radius: var(--radius-full);
}

.collapse-btn {
  width: 100%;
  height: 28px;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: var(--space-xs);
  border-radius: var(--radius-sm);
  color: var(--text-secondary);
  font-size: 11px;
  font-weight: 500;
  transition: all var(--transition-fast);
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  margin-top: 4px;
  cursor: pointer;
}

.collapse-btn:hover {
  background: var(--bg-secondary);
  color: var(--text-primary);
  border-color: var(--border-strong);
}

.collapse-icon {
  width: 15px;
  height: 15px;
}
</style>
