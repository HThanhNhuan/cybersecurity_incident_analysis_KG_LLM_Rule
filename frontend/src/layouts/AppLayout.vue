<script setup lang="ts">
import { ref, computed, onMounted, onBeforeUnmount } from 'vue';
import { useRoute } from 'vue-router';
import { useSystemStore } from '@/stores/system';
import AppSidebar from '@/components/layout/AppSidebar.vue';
import AppHeader from '@/components/layout/AppHeader.vue';
import CommandPalette from '@/components/layout/CommandPalette.vue';

const STORAGE_KEY_SIDEBAR = 'sigmagen:sidebar_collapsed';

const route = useRoute();
const systemStore = useSystemStore();

const isDashboardRoute = computed(() => route.path === '/dashboard' || route.path === '/');

// Window Width Tracking
const windowWidth = ref(typeof window !== 'undefined' ? window.innerWidth : 1440);

function handleResize() {
  windowWidth.value = window.innerWidth;
}

const isDesktopViewport = computed(() => windowWidth.value >= 1280);
const isTabletViewport = computed(() => windowWidth.value >= 768 && windowWidth.value < 1280);
const isMobileViewport = computed(() => windowWidth.value < 768);

// Sidebar Collapse State
const userCollapsed = ref(false);
const mobileSidebarOpen = ref(false);

const isSidebarCollapsed = computed(() => {
  if (isMobileViewport.value) {
    return false; // mobile overlay uses full width
  }
  if (isTabletViewport.value) {
    return true; // 768-1279px is strictly fixed compact rail 72px
  }
  return userCollapsed.value;
});

function toggleSidebarCollapse() {
  if (!isDesktopViewport.value) {
    return; // only desktop >=1280px allows toggling
  }
  userCollapsed.value = !userCollapsed.value;
  try {
    localStorage.setItem(STORAGE_KEY_SIDEBAR, userCollapsed.value ? 'true' : 'false');
  } catch {
    // storage unavailable
  }
}

function openMobileSidebar() {
  mobileSidebarOpen.value = true;
}

function closeMobileSidebar() {
  mobileSidebarOpen.value = false;
}

// Command Palette State
const isCommandPaletteOpen = ref(false);

function openCommandPalette() {
  isCommandPaletteOpen.value = true;
}

function closeCommandPalette() {
  isCommandPaletteOpen.value = false;
}

function handleKeydown(e: KeyboardEvent) {
  if ((e.ctrlKey || e.metaKey) && (e.key === 'k' || e.key === 'K')) {
    e.preventDefault();
    isCommandPaletteOpen.value = !isCommandPaletteOpen.value;
  }
  if (e.key === 'Escape') {
    if (mobileSidebarOpen.value) {
      closeMobileSidebar();
    }
  }
}

onMounted(() => {
  // Load sidebar preference from localStorage
  try {
    const saved = localStorage.getItem(STORAGE_KEY_SIDEBAR);
    if (saved !== null) {
      userCollapsed.value = saved === 'true';
    }
  } catch {
    // storage fallback
  }

  window.addEventListener('resize', handleResize);
  window.addEventListener('keydown', handleKeydown);

  // Initial single system health probe (no interval polling)
  systemStore.refreshSystem();
});

onBeforeUnmount(() => {
  window.removeEventListener('resize', handleResize);
  window.removeEventListener('keydown', handleKeydown);
});
</script>

<template>
  <div class="app-layout" :class="{ 'is-dashboard-theme': isDashboardRoute }">
    <!-- Light Background Mesh Layers -->
    <div class="cyber-canvas-bg" aria-hidden="true"></div>
    <div class="cyber-grid-overlay" aria-hidden="true"></div>

    <!-- Mobile Sidebar Backdrop Scrim -->
    <Transition name="fade">
      <div
        v-if="isMobileViewport && mobileSidebarOpen"
        class="mobile-backdrop"
        aria-hidden="true"
        @click="closeMobileSidebar"
      ></div>
    </Transition>

    <!-- Sidebar Component (role="navigation") -->
    <AppSidebar
      v-if="!isMobileViewport || mobileSidebarOpen"
      :collapsed="isSidebarCollapsed"
      :is-mobile-overlay="isMobileViewport"
      :can-toggle-collapse="isDesktopViewport"
      @toggle-collapse="toggleSidebarCollapse"
      @close-overlay="closeMobileSidebar"
    />

    <!-- Main Workspace (Header + Viewport) -->
    <div
      class="main-workspace"
      :class="{
        'sidebar-expanded': !isSidebarCollapsed && !isMobileViewport,
        'sidebar-collapsed': isSidebarCollapsed && !isMobileViewport,
        'sidebar-mobile': isMobileViewport,
      }"
    >
      <AppHeader
        v-if="!isDashboardRoute"
        :is-mobile-viewport="isMobileViewport"
        @open-command-palette="openCommandPalette"
        @open-mobile-sidebar="openMobileSidebar"
      />

      <!-- Scrollable Main Content Container -->
      <main
        id="main-content"
        class="content-viewport"
        :class="{ 'dashboard-viewport': isDashboardRoute }"
        role="main"
      >
        <div class="content-container" :class="{ 'dashboard-container': isDashboardRoute }">
          <RouterView
            @open-command-palette="openCommandPalette"
            @open-mobile-sidebar="openMobileSidebar"
          />
        </div>
      </main>
    </div>

    <!-- Command Palette Modal -->
    <CommandPalette :is-open="isCommandPaletteOpen" @close="closeCommandPalette" />
  </div>
</template>

<style scoped>
.app-layout {
  min-height: 100vh;
  display: flex;
  background: linear-gradient(135deg, var(--bg-sky, #7CC4FA) 0%, var(--bg-lavender, #A794F8) 50%, var(--bg-glacier, #84DCE8) 100%);
  background-attachment: fixed;
  color: var(--text-primary, #0B1D43);
  position: relative;
  overflow-x: hidden;
  max-width: 100%;
}

/* Mobile Backdrop Scrim */
.mobile-backdrop {
  position: fixed;
  inset: 0;
  z-index: var(--z-backdrop, 90);
  background: var(--scrim-overlay, rgba(15, 23, 42, 0.40));
  backdrop-filter: blur(2px);
  -webkit-backdrop-filter: blur(2px);
}

/* Main Workspace */
.main-workspace {
  flex: 1;
  display: flex;
  flex-direction: column;
  min-height: 100vh;
  min-width: 0;
  max-width: 100vw;
  overflow-x: hidden;
  transition: margin-left var(--transition-fast, 150ms);
  position: relative;
  z-index: var(--z-content, 1);
}

.main-workspace.sidebar-expanded {
  margin-left: var(--sidebar-width-expanded, 240px);
}

.main-workspace.sidebar-collapsed {
  margin-left: var(--sidebar-width-collapsed, 72px);
}

.main-workspace.sidebar-mobile {
  margin-left: 0;
}

@media (max-width: 767px) {
  .main-workspace {
    margin-left: 0 !important;
  }
}

@media (min-width: 768px) and (max-width: 1279px) {
  .main-workspace {
    margin-left: var(--sidebar-width-collapsed, 72px) !important;
  }
}

/* Content Viewport */
.content-viewport {
  flex: 1;
  overflow-y: auto;
  overflow-x: hidden;
  padding: var(--main-padding, 24px);
}

@media (max-width: 1279px) {
  .content-viewport {
    padding: var(--space-md, 16px);
  }
}

@media (max-width: 767px) {
  .content-viewport {
    padding: var(--space-sm, 12px);
  }
}

.content-container {
  max-width: var(--main-max-width, 1680px);
  margin: 0 auto;
  width: 100%;
  min-width: 0;
}

/* Transitions */
.fade-enter-active,
.fade-leave-active {
  transition: opacity var(--transition-fast, 150ms);
}

.fade-enter-from,
.fade-leave-to {
  opacity: 0;
}

/* =========================================================================
   Canonical V05 Global Light Glassmorphism App Shell
   ========================================================================= */
.dashboard-viewport {
  padding: 0;
  background: transparent;
}

.dashboard-container {
  max-width: 100%;
  padding: 0;
}

:deep(.app-sidebar) {
  background: rgba(255, 255, 255, 0.55);
  backdrop-filter: blur(20px);
  -webkit-backdrop-filter: blur(20px);
  border-right: 1px solid rgba(255, 255, 255, 0.65);
  box-shadow: 4px 0 24px rgba(30, 41, 75, 0.06);
}

:deep(.app-sidebar .sidebar-header) {
  background: transparent;
  border-bottom: 1px solid rgba(255, 255, 255, 0.45);
}

:deep(.app-sidebar .sidebar-footer) {
  background: rgba(255, 255, 255, 0.35);
  border-top: 1px solid rgba(255, 255, 255, 0.45);
}

:deep(.app-sidebar .nav-item.router-link-active),
:deep(.app-sidebar .nav-item.active),
:deep(.app-sidebar .nav-link.active),
:deep(.app-sidebar .nav-link.router-link-active) {
  background: rgba(255, 255, 255, 0.88);
  color: var(--accent-blue, #2563EB);
  box-shadow: 0 4px 14px rgba(37, 99, 235, 0.12);
  border: 1px solid rgba(255, 255, 255, 0.95);
}
</style>
