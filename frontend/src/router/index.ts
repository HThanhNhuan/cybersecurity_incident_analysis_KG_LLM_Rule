import { createRouter, createWebHistory, type RouteRecordRaw } from 'vue-router';
import { useActiveInvestigationStore } from '@/stores/activeInvestigation';

export interface RouteMetaCustom {
  title: string;
  breadcrumb: string;
  icon?: string;
  navigationOrder?: number;
  isNavRoot?: boolean;
}

const routes: RouteRecordRaw[] = [
  {
    path: '/',
    redirect: '/dashboard',
  },
  {
    path: '/dashboard',
    name: 'dashboard',
    component: () => import('@/views/DashboardView.vue'),
    meta: {
      title: 'Executive Dashboard',
      breadcrumb: 'Dashboard',
      icon: 'LayoutDashboard',
      navigationOrder: 1,
      isNavRoot: true,
    },
  },
  {
    path: '/activity',
    name: 'activity',
    component: () => import('@/views/ActivityFeedView.vue'),
    meta: {
      title: 'Operational Activity Feed',
      breadcrumb: 'Activity Feed',
      icon: 'Activity',
      navigationOrder: 2,
      isNavRoot: true,
    },
  },
  {
    path: '/notifications',
    redirect: '/activity',
  },
  {
    path: '/tickets',
    name: 'tickets',
    component: () => import('@/views/TicketsView.vue'),
    meta: {
      title: 'Tickets',
      breadcrumb: 'Tickets',
      icon: 'Inbox',
      navigationOrder: 3,
      isNavRoot: true,
    },
  },
  {
    path: '/cases',
    name: 'cases',
    component: () => import('@/views/AuthoritativeCasesView.vue'),
    meta: {
      title: 'Authoritative Cases',
      breadcrumb: 'Benchmark Cases',
      icon: 'ShieldCheck',
      navigationOrder: 4,
      isNavRoot: true,
    },
  },
  {
    path: '/generation-runs',
    name: 'generation-runs',
    component: () => import('@/views/GenerationRunsView.vue'),
    meta: {
      title: 'Generation Runs',
      breadcrumb: 'Generation Runs',
      icon: 'Cpu',
      navigationOrder: 5,
      isNavRoot: true,
    },
  },
  {
    path: '/generation-runs/:runId',
    name: 'generation-run-detail',
    component: () => import('@/views/GenerationRunDetailView.vue'),
    meta: {
      title: 'Generation Run Inspector',
      breadcrumb: 'Run Detail',
      icon: 'Cpu',
    },
  },
  {
    path: '/workspace',
    name: 'workspace',
    component: () => import('@/views/AnalysisWorkspaceView.vue'),
    meta: {
      title: 'Analysis Workspace',
      breadcrumb: 'Analysis Workspace',
      icon: 'Layers',
      isNavRoot: true,
    },
  },
  {
    path: '/analysis',
    redirect: (to) => ({ path: '/workspace', query: to.query }),
  },
  {
    path: '/rules',
    name: 'rules',
    component: () => import('@/views/RulesCatalogView.vue'),
    meta: {
      title: 'Generated Sigma Rules',
      breadcrumb: 'Sigma Rules',
      icon: 'FileCode',
      navigationOrder: 6,
      isNavRoot: true,
    },
  },
  {
    path: '/rules/:ruleId',
    name: 'rule-detail',
    component: () => import('@/views/RuleDetailView.vue'),
    meta: {
      title: 'Sigma Rule Detail',
      breadcrumb: 'Rule Detail',
      icon: 'FileCode',
    },
  },
  {
    path: '/evaluation',
    name: 'evaluation',
    component: () => import('@/views/EvaluationView.vue'),
    meta: {
      title: 'Replay & Evaluation',
      breadcrumb: 'Replay & Evaluation',
      icon: 'CheckCircle2',
      navigationOrder: 7,
      isNavRoot: true,
    },
  },
  {
    path: '/research',
    name: 'research',
    component: () => import('@/views/ResearchExperiment.vue'),
    meta: {
      title: 'Research Experiment',
      breadcrumb: 'Research Experiment',
      icon: 'Network',
      navigationOrder: 8,
      isNavRoot: true,
    },
  },
  {
    path: '/research/trace/:runId',
    name: 'research-trace-detail',
    component: () => import('@/views/ResearchTraceDetailView.vue'),
    meta: {
      title: '12-Stage Trace Inspector',
      breadcrumb: '12-Stage Research Trace',
      icon: 'Network',
    },
  },
  {
    path: '/webhooks',
    name: 'webhooks',
    component: () => import('@/views/WebhooksView.vue'),
    meta: {
      title: 'Outbound Webhooks',
      breadcrumb: 'Webhooks',
      icon: 'Radio',
      navigationOrder: 9,
      isNavRoot: true,
    },
  },
  {
    path: '/system',
    name: 'system',
    component: () => import('@/views/SystemStatusView.vue'),
    meta: {
      title: 'System Status',
      breadcrumb: 'System Status',
      icon: 'Settings',
      navigationOrder: 10,
      isNavRoot: true,
    },
  },
  {
    path: '/:pathMatch(.*)*',
    redirect: '/dashboard',
  },
];

export const router = createRouter({
  history: createWebHistory(import.meta.env.BASE_URL),
  routes,
  scrollBehavior() {
    return { top: 0 };
  },
});

router.beforeEach((to) => {
  try {
    const activeStore = useActiveInvestigationStore();
    // URL identifiers are navigation hints only; verification runs against the backend.
    if (activeStore.syncFromRoute(to.query, to.params, to.path)) {
      void activeStore.verify();
    }
  } catch {
    // Pinia not active yet in early test setup
  }
});

router.afterEach((to) => {
  const pageTitle = (to.meta?.title as string) || 'Analyst Workspace';
  document.title = `${pageTitle} — SigmaGen`;
});

export default router;

