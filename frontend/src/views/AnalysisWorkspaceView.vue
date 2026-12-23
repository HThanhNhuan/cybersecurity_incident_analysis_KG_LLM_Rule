<script setup lang="ts">
/**
 * AnalysisWorkspaceView.vue (APP-4.3 Batch 2)
 * Story-First Central Analysis Workspace for SigmaGen:
 * Five-Phase Navigable Analysis Canvas:
 *   Phase 1: Incident Intake (Stages 1–3)
 *   Phase 2: Intelligence & Evidence (Stages 4–7)
 *   Phase 3: Detection Proposal (Stage 8)
 *   Phase 4: Verification & Sigma Rule (Stages 9–12)
 *   Phase 5: Detection Evaluation (Downstream Workflow)
 * + Collapsible Technical Audit Drawer (12 Canonical Persisted Stages)
 * + Authoritative Investigation Context & Benchmark Case Selector
 */
import { ref, computed, watch, onMounted, onUnmounted, nextTick } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { useActiveInvestigationStore, extractActualProviderModel } from '@/stores/activeInvestigation';
import { ticketService } from '@/services/ticketService';
import { generationService } from '@/services/generationService';
import { ruleService } from '@/services/ruleService';
import { evaluationService } from '@/services/evaluationService';
import { replayService } from '@/services/replayService';

import WorkspaceHeader from '@/components/workspace/WorkspaceHeader.vue';
import WorkspacePhaseNav from '@/components/workspace/WorkspacePhaseNav.vue';
import Phase1Intake from '@/components/workspace/Phase1Intake.vue';
import Phase2Intelligence from '@/components/workspace/Phase2Intelligence.vue';
import Phase3Proposal from '@/components/workspace/Phase3Proposal.vue';
import Phase4Verification from '@/components/workspace/Phase4Verification.vue';
import Phase5Evaluation from '@/components/workspace/Phase5Evaluation.vue';
import TechnicalAuditDrawer from '@/components/workspace/TechnicalAuditDrawer.vue';
import InvestigationSelector from '@/components/workspace/InvestigationSelector.vue';

import type { GenerationRunResponse } from '@/types/generation';
import type { TicketResponse } from '@/types/tickets';
import type { RuleDetailResponse, ValidationRunResponse, TranslationRunResponse } from '@/types/rules';
import type { ReplayRunResponse } from '@/types/replay';
import type { ResearchIntegrationTrace } from '@/types/research';

const route = useRoute();
const router = useRouter();
const store = useActiveInvestigationStore();

// Active Phase (1..5)
const activePhase = ref<number>(1);
const drawerExpanded = ref<boolean>(false);
const isSelectorModalOpen = ref<boolean>(false);
const modalDialogRef = ref<HTMLElement | null>(null);
const closeBtnRef = ref<HTMLButtonElement | null>(null);
let triggerElementBeforeModal: HTMLElement | null = null;

// Investigation entity records
const activeRun = ref<GenerationRunResponse | null>(null);
const activeTicket = ref<TicketResponse | null>(null);
const activeRule = ref<RuleDetailResponse | null>(null);
const ruleValidations = ref<ValidationRunResponse[] | null>(null);
const ruleTranslations = ref<TranslationRunResponse[] | null>(null);
const ruleEvaluations = ref<any[] | null>(null);
const ruleReplays = ref<ReplayRunResponse[] | null>(null);
const researchTrace = ref<ResearchIntegrationTrace | null>(null);
const e2Investigation = ref<Record<string, any> | null>(null);

export type ApiEvidenceState =
  | 'NO_ACTIVE_RULE'
  | 'LOADING'
  | 'RECORDED'
  | 'EMPTY_SUCCESS'
  | 'REQUEST_FAILURE'
  | 'MALFORMED';

const loadingEntities = ref<boolean>(false);
const entitiesError = ref<string | null>(null);
const evaluationsLoading = ref<boolean>(false);
const replaysLoading = ref<boolean>(false);
const evaluationsState = ref<ApiEvidenceState>('NO_ACTIVE_RULE');
const replaysState = ref<ApiEvidenceState>('NO_ACTIVE_RULE');
const ruleLineageDiagnostic = ref<string | null>(null);

// Persisted runs for selector
const runs = ref<GenerationRunResponse[]>([]);
const runsLoading = ref<boolean>(false);
const runsError = ref<string | null>(null);
const runsTotal = ref<number>(0);

const selectedRunId = ref<string | null>(null);
let loadInvestigationSeq = 0;

const actualProviderModel = computed(() => {
  // AC-B08 Lineage Safety: Only authoritative persisted steps can provide verified provider identity.
  // Research trace diagnostic metadata (llm_draft.model_identifier / provider_class) is unverified
  // and must NOT elevate to live provider attribution. Unresolved provider displays as NOT_RECORDED.
  if (activeRun.value) {
    const fromSteps = extractActualProviderModel(activeRun.value);
    if (fromSteps) return fromSteps;
  }
  return null;
});

const lineageStatus = computed<'VERIFYING' | 'VERIFIED' | 'PARTIAL' | 'INVALID' | 'ERROR' | 'UNRESOLVED'>(() => {
  if (loadingEntities.value) return 'VERIFYING';
  if (entitiesError.value || store.resolution === 'INVALID') return 'INVALID';
  if (!activeRun.value || !activeRun.value.id) return 'UNRESOLVED';

  const run = activeRun.value;
  const ticket = activeTicket.value;
  const rule = activeRule.value;

  // 1. Explicit contradiction checks (returns INVALID)
  if (rule && rule.generation_run_id && rule.generation_run_id !== run.id) {
    return 'INVALID';
  }
  if (run.rule_id && rule && rule.id && rule.id !== run.rule_id) {
    return 'INVALID';
  }
  if (run.evidence_snapshot && run.evidence_snapshot.generation_run_id && run.evidence_snapshot.generation_run_id !== run.id) {
    return 'INVALID';
  }
  if (run.detection_specification && run.detection_specification.generation_run_id && run.detection_specification.generation_run_id !== run.id) {
    return 'INVALID';
  }
  if (ticket) {
    const ticketIdMismatch = run.ticket_id && ticket.id && ticket.id !== run.ticket_id && (ticket as any).internal_id !== run.ticket_id;
    const ticketBizMismatch = run.ticket_business_id && (ticket.ticket_id || (ticket as any).business_id) &&
      ticket.ticket_id !== run.ticket_business_id && (ticket as any).business_id !== run.ticket_business_id;
    if (ticketIdMismatch || ticketBizMismatch) {
      return 'INVALID';
    }
  }

  // 2. Strict verification criteria:
  // - Referenced ticket exists and matches the run
  const hasReferencedTicket = !!(run.ticket_id || run.ticket_business_id);
  const ticketVerified = hasReferencedTicket && !!ticket &&
    (!run.ticket_id || ticket.id === run.ticket_id || (ticket as any).internal_id === run.ticket_id) &&
    (!run.ticket_business_id || ticket.ticket_id === run.ticket_business_id || (ticket as any).business_id === run.ticket_business_id);

  // - Associated rule exists, rule's generation_run_id is present and equals the selected run ID
  const hasReferencedRule = !!run.rule_id;
  const ruleVerified = hasReferencedRule && !!rule && !!rule.generation_run_id && rule.generation_run_id === run.id;

  // Snapshot completeness: if snapshot exists, must have valid parent matching run
  const snapshotVerified = !run.evidence_snapshot || (!!run.evidence_snapshot.generation_run_id && run.evidence_snapshot.generation_run_id === run.id);

  // Spec completeness: if spec exists, must have valid parent matching run
  const specVerified = !run.detection_specification || (!!run.detection_specification.generation_run_id && run.detection_specification.generation_run_id === run.id);

  // 3. Complete lineage verification
  if (ticketVerified && ruleVerified && snapshotVerified && specVerified) {
    return 'VERIFIED';
  }

  // 4. If any required relationship is absent (missing ticket, missing rule, missing generation_run_id)
  return 'PARTIAL';
});

const hasActiveRun = computed(() => {
  return !!selectedRunId.value || (activeRun.value !== null && !!activeRun.value.id);
});

// Phase navigation
function setPhase(phase: number): void {
  if (phase >= 1 && phase <= 5) {
    activePhase.value = phase;
    const query = { ...route.query, phase: String(phase) };
    router.replace({ query }).catch(() => {});
  }
}

let lastToggleTimestamp = 0;
function toggleDrawer(): void {
  const now = Date.now();
  if (now - lastToggleTimestamp < 80) return;
  lastToggleTimestamp = now;
  drawerExpanded.value = !drawerExpanded.value;
}

function closeDrawer(): void {
  drawerExpanded.value = false;
}

function isElementFocusable(el: HTMLElement): boolean {
  if (!el) return false;

  // 1. Inert check (native property or attribute or closest inert container)
  if (el.hasAttribute('inert') || (el as any).inert || el.closest('[inert]')) return false;

  // 2. Aria-hidden check
  if (el.getAttribute('aria-hidden') === 'true' || el.closest('[aria-hidden="true"]')) return false;

  // 3. Disabled check (attribute, property, or aria-disabled="true")
  if ((el as any).disabled || el.hasAttribute('disabled') || el.getAttribute('aria-disabled') === 'true') return false;

  // 4. Disabled fieldset check (elements inside fieldset[disabled] unless inside a legend)
  const closestFieldset = el.closest('fieldset[disabled]');
  if (closestFieldset && !el.closest('legend')) return false;

  // 5. Computed styles check for display: none, visibility: hidden, visibility: collapse
  if (typeof window !== 'undefined' && typeof window.getComputedStyle === 'function') {
    let curr: HTMLElement | null = el;
    while (curr && curr !== document.body && curr !== document.documentElement) {
      const style = window.getComputedStyle(curr);
      if (style) {
        if (
          style.display === 'none' ||
          style.visibility === 'hidden' ||
          style.visibility === 'collapse'
        ) {
          return false;
        }
      }
      curr = curr.parentElement;
    }
  }

  // 6. Direct inline style fallback check (in case getComputedStyle was not fully cascaded)
  if (el.style) {
    if (el.style.display === 'none' || el.style.visibility === 'hidden' || el.style.visibility === 'collapse') {
      return false;
    }
  }

  return true;
}

function getFocusableElements(container: HTMLElement): HTMLElement[] {
  if (!container) return [];
  const selector = [
    'button:not([disabled]):not([aria-disabled="true"])',
    'a[href]',
    'input:not([disabled]):not([type="hidden"]):not([aria-disabled="true"])',
    'select:not([disabled]):not([aria-disabled="true"])',
    'textarea:not([disabled]):not([aria-disabled="true"])',
    '[tabindex]:not([tabindex="-1"]):not([disabled]):not([aria-disabled="true"])',
  ].join(', ');

  const elements = Array.from(container.querySelectorAll<HTMLElement>(selector));
  return elements.filter(isElementFocusable);
}

function openSelectorModal(): void {
  triggerElementBeforeModal = (document.activeElement as HTMLElement) || (document.querySelector('[data-testid="ws-switch-btn"]') as HTMLElement | null);
  isSelectorModalOpen.value = true;
  nextTick(() => {
    if (!modalDialogRef.value) return;
    const focusables = getFocusableElements(modalDialogRef.value);
    if (focusables.length > 0) {
      if (closeBtnRef.value && focusables.includes(closeBtnRef.value)) {
        closeBtnRef.value.focus();
      } else {
        focusables[0].focus();
      }
    } else {
      modalDialogRef.value.focus();
    }
  });
}

function closeSelectorModal(): void {
  isSelectorModalOpen.value = false;
  nextTick(() => {
    // 3. When closing, return focus to the Switch Investigation button if it still exists
    if (triggerElementBeforeModal && typeof triggerElementBeforeModal.focus === 'function' && document.body.contains(triggerElementBeforeModal)) {
      triggerElementBeforeModal.focus();
    } else {
      const switchBtn = document.querySelector('[data-testid="ws-switch-btn"]') as HTMLElement | null;
      switchBtn?.focus();
    }
  });
}

function handleSelectRunAndClose(run: GenerationRunResponse): void {
  closeSelectorModal();
  handleSelectRun(run);
}

function handleGlobalKeydown(e: KeyboardEvent): void {
  if (!isSelectorModalOpen.value) return;

  // 4. Escape key closes modal
  if (e.key === 'Escape') {
    e.preventDefault();
    closeSelectorModal();
    return;
  }

  // 2. Focus trap: Keep focus inside modal when pressing Tab / Shift+Tab
  if (e.key === 'Tab' && modalDialogRef.value) {
    const focusables = getFocusableElements(modalDialogRef.value);
    if (focusables.length === 0) {
      e.preventDefault();
      modalDialogRef.value.focus();
      return;
    }
    const first = focusables[0];
    const last = focusables[focusables.length - 1];

    if (e.shiftKey) {
      if (document.activeElement === first || !modalDialogRef.value.contains(document.activeElement)) {
        e.preventDefault();
        last.focus();
      }
    } else {
      if (document.activeElement === last || !modalDialogRef.value.contains(document.activeElement)) {
        e.preventDefault();
        first.focus();
      }
    }
  }
}

function scrollToSelector(): void {
  openSelectorModal();
  const el = document.querySelector('.investigation-selector-container');
  if (el) {
    el.scrollIntoView({ behavior: 'smooth' });
  }
}

async function loadRuns(): Promise<void> {
  runsLoading.value = true;
  runsError.value = null;
  try {
    const res = await generationService.listRuns({ limit: 100 });
    runs.value = res.items;
    runsTotal.value = typeof res.total === 'number' ? res.total : res.items.length;
  } catch (e) {
    runs.value = [];
    runsTotal.value = 0;
    runsError.value = e instanceof Error ? e.message : 'Failed to load generation runs';
  } finally {
    runsLoading.value = false;
  }
}

// Load all authoritative entities for the active run with strict cross-run isolation
async function loadInvestigationData(runId: string): Promise<void> {
  selectedRunId.value = runId;
  const currentSeq = ++loadInvestigationSeq;
  loadingEntities.value = true;
  entitiesError.value = null;

  // Immediately clear previous run state to guarantee strict cross-run isolation
  activeRun.value = null;
  activeTicket.value = null;
  researchTrace.value = null;
  e2Investigation.value = null;
  activeRule.value = null;
  ruleValidations.value = null;
  ruleTranslations.value = null;
  ruleEvaluations.value = null;
  ruleReplays.value = null;
  evaluationsLoading.value = false;
  replaysLoading.value = false;
  evaluationsState.value = 'LOADING';
  replaysState.value = 'LOADING';
  ruleLineageDiagnostic.value = null;

  try {
    // 1. Fetch Generation Run
    const run = await generationService.get(runId);
    if (currentSeq !== loadInvestigationSeq) return;

    // Check evidence snapshot parent lineage
    if (run.evidence_snapshot && run.evidence_snapshot.generation_run_id && run.evidence_snapshot.generation_run_id !== run.id) {
      entitiesError.value = `Lineage Contradiction: Evidence snapshot #${run.evidence_snapshot.id.slice(0, 8)} references parent run #${run.evidence_snapshot.generation_run_id.slice(0, 8)}, not the selected run #${run.id.slice(0, 8)}.`;
      activeRun.value = run;
      return;
    }

    // Check detection specification parent lineage
    if (run.detection_specification && run.detection_specification.generation_run_id && run.detection_specification.generation_run_id !== run.id) {
      entitiesError.value = `Lineage Contradiction: Detection specification #${run.detection_specification.id.slice(0, 8)} references parent run #${run.detection_specification.generation_run_id.slice(0, 8)}, not the selected run #${run.id.slice(0, 8)}.`;
      activeRun.value = run;
      return;
    }

    activeRun.value = run;

    // 2. Fetch Ticket if referenced strictly on the run
    const ticketId = run.ticket_id || run.ticket_business_id;
    if (ticketId) {
      try {
        const ticket = await ticketService.get(ticketId);
        if (currentSeq !== loadInvestigationSeq) return;

        // Verify ticket does not contradict run
        const ticketIdMismatch = !!run.ticket_id && !!ticket.id && ticket.id !== run.ticket_id && (ticket as any).internal_id !== run.ticket_id;
        const ticketBizMismatch = !!run.ticket_business_id && !!(ticket.ticket_id || (ticket as any).business_id) &&
          ticket.ticket_id !== run.ticket_business_id && (ticket as any).business_id !== run.ticket_business_id;

        if (ticketIdMismatch || ticketBizMismatch) {
          entitiesError.value = `Lineage Contradiction: Ticket returned (${ticket.ticket_id || ticket.id}) does not match run ticket reference (run.ticket_id=${run.ticket_id}, run.ticket_business_id=${run.ticket_business_id}).`;
          activeTicket.value = null;
          return;
        }

        activeTicket.value = ticket;
      } catch (err) {
        console.warn('Could not load ticket record:', err);
      }
    }

    // 3. Fetch Research Trace
    try {
      const trace = await generationService.getResearchTrace(runId);
      if (currentSeq !== loadInvestigationSeq) return;
      // Authoritative Lineage Check: Verify trace generation_run_id matches active run ID
      if (trace && trace.generation_run_id && trace.generation_run_id !== run.id) {
        entitiesError.value = `Lineage Contradiction: Research trace belongs to run #${trace.generation_run_id.slice(0, 8)}, not the selected run #${run.id.slice(0, 8)}.`;
        researchTrace.value = null;
        return;
      }
      researchTrace.value = trace;
    } catch (err) {
      console.warn('Could not load research trace:', err);
    }

    // 3b. Fetch E2 Investigation Bundle when run uses retained E2 methodology
    if (run.generation_architecture === 'task03j_e2_brgdg_v1') {
      try {
        const e2Inv = await generationService.getE2Investigation(runId);
        if (currentSeq !== loadInvestigationSeq) return;
        if (e2Inv && (!e2Inv.run_id || e2Inv.run_id === run.id)) {
          e2Investigation.value = e2Inv;
        }
      } catch (err) {
        console.warn('Could not load E2 investigation bundle:', err);
      }
    }

    // 4. Fetch Rule strictly if run.rule_id exists
    const ruleId = run.rule_id;
    if (ruleId) {
      try {
        const ruleData = await ruleService.get(ruleId);
        if (currentSeq !== loadInvestigationSeq) return;

        const ruleParentId = typeof ruleData.generation_run_id === 'string' ? ruleData.generation_run_id.trim() : null;

        // Downstream Lineage Verification (P0-B): Require rule's generation_run_id to match selected run ID
        if (ruleParentId && ruleParentId !== run.id) {
          // Recorded parent ID differs: mark lineage INVALID and suppress rule-derived evidence
          entitiesError.value = `Lineage Contradiction: Associated rule #${ruleId.slice(0, 8)} belongs to run #${ruleParentId.slice(0, 8)}, not the selected run #${run.id.slice(0, 8)}.`;
          activeRule.value = null;
          ruleValidations.value = null;
          ruleTranslations.value = null;
          ruleEvaluations.value = null;
          ruleReplays.value = null;
          return;
        } else if (!ruleParentId) {
          // Parent ID missing/null/empty: mark relationship UNVERIFIED or PARTIAL, suppress trusted rule-derived evidence, and show explicit diagnostic
          ruleLineageDiagnostic.value = `UNVERIFIED — PARENT RUN NOT RECORDED: Associated rule #${ruleId.slice(0, 8)} has no recorded parent run identifier. Trusted rule evidence is suppressed.`;
          activeRule.value = null;
          ruleValidations.value = null;
          ruleTranslations.value = null;
          ruleEvaluations.value = null;
          ruleReplays.value = null;
        } else {
          // ruleParentId === run.id: permit trusted rule-scoped presentation
          activeRule.value = ruleData;
          ruleLineageDiagnostic.value = null;
        }
      } catch (err) {
        console.warn('Could not load rule:', err);
        activeRule.value = null;
      }

      if (activeRule.value) {
        try {
          const valData = await ruleService.getValidations(ruleId);
          if (currentSeq !== loadInvestigationSeq) return;
          // P0-04 Run-Scoped Evidence Integrity: Require strict parent-child rule_id match.
          // Missing relationship identifiers do NOT silently pass as matching.
          const validVals = Array.isArray(valData)
            ? valData.filter((v: any) => Boolean(v && typeof v.rule_id === 'string' && v.rule_id === ruleId))
            : null;
          ruleValidations.value = validVals;
        } catch {
          ruleValidations.value = null;
        }

        try {
          const transData = await ruleService.getTranslations(ruleId);
          if (currentSeq !== loadInvestigationSeq) return;
          // P0-04 Run-Scoped Evidence Integrity: Require strict parent-child rule_id match.
          // Missing relationship identifiers do NOT silently pass as matching.
          const validTrans = Array.isArray(transData)
            ? transData.filter((t: any) => Boolean(t && typeof t.rule_id === 'string' && t.rule_id === ruleId))
            : null;
          ruleTranslations.value = validTrans;
        } catch {
          ruleTranslations.value = null;
        }

        // 5. Fetch downstream evaluation and telemetry replay records for this exact rule in parallel
        evaluationsLoading.value = true;
        replaysLoading.value = true;
        evaluationsState.value = 'LOADING';
        replaysState.value = 'LOADING';
        try {
          const [evalsRes, replaysRes] = await Promise.allSettled([
            evaluationService.listForRule(ruleId),
            replayService.listForRule(ruleId),
          ]);
          if (currentSeq !== loadInvestigationSeq) return;

          // Strict guard: ensure evaluations match the active rule id
          if (evalsRes.status === 'fulfilled') {
            const evals = evalsRes.value;
            if (!Array.isArray(evals)) {
              ruleEvaluations.value = null;
              evaluationsState.value = 'MALFORMED';
            } else if (evals.length === 0) {
              ruleEvaluations.value = [];
              evaluationsState.value = 'EMPTY_SUCCESS';
            } else {
              const allMatch = evals.every((e: any) => Boolean(e && typeof e.id === 'string' && e.rule_id === ruleId));
              if (!allMatch) {
                ruleEvaluations.value = null;
                evaluationsState.value = 'MALFORMED';
              } else {
                ruleEvaluations.value = evals;
                evaluationsState.value = 'RECORDED';
              }
            }
          } else {
            ruleEvaluations.value = null;
            evaluationsState.value = 'REQUEST_FAILURE';
          }

          // Strict guard: ensure replays match the active rule id
          if (replaysRes.status === 'fulfilled') {
            const replays = replaysRes.value;
            if (!Array.isArray(replays)) {
              ruleReplays.value = null;
              replaysState.value = 'MALFORMED';
            } else if (replays.length === 0) {
              ruleReplays.value = [];
              replaysState.value = 'EMPTY_SUCCESS';
            } else {
              const allMatch = replays.every((r: any) => Boolean(r && typeof r.id === 'string' && r.rule_id === ruleId));
              if (!allMatch) {
                ruleReplays.value = null;
                replaysState.value = 'MALFORMED';
              } else {
                ruleReplays.value = replays;
                replaysState.value = 'RECORDED';
              }
            }
          } else {
            ruleReplays.value = null;
            replaysState.value = 'REQUEST_FAILURE';
          }
        } catch {
          if (currentSeq === loadInvestigationSeq) {
            ruleEvaluations.value = null;
            ruleReplays.value = null;
            evaluationsState.value = 'REQUEST_FAILURE';
            replaysState.value = 'REQUEST_FAILURE';
          }
        } finally {
          if (currentSeq === loadInvestigationSeq) {
            evaluationsLoading.value = false;
            replaysLoading.value = false;
          }
        }
      } else {
        // No active rule for this run
        ruleEvaluations.value = null;
        ruleReplays.value = null;
        evaluationsState.value = 'NO_ACTIVE_RULE';
        replaysState.value = 'NO_ACTIVE_RULE';
        evaluationsLoading.value = false;
        replaysLoading.value = false;
      }
    } else {
      // No rule_id associated with this run
      ruleEvaluations.value = null;
      ruleReplays.value = null;
      evaluationsState.value = 'NO_ACTIVE_RULE';
      replaysState.value = 'NO_ACTIVE_RULE';
      evaluationsLoading.value = false;
      replaysLoading.value = false;
    }
  } catch (err) {
    if (currentSeq !== loadInvestigationSeq) return;
    entitiesError.value = err instanceof Error ? err.message : 'Failed to load active investigation';
  } finally {
    if (currentSeq === loadInvestigationSeq) {
      loadingEntities.value = false;
    }
  }
}

function handleSelectRun(run: GenerationRunResponse): void {
  const newCaseId = run.authoritative_case_id || null;
  const newTicketId = run.ticket_business_id || run.ticket_id || null;

  store.hints.runId = run.id;
  store.hints.caseId = newCaseId;
  store.hints.ticketId = newTicketId;

  // Build clean query: keep phase if valid, set runId, set caseId only if present, set ticketId only if present
  const cleanQuery: Record<string, string> = { runId: run.id };
  if (route.query.phase && ['1', '2', '3', '4', '5'].includes(String(route.query.phase))) {
    cleanQuery.phase = String(route.query.phase);
  }
  if (newCaseId) cleanQuery.caseId = newCaseId;
  if (newTicketId) cleanQuery.ticketId = newTicketId;

  // P0-01 Async Race Protection: If already loaded or currently loading this exact run without error, avoid duplicate fetch
  if (selectedRunId.value === run.id && activeRun.value?.id === run.id && !entitiesError.value) {
    router.replace({ query: cleanQuery }).catch(() => {});
    return;
  }

  // Set selectedRunId immediately to block subsequent route watcher from triggering duplicate call
  selectedRunId.value = run.id;
  router.replace({ query: cleanQuery }).catch(() => {});
  store.verify().catch(() => {});
  loadInvestigationData(run.id);
}

// Watch route query (explicit URL runId / run_id / run takes priority) and store hints
watch(
  () => [route.query.runId, route.query.run_id, route.query.run, store.facts.runId],
  ([qRunId, qRunIdSnake, qRun, storeRunId]) => {
    const targetRunId: string | null =
      (typeof qRunId === 'string' ? qRunId : null) ||
      (typeof qRunIdSnake === 'string' ? qRunIdSnake : null) ||
      (typeof qRun === 'string' ? qRun : null) ||
      (typeof storeRunId === 'string' ? storeRunId : null);
    // P0-01 Async Race Protection: Trigger ONLY if targetRunId differs from both selectedRunId AND activeRun.id
    if (targetRunId && targetRunId !== selectedRunId.value && targetRunId !== activeRun.value?.id) {
      loadInvestigationData(targetRunId);
    }
  },
  { immediate: true }
);

// Watch route phase parameter explicitly so deep linking directly mounts requested phase
watch(
  () => route.query.phase,
  (newPhase) => {
    if (newPhase && ['1', '2', '3', '4', '5'].includes(String(newPhase))) {
      activePhase.value = parseInt(String(newPhase), 10);
    }
  },
  { immediate: true }
);

onMounted(async () => {
  window.addEventListener('keydown', handleGlobalKeydown);

  const p = typeof route.query.phase === 'string' ? route.query.phase : null;
  if (p && ['1', '2', '3', '4', '5'].includes(p)) {
    activePhase.value = parseInt(p, 10);
  }

  const tasks: Promise<unknown>[] = [loadRuns()];
  if (store.hasHints && (store.resolution === 'UNRESOLVED' || store.resolution === 'ERROR')) {
    tasks.push(store.verify());
  }
  await Promise.allSettled(tasks);
});

onUnmounted(() => {
  window.removeEventListener('keydown', handleGlobalKeydown);
});

defineExpose({
  isSelectorModalOpen,
  openSelectorModal,
  closeSelectorModal,
  getFocusableElements,
  isElementFocusable,
  modalDialogRef,
  closeBtnRef,
  selectedRunId,
  activeRun,
});
</script>

<template>
  <div class="view-container sf-page workspace-view" data-testid="analysis-workspace-landing">
    <!-- Active 5-Phase Story-First Analysis Canvas (When an authoritative run is loaded) -->
    <section v-if="hasActiveRun" class="story-workspace-canvas" aria-label="Five-phase investigation canvas">
      <!-- Zone 1: Persistent Context Header -->
      <WorkspaceHeader
        :incident-title="activeTicket?.title || (loadingEntities ? 'Verifying active investigation lineage…' : store.displayTitle)"
        :ticket-business-id="activeTicket?.ticket_id || activeRun?.ticket_business_id"
        :run-id="activeRun?.id || selectedRunId"
        :generation-architecture="activeRun?.generation_architecture || 'NOT_RECORDED'"
        :execution-mode="activeRun?.mode || 'NOT_RECORDED'"
        :provider-model="actualProviderModel || 'NOT_RECORDED'"
        :status="activeRun?.status || (loadingEntities ? 'VERIFYING' : 'NOT_RECORDED')"
        :current-stage="activeRun?.current_stage || (loadingEntities ? 'VERIFYING' : 'NOT_RECORDED')"
        :rule-id="activeRule?.id"
        :lineage-status="lineageStatus"
        :show-audit-toggle="true"
        :is-audit-open="drawerExpanded"
        @switch-investigation="openSelectorModal"
        @toggle-audit="toggleDrawer"
        @toggle-audit-drawer="toggleDrawer"
      />

      <!-- Zone 2: Five-Phase Interactive Navigation Stepper -->
      <WorkspacePhaseNav
        :active-phase="activePhase"
        @select-phase="setPhase"
      />

      <!-- Main Workspace Work Area: Canvas + Docked/Overlay Technical Inspector -->
      <div class="workspace-work-area" :class="{ 'with-inspector-open': drawerExpanded }" id="work">
        <!-- Zone 3: Active Phase Visual Canvas -->
        <main class="phase-canvas-main" aria-label="Five-phase investigation canvas main">
          <!-- Loading State for Entities -->
          <div v-if="loadingEntities" class="sf-card p-12 text-center" role="status">
            <p class="sf-meta">Verifying authoritative investigation lineage…</p>
          </div>

          <!-- Error State / Lineage Contradiction -->
          <div v-else-if="entitiesError" class="sf-notice bad" role="alert" data-testid="lineage-error-alert">
            <strong class="text-rose">Lineage Verification Failed:</strong> {{ entitiesError }}
            <button type="button" class="sf-btn-secondary ml-3" @click="selectedRunId && loadInvestigationData(selectedRunId)">
              Retry
            </button>
          </div>

          <!-- Phase Components -->
          <div v-else class="phase-content-wrapper">
            <!-- Failed Run Diagnostic Banner (P0-D) -->
            <div
              v-if="activeRun?.status === 'FAILED'"
              class="sf-notice bad mb-4"
              role="alert"
              data-testid="run-failure-banner"
            >
              <div class="flex items-center gap-2 font-bold text-rose">
                <span>RUN EXECUTION FAILED</span>
                <span class="sf-chip bad font-mono text-xs">Stage: {{ activeRun.current_stage || 'NOT_RECORDED' }}</span>
              </div>
              <p v-if="activeRun.safe_error_message" class="text-xs text-rose mt-1 m-0">
                {{ activeRun.safe_error_message }}
              </p>
              <p v-else-if="activeRun.error_code" class="text-xs font-mono text-rose mt-1 m-0">
                Error code: {{ activeRun.error_code }}
              </p>
              <p class="text-xs text-dim mt-1 m-0">
                Downstream Sigma compilation, validation and evaluation artifacts are marked NOT RECORDED. No synthetic rules are generated.
              </p>
            </div>

            <!-- Rule Lineage Unverified Diagnostic Banner (P0-B) -->
            <div
              v-if="ruleLineageDiagnostic"
              class="sf-notice warn mb-4"
              role="alert"
              data-testid="rule-lineage-diagnostic"
            >
              <div class="flex items-center gap-2 font-bold text-amber">
                <span>RULE LINEAGE UNVERIFIED</span>
                <span class="sf-chip warn font-mono text-xs">UNVERIFIED — PARENT RUN NOT RECORDED</span>
              </div>
              <p class="text-xs text-dim mt-1 m-0">
                {{ ruleLineageDiagnostic }}
              </p>
            </div>

            <Phase1Intake
              v-if="activePhase === 1"
              :ticket="activeTicket"
              :run="activeRun"
              :research-trace="researchTrace"
              :e2-investigation="e2Investigation"
              @next-phase="setPhase(2)"
              @navigate-phase="setPhase"
            />

            <Phase2Intelligence
              v-else-if="activePhase === 2"
              :run="activeRun"
              :trace="researchTrace"
              :research-trace="researchTrace"
              :e2-investigation="e2Investigation"
              @prev-phase="setPhase(1)"
              @next-phase="setPhase(3)"
              @navigate-phase="setPhase"
            />

            <Phase3Proposal
              v-else-if="activePhase === 3"
              :run="activeRun"
              :trace="researchTrace"
              :research-trace="researchTrace"
              :e2-investigation="e2Investigation"
              @prev-phase="setPhase(2)"
              @next-phase="setPhase(4)"
              @navigate-phase="setPhase"
            />

            <Phase4Verification
              v-else-if="activePhase === 4"
              :run="activeRun"
              :rule="activeRule"
              :validations="ruleValidations"
              :translations="ruleTranslations"
              :research-trace="researchTrace"
              :e2-investigation="e2Investigation"
              @navigate-phase="setPhase"
            />

            <Phase5Evaluation
              v-else-if="activePhase === 5"
              :run="activeRun"
              :rule="activeRule"
              :evaluations="ruleEvaluations"
              :evaluations-loading="evaluationsLoading"
              :evaluations-state="evaluationsState"
              :replays="ruleReplays"
              :replays-loading="replaysLoading"
              :replays-state="replaysState"
              :e2-investigation="e2Investigation"
              @navigate-phase="setPhase"
            />
          </div>
        </main>

        <!-- Persistent Collapsible Technical Audit Drawer (Right-side docked / overlay) -->
        <TechnicalAuditDrawer
          :run="activeRun"
          :is-open="drawerExpanded"
          @close="closeDrawer"
          @toggle="toggleDrawer"
        />
      </div>
    </section>

    <!-- Investigation Context Switcher Modal (Phase 4 IA: Fast header switcher, eliminates 2500px bottom scrolling) -->
    <div v-if="hasActiveRun" class="selector-modal-container">
      <div
        v-show="isSelectorModalOpen"
        class="selector-modal-backdrop"
        data-testid="selector-modal-backdrop"
        @click.self="closeSelectorModal"
      >
        <div
          ref="modalDialogRef"
          class="selector-modal-dialog sf-card"
          role="dialog"
          aria-modal="true"
          aria-labelledby="modal-selector-title"
          tabindex="-1"
          @keydown="handleGlobalKeydown"
        >
          <div class="selector-modal-header">
            <div>
              <h3 id="modal-selector-title" class="sf-h3 m-0">Switch Active Investigation</h3>
              <p class="sf-meta m-0">Select an authoritative benchmark incident or recent run to load its full pipeline state.</p>
            </div>
            <button
              ref="closeBtnRef"
              type="button"
              class="sf-btn-secondary modal-close-btn"
              data-testid="close-selector-modal"
              aria-label="Close modal"
              @click="closeSelectorModal"
            >
              ✕
            </button>
          </div>
          <div class="selector-modal-body">
            <InvestigationSelector
              :runs="runs"
              :runs-loading="runsLoading"
              :runs-error="runsError"
              :runs-total="runsTotal"
              :active-ticket-business-id="activeTicket?.ticket_id || activeRun?.ticket_business_id"
              @select-run="handleSelectRunAndClose"
              @load-runs="loadRuns"
            />
          </div>
        </div>
      </div>
    </div>

    <!-- Fallback / Landing Investigation Overview (When no active run is loaded) -->
    <div v-if="!hasActiveRun" class="selector-wrapper" data-testid="landing-selector-wrapper">
      <InvestigationSelector
        :runs="runs"
        :runs-loading="runsLoading"
        :runs-error="runsError"
        :runs-total="runsTotal"
        :active-ticket-business-id="activeTicket?.ticket_id || activeRun?.ticket_business_id"
        @select-run="handleSelectRun"
        @load-runs="loadRuns"
      />
    </div>
  </div>
</template>

<style scoped>
.workspace-view {
  display: flex;
  flex-direction: column;
  min-height: calc(100vh - 4rem);
  width: 100%;
  max-width: 1680px;
  margin: 0 auto;
  padding: 0;
}

@media (max-width: 1280px) {
  .workspace-view {
    padding: 0;
    max-width: 1240px;
  }
}

@media (max-width: 768px) {
  .workspace-view {
    padding: 0;
  }
}

.workspace-top-head {
  border-bottom: 1px solid var(--border-subtle, #E2E8F0);
  padding-bottom: 1rem;
}

.story-workspace-canvas {
  display: flex;
  flex-direction: column;
  gap: 12px;
  position: relative;
  min-width: 0;
}

.workspace-work-area {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 14px;
  align-items: start;
  width: 100%;
}

.workspace-work-area.with-inspector-open {
  grid-template-columns: minmax(0, 1fr) 340px;
}

.phase-canvas-main {
  min-width: 0;
  width: 100%;
}

@media (max-width: 1200px) {
  .workspace-work-area.with-inspector-open {
    grid-template-columns: minmax(0, 1fr);
  }
}

.selector-wrapper {
  width: 100%;
}

/* Context Switcher Modal */
.selector-modal-backdrop {
  position: fixed;
  inset: 0;
  background: rgba(15, 23, 42, 0.65);
  backdrop-filter: blur(4px);
  z-index: 1050;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 1.5rem;
  overflow-y: auto;
}

.selector-modal-dialog {
  background: var(--bg-surface, #FFFFFF);
  border: 1px solid var(--border-subtle, #E2E8F0);
  border-radius: var(--radius-lg, 12px);
  width: 100%;
  max-width: 1240px;
  max-height: 88vh;
  display: flex;
  flex-direction: column;
  box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.25);
  overflow: hidden;
  outline: none;
}

.selector-modal-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 1.25rem 1.5rem;
  border-bottom: 1px solid var(--border-subtle, #E2E8F0);
  background: var(--bg-surface, #FFFFFF);
  flex-shrink: 0;
}

.selector-modal-body {
  padding: 1.5rem;
  overflow-y: auto;
  max-height: calc(88vh - 80px);
  -webkit-overflow-scrolling: touch;
}

.modal-close-btn {
  font-size: 1.15rem;
  line-height: 1;
  padding: 0.35rem 0.65rem;
  cursor: pointer;
}

@media (max-width: 768px) {
  .selector-modal-backdrop {
    padding: 0.5rem;
    align-items: flex-end;
  }

  .selector-modal-dialog {
    max-width: 100%;
    max-height: 94vh;
    border-bottom-left-radius: 0;
    border-bottom-right-radius: 0;
  }

  .selector-modal-header {
    padding: 0.875rem 1rem;
  }

  .selector-modal-body {
    padding: 0.875rem 1rem;
    max-height: calc(94vh - 65px);
  }
}
</style>
