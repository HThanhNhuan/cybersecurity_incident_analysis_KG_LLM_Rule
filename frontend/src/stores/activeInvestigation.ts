/**
 * Active Investigation store (APP-4.3 Batch 1A).
 *
 * AUTHORITY & LINEAGE MODEL
 * -------------------------
 * - Query parameters, route params and sessionStorage are NAVIGATION HINTS only.
 * - An investigation becomes `VERIFIED` only after authoritative FastAPI records
 *   confirm the entire lineage:
 *     Case (if present) <-> Ticket <-> Generation Run <-> Rule
 * - Opening a run directly (e.g. `/generation-runs/:runId`) requires resolving
 *   the run's referenced ticket against the backend; if the ticket is missing
 *   or inconsistent, the lineage is never VERIFIED.
 * - If a run has no associated rule, lineage is PARTIAL, never VERIFIED.
 * - Generation architecture (e.g. KG_ASSISTED, FLAT_RETRIEVAL_NO_KG, benchmark)
 *   is strictly separated from actual LLM provider/model identity (e.g. gemini-1.5-pro).
 *   If actual provider identity is not recorded in authoritative records, it displays
 *   as NOT_RECORDED.
 * - Only identifier hints are persisted in sessionStorage. Verification results
 *   are never persisted; a reloaded context always begins as UNRESOLVED.
 */
import { defineStore } from 'pinia';
import { ApiError } from '@/api/client';
import { caseService } from '@/services/caseService';
import { ticketService } from '@/services/ticketService';
import { generationService } from '@/services/generationService';
import { ruleService } from '@/services/ruleService';
import type { GenerationRunResponse } from '@/types/generation';

export type ResolutionState =
  | 'UNRESOLVED'
  | 'VERIFYING'
  | 'VERIFIED'
  | 'PARTIAL'
  | 'INVALID'
  | 'ERROR';

/** Identifier hints. None of these is evidence of persisted lineage. */
export interface InvestigationHints {
  caseId: string | null;
  ticketId: string | null;
  runId: string | null;
}

/** Authoritative facts derived exclusively from backend API responses. */
export interface VerifiedFacts {
  caseTitle: string | null;
  ticketTitle: string | null;
  ticketBusinessId: string | null;
  ticketInternalId: string | null;
  runId: string | null;
  runStatus: string | null;
  currentStage: string | null;
  generationArchitecture: string | null;
  executionMode: string | null;
  providerModel: string | null;
  isControlled: boolean;
  ruleId: string | null;
}

export interface ActiveInvestigationState {
  hints: InvestigationHints;
  resolution: ResolutionState;
  reasons: string[];
  facts: VerifiedFacts;
  /** True when the run itself exists and is authenticated against the ticket. */
  runConfirmed: boolean;
}

/**
 * Explicit navigation seed ONLY: the case the guided "Start Investigation"
 * entry should prefer when the backend registry lists it. It is not proof of
 * any run, rule, provider or status.
 */
export const GUIDED_START_CASE_SEED = 'case_01_powershell_encoded';

export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const CASE_ID_RE = /^[a-z0-9_]{3,80}$/;
const TICKET_ID_RE = /^[A-Za-z0-9._:-]{1,100}$/;

const STORAGE_KEY = 'sigmagen:active_investigation:v2';
const LEGACY_STORAGE_KEY = 'sigmagen:active_investigation';

const emptyHints = (): InvestigationHints => ({ caseId: null, ticketId: null, runId: null });
const emptyFacts = (): VerifiedFacts => ({
  caseTitle: null,
  ticketTitle: null,
  ticketBusinessId: null,
  ticketInternalId: null,
  runId: null,
  runStatus: null,
  currentStage: null,
  generationArchitecture: null,
  executionMode: null,
  providerModel: null,
  isControlled: false,
  ruleId: null,
});

function cleanHint(value: unknown, re: RegExp): string | null {
  if (typeof value !== 'string') return null;
  const v = value.trim();
  return re.test(v) ? v : null;
}

/** Validate untrusted persisted state. Anything malformed is dropped. */
export function sanitizeHints(raw: unknown): InvestigationHints {
  if (!raw || typeof raw !== 'object') return emptyHints();
  const r = raw as Record<string, unknown>;
  return {
    caseId: cleanHint(r.caseId, CASE_ID_RE),
    ticketId: cleanHint(r.ticketId, TICKET_ID_RE),
    runId: typeof r.runId === 'string' ? r.runId.trim() || null : null,
  };
}

function loadPersistedHints(): InvestigationHints {
  try {
    if (typeof window !== 'undefined' && window.sessionStorage) {
      window.sessionStorage.removeItem(LEGACY_STORAGE_KEY);
      const raw = window.sessionStorage.getItem(STORAGE_KEY);
      if (raw) return sanitizeHints(JSON.parse(raw));
    }
  } catch {
    // storage unavailable or corrupted: treat as no context
  }
  return emptyHints();
}

function persistHints(hints: InvestigationHints): void {
  try {
    if (typeof window !== 'undefined' && window.sessionStorage) {
      if (!hints.caseId && !hints.ticketId && !hints.runId) {
        window.sessionStorage.removeItem(STORAGE_KEY);
      } else {
        window.sessionStorage.setItem(STORAGE_KEY, JSON.stringify(hints));
      }
    }
  } catch {
    // ignored
  }
}

function isNotFound(e: unknown): boolean {
  return e instanceof ApiError && e.status === 404;
}

function describeError(e: unknown): string {
  if (e instanceof ApiError) return `${e.status || 'network'}: ${e.message}`;
  if (e instanceof Error) return e.message;
  return 'Unknown verification failure';
}

/** Extract actual LLM provider/model identifier if recorded in step metadata. */
export function extractActualProviderModel(run: GenerationRunResponse): string | null {
  if (!run.steps || !Array.isArray(run.steps)) return null;
  for (const step of run.steps) {
    const meta = step.step_metadata as Record<string, unknown> | null;
    if (meta && typeof meta === 'object') {
      if (typeof meta.model === 'string' && meta.model.trim()) return meta.model.trim();
      if (typeof meta.model_id === 'string' && meta.model_id.trim()) return meta.model_id.trim();
      if (typeof meta.model_identifier === 'string' && meta.model_identifier.trim()) return meta.model_identifier.trim();
      if (typeof meta.provider === 'string' && meta.provider.trim()) return meta.provider.trim();
      if (typeof meta.llm_provider === 'string' && meta.llm_provider.trim()) return meta.llm_provider.trim();
      if (typeof meta.provider_class === 'string' && meta.provider_class.trim()) return meta.provider_class.trim();
    }
  }
  return null;
}

let verifySeq = 0;

export const useActiveInvestigationStore = defineStore('activeInvestigation', {
  state: (): ActiveInvestigationState => ({
    hints: loadPersistedHints(),
    resolution: 'UNRESOLVED',
    reasons: [],
    facts: emptyFacts(),
    runConfirmed: false,
  }),

  getters: {
    hasHints(state): boolean {
      return Boolean(state.hints.caseId || state.hints.ticketId || state.hints.runId);
    },
    /** True only after backend verification. Hints alone never qualify. */
    isVerified(state): boolean {
      return state.resolution === 'VERIFIED';
    },
    /** Human title: only backend-derived text; otherwise explicit unverified wording. */
    displayTitle(state): string {
      if (state.resolution === 'VERIFIED' || state.runConfirmed) {
        return state.facts.caseTitle || state.facts.ticketTitle || 'Generation run';
      }
      return 'Unverified investigation context';
    },
    /** Display actual provider identity, or explicit NOT_RECORDED if absent. */
    providerDisplay(state): string {
      return state.facts.providerModel || 'NOT_RECORDED';
    },
    /** Display generation architecture distinctly. */
    architectureDisplay(state): string {
      return state.facts.generationArchitecture || 'NOT_AVAILABLE';
    },
    /** Display execution mode distinctly. */
    executionModeDisplay(state): string {
      return state.facts.executionMode || 'NOT_AVAILABLE';
    },
    /** Run URL for hints (check `isVerified` before calling it "Resume"). */
    workspaceUrl(state): string {
      const runId = state.facts.runId || state.hints.runId;
      if (!runId || !UUID_RE.test(runId)) return '/workspace';
      const params = new URLSearchParams();
      if (state.hints.caseId) params.set('caseId', state.hints.caseId);
      const ticket = state.facts.ticketBusinessId || state.hints.ticketId;
      if (ticket) params.set('ticketId', ticket);
      const qs = params.toString();
      return `/generation-runs/${encodeURIComponent(runId)}${qs ? `?${qs}` : ''}`;
    },
    /** Flagship 5-phase Story-First Analysis Workspace URL. */
    storyWorkspaceUrl(state): string {
      const runId = state.facts.runId || state.hints.runId;
      if (!runId || !UUID_RE.test(runId)) return '/workspace';
      const params = new URLSearchParams();
      if (state.hints.caseId) params.set('caseId', state.hints.caseId);
      const ticket = state.facts.ticketBusinessId || state.hints.ticketId;
      if (ticket) params.set('ticketId', ticket);
      params.set('runId', runId);
      const qs = params.toString();
      return `/workspace?${qs}`;
    },
    /** Only a verified rule link is exposed. */
    verifiedRuleUrl(state): string | null {
      return state.resolution === 'VERIFIED' && state.facts.ruleId
        ? `/rules/${encodeURIComponent(state.facts.ruleId)}`
        : null;
    },
  },

  actions: {
    /**
     * Replace hints wholesale (never merge) so identifiers from a previous
     * case/ticket/run cannot leak into a new selection. Resets verification.
     */
    setHints(next: Partial<InvestigationHints>): boolean {
      const hints: InvestigationHints = {
        caseId: next.caseId ?? null,
        ticketId: next.ticketId ?? null,
        runId: next.runId ?? null,
      };
      const same =
        hints.caseId === this.hints.caseId &&
        hints.ticketId === this.hints.ticketId &&
        hints.runId === this.hints.runId;
      if (same) return false;
      verifySeq++;
      this.hints = hints;
      this.resolution = 'UNRESOLVED';
      this.reasons = [];
      this.facts = emptyFacts();
      this.runConfirmed = false;
      persistHints(hints);
      return true;
    },

    /** Explicit user selection (e.g. "Open Analysis"). Verifies against the backend. */
    async beginInvestigation(next: Partial<InvestigationHints>): Promise<ResolutionState> {
      this.setHints(next);
      return this.verify();
    },

    /**
     * Route sync. Only explicit investigation identifiers in the URL are
     * treated as hints: `runId` route param on /generation-runs/:runId, plus
     * `caseId` / `ticketId` / `runId` query parameters.
     */
    syncFromRoute(
      query: Record<string, unknown>,
      params: Record<string, unknown>,
      path = ''
    ): boolean {
      const q = (k: string) => (typeof query[k] === 'string' ? (query[k] as string) : null);
      const isRunRoute = /^\/generation-runs\/[^/]+/.test(path) || typeof params.runId === 'string';
      const runFromRoute = isRunRoute && typeof params.runId === 'string' ? (params.runId as string) : null;
      const caseId = q('caseId');
      const ticketId = q('ticketId');
      const runId = runFromRoute ?? q('runId');
      if (!caseId && !ticketId && !runId) return false;
      return this.setHints({
        caseId: cleanHint(caseId, CASE_ID_RE) ?? (caseId ? '__invalid__' : null),
        ticketId: cleanHint(ticketId, TICKET_ID_RE) ?? (ticketId ? '__invalid__' : null),
        runId,
      });
    },

    /** Verify current hints against authoritative backend responses. */
    async verify(): Promise<ResolutionState> {
      const h = this.hints;
      if (!h.caseId && !h.ticketId && !h.runId) {
        this.resolution = 'UNRESOLVED';
        this.reasons = ['No investigation selected.'];
        return this.resolution;
      }
      const seq = ++verifySeq;
      const reasons: string[] = [];
      const facts = emptyFacts();
      let runConfirmed = false;
      const finish = (state: ResolutionState): ResolutionState => {
        if (seq !== verifySeq) return this.resolution;
        this.resolution = state;
        this.reasons = reasons;
        this.facts = facts;
        this.runConfirmed = runConfirmed;
        return state;
      };

      // Format validation
      if (h.caseId === '__invalid__' || h.ticketId === '__invalid__') {
        reasons.push('A case or ticket identifier in the URL is malformed.');
        return finish('INVALID');
      }
      if (h.runId && !UUID_RE.test(h.runId)) {
        reasons.push(`Run identifier "${h.runId.slice(0, 40)}" is not a valid UUID.`);
        return finish('INVALID');
      }

      this.resolution = 'VERIFYING';
      this.reasons = [];

      try {
        // 1. Authoritative Case (if provided) — supports both Legacy Authoritative and E2 Frozen Research cases
        let caseRecord: Awaited<ReturnType<typeof caseService.getAuthoritative>> | null = null;
        let e2CaseRecord: Awaited<ReturnType<typeof caseService.listFrozenE2>>[number] | null = null;
        if (h.caseId) {
          try {
            caseRecord = await caseService.getAuthoritative(h.caseId);
            facts.caseTitle = caseRecord.title;
          } catch (e) {
            if (isNotFound(e)) {
              try {
                const e2List = await caseService.listFrozenE2();
                const foundE2 = e2List.find((c) => c.case_id === h.caseId) || null;
                if (foundE2) {
                  e2CaseRecord = foundE2;
                  facts.caseTitle = foundE2.title;
                }
              } catch {
                // Fall through to INVALID if E2 registry also unavailable
              }
              if (!e2CaseRecord) {
                reasons.push(`Case "${h.caseId}" does not exist in the authoritative case registry.`);
                return finish('INVALID');
              }
            } else {
              throw e;
            }
          }
          if (caseRecord && h.ticketId && h.ticketId !== caseRecord.ticket_id) {
            reasons.push(
              `Ticket "${h.ticketId}" does not belong to case "${h.caseId}" (registry ticket: "${caseRecord.ticket_id}").`
            );
            return finish('INVALID');
          }
          if (e2CaseRecord?.projected_run_id && h.runId && e2CaseRecord.projected_run_id !== h.runId) {
            reasons.push(
              `Run ${h.runId.slice(0, 8)}… is not the persisted run of E2 case "${e2CaseRecord.case_id}".`
            );
            return finish('INVALID');
          }
        }

        // 2. Ticket Verification (if hint supplied)
        let ticketRecord: Awaited<ReturnType<typeof ticketService.get>> | null = null;
        if (h.ticketId) {
          try {
            ticketRecord = await ticketService.get(h.ticketId);
            facts.ticketTitle = ticketRecord.title;
            facts.ticketBusinessId = ticketRecord.ticket_id;
            facts.ticketInternalId = ticketRecord.id;
          } catch (e) {
            if (isNotFound(e)) {
              reasons.push(`Referenced ticket "${h.ticketId}" was not found in the backend.`);
              return finish('INVALID');
            }
            throw e;
          }
        }

        // 3. Generation Run
        const runKey = h.runId ?? caseRecord?.generation_run_id ?? null;
        if (!runKey) {
          reasons.push(
            caseRecord
              ? `Case "${caseRecord.case_id}" has no persisted generation run yet.`
              : 'No generation run is selected.'
          );
          return finish('PARTIAL');
        }
        if (!UUID_RE.test(runKey)) {
          reasons.push('Backend returned a non-UUID run identifier.');
          return finish('INVALID');
        }

        let run: Awaited<ReturnType<typeof generationService.get>>;
        try {
          run = await generationService.get(runKey);
        } catch (e) {
          if (isNotFound(e)) {
            reasons.push(`Generation run ${runKey.slice(0, 8)}… does not exist in the backend.`);
            return finish('INVALID');
          }
          throw e;
        }

        facts.runId = run.id;
        facts.runStatus = run.status;
        facts.currentStage = run.current_stage || null;
        facts.generationArchitecture = run.generation_architecture || null;
        facts.executionMode = run.mode || null;
        const isControlledRun = (val?: string | null) =>
          Boolean(val && (val.toUpperCase().includes('FROZEN') || val.toUpperCase().includes('CONTROLLED')));
        facts.isControlled =
          isControlledRun(run.mode) ||
          isControlledRun(run.generation_architecture) ||
          Boolean(run.authoritative_case_id);
        facts.providerModel = extractActualProviderModel(run);

        // 4. Ticket Lineage Verification (MANDATORY: Even for run-only deep links)
        const targetTicketKey = ticketRecord
          ? ticketRecord.ticket_id
          : caseRecord?.ticket_id ?? run.ticket_business_id ?? run.ticket_id ?? null;
        if (!targetTicketKey) {
          reasons.push('Run does not reference a persisted ticket.');
          return finish('PARTIAL');
        }

        if (!ticketRecord) {
          try {
            ticketRecord = await ticketService.get(targetTicketKey);
            facts.ticketTitle = ticketRecord.title;
            facts.ticketBusinessId = ticketRecord.ticket_id;
            facts.ticketInternalId = ticketRecord.id;
          } catch (e) {
            if (isNotFound(e)) {
              reasons.push(`Referenced ticket "${targetTicketKey}" was not found in the backend.`);
              return finish('INVALID');
            }
            throw e;
          }
        }

        // Validate Run <-> Ticket Consistency
        const ticketMatches =
          run.ticket_id === ticketRecord.id ||
          run.ticket_id === ticketRecord.ticket_id ||
          run.ticket_business_id === ticketRecord.ticket_id;
        if (!ticketMatches) {
          reasons.push(
            `Run ${run.id.slice(0, 8)}… belongs to ticket "${run.ticket_business_id ?? run.ticket_id}", not "${targetTicketKey}".`
          );
          return finish('INVALID');
        }

        if (h.ticketId && h.ticketId !== ticketRecord.ticket_id && h.ticketId !== ticketRecord.id) {
          reasons.push(`User ticket hint "${h.ticketId}" contradicts authoritative ticket "${ticketRecord.ticket_id}".`);
          return finish('INVALID');
        }

        // Validate Run <-> Case Consistency
        if (h.caseId && run.authoritative_case_id && run.authoritative_case_id !== h.caseId) {
          reasons.push(
            `Run ${run.id.slice(0, 8)}… is recorded under case "${run.authoritative_case_id}", not "${h.caseId}".`
          );
          return finish('INVALID');
        }
        if (caseRecord?.generation_run_id && h.runId && caseRecord.generation_run_id !== h.runId) {
          reasons.push(
            `Run ${h.runId.slice(0, 8)}… is not the persisted run of case "${caseRecord.case_id}".`
          );
          return finish('INVALID');
        }

        // If case was not provided in hints, but run has authoritative_case_id, resolve caseTitle
        if (!facts.caseTitle && run.authoritative_case_id) {
          try {
            const resolvedCase = await caseService.getAuthoritative(run.authoritative_case_id);
            facts.caseTitle = resolvedCase.title;
          } catch {
            // Case resolution is optional enrichment if not supplied in hints
          }
        }

        runConfirmed = true;

        // 4. Associated Rule Verification
        const ruleKey = run.rule_id ?? null;
        if (!ruleKey) {
          reasons.push(`Run ${run.id.slice(0, 8)}… has no associated Sigma rule.`);
        } else {
          try {
            const rule = await ruleService.get(ruleKey);
            if (rule.generation_run_id !== run.id) {
              reasons.push(`Rule ${ruleKey.slice(0, 8)}… belongs to a different generation run.`);
              return finish('INVALID');
            }
            facts.ruleId = rule.id;
          } catch (e) {
            if (isNotFound(e)) {
              reasons.push(`Rule ${ruleKey.slice(0, 8)}… referenced by the run was not found.`);
              return finish('PARTIAL');
            }
            throw e;
          }
        }

        // 4b. Strict Validation Step Lineage Verification
        if (ruleKey && run.steps && Array.isArray(run.steps)) {
          const valStep = run.steps.find((s) => s.stage_name === 'RULE_VALIDATED');
          if (valStep) {
            if (valStep.generation_run_id && valStep.generation_run_id !== run.id) {
              reasons.push(
                `Validation step belongs to a different generation run (${valStep.generation_run_id.slice(0, 8)}…).`
              );
              return finish('INVALID');
            }
            if (!valStep.generation_run_id) {
              reasons.push('Validation step is missing generation_run_id lineage.');
            }
          }
        }

        // 5. Stage & Mode Completeness
        if (!facts.currentStage) {
          reasons.push('Current stage is not recorded by the backend.');
        }

        // Missing rule or incomplete lineage results in PARTIAL, never VERIFIED
        const isComplete =
          reasons.length === 0 &&
          Boolean(facts.runId) &&
          Boolean(facts.ticketBusinessId) &&
          Boolean(facts.ruleId) &&
          Boolean(facts.currentStage);

        return finish(isComplete ? 'VERIFIED' : 'PARTIAL');
      } catch (e) {
        reasons.push(`Verification could not complete: ${describeError(e)}`);
        return finish('ERROR');
      }
    },

    clearActive(): void {
      verifySeq++;
      this.hints = emptyHints();
      this.resolution = 'UNRESOLVED';
      this.reasons = [];
      this.facts = emptyFacts();
      this.runConfirmed = false;
      persistHints(this.hints);
    },
  },
});
