import { describe, it, expect, beforeEach, vi } from 'vitest';
import { api } from '@/api/client';
import { researchEvidenceService } from '@/services/researchEvidenceService';

describe('WP02A.1-R1 R1-03 Truthful Frontend Readiness Semantics', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  const baseHealth = {
    status: 'HEALTHY',
    database: 'CONNECTED',
    research_checkpoint: 'f38dd00',
  };

  const healthyCoreComponents = {
    retrieval: 'AVAILABLE',
    knowledge_graph: 'AVAILABLE',
    grounding_adapter: 'AVAILABLE',
  };

  it('keeps CONTROLLED_ONLY distinct from verified external LLM readiness', async () => {
    vi.spyOn(api, 'get').mockImplementation(async (url: string) => {
      if (url === '/health') return baseHealth;
      return {
        live_generation: {
          status: 'CONTROLLED_ONLY',
          readiness_state: 'controlled_only',
          external_execution_verified: false,
        },
        components: {
          ...healthyCoreComponents,
          llm_drafting: 'AVAILABLE_CONTROLLED',
        },
      };
    });

    const snap = await researchEvidenceService.probeLiveRuntimeStatus();
    expect(snap.reachable).toBe(true);
    expect(snap.runtimeState).toBe('FULL_AVAILABLE');
    expect(snap.systemAvailabilityScope).toBe('SYSTEM_AND_COMPONENT_REACHABILITY_ONLY');
    expect(snap.capabilitiesLiveGenerationStatus).toBe('CONTROLLED_ONLY');
    expect(snap.capabilitiesReadinessState).toBe('controlled_only');
    expect(snap.externalExecutionVerified).toBe(false);
    expect(snap.externalLlmReadiness).toBe('CONTROLLED_ONLY');
  });

  it('keeps configured_unverified distinct from verified live execution', async () => {
    vi.spyOn(api, 'get').mockImplementation(async (url: string) => {
      if (url === '/health') return baseHealth;
      return {
        live_generation: {
          status: 'AVAILABLE',
          readiness_state: 'configured_unverified',
          external_execution_verified: false,
        },
        components: {
          ...healthyCoreComponents,
          llm_drafting: 'AVAILABLE',
        },
      };
    });

    const snap = await researchEvidenceService.probeLiveRuntimeStatus();
    expect(snap.runtimeState).toBe('FULL_AVAILABLE');
    expect(snap.capabilitiesReadinessState).toBe('configured_unverified');
    expect(snap.externalExecutionVerified).toBe(false);
    expect(snap.externalLlmReadiness).toBe('CONFIGURED_UNVERIFIED');
  });

  it('leaves missing readiness metadata strictly UNKNOWN without inferring values', async () => {
    vi.spyOn(api, 'get').mockImplementation(async (url: string) => {
      if (url === '/health') return baseHealth;
      return {
        live_generation: {
          status: 'AVAILABLE',
        },
        components: {
          ...healthyCoreComponents,
          llm_drafting: 'AVAILABLE',
        },
      };
    });

    const snap = await researchEvidenceService.probeLiveRuntimeStatus();
    expect(snap.runtimeState).toBe('FULL_AVAILABLE');
    expect(snap.capabilitiesReadinessState).toBeNull();
    expect(snap.externalExecutionVerified).toBeNull();
    expect(snap.externalLlmReadiness).toBe('UNKNOWN');
  });

  it('reports UNAVAILABLE on LIMITED capabilities and UNKNOWN on capabilities error', async () => {
    vi.spyOn(api, 'get').mockImplementation(async (url: string) => {
      if (url === '/health') return baseHealth;
      return {
        live_generation: {
          status: 'LIMITED',
          readiness_state: 'not_configured',
          external_execution_verified: false,
        },
        components: {
          ...healthyCoreComponents,
          llm_drafting: 'NOT_CONFIGURED',
        },
      };
    });

    const limitedSnap = await researchEvidenceService.probeLiveRuntimeStatus();
    expect(limitedSnap.runtimeState).toBe('HEALTH_ONLY_CAPABILITIES_UNAVAILABLE');
    expect(limitedSnap.externalLlmReadiness).toBe('UNAVAILABLE');
    expect(limitedSnap.externalExecutionVerified).toBe(false);

    vi.restoreAllMocks();
    vi.spyOn(api, 'get').mockImplementation(async (url: string) => {
      if (url === '/health') return baseHealth;
      throw new Error('503 capabilities error');
    });

    const errSnap = await researchEvidenceService.probeLiveRuntimeStatus();
    expect(errSnap.runtimeState).toBe('HEALTH_ONLY_CAPABILITIES_ERROR');
    expect(errSnap.externalLlmReadiness).toBe('UNKNOWN');
    expect(errSnap.capabilitiesReadinessState).toBeNull();
    expect(errSnap.externalExecutionVerified).toBeNull();
  });

  it('R2-03: fails closed on invalid or explicit null/false external_execution_verified values', async () => {
    for (const invalidVal of ['true', 'false', 1, 0, { verified: true }]) {
      vi.restoreAllMocks();
      vi.spyOn(api, 'get').mockImplementation(async (url: string) => {
        if (url === '/health') return baseHealth;
        return {
          live_generation: {
            status: 'AVAILABLE',
            readiness_state: 'verified_external',
            external_execution_verified: invalidVal,
          },
          components: {
            ...healthyCoreComponents,
            llm_drafting: 'AVAILABLE',
          },
        };
      });

      const snap = await researchEvidenceService.probeLiveRuntimeStatus();
      expect(snap.externalExecutionVerified).toBe(false);
      expect(snap.externalLlmReadiness).toBe('UNKNOWN');
    }

    vi.restoreAllMocks();
    vi.spyOn(api, 'get').mockImplementation(async (url: string) => {
      if (url === '/health') return baseHealth;
      return {
        live_generation: {
          status: 'AVAILABLE',
          readiness_state: 'verified_external',
          external_execution_verified: null,
        },
        components: {
          ...healthyCoreComponents,
          llm_drafting: 'AVAILABLE',
        },
      };
    });

    const nullSnap = await researchEvidenceService.probeLiveRuntimeStatus();
    expect(nullSnap.externalExecutionVerified).toBeNull();
    expect(nullSnap.externalLlmReadiness).toBe('UNKNOWN');
  });
});
