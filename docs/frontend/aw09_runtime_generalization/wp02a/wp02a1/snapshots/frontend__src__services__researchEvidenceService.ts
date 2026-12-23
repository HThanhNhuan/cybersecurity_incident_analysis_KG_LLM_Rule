import { api } from '@/api/client';
import { aw08ResearchEvidence } from '@/data/aw08ResearchEvidence.generated';
import type {
  Aw08ArtifactEntry,
  Aw08DetailRecord,
  Aw08Experiment,
  Aw08Observation,
  Aw08ResearchBundle,
  Aw08ResearchQuestion,
} from '@/types/aw08Research';

export type LiveRuntimeState =
  | 'NOT_CHECKED'
  | 'FULL_AVAILABLE'
  | 'HEALTH_ONLY_CAPABILITIES_UNAVAILABLE'
  | 'HEALTH_ONLY_CAPABILITIES_ERROR'
  | 'UNREACHABLE';

export type EndpointProbeStatus = 'NOT_CHECKED' | 'OK' | 'UNAVAILABLE' | 'ERROR';

export interface LiveBackendStatusSnapshot {
  checked: boolean;
  /** True strictly when /api/v1/health responded HTTP 200; does not imply /capabilities succeeded. */
  reachable: boolean;
  runtimeState?: LiveRuntimeState;
  healthProbe?: EndpointProbeStatus;
  capabilitiesProbe?: EndpointProbeStatus;
  healthStatus: string | null;
  databaseStatus: string | null;
  researchCheckpoint: string | null;
  capabilitiesStatus: Record<string, string> | null;
  capabilitiesLiveGenerationStatus?: string | null;
  healthError?: string | null;
  capabilitiesError?: string | null;
  healthLatencyMs?: number | null;
  capabilitiesLatencyMs?: number | null;
  errorNote: string | null;
}

const expMap = new Map<string, Aw08Experiment>(
  aw08ResearchEvidence.experiments.map((e) => [e.qualified_id, e]),
);
const obsMap = new Map<string, Aw08Observation>(
  aw08ResearchEvidence.observations.map((o) => [o.observation_id, o]),
);
const detailMap = new Map<string, Aw08DetailRecord>(
  aw08ResearchEvidence.detail_records.map((d) => [d.detail_id, d]),
);
const allRqs: Aw08ResearchQuestion[] = [
  ...aw08ResearchEvidence.research_question_namespaces.historical_rule5,
  ...aw08ResearchEvidence.research_question_namespaces.historical_repo_rqs,
  ...aw08ResearchEvidence.research_question_namespaces.thesis_candidate_rqs,
];
const rqMap = new Map<string, Aw08ResearchQuestion>(allRqs.map((r) => [r.rq_id, r]));
const artifactMap = new Map<string, Aw08ArtifactEntry>(
  aw08ResearchEvidence.evidence_detail.artifacts.map((a) => [a.path, a]),
);

export const researchEvidenceService = {
  getBundle(): Aw08ResearchBundle {
    return aw08ResearchEvidence;
  },

  getExperiment(id: string): Aw08Experiment | undefined {
    return expMap.get(id);
  },

  getObservation(id: string): Aw08Observation | undefined {
    return obsMap.get(id);
  },

  getDetail(id: string): Aw08DetailRecord | undefined {
    return detailMap.get(id);
  },

  getResearchQuestion(id: string): Aw08ResearchQuestion | undefined {
    return rqMap.get(id);
  },

  getArtifact(path: string): Aw08ArtifactEntry | undefined {
    return artifactMap.get(path);
  },

  async probeLiveRuntimeStatus(): Promise<LiveBackendStatusSnapshot> {
    interface HealthPayload {
      status?: string;
      database?: string;
      research_checkpoint?: string;
    }
    interface CapabilitiesPayload {
      live_generation?: { status?: string };
      components?: Record<string, string>;
    }

    const nowMs = () => (typeof performance !== 'undefined' ? performance.now() : Date.now());
    const tHealth0 = nowMs();
    const healthPromise = api.get<HealthPayload>('/health').then(
      (data) => ({ ok: true as const, data, ms: Math.round(nowMs() - tHealth0) }),
      (err) => ({ ok: false as const, err, ms: Math.round(nowMs() - tHealth0) }),
    );
    const tCaps0 = nowMs();
    const capsPromise = api.get<CapabilitiesPayload>('/capabilities').then(
      (data) => ({ ok: true as const, data, ms: Math.round(nowMs() - tCaps0) }),
      (err) => ({ ok: false as const, err, ms: Math.round(nowMs() - tCaps0) }),
    );

    const [healthOutcome, capsOutcome] = await Promise.all([healthPromise, capsPromise]);

    const healthOk = healthOutcome.ok;
    const healthData = healthOutcome.ok ? healthOutcome.data : null;
    const healthErrMsg = healthOutcome.ok
      ? null
      : healthOutcome.err instanceof Error
        ? healthOutcome.err.message
        : 'Health endpoint unreachable';

    let capabilitiesProbe: EndpointProbeStatus = 'ERROR';
    let capabilitiesStatus: Record<string, string> | null = null;
    let capabilitiesLiveGen: string | null = null;
    let capabilitiesErrMsg: string | null = null;

    if (capsOutcome.ok) {
      const cdata = capsOutcome.data;
      capabilitiesStatus = cdata?.components ?? null;
      capabilitiesLiveGen = cdata?.live_generation?.status ?? null;
      const compEntries = Object.entries(capabilitiesStatus ?? {});
      const hasCoreComponents =
        Boolean(capabilitiesStatus)
        && ['retrieval', 'knowledge_graph', 'grounding_adapter'].every(
          (k) => capabilitiesStatus?.[k] === 'AVAILABLE',
        );
      const liveGenReady =
        capabilitiesLiveGen === 'AVAILABLE'
        || capabilitiesLiveGen === 'AVAILABLE_CONTROLLED'
        || capabilitiesLiveGen === 'CONTROLLED_ONLY';
      if (compEntries.length > 0 && hasCoreComponents && liveGenReady) {
        capabilitiesProbe = 'OK';
      } else {
        capabilitiesProbe = 'UNAVAILABLE';
        capabilitiesErrMsg = capabilitiesLiveGen
          ? `Capabilities reported live_generation=${capabilitiesLiveGen}`
          : 'Capabilities components unavailable or incomplete';
      }
    } else {
      capabilitiesProbe = 'ERROR';
      capabilitiesErrMsg =
        capsOutcome.err instanceof Error ? capsOutcome.err.message : 'Capabilities probe failed';
    }

    let runtimeState: LiveRuntimeState;
    if (!healthOk) {
      runtimeState = 'UNREACHABLE';
    } else if (capabilitiesProbe === 'OK') {
      runtimeState = 'FULL_AVAILABLE';
    } else if (capabilitiesProbe === 'UNAVAILABLE') {
      runtimeState = 'HEALTH_ONLY_CAPABILITIES_UNAVAILABLE';
    } else {
      runtimeState = 'HEALTH_ONLY_CAPABILITIES_ERROR';
    }

    const combinedNotes = [healthErrMsg, capabilitiesErrMsg].filter(Boolean);

    return {
      checked: true,
      reachable: healthOk,
      runtimeState,
      healthProbe: healthOk ? 'OK' : 'ERROR',
      capabilitiesProbe,
      healthStatus: healthData?.status ?? null,
      databaseStatus: healthData?.database ?? null,
      researchCheckpoint: healthData?.research_checkpoint ?? null,
      capabilitiesStatus,
      capabilitiesLiveGenerationStatus: capabilitiesLiveGen,
      healthError: healthErrMsg,
      capabilitiesError: capabilitiesErrMsg,
      healthLatencyMs: healthOutcome.ms,
      capabilitiesLatencyMs: capsOutcome.ms,
      errorNote: combinedNotes.length ? combinedNotes.join(' | ') : null,
    };
  },
};
