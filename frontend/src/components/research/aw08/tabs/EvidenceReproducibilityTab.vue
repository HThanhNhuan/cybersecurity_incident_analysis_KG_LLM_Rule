<script setup lang="ts">
import { computed } from 'vue';
import ResearchMetricCard from '@/components/research/aw08/ResearchMetricCard.vue';
import ResearchChartPanel from '@/components/research/aw08/ResearchChartPanel.vue';
import ResearchDetailSection from '@/components/research/aw08/ResearchDetailSection.vue';
import ScientificBoundary from '@/components/research/aw08/ScientificBoundary.vue';
import type {
  LiveBackendStatusSnapshot,
  LiveRuntimeState,
} from '@/services/researchEvidenceService';
import {
  badgeClass,
  fmtInt,
  safeRatio,
} from '@/utils/aw08Formatting';
import type { Aw08TabUiState } from '@/composables/useAw08Research';
import type {
  Aw08ChartBarItem,
  Aw08ResearchBundle,
  Aw08TabId,
  Aw08UnresolvedItem,
  InspectorTarget,
} from '@/types/aw08Research';

const props = defineProps<{
  bundle: Aw08ResearchBundle;
  uiState: Aw08TabUiState;
  liveRuntime: LiveBackendStatusSnapshot;
}>();

const emit = defineEmits<{
  (e: 'inspect', target: InspectorTarget, triggerEl?: HTMLElement | null): void;
  (e: 'cross-tab', tabId: Aw08TabId, target: InspectorTarget, triggerEl?: HTMLElement | null): void;
  (e: 'refresh-runtime'): void;
}>();

const evDetail = computed(() => props.bundle.evidence_detail);
const counts = computed(() => evDetail.value.extraction_summary.computed_verification_counts);
const totalObs = computed(() => props.bundle.meta.total_observations);
const artsSummary = computed(() => evDetail.value.artifact_manifest_summary.computed_status_counts);
const dbInv = computed(() => evDetail.value.database_invariant);
const gtParity = computed(() => evDetail.value.ground_truth_gate_parity);

const resolvedRuntimeState = computed<LiveRuntimeState>(() => {
  const lr = props.liveRuntime;
  if (!lr.checked) return 'NOT_CHECKED';
  if (lr.runtimeState) return lr.runtimeState;
  if (!lr.reachable) return 'UNREACHABLE';
  const hasCaps = Boolean(lr.capabilitiesStatus && Object.keys(lr.capabilitiesStatus).length > 0);
  return hasCaps ? 'FULL_AVAILABLE' : 'HEALTH_ONLY_CAPABILITIES_UNAVAILABLE';
});

const runtimeBadge = computed(() => {
  switch (resolvedRuntimeState.value) {
    case 'FULL_AVAILABLE':
      return { label: 'HEALTH & CAPABILITIES OK', cls: 'ok' };
    case 'HEALTH_ONLY_CAPABILITIES_UNAVAILABLE':
      return { label: 'HEALTH OK · CAPS UNAVAILABLE', cls: 'warn' };
    case 'HEALTH_ONLY_CAPABILITIES_ERROR':
      return { label: 'HEALTH OK · CAPS ERROR', cls: 'warn' };
    case 'UNREACHABLE':
      return { label: 'RUNTIME UNREACHABLE', cls: 'danger' };
    case 'NOT_CHECKED':
    default:
      return { label: 'NOT CHECKED', cls: 'muted' };
  }
});

const healthEndpointSummary = computed(() => {
  const lr = props.liveRuntime;
  if (!lr.checked) return 'NOT_CHECKED';
  if (lr.healthProbe === 'OK' || (lr.healthProbe == null && lr.reachable)) {
    const ms = lr.healthLatencyMs != null ? ` · ${lr.healthLatencyMs}ms` : '';
    return `OK (${lr.healthStatus ?? '200'}, DB: ${lr.databaseStatus ?? 'UNKNOWN'}${ms})`;
  }
  return `ERROR (${lr.healthError ?? lr.errorNote ?? 'unreachable'})`;
});

const capabilitiesEndpointSummary = computed(() => {
  const lr = props.liveRuntime;
  if (!lr.checked) return 'NOT_CHECKED';
  if (resolvedRuntimeState.value === 'FULL_AVAILABLE' || lr.capabilitiesProbe === 'OK') {
    const ms = lr.capabilitiesLatencyMs != null ? ` · ${lr.capabilitiesLatencyMs}ms` : '';
    return `AVAILABLE (${lr.capabilitiesLiveGenerationStatus ?? 'OK'}${ms})`;
  }
  if (resolvedRuntimeState.value === 'HEALTH_ONLY_CAPABILITIES_UNAVAILABLE' || lr.capabilitiesProbe === 'UNAVAILABLE') {
    return `UNAVAILABLE (${lr.capabilitiesLiveGenerationStatus ?? lr.capabilitiesError ?? 'LIMITED'})`;
  }
  return `ERROR (${lr.capabilitiesError ?? lr.errorNote ?? 'probe failed'})`;
});

function pctStr(val: number): string {
  const r = safeRatio(val, totalObs.value);
  return r.ok && r.value !== null ? `${(r.value * 100).toFixed(1)}%` : r.display;
}

const statusBars = computed<Aw08ChartBarItem[]>(() => [
  { id: 's-conf', label: 'RECALCULATION_CONFIRMED', value: counts.value.RECALCULATION_CONFIRMED ?? 0, displayValue: `${fmtInt(counts.value.RECALCULATION_CONFIRMED)} (${pctStr(counts.value.RECALCULATION_CONFIRMED ?? 0)})`, color: '#10b981', target: { kind: 'observation', id: 'CTI-OCC-F1' } },
  { id: 's-rec', label: 'RECORDED_ONLY', value: counts.value.RECORDED_ONLY ?? 0, displayValue: `${fmtInt(counts.value.RECORDED_ONLY)} (${pctStr(counts.value.RECORDED_ONLY ?? 0)})`, color: '#f59e0b', target: { kind: 'observation', id: 'APP44B-CLAIMED-PAIRED-CASES' } },
  { id: 's-der', label: 'DERIVED_FROM_SOURCE_COUNTS', value: counts.value.DERIVED_FROM_SOURCE_COUNTS ?? 0, displayValue: `${fmtInt(counts.value.DERIVED_FROM_SOURCE_COUNTS)} (${pctStr(counts.value.DERIVED_FROM_SOURCE_COUNTS ?? 0)})`, color: '#06b6d4', target: { kind: 'observation', id: 'APP44B-SNAPSHOT-TICKETS' } },
  { id: 's-not', label: 'NOT_RECORDED', value: counts.value.NOT_RECORDED ?? 0, displayValue: `${fmtInt(counts.value.NOT_RECORDED)} (${pctStr(counts.value.NOT_RECORDED ?? 0)})`, color: '#64748b', target: { kind: 'observation', id: 'CTI-ANNOTATOR-COUNT' } },
  { id: 's-dis', label: 'RECALCULATION_DISCREPANT', value: counts.value.RECALCULATION_DISCREPANT ?? 0, displayValue: `${fmtInt(counts.value.RECALCULATION_DISCREPANT)} (${pctStr(counts.value.RECALCULATION_DISCREPANT ?? 0)})`, color: '#f43f5e', target: { kind: 'observation', id: 'APP44B-CLAIMED-RUNS' } },
]);

const groupedUnresolved = computed(() => {
  const map = new Map<string, Aw08UnresolvedItem[]>();
  for (const item of evDetail.value.unresolved_details) {
    const arr = map.get(item.group) ?? [];
    arr.push(item);
    map.set(item.group, arr);
  }
  return Array.from(map.entries()).map(([group, items]) => ({ group, items }));
});

const manifestPageSize = 15;
const filteredArtifacts = computed(() =>
  evDetail.value.artifacts.filter((a) => {
    if (props.uiState.manifestStatusFilter !== 'ALL' && a.verification_status !== props.uiState.manifestStatusFilter) {
      return false;
    }
    if (
      props.uiState.manifestSearch.trim() &&
      !a.path.toLowerCase().includes(props.uiState.manifestSearch.trim().toLowerCase())
    ) {
      return false;
    }
    return true;
  }),
);

const totalManifestPages = computed(() =>
  Math.max(1, Math.ceil(filteredArtifacts.value.length / manifestPageSize)),
);

const safeManifestPage = computed(() => Math.min(props.uiState.manifestPage, totalManifestPages.value));

const pagedArtifacts = computed(() => {
  const start = (safeManifestPage.value - 1) * manifestPageSize;
  return filteredArtifacts.value.slice(start, start + manifestPageSize);
});
</script>

<template>
  <section
    id="aw08-panel-tab06"
    role="tabpanel"
    aria-labelledby="aw08-nav-btn-tab06"
    class="aw08-tab-panel"
  >
    <div class="aw08-level-header">
      <div>
        <div class="aw08-level-kicker">Level 1 · Evidence Audit &amp; Integrity</div>
        <h2 class="aw08-level-title">Evidence Audit &amp; Reproducibility</h2>
        <p class="aw08-level-summary">
          Separates five C01 verification statuses across {{ fmtInt(totalObs) }} observations, preserves {{ fmtInt(artsSummary.VERIFIED_MATCH) }} prior hash matches vs. {{ fmtInt(artsSummary.FINGERPRINT_COMPUTED) }} computed fingerprints, and keeps evidence reconstruction distinct from live execution reproduction.
        </p>
      </div>
      <span class="aw08-pill info">EVIDENCE_RECONSTRUCTION</span>
    </div>

    <div class="aw08-kpi-grid">
      <ResearchMetricCard
        label="Recalculated Confirmed"
        :value="`${fmtInt(counts.RECALCULATION_CONFIRMED)} / ${fmtInt(totalObs)}`"
        :subtext="`Distinct from ${fmtInt(counts.DERIVED_FROM_SOURCE_COUNTS)} DERIVED_FROM_SOURCE_COUNTS`"
        tone="success"
        @inspect="(el) => emit('inspect', { kind: 'observation', id: 'CTI-OCC-F1' }, el)"
      />
      <ResearchMetricCard
        label="Unresolved / Discrepant C01 Items"
        :value="`${fmtInt(counts.NOT_RECORDED)} Not Rec · ${fmtInt(counts.RECALCULATION_DISCREPANT)} Discrep`"
        subtext="Discrepant: APP44B-CLAIMED-RUNS (20 vs 71)"
        tone="warning"
        @inspect="(el) => emit('inspect', { kind: 'observation', id: 'APP44B-CLAIMED-RUNS' }, el)"
      />
      <ResearchMetricCard
        label="SHA-256 Artifact Inventory"
        :value="`${fmtInt(artsSummary.VERIFIED_MATCH)} Match · ${fmtInt(artsSummary.FINGERPRINT_COMPUTED)} Fingerprinted`"
        :subtext="`${fmtInt(evDetail.artifacts.length)} total audited files (prior baseline vs C01 hash)`"
        @inspect="(el) => emit('inspect', { kind: 'artifact', path: evDetail.artifacts[0]?.path || '' }, el)"
      />
      <ResearchMetricCard
        label="Canonical Gate Parity Fixtures"
        :value="`${fmtInt(gtParity.fixtures_passed)} / ${fmtInt(gtParity.fixtures_tested)}`"
        subtext="TS evaluationGate.ts ↔ Python verifier (historic fixture check)"
        tone="success"
        @inspect="(el) => emit('inspect', { kind: 'experiment', id: 'EXP-AW07-VERIF' }, el)"
      />
    </div>

    <!-- 5-category C01 verification status distribution -->
    <div class="aw08-card">
      <h3 class="aw08-card-title">Five-Category C01 Verification Distribution (N = {{ fmtInt(totalObs) }})</h3>
      <ResearchChartPanel
        mode="horizontal"
        :bars="statusBars"
        :width="640"
        :max-val="totalObs"
        :row-h="29"
        :label-w="225"
        :val-w="110"
        aria-label="Observation verification status distribution"
        @inspect="(t, el) => emit('inspect', t, el)"
      />
    </div>

    <!-- Grouped 13-item Unresolved Observation Explorer -->
    <div class="aw08-card">
      <div class="aw08-card-header">
        <div>
          <h3 class="aw08-card-title">Grouped Unresolved &amp; Not-Recorded Observation Explorer ({{ evDetail.unresolved_details.length }} C01 Items)</h3>
          <p class="aw08-card-subtitle">
            These 13 items reflect tracked C01 metadata gaps and discrepancies; they do not represent every scientific limitation of the thesis.
          </p>
        </div>
      </div>

      <div style="display:flex;flex-direction:column;gap:12px;">
        <div v-for="grp in groupedUnresolved" :key="grp.group" class="aw08-subcard" style="padding:10px 12px;">
          <strong style="font-size:12.5px;color:var(--aw08-accent-primary);">{{ grp.group }} ({{ grp.items.length }})</strong>
          <div class="aw08-table-scroll">
            <table class="aw08-data-table">
              <thead><tr><th>Issue Title</th><th>Observation ID</th><th>Owner</th><th>Status</th><th>Inspect</th></tr></thead>
              <tbody>
                <tr
                  v-for="u in grp.items"
                  :key="u.observation_id"
                  tabindex="0"
                  @click="(ev) => emit('inspect', { kind: 'observation', id: u.observation_id }, ev.currentTarget as HTMLElement)"
                >
                  <td><strong>{{ u.human_title }}</strong></td>
                  <td class="mono" style="font-size:11px;">{{ u.observation_id }}</td>
                  <td class="mono" style="font-size:11px;">{{ u.qualified_id }}</td>
                  <td><span class="aw08-pill" :class="badgeClass(u.verification_status)">{{ u.verification_status }}</span></td>
                  <td>
                    <button
                      type="button"
                      class="aw08-btn aw08-btn-sm"
                      @click.stop="(ev) => emit('cross-tab', u.home_tab, { kind: 'observation', id: u.observation_id }, ev.currentTarget as HTMLElement)"
                    >
                      Inspect →
                    </button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>

    <!-- Controls & Live Runtime Read-Only Separation -->
    <div class="aw08-grid-3">
      <div
        class="aw08-card"
        tabindex="0"
        style="cursor:pointer;"
        @click="(ev) => emit('inspect', { kind: 'experiment', id: 'EXP-DB-INVARIANT' }, ev.currentTarget as HTMLElement)"
      >
        <div class="aw08-card-header">
          <h3 class="aw08-card-title">SQLite Database Invariant</h3>
          <span class="aw08-pill" :class="badgeClass(dbInv.verification_status)">{{ dbInv.verification_status }}</span>
        </div>
        <div class="mono" style="font-size:11.5px;">{{ dbInv.path }} · {{ fmtInt(dbInv.observed_size_bytes) }} bytes</div>
        <div class="mono" style="font-size:11px;color:var(--aw08-text-muted);">{{ dbInv.observed_sha256 }}</div>
      </div>

      <div
        class="aw08-card"
        tabindex="0"
        style="cursor:pointer;"
        @click="(ev) => emit('inspect', { kind: 'experiment', id: 'EXP-AW07-VERIF' }, ev.currentTarget as HTMLElement)"
      >
        <div class="aw08-card-header">
          <h3 class="aw08-card-title">AW-07 TS–Python Gate Parity</h3>
          <span class="aw08-pill ok">{{ gtParity.fixtures_passed }}/{{ gtParity.fixtures_tested }} PASS</span>
        </div>
        <div style="font-size:12.5px;">{{ gtParity.parity_status }}</div>
        <div style="font-size:11.5px;color:var(--aw08-text-muted);">Historical static parity fixtures (not a new live experiment)</div>
      </div>

      <div class="aw08-card" data-testid="live-runtime-card">
        <div class="aw08-card-header">
          <h3 class="aw08-card-title">Reproduction &amp; Live Backend Check</h3>
          <span class="aw08-pill" :class="runtimeBadge.cls" data-testid="live-runtime-badge">
            {{ runtimeBadge.label }}
          </span>
        </div>
        <div style="font-size:12px;color:var(--aw08-text-secondary);">
          <strong>Evidence Reconstruction</strong> ≠ <strong>Live Experimental Reproduction</strong>. Prospective live trials (<code>EXP-PREFLIGHT</code> / <code>DEFERRED_LIVE_SCOPE</code>) remain deferred.
        </div>
        <div class="mono" style="margin-top:6px;font-size:11px;color:var(--aw08-text-muted);line-height:1.5;">
          <div data-testid="runtime-health-status">/health: {{ healthEndpointSummary }}</div>
          <div data-testid="runtime-caps-status">/capabilities: {{ capabilitiesEndpointSummary }}</div>
        </div>
        <div style="margin-top:6px;">
          <button type="button" class="aw08-btn aw08-btn-sm" @click="emit('refresh-runtime')">
            Probe /health &amp; /capabilities (Read-Only)
          </button>
        </div>
      </div>
    </div>

    <ResearchDetailSection
      :title="`Level 2 Details: Per-Experiment Evidence Coverage (All ${evDetail.verification_by_experiment.length} Experiments)`"
    >
      <div class="aw08-table-scroll">
        <table class="aw08-data-table">
          <thead><tr><th>Experiment</th><th>Total</th><th>Recalc Confirmed</th><th>Derived Counts</th><th>Recorded Only</th><th>Not Recorded</th><th>Discrepant</th><th>Home Tab</th></tr></thead>
          <tbody>
            <tr
              v-for="row in evDetail.verification_by_experiment"
              :key="row.qualified_id"
              tabindex="0"
              @click="(ev) => emit('inspect', { kind: 'experiment', id: row.qualified_id }, ev.currentTarget as HTMLElement)"
            >
              <td class="mono"><strong>{{ row.qualified_id }}</strong></td>
              <td>{{ fmtInt(row.total) }}</td>
              <td>{{ fmtInt(row.recalc_confirmed) }}</td>
              <td>{{ fmtInt(row.derived_counts) }}</td>
              <td>{{ fmtInt(row.recorded_only) }}</td>
              <td>{{ fmtInt(row.not_recorded) }}</td>
              <td>
                <span v-if="row.discrepant" class="aw08-pill danger">{{ row.discrepant }} DISCREPANT</span>
                <template v-else>0</template>
              </td>
              <td>
                <button
                  type="button"
                  class="aw08-btn aw08-btn-sm"
                  @click.stop="(ev) => emit('cross-tab', row.home_tab, { kind: 'experiment', id: row.qualified_id }, ev.currentTarget as HTMLElement)"
                >
                  {{ row.home_tab.toUpperCase() }} →
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </ResearchDetailSection>

    <!-- Collapsed 57-artifact Manifest -->
    <ResearchDetailSection
      :title="`Level 2 Details: C01 Artifact SHA-256 Manifest (${evDetail.artifacts.length} Audited Artifacts — ${fmtInt(artsSummary.VERIFIED_MATCH)} Match, ${fmtInt(artsSummary.FINGERPRINT_COMPUTED)} Fingerprinted)`"
      :default-open="uiState.manifestOpen"
      @toggle="uiState.manifestOpen = $event"
    >
      <div class="aw08-toolbar" style="margin-bottom:10px;">
        <input
          v-model="uiState.manifestSearch"
          type="search"
          class="aw08-input"
          placeholder="Search artifact path..."
          aria-label="Search C01 artifact manifest"
          @input="uiState.manifestPage = 1"
        />
        <select
          v-model="uiState.manifestStatusFilter"
          class="aw08-select"
          aria-label="Filter artifacts by verification status"
          @change="uiState.manifestPage = 1"
        >
          <option value="ALL">All Statuses ({{ evDetail.artifacts.length }})</option>
          <option value="VERIFIED_MATCH">VERIFIED_MATCH ({{ fmtInt(artsSummary.VERIFIED_MATCH) }})</option>
          <option value="FINGERPRINT_COMPUTED">FINGERPRINT_COMPUTED ({{ fmtInt(artsSummary.FINGERPRINT_COMPUTED) }})</option>
        </select>
      </div>

      <div class="aw08-table-scroll">
        <table class="aw08-data-table">
          <thead><tr><th>Artifact Path</th><th>Status</th><th>Size (Bytes)</th><th>Observed SHA-256</th></tr></thead>
          <tbody>
            <tr
              v-for="a in pagedArtifacts"
              :key="a.path"
              tabindex="0"
              @click="(ev) => emit('inspect', { kind: 'artifact', path: a.path }, ev.currentTarget as HTMLElement)"
            >
              <td class="mono" style="font-size:11.5px;">{{ a.path }}</td>
              <td><span class="aw08-pill" :class="badgeClass(a.verification_status)">{{ a.verification_status }}</span></td>
              <td class="mono">{{ fmtInt(a.observed_size_bytes) }}</td>
              <td class="mono" style="font-size:10.5px;">{{ a.observed_sha256 }}</td>
            </tr>
            <tr v-if="!pagedArtifacts.length">
              <td colspan="4" style="text-align:center;color:var(--aw08-text-muted);">No artifacts match current filters.</td>
            </tr>
          </tbody>
        </table>
      </div>

      <div class="aw08-pagination-bar" style="margin-top:8px;">
        <span>Showing {{ pagedArtifacts.length }} of {{ filteredArtifacts.length }} artifacts (Page {{ safeManifestPage }}/{{ totalManifestPages }})</span>
        <div class="aw08-toolbar">
          <button
            type="button"
            class="aw08-btn aw08-btn-sm"
            :disabled="safeManifestPage <= 1"
            @click="uiState.manifestPage = Math.max(1, safeManifestPage - 1)"
          >
            Prev
          </button>
          <button
            type="button"
            class="aw08-btn aw08-btn-sm"
            :disabled="safeManifestPage >= totalManifestPages"
            @click="uiState.manifestPage = Math.min(totalManifestPages, safeManifestPage + 1)"
          >
            Next
          </button>
        </div>
      </div>
    </ResearchDetailSection>
  </section>
</template>
