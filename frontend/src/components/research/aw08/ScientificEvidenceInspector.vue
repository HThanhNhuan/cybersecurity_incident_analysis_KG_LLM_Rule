<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import TechnicalDrawer from '@/components/common/TechnicalDrawer.vue';
import ResearchDetailSection from '@/components/research/aw08/ResearchDetailSection.vue';
import {
  AW08_TAB_LABELS,
  badgeClass,
  fmtInt,
  formatKeyLabel,
  formatKvValue,
} from '@/utils/aw08Formatting';
import { researchEvidenceService } from '@/services/researchEvidenceService';
import type {
  Aw08TabId,
  InspectorTarget,
} from '@/types/aw08Research';

const props = defineProps<{
  open: boolean;
  target: InspectorTarget;
}>();

const emit = defineEmits<{
  (e: 'close'): void;
  (e: 'select-target', target: InspectorTarget): void;
  (e: 'cross-tab', tabId: Aw08TabId, target: InspectorTarget): void;
}>();

const showAllObs = ref(false);
const showAllPeers = ref(false);

const bundle = researchEvidenceService.getBundle();

watch(
  () => props.target,
  (t) => {
    showAllObs.value = t.kind === 'experiment' ? Boolean(t.showAllObs) : false;
    showAllPeers.value = t.kind === 'observation' ? Boolean(t.showAllPeers) : false;
  },
  { deep: true },
);

const expRecord = computed(() =>
  props.target.kind === 'experiment' ? researchEvidenceService.getExperiment(props.target.id) : undefined,
);
const obsRecord = computed(() =>
  props.target.kind === 'observation' ? researchEvidenceService.getObservation(props.target.id) : undefined,
);
const detailRecord = computed(() =>
  props.target.kind === 'detail' ? researchEvidenceService.getDetail(props.target.id) : undefined,
);
const rqRecord = computed(() =>
  props.target.kind === 'rq' ? researchEvidenceService.getResearchQuestion(props.target.id) : undefined,
);
const artRecord = computed(() =>
  props.target.kind === 'artifact' ? researchEvidenceService.getArtifact(props.target.path) : undefined,
);

const isMissingRecord = computed(() => {
  if (props.target.kind === 'experiment') return !expRecord.value;
  if (props.target.kind === 'observation') return !obsRecord.value;
  if (props.target.kind === 'detail') return !detailRecord.value;
  if (props.target.kind === 'rq') return !rqRecord.value;
  if (props.target.kind === 'artifact') return !artRecord.value;
  return false;
});

const missingMeta = computed(() => {
  if (props.target.kind === 'experiment') return { kind: 'Experiment', requestedId: props.target.id };
  if (props.target.kind === 'observation') return { kind: 'Observation', requestedId: props.target.id };
  if (props.target.kind === 'detail') return { kind: 'Detail Record', requestedId: props.target.id };
  if (props.target.kind === 'rq') return { kind: 'Research Question', requestedId: props.target.id };
  if (props.target.kind === 'artifact') return { kind: 'Artifact', requestedId: props.target.path };
  return { kind: 'Record', requestedId: '' };
});

const drawerTitle = computed(() => {
  if (isMissingRecord.value) return `${missingMeta.value.kind} Unavailable`;
  if (expRecord.value) return `${expRecord.value.qualified_id} · Provenance`;
  if (obsRecord.value) return `${obsRecord.value.observation_id} · C01 Observation`;
  if (detailRecord.value) return `${detailRecord.value.detail_id} · Source Detail`;
  if (rqRecord.value) return `${rqRecord.value.rq_id} · Research Question`;
  if (artRecord.value) return 'Artifact Integrity Record';
  return 'AW-08 C03 Scientific Evidence Index';
});

const shownExpObsIds = computed(() => {
  const ids = expRecord.value?.observation_ids ?? [];
  return showAllObs.value || ids.length <= 15 ? ids : ids.slice(0, 15);
});

const obsOwnerExp = computed(() =>
  obsRecord.value ? researchEvidenceService.getExperiment(obsRecord.value.qualified_id) : undefined,
);

const obsArt = computed(() =>
  obsRecord.value ? researchEvidenceService.getArtifact(obsRecord.value.source_artifact_path) : undefined,
);

const obsPeers = computed(() => {
  const all = obsOwnerExp.value?.observation_ids ?? [];
  return obsRecord.value ? all.filter((id) => id !== obsRecord.value?.observation_id) : [];
});

const shownPeers = computed(() =>
  showAllPeers.value || obsPeers.value.length <= 10 ? obsPeers.value : obsPeers.value.slice(0, 10),
);

const parsedDetailStructured = computed<Record<string, unknown> | null>(() => {
  const raw = detailRecord.value?.raw_excerpt;
  if (typeof raw !== 'string' || !raw.trim().startsWith('{')) return null;
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
});

const artLinkedExperiments = computed(() => {
  if (!artRecord.value) return [];
  const p = artRecord.value.path;
  return bundle.experiments.filter((e) => e.artifact_paths.includes(p));
});

function resolveRqExpTab(eid: string, fallback: Aw08TabId): Aw08TabId {
  return researchEvidenceService.getExperiment(eid)?.home_tab ?? fallback;
}
</script>

<template>
  <TechnicalDrawer
    :is-open="props.open"
    :title="drawerTitle"
    subtitle="Level 3 · Scientific Evidence Inspector"
    :width="520"
    @close="emit('close')"
  >
    <div class="aw08-insp-root">
      <!-- Missing / Unavailable fail-closed guard -->
      <template v-if="isMissingRecord">
        <div class="aw08-chip-list">
          <span class="aw08-insp-pill danger">RECORD_UNAVAILABLE</span>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Requested {{ missingMeta.kind }} Identifier</div>
          <div class="v mono">{{ missingMeta.requestedId || '(empty)' }}</div>
        </div>
        <div class="aw08-insp-notice danger">
          <strong>Unavailable Record:</strong> No verified entry matching
          <code>{{ missingMeta.requestedId }}</code> exists in the C01 registry, detail adapter, or artifact manifest. Nothing was fabricated.
        </div>
      </template>

      <!-- Experiment Provenance -->
      <template v-else-if="expRecord">
        <div class="aw08-chip-list">
          <span class="aw08-insp-pill" :class="badgeClass(expRecord.execution_lifecycle)">{{ expRecord.execution_lifecycle }}</span>
          <span class="aw08-insp-pill muted">{{ expRecord.experiment_type }}</span>
          <span class="aw08-insp-pill" :class="badgeClass(expRecord.ground_truth_availability)">GT: {{ expRecord.ground_truth_availability }}</span>
          <span class="aw08-insp-pill" :class="badgeClass(expRecord.metric_eligibility)">Elig: {{ expRecord.metric_eligibility }}</span>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Qualified ID · Historical ID</div>
          <div class="v mono">{{ expRecord.qualified_id }} · {{ expRecord.historical_id }}</div>
        </div>
        <div v-if="expRecord.thesis_rq_links?.length || expRecord.evidence_role" class="aw08-insp-field">
          <div class="k">Thesis RQ Alignment &amp; Role</div>
          <div class="aw08-chip-list" style="margin-top:4px;">
            <span v-if="expRecord.evidence_role" class="aw08-insp-pill" :class="badgeClass(expRecord.evidence_role)">{{ expRecord.evidence_role }}</span>
            <button
              v-for="rqid in expRecord.thesis_rq_links || []"
              :key="rqid"
              type="button"
              class="aw08-insp-chip-btn"
              @click="emit('select-target', { kind: 'rq', id: rqid })"
            >
              {{ rqid }}
            </button>
          </div>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Experiment Title</div>
          <div class="v">{{ expRecord.title }}</div>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Primary Tab</div>
          <div class="v">
            {{ AW08_TAB_LABELS[expRecord.home_tab] }}
            <button
              type="button"
              class="aw08-insp-chip-btn"
              style="margin-left:6px;"
              @click="emit('cross-tab', expRecord.home_tab, { kind: 'experiment', id: expRecord.qualified_id })"
            >
              Focus Home Tab →
            </button>
          </div>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Provider Attribution</div>
          <div class="aw08-kv-list">
            <div v-for="(val, key) in expRecord.provider_attribution" :key="String(key)" class="aw08-kv-row">
              <span class="aw08-kv-k mono">{{ formatKeyLabel(String(key)) }}</span>
              <span class="aw08-kv-v mono">{{ formatKvValue(val) }}</span>
            </div>
          </div>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Dataset Scope &amp; Boundaries</div>
          <div class="aw08-kv-list">
            <div v-for="(val, key) in expRecord.dataset_scope" :key="String(key)" class="aw08-kv-row">
              <span class="aw08-kv-k mono">{{ formatKeyLabel(String(key)) }}</span>
              <span class="aw08-kv-v mono">{{ formatKvValue(val) }}</span>
            </div>
          </div>
          <div v-if="expRecord.interpretation_boundaries.length" class="aw08-insp-note">
            {{ expRecord.interpretation_boundaries.join(' | ') }}
          </div>
          <ResearchDetailSection title="Original Raw Provider & Dataset JSON">
            <pre class="aw08-raw-json mono">{{ JSON.stringify({ provider_attribution: expRecord.provider_attribution, dataset_scope: expRecord.dataset_scope }, null, 2) }}</pre>
          </ResearchDetailSection>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Source Artifacts ({{ expRecord.artifact_paths.length }})</div>
          <div class="v mono aw08-insp-path-list">
            <div v-for="p in expRecord.artifact_paths" :key="p">{{ p }}</div>
          </div>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Linked C01 Observations ({{ expRecord.observation_count }})</div>
          <div class="aw08-chip-list" style="margin-top:6px;">
            <button
              v-for="oid in shownExpObsIds"
              :key="oid"
              type="button"
              class="aw08-insp-chip-btn"
              @click="emit('select-target', { kind: 'observation', id: oid })"
            >
              {{ oid }}
            </button>
            <button
              v-if="!showAllObs && expRecord.observation_count > 15"
              id="aw08-insp-expand-all-obs"
              type="button"
              class="aw08-insp-chip-btn"
              @click="showAllObs = true"
            >
              Show all {{ expRecord.observation_count }} observations ({{ expRecord.observation_count - 15 }} more)
            </button>
          </div>
        </div>
      </template>

      <!-- Observation Inspection -->
      <template v-else-if="obsRecord">
        <div class="aw08-chip-list">
          <span class="aw08-insp-pill" :class="badgeClass(obsRecord.claim_verification_status)">{{ obsRecord.claim_verification_status }}</span>
          <span class="aw08-insp-pill" :class="badgeClass(obsRecord.claim_extraction_status)">{{ obsRecord.claim_extraction_status }}</span>
          <span class="aw08-insp-pill" :class="badgeClass(obsRecord.metric_eligibility)">Elig: {{ obsRecord.metric_eligibility }}</span>
        </div>
        <div class="aw08-insp-field">
          <div class="k">C01 Observation ID · Experiment</div>
          <div class="v mono">{{ obsRecord.observation_id }} → <strong>{{ obsRecord.qualified_id }}</strong></div>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Description</div>
          <div class="v">{{ obsRecord.description }}</div>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Display · Recorded · Recalculated Values</div>
          <div class="aw08-kv-list">
            <div class="aw08-kv-row"><span class="aw08-kv-k mono">DISPLAY</span><span class="aw08-kv-v mono">{{ obsRecord.formatted_display || String(obsRecord.recorded_value) }}</span></div>
            <div class="aw08-kv-row"><span class="aw08-kv-k mono">RECORDED</span><span class="aw08-kv-v mono">{{ JSON.stringify(obsRecord.recorded_value) }}</span></div>
            <div class="aw08-kv-row"><span class="aw08-kv-k mono">RECALCULATED</span><span class="aw08-kv-v mono">{{ JSON.stringify(obsRecord.recalculated_value) }}</span></div>
            <div v-if="obsRecord.numerator !== null || obsRecord.denominator !== null" class="aw08-kv-row">
              <span class="aw08-kv-k mono">NUM / DENOM</span>
              <span class="aw08-kv-v mono">{{ obsRecord.numerator ?? 'null' }} / {{ obsRecord.denominator ?? 'null' }}</span>
            </div>
          </div>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Source Artifact &amp; Exact Locator</div>
          <div class="v mono aw08-insp-path-list">
            {{ obsRecord.source_artifact_path }}<br />
            Locator: {{ obsRecord.source_locator }}
          </div>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Observed SHA-256</div>
          <div class="v mono aw08-insp-hash">
            {{ obsRecord.source_artifact_sha256_observed || obsArt?.observed_sha256 || 'UNAVAILABLE' }}
          </div>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Interpretation Boundary &amp; Notes</div>
          <div class="v">{{ obsRecord.interpretation_boundary || formatKvValue(obsRecord.validation_notes) }}</div>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Cross-Tab Navigation &amp; Peer Observations</div>
          <div class="aw08-chip-list" style="margin-top:6px;">
            <button
              type="button"
              class="aw08-insp-chip-btn"
              @click="emit('cross-tab', obsRecord.home_tab, { kind: 'experiment', id: obsRecord.qualified_id })"
            >
              Go to {{ AW08_TAB_LABELS[obsRecord.home_tab] }} →
            </button>
            <button
              type="button"
              class="aw08-insp-chip-btn"
              @click="emit('cross-tab', 'tab06', { kind: 'observation', id: obsRecord.observation_id })"
            >
              Open Audit Ledger (T06) →
            </button>
            <button
              v-for="pid in shownPeers"
              :key="pid"
              type="button"
              class="aw08-insp-chip-btn"
              @click="emit('select-target', { kind: 'observation', id: pid })"
            >
              {{ pid }}
            </button>
            <button
              v-if="!showAllPeers && obsPeers.length > 10"
              type="button"
              class="aw08-insp-chip-btn"
              @click="showAllPeers = true"
            >
              Show all {{ obsPeers.length }} peer observations
            </button>
          </div>
        </div>
      </template>

      <!-- Detail Record Inspection -->
      <template v-else-if="detailRecord">
        <div class="aw08-chip-list">
          <span class="aw08-insp-pill info">SOURCE_BACKED_ADAPTER</span>
          <span class="aw08-insp-pill muted">{{ detailRecord.qualified_id }}</span>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Detail ID &amp; Owner Experiment</div>
          <div class="v mono">{{ detailRecord.detail_id }} → <strong>{{ detailRecord.qualified_id }}</strong></div>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Metric / Field</div>
          <div class="v">
            <strong>{{ detailRecord.title }}</strong>
            <div class="mono" style="margin-top:4px;">{{ detailRecord.value_display }}</div>
          </div>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Physical Source Artifact &amp; Locator</div>
          <div class="v mono aw08-insp-path-list">
            {{ detailRecord.source_artifact_path }}<br />
            Locator: {{ detailRecord.source_locator }}
          </div>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Observed SHA-256</div>
          <div class="v mono aw08-insp-hash">{{ detailRecord.source_artifact_sha256_observed }}</div>
        </div>
        <div class="aw08-insp-field">
          <div class="k">{{ parsedDetailStructured ? 'Structured Source Fields &amp; Raw Excerpt' : 'Raw Source Excerpt' }}</div>
          <div v-if="parsedDetailStructured" class="aw08-kv-list">
            <div v-for="(val, key) in parsedDetailStructured" :key="String(key)" class="aw08-kv-row">
              <span class="aw08-kv-k mono">{{ formatKeyLabel(String(key)) }}</span>
              <span class="aw08-kv-v mono">{{ formatKvValue(val) }}</span>
            </div>
          </div>
          <ResearchDetailSection title="Original Raw Source Excerpt">
            <pre class="aw08-raw-json mono">{{ detailRecord.raw_excerpt }}</pre>
          </ResearchDetailSection>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Scope Note &amp; Navigation</div>
          <div class="v">{{ detailRecord.scope_note }}</div>
          <div class="aw08-chip-list" style="margin-top:6px;">
            <button
              type="button"
              class="aw08-insp-chip-btn"
              @click="emit('cross-tab', detailRecord.home_tab, { kind: 'experiment', id: detailRecord.qualified_id })"
            >
              Inspect {{ detailRecord.qualified_id }} →
            </button>
          </div>
        </div>
      </template>

      <!-- RQ Inspection -->
      <template v-else-if="rqRecord">
        <div class="aw08-chip-list">
          <span class="aw08-insp-pill muted">{{ rqRecord.namespace }}</span>
          <span class="aw08-insp-pill" :class="badgeClass(rqRecord.status)">{{ rqRecord.status }}</span>
        </div>
        <div class="aw08-insp-field">
          <div class="k">RQ Identifier</div>
          <div class="v mono">{{ rqRecord.rq_id }}{{ rqRecord.sections ? ` · ${rqRecord.sections}` : '' }}</div>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Title &amp; Scope Statement</div>
          <div class="v">
            <strong>{{ rqRecord.title }}</strong><br />
            {{ rqRecord.statement }}
          </div>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Authoritative Documentation Source</div>
          <div class="v mono aw08-insp-path-list">{{ rqRecord.source_doc }}</div>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Reconciliation Notes</div>
          <div class="v">{{ rqRecord.notes }}</div>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Mapped Experiments ({{ rqRecord.experiment_ids.length }})</div>
          <div v-if="rqRecord.evidence_roles" class="aw08-kv-list" style="margin:6px 0;">
            <div v-if="rqRecord.evidence_roles.primary_experiment_ids.length" class="aw08-kv-row">
              <span class="aw08-kv-k mono">PRIMARY_EVIDENCE</span>
              <span class="aw08-kv-v mono">{{ rqRecord.evidence_roles.primary_experiment_ids.join(', ') }}</span>
            </div>
            <div v-if="rqRecord.evidence_roles.supporting_experiment_ids.length" class="aw08-kv-row">
              <span class="aw08-kv-k mono">SUPPORTING_EVIDENCE</span>
              <span class="aw08-kv-v mono">{{ rqRecord.evidence_roles.supporting_experiment_ids.join(', ') }}</span>
            </div>
            <div v-if="rqRecord.evidence_roles.deferred_experiment_ids.length" class="aw08-kv-row">
              <span class="aw08-kv-k mono">DEFERRED_EXPERIMENT</span>
              <span class="aw08-kv-v mono">{{ rqRecord.evidence_roles.deferred_experiment_ids.join(', ') }}</span>
            </div>
          </div>
          <div class="aw08-chip-list" style="margin-top:6px;">
            <button
              v-for="eid in rqRecord.experiment_ids"
              :key="eid"
              type="button"
              class="aw08-insp-chip-btn"
              @click="emit('cross-tab', resolveRqExpTab(eid, rqRecord.home_tab), { kind: 'experiment', id: eid })"
            >
              {{ eid }} ({{ resolveRqExpTab(eid, rqRecord.home_tab).toUpperCase() }}) →
            </button>
          </div>
        </div>
      </template>

      <!-- Artifact Integrity Record -->
      <template v-else-if="artRecord">
        <div class="aw08-chip-list">
          <span class="aw08-insp-pill" :class="badgeClass(artRecord.verification_status)">{{ artRecord.verification_status }}</span>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Artifact Path</div>
          <div class="v mono">{{ artRecord.path }}</div>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Observed Size (Bytes)</div>
          <div class="v mono">{{ fmtInt(artRecord.observed_size_bytes) }}</div>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Observed SHA-256</div>
          <div class="v mono aw08-insp-hash">{{ artRecord.observed_sha256 }}</div>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Expected SHA-256</div>
          <div class="v mono aw08-insp-hash">
            {{ artRecord.expected_sha256 || 'NONE_ASSERTED (computed current fingerprint)' }}
          </div>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Referencing Experiments</div>
          <div class="aw08-chip-list" style="margin-top:6px;">
            <button
              v-for="exp in artLinkedExperiments"
              :key="exp.qualified_id"
              type="button"
              class="aw08-insp-chip-btn"
              @click="emit('cross-tab', exp.home_tab, { kind: 'experiment', id: exp.qualified_id })"
            >
              {{ exp.qualified_id }} ({{ exp.home_tab.toUpperCase() }}) →
            </button>
            <span v-if="!artLinkedExperiments.length" class="aw08-insp-pill muted">Shared audit artifact</span>
          </div>
        </div>
      </template>

      <!-- Default Evidence Summary -->
      <template v-else>
        <div class="aw08-insp-notice info">
          Click any KPI tile, SVG bar, heatmap cell, graph node, or table row across T01–T06 to trace source paths, locators, and SHA-256 hashes.
        </div>
        <div class="aw08-insp-field">
          <div class="k">Registry &amp; Observation Inventory</div>
          <div class="v">
            {{ bundle.meta.total_experiments }} Experiments · {{ bundle.meta.total_observations }} C01 Observations ·
            {{ bundle.detail_records.length }} Extended Source Details
          </div>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Computed C01 Verification Breakdown</div>
          <div class="aw08-kv-list">
            <div
              v-for="(cnt, status) in bundle.meta.extraction_summary.computed_verification_counts"
              :key="String(status)"
              class="aw08-kv-row"
            >
              <span class="aw08-kv-k mono">{{ status }}</span>
              <span class="aw08-kv-v mono">{{ cnt }}</span>
            </div>
          </div>
        </div>
        <div class="aw08-insp-field">
          <div class="k">Quick Jump to Key Audit Items</div>
          <div class="aw08-chip-list" style="margin-top:6px;">
            <button
              type="button"
              class="aw08-insp-chip-btn"
              @click="emit('cross-tab', 'tab04', { kind: 'observation', id: 'APP44B-CLAIMED-RUNS' })"
            >
              APP44B-CLAIMED-RUNS (20 vs 71) →
            </button>
            <button
              type="button"
              class="aw08-insp-chip-btn"
              @click="emit('cross-tab', 'tab05', { kind: 'observation', id: 'ROB-HARD-NEGATIVE-FPR' })"
            >
              ROB-HARD-NEGATIVE-FPR (0/10) →
            </button>
          </div>
        </div>
      </template>
    </div>
  </TechnicalDrawer>
</template>

<style scoped>
/* Teleported into body inside TechnicalDrawer: rely strictly on :root V05 tokens */
.aw08-insp-root {
  display: flex;
  flex-direction: column;
  gap: 12px;
  word-break: normal;
  overflow-wrap: break-word;
  color: var(--text-primary, #0b1d43);
}

.aw08-insp-root .mono,
.aw08-insp-root code {
  font-family: var(--font-mono);
  overflow-wrap: anywhere;
  word-break: break-word;
}

.aw08-chip-list {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.aw08-insp-pill {
  display: inline-flex;
  align-items: center;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 600;
  border: 1px solid transparent;
}

.aw08-insp-pill.ok {
  background: rgba(16, 185, 129, 0.12);
  color: #047857;
  border-color: rgba(16, 185, 129, 0.35);
}

.aw08-insp-pill.info {
  background: rgba(37, 99, 235, 0.10);
  color: #1d4ed8;
  border-color: rgba(37, 99, 235, 0.30);
}

.aw08-insp-pill.warn {
  background: rgba(245, 158, 11, 0.12);
  color: #b45309;
  border-color: rgba(245, 158, 11, 0.35);
}

.aw08-insp-pill.danger {
  background: rgba(239, 68, 68, 0.12);
  color: #b91c1c;
  border-color: rgba(239, 68, 68, 0.35);
}

.aw08-insp-pill.muted {
  background: rgba(100, 116, 139, 0.11);
  color: var(--text-secondary, #475569);
  border-color: rgba(100, 116, 139, 0.28);
}

.aw08-insp-field {
  background: var(--bg-surface, rgba(255, 255, 255, 0.78));
  border: 1px solid rgba(203, 213, 225, 0.8);
  border-radius: 10px;
  padding: 10px 12px;
}

.aw08-insp-field .k {
  font-size: 10.5px;
  font-weight: 700;
  text-transform: uppercase;
  color: var(--text-muted, #64748b);
  letter-spacing: 0.05em;
}

.aw08-insp-field .v {
  font-size: 13px;
  color: var(--text-primary, #0b1d43);
  margin-top: 4px;
}

.aw08-insp-path-list,
.aw08-insp-hash {
  font-size: 11.5px;
}

.aw08-insp-note {
  margin-top: 8px;
  color: var(--text-secondary, #475569);
  font-size: 12px;
}

.aw08-kv-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin-top: 6px;
}

.aw08-kv-row {
  display: grid;
  grid-template-columns: minmax(140px, 215px) minmax(0, 1fr);
  gap: 10px;
  padding: 6px 9px;
  border-radius: 6px;
  background: var(--bg-surface-subtle, rgba(241, 245, 249, 0.8));
  border: 1px solid rgba(203, 213, 225, 0.7);
}

.aw08-kv-k {
  font-size: 10.5px;
  font-weight: 700;
  color: var(--accent-primary, #2563eb);
}

.aw08-kv-v {
  font-size: 12px;
  color: var(--text-primary, #0b1d43);
}

.aw08-raw-json {
  margin: 6px 0 0;
  padding: 10px;
  border-radius: 8px;
  background: var(--bg-code, #0f172a);
  color: #e2e8f0;
  border: 1px solid rgba(15, 23, 42, 0.2);
  font-size: 11px;
  line-height: 1.45;
  white-space: pre-wrap;
  max-height: 220px;
  overflow: auto;
}

.aw08-insp-chip-btn {
  border: 1px solid rgba(37, 99, 235, 0.30);
  background: rgba(37, 99, 235, 0.08);
  color: var(--accent-primary, #2563eb);
  border-radius: 6px;
  padding: 3px 8px;
  font-size: 11px;
  font-weight: 600;
  font-family: var(--font-mono);
  cursor: pointer;
}

.aw08-insp-chip-btn:hover {
  background: rgba(37, 99, 235, 0.16);
}

.aw08-insp-notice {
  border-radius: var(--radius-md, 8px);
  padding: 10px 12px;
  font-size: 12.5px;
  border: 1px solid rgba(203, 213, 225, 0.85);
  border-left: 3px solid var(--accent-primary, #2563eb);
  background: rgba(239, 246, 255, 0.90);
  color: var(--text-secondary, #475569);
}

.aw08-insp-notice.danger {
  background: rgba(254, 242, 242, 0.92);
  border-left-color: var(--status-danger, #ef4444);
}
</style>
