<script setup lang="ts">
import { computed, ref } from 'vue';
import type { E2ResearchSummaryResponse } from '@/types/cases';
import type { Aw08ResearchBundle, InspectorTarget } from '@/types/aw08Research';
import type { Aw08TabUiState } from '@/composables/useAw08Research';
import type { LiveBackendStatusSnapshot } from '@/services/researchEvidenceService';
import EvidenceReproducibilityTab from '@/components/research/aw08/tabs/EvidenceReproducibilityTab.vue';

const props = defineProps<{
  e2Summary: E2ResearchSummaryResponse;
  bundle: Aw08ResearchBundle;
  uiState: Aw08TabUiState;
  liveRuntime: LiveBackendStatusSnapshot;
}>();

const emit = defineEmits<{
  (e: 'inspect', target: InspectorTarget): void;
}>();

const provenanceSearch = ref('');
const copiedId = ref<string | null>(null);

const filteredProvenance = computed(() => {
  const q = provenanceSearch.value.trim().toLowerCase();
  const list = props.e2Summary.metric_provenance ?? [];
  if (!q) return list;
  return list.filter(
    (item) =>
      item.label.toLowerCase().includes(q) ||
      item.metric_id.toLowerCase().includes(q) ||
      item.source_artifact.toLowerCase().includes(q) ||
      item.configuration.toLowerCase().includes(q),
  );
});

async function copyHash(id: string, value: string | null) {
  if (!value) return;
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(value);
    }
    copiedId.value = id;
    setTimeout(() => {
      if (copiedId.value === id) copiedId.value = null;
    }, 1500);
  } catch {
    copiedId.value = null;
  }
}
</script>

<template>
  <section id="aw08-panel-tab06" class="e2-tab-section" aria-label="T06 Evidence & Reproducibility">
    <!-- 1. Governance & Unresolved Status -->
    <div class="e2-card">
      <span class="e2-eyebrow">T06 · Evidence &amp; Reproducibility</span>
      <h2 class="e2-h2">Governance, Provenance Boundaries &amp; Open Gates</h2>
      <div class="e2-stats-grid" style="margin-top:12px;">
        <div class="e2-stat-box"><span>Decision</span><strong>{{ e2Summary.research_decision }}</strong></div>
        <div class="e2-stat-box"><span>Manuscript Status</span><strong>{{ e2Summary.research_identity?.manuscript_reconciliation_status ?? 'PENDING_UPDATED_MANUSCRIPT' }}</strong></div>
        <div class="e2-stat-box"><span>Task05C</span><strong>{{ e2Summary.research_identity?.task05c_status ?? 'DEFERRED' }}</strong></div>
        <div class="e2-stat-box"><span>Cohort Exposure</span><strong>Development-Exposed (16 Cases)</strong></div>
      </div>
    </div>

    <!-- 2. Authoritative Artifact Registry -->
    <div class="e2-card">
      <h3 class="e2-h3">Authoritative Artifact Registry &amp; Digest Semantics</h3>
      <div class="e2-table-scroll">
        <table class="e2-table">
          <thead>
            <tr>
              <th>Artifact</th>
              <th>Role</th>
              <th>Integrity Status</th>
              <th>Actual SHA-256</th>
              <th>Expected SHA-256</th>
              <th>Copy</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="art in e2Summary.artifact_integrity?.artifact_registry ?? []" :key="art.artifact_id">
              <td><strong>{{ art.artifact_id }}</strong><div class="e2-sub">{{ art.path }}</div></td>
              <td>{{ art.role }}</td>
              <td>
                <span class="e2-status-pill" :class="art.integrity_status === 'VERIFIED_SHA256' ? 'pill-green' : 'pill-slate'">
                  {{ art.integrity_status }}
                </span>
              </td>
              <td class="font-mono">{{ art.actual_sha256 ? `${art.actual_sha256.slice(0, 12)}...` : 'N/A' }}</td>
              <td class="font-mono">{{ art.expected_sha256 ? `${art.expected_sha256.slice(0, 12)}...` : 'NOT_RECORDED' }}</td>
              <td>
                <button type="button" class="e2-copy-btn" :disabled="!art.actual_sha256" @click="copyHash(art.artifact_id, art.actual_sha256)">
                  {{ copiedId === art.artifact_id ? 'Copied' : 'Copy SHA' }}
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- 3. Searchable Metric-to-Source Traceability -->
    <div class="e2-card">
      <div class="e2-card-head">
        <h3 class="e2-h3" style="margin-bottom:0;">Metric-to-Source Traceability ({{ filteredProvenance.length }} Metrics)</h3>
        <input
          v-model="provenanceSearch"
          type="search"
          class="e2-search"
          placeholder="Filter metrics, config, or artifact..."
          aria-label="Filter metric provenance"
        />
      </div>
      <div class="e2-table-scroll">
        <table class="e2-table">
          <thead>
            <tr>
              <th>Metric</th>
              <th>Config</th>
              <th>Value (Num / Den)</th>
              <th>Population &amp; Unit</th>
              <th>Source Artifact</th>
              <th>Integrity</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="m in filteredProvenance" :key="m.metric_id">
              <td><strong>{{ m.label }}</strong><div class="e2-sub">{{ m.derivation_method }}</div></td>
              <td>{{ m.configuration }}</td>
              <td>{{ m.value ?? 'N/A' }} ({{ m.numerator ?? 'N/A' }}/{{ m.denominator ?? 'N/A' }})</td>
              <td>{{ m.population }}<div class="e2-sub">{{ m.counting_unit }}</div></td>
              <td>{{ m.source_artifact }}</td>
              <td>
                <span class="e2-status-pill" :class="m.integrity_status === 'VERIFIED_SHA256' ? 'pill-green' : 'pill-slate'">
                  {{ m.integrity_status }}
                </span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- 4. Expandable Historical Supporting Evidence -->
    <details class="e2-historical-archive">
      <summary>
        <span>Historical Supporting Evidence: 269 Observations, 57 AW-08 Artifacts &amp; ISS-009 Archive</span>
        <span class="e2-chip">Supporting Archive</span>
      </summary>
      <div class="e2-historical-body">
        <EvidenceReproducibilityTab
          :bundle="bundle"
          :ui-state="uiState"
          :live-runtime="liveRuntime"
          @inspect="(target) => emit('inspect', target)"
        />
      </div>
    </details>
  </section>
</template>

<style scoped>
.e2-tab-section { display: flex; flex-direction: column; gap: 20px; }
.e2-card { background: #FFFFFF; border: 1px solid #DCE3F5; border-radius: 12px; padding: 20px; }
.e2-card-head { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; margin-bottom: 12px; }
.e2-eyebrow { display: block; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: #4F67D8; margin-bottom: 4px; }
.e2-h2 { margin: 0; font-size: 18px; font-weight: 700; color: #303F69; }
.e2-h3 { margin: 0 0 12px 0; font-size: 15px; font-weight: 700; color: #303F69; }
.e2-stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; }
.e2-stat-box { background: #F5F7FD; border: 1px solid #DCE3F5; border-radius: 8px; padding: 10px 12px; }
.e2-stat-box span { display: block; font-size: 11px; color: #64748B; }
.e2-stat-box strong { font-size: 14px; color: #303F69; }
.e2-table-scroll { overflow-x: auto; }
.e2-table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
.e2-table th, .e2-table td { padding: 8px 10px; border-bottom: 1px solid #DCE3F5; text-align: left; color: #303F69; }
.e2-table th { font-size: 11px; text-transform: uppercase; color: #64748B; background: #F5F7FD; }
.e2-sub { font-size: 11px; color: #64748B; }
.e2-status-pill { font-size: 11px; font-weight: 700; padding: 3px 8px; border-radius: 999px; }
.pill-green { background: #DCFCE7; color: #166534; }
.pill-slate { background: #F1F5F9; color: #475569; }
.e2-copy-btn { border: 1px solid #B4C4F0; background: #F5F7FD; color: #303F69; border-radius: 6px; padding: 4px 8px; font-size: 11px; font-weight: 600; cursor: pointer; }
.e2-search { border: 1px solid #B4C4F0; border-radius: 8px; padding: 6px 10px; font-size: 13px; background: #FFFFFF; color: #303F69; min-width: 240px; }
.e2-historical-archive { background: #F8F9FF; border: 1px solid #DCE3F5; border-radius: 12px; padding: 14px 18px; }
.e2-historical-archive summary { display: flex; justify-content: space-between; align-items: center; cursor: pointer; font-weight: 600; font-size: 14px; color: #303F69; gap: 12px; }
.e2-chip { font-size: 12px; font-weight: 600; padding: 4px 10px; border-radius: 999px; background: #F5F7FD; color: #475569; border: 1px solid #DCE3F5; }
.e2-historical-body { margin-top: 16px; }
</style>
