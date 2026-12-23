<script setup lang="ts">
import { computed } from 'vue';
import { GitCompare, CheckCircle2, XCircle } from 'lucide-vue-next';
import StatusBadge from '@/components/common/StatusBadge.vue';

export interface AblationMetricsDisplay {
  retrieved_evidence_count?: number | null;
  kg_candidate_count?: number | null;
  kg_path_count?: number | null;
  fusion_supporting_evidence_count?: number | null;
  unique_evidence_count?: number | null;
  context_evidence_count?: number | null;
  attack_technique_coverage?: string[] | null;
  spec_verification_status?: string | null;
  sigma_conformance_status?: string | null;
  generation_completed_status?: string | null;
}

export interface AblationEvidenceDifferenceDisplay {
  upstream_retrieval_identical?: boolean | null;
  delta_kg_candidates?: number | null;
  delta_kg_paths?: number | null;
  kg_only_fusion_evidence_count?: number | null;
  [key: string]: unknown;
}

export interface AblationMetricRow {
  key: string;
  label: string;
  flatValue: number | string | null | undefined;
  kgValue: number | string | null | undefined;
  isStatus?: boolean;
}

const props = withDefaults(
  defineProps<{
    flatMetrics?: AblationMetricsDisplay | null;
    kgMetrics?: AblationMetricsDisplay | null;
    evidenceDifference?: AblationEvidenceDifferenceDisplay | Record<string, unknown> | null;
    scientificClaimsSupported?: string[] | null;
    scientificClaimsRejected?: string[] | null;
  }>(),
  {
    flatMetrics: null,
    kgMetrics: null,
    evidenceDifference: null,
    scientificClaimsSupported: () => [],
    scientificClaimsRejected: () => [],
  }
);

// Canonical supported metric rows — strictly typed, zero alias guessing, zero hardcoded zeros
const metricRows = computed<AblationMetricRow[]>(() => {
  const flat = props.flatMetrics;
  const kg = props.kgMetrics;

  return [
    {
      key: 'retrieved_evidence_count',
      label: 'Retrieved Evidence Count',
      flatValue: flat?.retrieved_evidence_count ?? null,
      kgValue: kg?.retrieved_evidence_count ?? null,
    },
    {
      key: 'kg_candidate_count',
      label: 'KG Candidate Count',
      flatValue: flat?.kg_candidate_count ?? null,
      kgValue: kg?.kg_candidate_count ?? null,
    },
    {
      key: 'kg_path_count',
      label: 'KG Path Count',
      flatValue: flat?.kg_path_count ?? null,
      kgValue: kg?.kg_path_count ?? null,
    },
    {
      key: 'fusion_supporting_evidence_count',
      label: 'Fusion Supporting Evidence Count',
      flatValue: flat?.fusion_supporting_evidence_count ?? null,
      kgValue: kg?.fusion_supporting_evidence_count ?? null,
    },
    {
      key: 'unique_evidence_count',
      label: 'Unique Evidence Count',
      flatValue: flat?.unique_evidence_count ?? null,
      kgValue: kg?.unique_evidence_count ?? null,
    },
    {
      key: 'context_evidence_count',
      label: 'Context Evidence Count',
      flatValue: flat?.context_evidence_count ?? null,
      kgValue: kg?.context_evidence_count ?? null,
    },
    {
      key: 'spec_verification_status',
      label: 'Spec Verification Status',
      flatValue: flat?.spec_verification_status ?? null,
      kgValue: kg?.spec_verification_status ?? null,
      isStatus: true,
    },
    {
      key: 'sigma_conformance_status',
      label: 'Sigma Conformance Status',
      flatValue: flat?.sigma_conformance_status ?? null,
      kgValue: kg?.sigma_conformance_status ?? null,
      isStatus: true,
    },
    {
      key: 'generation_completed_status',
      label: 'Generation Completion Status',
      flatValue: flat?.generation_completed_status ?? null,
      kgValue: kg?.generation_completed_status ?? null,
      isStatus: true,
    },
  ];
});

function renderCellValue(val: any): string {
  if (val === null || val === undefined) return '—';
  return String(val);
}
</script>

<template>
  <div class="ablation-table-container glass-panel">
    <!-- Header -->
    <div class="ablation-header">
      <div class="header-title-wrap">
        <GitCompare class="header-icon text-cyan" aria-hidden="true" />
        <h4 class="ablation-title">Controlled Ablation: Flat Baseline vs. KG-Assisted</h4>
      </div>

      <div
        v-if="props.evidenceDifference && props.evidenceDifference.upstream_retrieval_identical !== null && props.evidenceDifference.upstream_retrieval_identical !== undefined"
        class="upstream-badge"
        :class="props.evidenceDifference.upstream_retrieval_identical ? 'is-identical' : 'is-divergent'"
      >
        <span class="upstream-label text-dim font-mono">Upstream Retrieval:</span>
        <span class="upstream-val font-mono">
          {{ props.evidenceDifference.upstream_retrieval_identical ? 'IDENTICAL' : 'DIVERGENT' }}
        </span>
      </div>
    </div>

    <!-- Comparative Table -->
    <div class="table-scroll-wrap">
      <table class="ablation-table" role="table">
        <thead>
          <tr role="row">
            <th scope="col" class="th-metric">Evaluation Dimension</th>
            <th scope="col" class="th-flat">
              <span class="col-pill pill-flat">Flat Retrieval (No KG)</span>
            </th>
            <th scope="col" class="th-kg">
              <span class="col-pill pill-kg">KG-Assisted Pipeline</span>
            </th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="row in metricRows" :key="row.key" class="metric-row">
            <td class="td-label">
              <span class="dimension-name">{{ row.label }}</span>
              <span class="dimension-key font-mono text-dim">{{ row.key }}</span>
            </td>

            <!-- Flat Baseline Column (Indigo/Violet) -->
            <td class="td-val td-flat font-mono">
              <StatusBadge
                v-if="row.isStatus && row.flatValue"
                :status="String(row.flatValue)"
                size="sm"
              />
              <span v-else class="numeric-val val-flat">
                {{ renderCellValue(row.flatValue) }}
              </span>
            </td>

            <!-- KG-Assisted Column (Teal/Cyan) -->
            <td class="td-val td-kg font-mono">
              <StatusBadge
                v-if="row.isStatus && row.kgValue"
                :status="String(row.kgValue)"
                size="sm"
              />
              <span v-else class="numeric-val val-kg">
                {{ renderCellValue(row.kgValue) }}
              </span>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <!-- Scientific Claims Evaluation Section -->
    <div
      v-if="(props.scientificClaimsSupported && props.scientificClaimsSupported.length > 0) ||
            (props.scientificClaimsRejected && props.scientificClaimsRejected.length > 0)"
      class="claims-section"
    >
      <h5 class="claims-header font-mono text-dim">SCIENTIFIC HYPOTHESIS CLAIMS:</h5>

      <div class="claims-grid">
        <!-- Supported Claims -->
        <div class="claims-column supported-col">
          <div class="column-title font-mono text-green">
            <CheckCircle2 class="claim-icon" />
            <span>Supported Hypotheses ({{ props.scientificClaimsSupported?.length || 0 }})</span>
          </div>
          <ul class="claims-list">
            <li
              v-for="(claim, idx) in props.scientificClaimsSupported"
              :key="idx"
              class="claim-item"
            >
              {{ claim }}
            </li>
          </ul>
        </div>

        <!-- Rejected Claims -->
        <div class="claims-column rejected-col">
          <div class="column-title font-mono text-red">
            <XCircle class="claim-icon" />
            <span>Rejected / Unsupported ({{ props.scientificClaimsRejected?.length || 0 }})</span>
          </div>
          <ul class="claims-list">
            <li
              v-for="(claim, idx) in props.scientificClaimsRejected"
              :key="idx"
              class="claim-item text-dim"
            >
              {{ claim }}
            </li>
          </ul>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.ablation-table-container {
  overflow: hidden;
  border-radius: var(--radius-lg);
  display: flex;
  flex-direction: column;
}

.ablation-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 14px 18px;
  background: rgba(11, 16, 36, 0.85);
  border-bottom: 1px solid var(--border-default);
  flex-wrap: wrap;
  gap: var(--space-sm);
}

.header-title-wrap {
  display: flex;
  align-items: center;
  gap: 8px;
}

.header-icon {
  width: 18px;
  height: 18px;
}

.ablation-title {
  font-size: 14px;
  font-weight: 600;
  color: var(--color-text-primary);
  margin: 0;
}

.upstream-badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 11px;
  padding: 2px 8px;
  border-radius: var(--radius-sm);
  border: 1px solid transparent;
}

.upstream-badge.is-identical {
  background: rgba(34, 197, 94, 0.12);
  border-color: rgba(34, 197, 94, 0.35);
  color: #4ADE80;
}

.upstream-badge.is-divergent {
  background: rgba(245, 158, 11, 0.12);
  border-color: rgba(245, 158, 11, 0.35);
  color: #FBBF24;
}

.table-scroll-wrap {
  overflow-x: auto;
  width: 100%;
}

.ablation-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}

/* Headers */
.th-metric {
  padding: 12px 18px;
  background: rgba(15, 23, 42, 0.6);
  border-bottom: 1px solid var(--border-default);
  color: var(--color-text-muted);
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  text-align: left;
  width: 44%;
}

.th-flat,
.th-kg {
  padding: 12px 18px;
  border-bottom: 1px solid var(--border-default);
  text-align: center;
  width: 28%;
}

.th-flat {
  background: rgba(139, 92, 246, 0.06);
}

.th-kg {
  background: rgba(34, 211, 238, 0.06);
}

.col-pill {
  display: inline-block;
  font-size: 11px;
  padding: 3px 10px;
  border-radius: var(--radius-full);
  font-weight: 600;
  white-space: nowrap;
}

.pill-flat {
  background: rgba(139, 92, 246, 0.15);
  color: #C084FC;
  border: 1px solid rgba(139, 92, 246, 0.35);
}

.pill-kg {
  background: rgba(34, 211, 238, 0.15);
  color: #38BDF8;
  border: 1px solid rgba(34, 211, 238, 0.35);
}

/* Rows */
.metric-row {
  border-bottom: 1px solid rgba(148, 163, 184, 0.06);
  transition: background-color var(--transition-fast);
}

.metric-row:hover {
  background: rgba(255, 255, 255, 0.02);
}

.td-label {
  padding: 12px 18px;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.dimension-name {
  font-size: 13px;
  font-weight: 500;
  color: var(--color-text-primary);
}

.dimension-key {
  font-size: 10px;
}

.td-val {
  padding: 12px 18px;
  text-align: center;
  vertical-align: middle;
  font-size: 14px;
  font-weight: 600;
}

.td-flat {
  background: rgba(139, 92, 246, 0.02);
}

.td-kg {
  background: rgba(34, 211, 238, 0.02);
}

.val-flat {
  color: #DDD6FE;
}

.val-kg {
  color: #CFFAFE;
}

/* Claims Section */
.claims-section {
  padding: 16px 18px;
  background: rgba(8, 12, 26, 0.7);
  border-top: 1px solid rgba(148, 163, 184, 0.1);
}

.claims-header {
  font-size: 11px;
  margin: 0 0 10px 0;
  letter-spacing: 0.05em;
}

.claims-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: var(--space-md);
}

.claims-column {
  padding: 12px;
  border-radius: var(--radius-md);
  background: rgba(15, 23, 42, 0.4);
  border: 1px solid rgba(148, 163, 184, 0.08);
}

.column-title {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  font-weight: 600;
  margin-bottom: 8px;
}

.claim-icon {
  width: 14px;
  height: 14px;
}

.text-green {
  color: #4ADE80;
}

.text-red {
  color: #F87171;
}

.claims-list {
  margin: 0;
  padding-left: 18px;
  font-size: 12px;
  line-height: 1.6;
  color: var(--color-text-secondary);
}

.claim-item {
  margin-bottom: 4px;
}
</style>

