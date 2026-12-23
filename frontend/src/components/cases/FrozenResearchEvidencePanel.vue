<script setup lang="ts">
import { ref, computed } from 'vue';
import {
  ShieldAlert,
  FileCode,
  Terminal,
  Activity,
  Layers,
  CheckCircle2,
  AlertTriangle,
  Copy,
  Check,
  Info,
  ExternalLink,
  Lock,
} from 'lucide-vue-next';
import { app44dFrozenEvidence } from '@/data/app44dFrozenEvidence.generated';
import type { FrozenCaseId, FrozenCaseData } from '@/types/frozenResearch';

const props = defineProps<{
  caseId?: string | null;
}>();

const activeTab = ref<'spec' | 'sigma' | 'splunk' | 'replay' | 'parity' | 'provenance'>('spec');
const copiedField = ref<string | null>(null);

const selectedCase = computed<FrozenCaseData | null>(() => {
  if (!props.caseId) return null;
  const canonicalId = props.caseId.trim() as FrozenCaseId;
  return app44dFrozenEvidence.cases[canonicalId] || null;
});

const paritySummary = computed(() => app44dFrozenEvidence.parity_summary);
const replaySummary = computed(() => app44dFrozenEvidence.controlled_replay_summary);

const constrainedMatches = computed(() => {
  const p = paritySummary.value;
  if (!p) return 0;
  return Math.round(p.domain_constrained_comparable * p.domain_constrained_parity);
});

const perCaseIndeterminate = computed(() => {
  const counts = paritySummary.value?.counts_by_case;
  if (!counts) return 0;
  const caseKeys = Object.keys(counts);
  if (caseKeys.length === 0) return 0;
  return counts[caseKeys[0]]?.INDETERMINATE ?? 0;
});

const counterexample = computed(() => paritySummary.value?.counterexamples?.[0]);

const counterexampleCaseLabel = computed(() => {
  if (!counterexample.value) return '';
  const cid = counterexample.value.case_id;
  if (cid === 'case_01_powershell_encoded') return 'Case 01 PowerShell';
  if (cid === 'case_02_scheduled_task') return 'Case 02 Scheduled Task';
  if (cid === 'case_03_c2_network_connection') return 'Case 03 C2 Network';
  return cid;
});

function copyToClipboard(text: string, identifier: string): void {
  if (!text) return;
  navigator.clipboard.writeText(text).then(() => {
    copiedField.value = identifier;
    setTimeout(() => {
      if (copiedField.value === identifier) {
        copiedField.value = null;
      }
    }, 2000);
  });
}
</script>

<template>
  <div class="frozen-evidence-panel glass-panel" data-test="frozen-research-evidence-panel">
    <!-- Header with persistent FROZEN badge and Non-live research artifact disclaimer -->
    <div class="panel-header-banner">
      <div class="banner-left">
        <div class="frozen-status-badge" data-test="frozen-status-badge">
          <Lock class="w-3.5 h-3.5 text-amber-400" />
          <span class="badge-text font-mono font-bold tracking-wider">FROZEN</span>
        </div>
        <div class="banner-title-wrap">
          <h3 class="banner-title">APP-4.4D Research Evidence Archive</h3>
          <span class="banner-disclaimer font-mono" data-test="frozen-disclaimer">
            Recorded research artifact. Not a live run.
          </span>
        </div>
      </div>
      <div class="banner-right font-mono text-xs">
        <span class="manifest-pill text-cyan">MANIFEST V2 • 72 ARTIFACTS</span>
      </div>
    </div>

    <!-- Case Context Notice if no case is selected or unmapped -->
    <div v-if="!selectedCase" class="no-case-state" data-test="frozen-no-case">
      <Info class="w-5 h-5 text-dim flex-shrink-0" />
      <span class="font-mono text-sm text-dim">
        Select an authoritative benchmark case from the catalog to inspect its frozen APP-4.4D evidence.
      </span>
    </div>

    <div v-else class="panel-body">
      <!-- Evidence Navigation Sub-tabs -->
      <nav class="evidence-subtabs font-mono" aria-label="Frozen Evidence Sub-tabs">
        <button
          type="button"
          class="subtab-btn"
          :class="{ 'is-active': activeTab === 'spec' }"
          data-test="tab-spec"
          @click="activeTab = 'spec'"
        >
          <Layers class="w-3.5 h-3.5" />
          <span>Specification</span>
        </button>
        <button
          type="button"
          class="subtab-btn"
          :class="{ 'is-active': activeTab === 'sigma' }"
          data-test="tab-sigma"
          @click="activeTab = 'sigma'"
        >
          <FileCode class="w-3.5 h-3.5" />
          <span>Sigma YAML</span>
        </button>
        <button
          type="button"
          class="subtab-btn"
          :class="{ 'is-active': activeTab === 'splunk' }"
          data-test="tab-splunk"
          @click="activeTab = 'splunk'"
        >
          <Terminal class="w-3.5 h-3.5" />
          <span>Splunk SPL</span>
        </button>
        <button
          type="button"
          class="subtab-btn"
          :class="{ 'is-active': activeTab === 'replay' }"
          data-test="tab-replay"
          @click="activeTab = 'replay'"
        >
          <Activity class="w-3.5 h-3.5" />
          <span>Controlled Replay</span>
        </button>
        <button
          type="button"
          class="subtab-btn"
          :class="{ 'is-active': activeTab === 'parity' }"
          data-test="tab-parity"
          @click="activeTab = 'parity'"
        >
          <CheckCircle2 class="w-3.5 h-3.5" />
          <span>Splunk Parity (29/30)</span>
        </button>
        <button
          type="button"
          class="subtab-btn"
          :class="{ 'is-active': activeTab === 'provenance' }"
          data-test="tab-provenance"
          @click="activeTab = 'provenance'"
        >
          <ShieldAlert class="w-3.5 h-3.5" />
          <span>Provenance & Hashes</span>
        </button>
      </nav>

      <!-- TAB 1: Detection Specification -->
      <section v-if="activeTab === 'spec'" class="tab-pane" data-test="pane-spec">
        <div class="meta-strip-grid font-mono">
          <div class="meta-cell">
            <span class="cell-label">CASE TITLE:</span>
            <span class="cell-value text-cyan font-bold">{{ selectedCase.title }}</span>
          </div>
          <div class="meta-cell">
            <span class="cell-label">SPECIFICATION ID:</span>
            <span class="cell-value text-violet">{{ selectedCase.detection_spec.specification_id }}</span>
          </div>
          <div class="meta-cell">
            <span class="cell-label">MITRE ATT&CK:</span>
            <span class="cell-value text-teal">{{ selectedCase.mitre_attack.join(', ') }}</span>
          </div>
          <div class="meta-cell">
            <span class="cell-label">LOGSOURCE:</span>
            <span class="cell-value">
              {{ selectedCase.detection_spec.target_logsource.product || 'windows' }} /
              {{ selectedCase.detection_spec.target_logsource.category || selectedCase.detection_spec.target_logsource.service || 'process_creation' }}
            </span>
          </div>
        </div>

        <div class="code-container mt-4">
          <div class="code-header font-mono text-xs">
            <span>APPROVED SPECIFICATION STRUCTURE</span>
            <button
              type="button"
              class="copy-btn"
              @click="copyToClipboard(JSON.stringify(selectedCase.detection_spec, null, 2), 'spec-json')"
            >
              <Check v-if="copiedField === 'spec-json'" class="w-3.5 h-3.5 text-teal" />
              <Copy v-else class="w-3.5 h-3.5" />
              <span>{{ copiedField === 'spec-json' ? 'Copied' : 'Copy JSON' }}</span>
            </button>
          </div>
          <pre class="code-block font-mono text-xs">{{ JSON.stringify(selectedCase.detection_spec, null, 2) }}</pre>
        </div>
      </section>

      <!-- TAB 2: Original Sigma YAML -->
      <section v-if="activeTab === 'sigma'" class="tab-pane" data-test="pane-sigma">
        <div class="code-container">
          <div class="code-header font-mono text-xs">
            <span>FROZEN SIGMA RULE (YAML) • {{ selectedCase.source_provenance.sigma_path }}</span>
            <button
              type="button"
              class="copy-btn"
              @click="copyToClipboard(selectedCase.sigma_yaml, 'sigma-yaml')"
            >
              <Check v-if="copiedField === 'sigma-yaml'" class="w-3.5 h-3.5 text-teal" />
              <Copy v-else class="w-3.5 h-3.5" />
              <span>{{ copiedField === 'sigma-yaml' ? 'Copied' : 'Copy YAML' }}</span>
            </button>
          </div>
          <pre class="code-block font-mono text-xs">{{ selectedCase.sigma_yaml }}</pre>
        </div>
      </section>

      <!-- TAB 3: Recorded Splunk SPL -->
      <section v-if="activeTab === 'splunk'" class="tab-pane" data-test="pane-splunk">
        <div class="code-container">
          <div class="code-header font-mono text-xs">
            <span>TRANSPILED SPLUNK QUERY (SPL) • {{ selectedCase.source_provenance.spl_path }}</span>
            <button
              type="button"
              class="copy-btn"
              @click="copyToClipboard(selectedCase.splunk_spl, 'splunk-spl')"
            >
              <Check v-if="copiedField === 'splunk-spl'" class="w-3.5 h-3.5 text-teal" />
              <Copy v-else class="w-3.5 h-3.5" />
              <span>{{ copiedField === 'splunk-spl' ? 'Copied' : 'Copy SPL' }}</span>
            </button>
          </div>
          <pre class="code-block font-mono text-xs">{{ selectedCase.splunk_spl }}</pre>
        </div>
      </section>

      <!-- TAB 4: Controlled Replay Metrics -->
      <section v-if="activeTab === 'replay'" class="tab-pane" data-test="pane-replay">
        <div class="replay-metrics-grid">
          <div class="metric-box">
            <span class="box-label font-mono">EVALUATED EVENTS</span>
            <span class="box-val font-mono text-cyan" data-test="replay-events">
              {{ selectedCase.replay_metrics.evaluated_events }} / {{ selectedCase.replay_metrics.total_events }}
            </span>
            <span class="box-sub font-mono">Procedure fixtures</span>
          </div>
          <div class="metric-box">
            <span class="box-label font-mono">PRECISION</span>
            <span class="box-val font-mono text-teal" data-test="replay-precision">
              {{ (selectedCase.replay_metrics.precision * 100).toFixed(1) }}%
            </span>
            <span class="box-sub font-mono">TP / (TP + FP)</span>
          </div>
          <div class="metric-box">
            <span class="box-label font-mono">RECALL</span>
            <span class="box-val font-mono text-teal" data-test="replay-recall">
              {{ (selectedCase.replay_metrics.recall * 100).toFixed(1) }}%
            </span>
            <span class="box-sub font-mono">TP / (TP + FN)</span>
          </div>
          <div class="metric-box">
            <span class="box-label font-mono">F1-SCORE</span>
            <span class="box-val font-mono text-violet" data-test="replay-f1">
              {{ (selectedCase.replay_metrics.f1_score * 100).toFixed(1) }}%
            </span>
            <span class="box-sub font-mono">Harmonic mean</span>
          </div>
        </div>

        <!-- Confusion Matrix Display -->
        <div class="confusion-matrix-section mt-4">
          <h4 class="section-title font-mono text-xs">CONFUSION MATRIX (CASE-LEVEL CONTROLLED REPLAY)</h4>
          <table class="cm-table font-mono text-xs" data-test="confusion-matrix-table">
            <thead>
              <tr>
                <th>Ground Truth \ Predicted</th>
                <th>MATCH</th>
                <th>NO MATCH</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td class="font-bold">ATTACK</td>
                <td class="text-teal" data-test="cm-tp">TP = {{ selectedCase.replay_metrics.confusion_matrix.tp }}</td>
                <td class="text-amber-400" data-test="cm-fn">FN = {{ selectedCase.replay_metrics.confusion_matrix.fn }}</td>
              </tr>
              <tr>
                <td class="font-bold">BENIGN</td>
                <td class="text-amber-400" data-test="cm-fp">FP = {{ selectedCase.replay_metrics.confusion_matrix.fp }}</td>
                <td class="text-teal" data-test="cm-tn">TN = {{ selectedCase.replay_metrics.confusion_matrix.tn }}</td>
              </tr>
            </tbody>
          </table>
        </div>

        <!-- Micro Total Reference -->
        <div class="micro-summary-callout mt-4 font-mono text-xs">
          <span class="font-bold text-violet">EXPERIMENT TOTAL (3 CASES / 15 EVENTS):</span>
          <span> TP = {{ replaySummary.confusion_matrix.tp }}, FP = {{ replaySummary.confusion_matrix.fp }}, TN = {{ replaySummary.confusion_matrix.tn }}, FN = {{ replaySummary.confusion_matrix.fn }}</span>
          <span> • Micro Precision: {{ (replaySummary.precision * 100).toFixed(1) }}% • Micro Recall: {{ (replaySummary.recall * 100).toFixed(1) }}% • Micro F1: {{ (replaySummary.f1_score * 100).toFixed(1) }}%</span>
        </div>
      </section>

      <!-- TAB 5: Splunk Parity (29/30) -->
      <section v-if="activeTab === 'parity'" class="tab-pane" data-test="pane-parity">
        <div class="parity-headline-grid">
          <div class="metric-box">
            <span class="box-label font-mono">OBSERVED PARITY</span>
            <span class="box-val font-mono text-teal" data-test="parity-observed">
              {{ paritySummary.counts.PARITY }} / {{ paritySummary.comparable_events }} ({{ (paritySummary.observed_parity * 100).toFixed(2) }}%)
            </span>
            <span class="box-sub font-mono">Comparable events (excluding {{ paritySummary.counts.INDETERMINATE }} indeterminate)</span>
          </div>
          <div class="metric-box">
            <span class="box-label font-mono">DOMAIN-CONSTRAINED PARITY</span>
            <span class="box-val font-mono text-teal" data-test="parity-constrained">
              {{ constrainedMatches }} / {{ paritySummary.domain_constrained_comparable }} ({{ (paritySummary.domain_constrained_parity * 100).toFixed(1) }}%)
            </span>
            <span class="box-sub font-mono">Constrained to EventID 1 process creation domain</span>
          </div>
          <div class="metric-box">
            <span class="box-label font-mono">INDETERMINATE EVENTS</span>
            <span class="box-val font-mono text-amber-400" data-test="parity-indeterminate">
              {{ paritySummary.counts.INDETERMINATE }} Total ({{ perCaseIndeterminate }} / case)
            </span>
            <span class="box-sub font-mono">Missing/null fields; Python tri-state vs Splunk binary</span>
          </div>
        </div>

        <!-- Counterexample Analysis -->
        <div v-if="counterexample" class="counterexample-card mt-4 glass-panel" data-test="counterexample-card">
          <div class="ce-header font-mono">
            <AlertTriangle class="w-4 h-4 text-amber-400" />
            <span class="font-bold text-amber-400">COUNTEREXAMPLE: {{ counterexample.event_uid }} ({{ counterexampleCaseLabel }})</span>
          </div>
          <div class="ce-body font-mono text-xs mt-2">
            <p><strong>Scenario:</strong> <code>{{ counterexample.scenario }}</code> (EventID {{ counterexample.EventID }} Network Connection injected into PowerShell rule)</p>
            <p><strong>Outcome:</strong> Python Status = <span class="text-amber-400 font-bold">{{ counterexample.python_status }}</span> | Splunk Status = <span class="text-teal font-bold">{{ counterexample.splunk_status }}</span> (Parity = <span class="text-amber-400 font-bold">{{ counterexample.parity }}</span>)</p>
            <p class="mt-1 text-dim">
              <strong>Mechanism:</strong> The specification replay evaluated CommandLine without enforcing the logsource EventID filter, causing Python to over-match (MATCH). Splunk SPL included <code>EventCode=1</code>, correctly rejecting the non-process event (NO_MATCH).
            </p>
          </div>
        </div>

        <!-- Limitations List -->
        <div class="limitations-section mt-4">
          <h4 class="section-title font-mono text-xs">RECORDED EXPERIMENTAL LIMITATIONS</h4>
          <ul class="limitations-list font-mono text-xs text-dim" data-test="parity-limitations">
            <li v-for="(lim, idx) in paritySummary.limitations" :key="idx">
              • {{ lim }}
            </li>
          </ul>
        </div>
      </section>

      <!-- TAB 6: Provenance & Hashes -->
      <section v-if="activeTab === 'provenance'" class="tab-pane" data-test="pane-provenance">
        <div class="provenance-table-wrap">
          <table class="provenance-table font-mono text-xs" data-test="provenance-table">
            <thead>
              <tr>
                <th>Artifact Description</th>
                <th>Repository Relative Path</th>
                <th>Manifest SHA-256 Hash</th>
                <th>Copy</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>Sigma Rule (YAML)</td>
                <td class="text-dim">{{ selectedCase.source_provenance.sigma_path }}</td>
                <td class="hash-cell text-cyan">{{ selectedCase.source_provenance.sigma_sha256 }}</td>
                <td>
                  <button
                    type="button"
                    class="icon-btn"
                    @click="copyToClipboard(selectedCase.source_provenance.sigma_sha256, 'hash-sigma')"
                  >
                    <Check v-if="copiedField === 'hash-sigma'" class="w-3.5 h-3.5 text-teal" />
                    <Copy v-else class="w-3.5 h-3.5" />
                  </button>
                </td>
              </tr>
              <tr>
                <td>Splunk Query (SPL)</td>
                <td class="text-dim">{{ selectedCase.source_provenance.spl_path }}</td>
                <td class="hash-cell text-cyan">{{ selectedCase.source_provenance.spl_sha256 }}</td>
                <td>
                  <button
                    type="button"
                    class="icon-btn"
                    @click="copyToClipboard(selectedCase.source_provenance.spl_sha256, 'hash-spl')"
                  >
                    <Check v-if="copiedField === 'hash-spl'" class="w-3.5 h-3.5 text-teal" />
                    <Copy v-else class="w-3.5 h-3.5" />
                  </button>
                </td>
              </tr>
              <tr>
                <td>Detection Spec</td>
                <td class="text-dim">{{ selectedCase.source_provenance.spec_path }}</td>
                <td class="hash-cell text-cyan">{{ selectedCase.source_provenance.spec_sha256 }}</td>
                <td>
                  <button
                    type="button"
                    class="icon-btn"
                    @click="copyToClipboard(selectedCase.source_provenance.spec_sha256, 'hash-spec')"
                  >
                    <Check v-if="copiedField === 'hash-spec'" class="w-3.5 h-3.5 text-teal" />
                    <Copy v-else class="w-3.5 h-3.5" />
                  </button>
                </td>
              </tr>
              <tr>
                <td>Controlled Replay Metrics</td>
                <td class="text-dim">{{ selectedCase.source_provenance.metrics_path }}</td>
                <td class="hash-cell text-cyan">{{ selectedCase.source_provenance.metrics_sha256 }}</td>
                <td>
                  <button
                    type="button"
                    class="icon-btn"
                    @click="copyToClipboard(selectedCase.source_provenance.metrics_sha256, 'hash-metrics')"
                  >
                    <Check v-if="copiedField === 'hash-metrics'" class="w-3.5 h-3.5 text-teal" />
                    <Copy v-else class="w-3.5 h-3.5" />
                  </button>
                </td>
              </tr>
              <tr>
                <td>Master Freeze Manifest</td>
                <td class="text-dim">docs/research/app44d/APP44D_FREEZE_MANIFEST_V2.json</td>
                <td class="hash-cell text-violet">{{ app44dFrozenEvidence.manifest_sha256 }}</td>
                <td>
                  <button
                    type="button"
                    class="icon-btn"
                    @click="copyToClipboard(app44dFrozenEvidence.manifest_sha256, 'hash-manifest')"
                  >
                    <Check v-if="copiedField === 'hash-manifest'" class="w-3.5 h-3.5 text-teal" />
                    <Copy v-else class="w-3.5 h-3.5" />
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <!-- Persistent Footer Scientific Limitation Callout -->
      <footer class="panel-footer-callout font-mono text-xs">
        <Info class="w-4 h-4 text-amber-400 flex-shrink-0" />
        <span>{{ app44dFrozenEvidence.scientific_disclaimer }}</span>
      </footer>
    </div>
  </div>
</template>

<style scoped>
.frozen-evidence-panel {
  margin-top: 1.5rem;
  padding: 1.25rem;
  border: 1px solid var(--border-primary, #CBD5E1);
  border-radius: 8px;
  background: #FFFFFF;
  box-shadow: 0 1px 3px rgba(0, 0, 0, 0.05);
}

.panel-header-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0.75rem 1rem;
  border-radius: 6px;
  background: #FFFBEB;
  border: 1px solid #FDE68A;
  border-left: 4px solid #B45309;
}

.banner-left {
  display: flex;
  align-items: center;
  gap: 0.75rem;
}

.frozen-status-badge {
  display: inline-flex;
  align-items: center;
  gap: 0.35rem;
  padding: 0.25rem 0.6rem;
  background: #FEF3C7;
  border: 1px solid #F59E0B;
  border-radius: 4px;
  color: #B45309;
  font-size: 0.75rem;
}

.banner-title-wrap {
  display: flex;
  flex-direction: column;
}

.banner-title {
  font-size: 0.95rem;
  font-weight: 700;
  color: #0F172A;
  margin: 0;
}

.banner-disclaimer {
  font-size: 0.75rem;
  color: #B45309;
  margin-top: 0.15rem;
}

.manifest-pill {
  padding: 0.2rem 0.5rem;
  background: #EFF6FF;
  border: 1px solid #BFDBFE;
  color: #1D4ED8;
  border-radius: 4px;
  font-weight: 600;
}

.no-case-state {
  display: flex;
  align-items: center;
  gap: 0.75rem;
  padding: 1.5rem;
  background: #F8FAFC;
  border: 1px solid #CBD5E1;
  border-radius: 6px;
  margin-top: 1rem;
}

.evidence-subtabs {
  display: flex;
  gap: 0.5rem;
  margin-top: 1rem;
  padding-bottom: 0.75rem;
  border-bottom: 1px solid #CBD5E1;
  overflow-x: auto;
}

.subtab-btn {
  display: inline-flex;
  align-items: center;
  gap: 0.4rem;
  padding: 0.4rem 0.75rem;
  font-size: 0.75rem;
  background: #F1F5F9;
  border: 1px solid #CBD5E1;
  border-radius: 4px;
  color: #475569;
  cursor: pointer;
  transition: all 0.15s ease;
  white-space: nowrap;
}

.subtab-btn:hover {
  background: #E2E8F0;
  color: #0F172A;
}

.subtab-btn.is-active {
  background: #EFF6FF;
  border-color: #1D4ED8;
  color: #1D4ED8;
  font-weight: 600;
}

.tab-pane {
  padding-top: 1rem;
}

.meta-strip-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: 0.75rem;
  font-size: 0.75rem;
  background: #F8FAFC;
  padding: 0.75rem;
  border-radius: 6px;
  border: 1px solid #CBD5E1;
}

.meta-cell {
  display: flex;
  flex-direction: column;
  gap: 0.2rem;
}

.cell-label {
  color: #64748B;
  font-size: 0.65rem;
  font-weight: 600;
}

.code-container {
  border: 1px solid #CBD5E1;
  border-radius: 6px;
  overflow: hidden;
  background: #F8FAFC;
}

.code-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0.5rem 0.75rem;
  background: #F1F5F9;
  border-bottom: 1px solid #CBD5E1;
  color: #475569;
}

.copy-btn {
  display: inline-flex;
  align-items: center;
  gap: 0.35rem;
  padding: 0.2rem 0.5rem;
  background: #FFFFFF;
  border: 1px solid #CBD5E1;
  border-radius: 3px;
  color: #0F172A;
  cursor: pointer;
  font-size: 0.7rem;
}

.copy-btn:hover {
  background: #F1F5F9;
  border-color: #94A3B8;
}

.code-block {
  padding: 0.75rem;
  margin: 0;
  max-height: 380px;
  overflow: auto;
  line-height: 1.45;
  color: #0F172A;
  background: #F8FAFC;
}

.replay-metrics-grid,
.parity-headline-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 0.75rem;
}

.metric-box {
  display: flex;
  flex-direction: column;
  padding: 0.75rem;
  background: #FFFFFF;
  border: 1px solid #CBD5E1;
  border-radius: 6px;
}

.box-label {
  font-size: 0.65rem;
  color: #64748B;
  font-weight: 600;
}

.box-val {
  font-size: 1.15rem;
  font-weight: 700;
  margin: 0.25rem 0;
  color: #0F172A;
}

.box-sub {
  font-size: 0.65rem;
  color: #64748B;
}

.cm-table {
  width: 100%;
  border-collapse: collapse;
  margin-top: 0.5rem;
}

.cm-table th,
.cm-table td {
  padding: 0.5rem 0.75rem;
  border: 1px solid #CBD5E1;
  text-align: center;
}

.cm-table th {
  background: #F1F5F9;
  color: #334155;
  font-weight: 600;
}

.cm-table td {
  background: #FFFFFF;
  color: #0F172A;
}

.micro-summary-callout {
  padding: 0.6rem 0.8rem;
  background: #EFF6FF;
  border: 1px solid #BFDBFE;
  border-radius: 6px;
  color: #1E3A8A;
}

.counterexample-card {
  padding: 0.85rem;
  border: 1px solid #FDE68A;
  border-left: 4px solid #B45309;
  border-radius: 6px;
  background: #FFFBEB;
  color: #78350F;
}

.ce-header {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  font-size: 0.8rem;
  font-weight: 700;
}

.provenance-table {
  width: 100%;
  border-collapse: collapse;
}

.provenance-table th,
.provenance-table td {
  padding: 0.5rem 0.6rem;
  border: 1px solid #CBD5E1;
  text-align: left;
}

.provenance-table th {
  background: #F1F5F9;
  color: #334155;
  font-weight: 600;
}

.provenance-table td {
  background: #FFFFFF;
  color: #0F172A;
}

.hash-cell {
  font-size: 0.65rem;
  word-break: break-all;
  color: #0F172A;
}

.icon-btn {
  background: transparent;
  border: none;
  color: #64748B;
  cursor: pointer;
  padding: 0.2rem;
}

.icon-btn:hover {
  color: #0F172A;
}

.panel-footer-callout {
  display: flex;
  align-items: flex-start;
  gap: 0.5rem;
  margin-top: 1.25rem;
  padding: 0.6rem 0.75rem;
  background: #FFFBEB;
  border: 1px solid #FDE68A;
  border-radius: 6px;
  color: #B45309;
}
</style>
