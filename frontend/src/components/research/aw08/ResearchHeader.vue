<script setup lang="ts">
import { Network, Microscope } from 'lucide-vue-next';
import PrimaryButton from '@/components/common/PrimaryButton.vue';
import { badgeClass } from '@/utils/aw08Formatting';
import type { LiveBackendStatusSnapshot } from '@/services/researchEvidenceService';
import type { Aw08TabDefinition, InspectorTarget } from '@/types/aw08Research';
import type { E2ResearchSummaryResponse } from '@/types/cases';

const props = defineProps<{
  activeTabDef: Aw08TabDefinition;
  totalObservations: number;
  thesisTitle: string;
  liveRuntime: LiveBackendStatusSnapshot;
  e2Summary?: E2ResearchSummaryResponse | null;
}>();

const emit = defineEmits<{
  (e: 'open-inspector', target: InspectorTarget, triggerEl?: HTMLElement | null): void;
  (e: 'switch-tab', tabId: 'tab06'): void;
}>();
</script>

<template>
  <section class="aw08-page-intro glass-panel" aria-labelledby="research-page-heading">
    <div class="aw08-page-intro-main">
      <div class="aw08-eyebrow-row">
        <span class="aw08-page-eyebrow font-mono">
          <template v-if="props.e2Summary">
            RESEARCH EXPERIMENT · PRIMARY E2 METHODOLOGY ({{ props.e2Summary.methodology_version }})
          </template>
          <template v-else>
            RESEARCH EXPERIMENT · AUDITED C01 EVIDENCE WORKSPACE
          </template>
        </span>
      </div>

      <div class="aw08-page-title-row">
        <div class="hero-icon-pill" aria-hidden="true">
          <Network class="w-5 h-5" />
        </div>
        <h1 id="research-page-heading" class="aw08-page-title">
          Research Experiment
        </h1>
      </div>

      <p class="aw08-page-desc">
        <template v-if="props.e2Summary">
          Source-backed E2 evaluation ({{ props.e2Summary.cohort_summary.total_cases }} cases, {{ props.e2Summary.cohort_summary.configs_count }} configs, {{ props.e2Summary.cohort_summary.total_cells }} cells, {{ props.e2Summary.cohort_summary.compiled_rule_instances_total }} compiled rules, {{ props.e2Summary.cohort_summary.total_evaluation_ledger_rows }} SIED rows). Active view: <strong>{{ props.activeTabDef.code }} · {{ props.activeTabDef.label }}</strong>.
        </template>
        <template v-else>
          Source-driven evaluation across six research thrusts ({{ props.totalObservations }} audited C01 observations, 22 registry entries, and 57 artifact fingerprints). Active view: <strong>{{ props.activeTabDef.code }} · {{ props.activeTabDef.label }}</strong>.
        </template>
      </p>

      <div class="aw08-page-badges">
        <button
          type="button"
          class="aw08-pill aw08-pill-clickable"
          :class="badgeClass('INFERENCE')"
          title="Click to open T06 Evidence & Reproducibility"
          @click="emit('switch-tab', 'tab06')"
        >
          <template v-if="props.e2Summary">
            {{ props.e2Summary.research_decision }}
          </template>
          <template v-else>
            C01 AUDITED · {{ props.totalObservations }} OBS
          </template>
        </button>
        <span
          class="aw08-pill"
          :class="props.liveRuntime.reachable ? 'ok' : 'muted'"
          title="Live backend /api/v1/health probe (distinct from frozen research evidence)"
        >
          {{ props.liveRuntime.reachable ? 'RUNTIME ONLINE (READ-ONLY)' : 'FROZEN EVIDENCE MODE' }}
        </span>
        <span v-if="!props.e2Summary" class="aw08-pill info">AW-07 FROZEN</span>
        <span class="aw08-pill warn">{{ props.e2Summary?.research_identity?.task05c_status ? `TASK05C ${props.e2Summary.research_identity.task05c_status}` : 'PREFLIGHT DEFERRED' }}</span>
      </div>

      <details class="aw08-thesis-meta">
        <summary>Thesis metadata &amp; scope provenance</summary>
        <p class="aw08-thesis-meta-body">
          <strong>Official Thesis Title:</strong> “{{ props.thesisTitle }}”
        </p>
      </details>
    </div>

    <div class="aw08-page-intro-actions">
      <PrimaryButton
        id="aw08-primary-inspector-btn"
        size="md"
        :icon="Microscope"
        aria-label="Open Scientific Evidence Inspector"
        @click="(ev) => emit('open-inspector', { kind: 'default' }, ev.currentTarget as HTMLElement)"
      >
        Evidence Inspector
      </PrimaryButton>
    </div>
  </section>
</template>
