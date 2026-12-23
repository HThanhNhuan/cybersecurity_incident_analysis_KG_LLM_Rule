<script setup lang="ts">
import { ref } from 'vue';
import { ChevronDown, ChevronRight, CheckCircle2, FileCode, Terminal, Layers } from 'lucide-vue-next';

export interface CapabilityItem {
  capability_id: number;
  name: string;
  source_path: string;
  line_range: string;
  sha256: string;
  excerpt: string;
  test_suite: string;
  assertion_count: number;
  test_status: string;
  artifact_path: string;
  artifact_sha256: string;
  evidence_scope: string;
  limitations?: string;
}

const props = defineProps<{
  capability: CapabilityItem;
}>();

const isOpen = ref(false);

function toggleOpen(): void {
  isOpen.value = !isOpen.value;
}
</script>

<template>
  <div class="capability-drawer sf-card mb-3" :class="{ 'is-open': isOpen }">
    <button
      type="button"
      class="drawer-header w-full flex items-center justify-between p-3 text-left bg-transparent border-0 cursor-pointer"
      @click="toggleOpen"
      :aria-expanded="isOpen"
    >
      <div class="header-left flex items-center gap-3">
        <span class="cap-num font-mono text-xs px-2 py-0.5 rounded bg-cyan/10 text-cyan font-semibold">
          CAP-0{{ capability.capability_id }}
        </span>
        <span class="cap-title text-sm font-semibold text-slate-800">
          {{ capability.name }}
        </span>
      </div>
      <div class="header-right flex items-center gap-2">
        <span class="sf-chip text-xs font-mono info">
          {{ capability.evidence_scope }}
        </span>
        <component :is="isOpen ? ChevronDown : ChevronRight" class="w-4 h-4 text-slate-400" />
      </div>
    </button>

    <div v-if="isOpen" class="drawer-body p-4 border-t border-slate-200 bg-slate-50/50">
      <div class="grid grid-cols-1 md:grid-cols-2 gap-4 mb-4">
        <!-- Tier 1: Implementation Source -->
        <div class="provenance-card bg-white p-3 rounded border border-slate-200">
          <div class="card-label flex items-center gap-1.5 text-xs font-semibold text-slate-700 mb-2">
            <FileCode class="w-3.5 h-3.5 text-cyan" />
            <span>Tier 1: Implementation Source Reference</span>
          </div>
          <div class="text-xs space-y-1 font-mono text-slate-600">
            <div><span class="text-slate-400">File:</span> {{ capability.source_path }}</div>
            <div><span class="text-slate-400">Lines:</span> {{ capability.line_range }}</div>
            <div class="truncate"><span class="text-slate-400">SHA-256:</span> {{ capability.sha256 }}</div>
          </div>
        </div>

        <!-- Tier 2: Test Suite Availability & Execution -->
        <div class="provenance-card bg-white p-3 rounded border border-slate-200">
          <div class="card-label flex items-center gap-1.5 text-xs font-semibold text-slate-700 mb-2">
            <Terminal class="w-3.5 h-3.5 text-emerald-600" />
            <span>Tier 2: Test Suite Evidence</span>
          </div>
          <div class="text-xs space-y-1 font-mono text-slate-600">
            <div><span class="text-slate-400">Suite:</span> {{ capability.test_suite }}</div>
            <div><span class="text-slate-400">Assertions:</span> {{ capability.assertion_count }} recorded</div>
            <div>
              <span class="text-slate-400">Status:</span> 
              <span class="font-semibold" :class="capability.test_status.includes('EXECUTED') ? 'text-emerald-600' : 'text-slate-700'">
                {{ capability.test_status }}
              </span>
            </div>
          </div>
        </div>

        <!-- Tier 3: Historical Recorded Result -->
        <div class="provenance-card bg-white p-3 rounded border border-slate-200">
          <div class="card-label flex items-center gap-1.5 text-xs font-semibold text-slate-700 mb-2">
            <Layers class="w-3.5 h-3.5 text-violet-600" />
            <span>Tier 3: Historical Artifact</span>
          </div>
          <div class="text-xs space-y-1 font-mono text-slate-600">
            <div><span class="text-slate-400">Artifact:</span> {{ capability.artifact_path }}</div>
            <div class="truncate"><span class="text-slate-400">SHA-256:</span> {{ capability.artifact_sha256 }}</div>
          </div>
        </div>

        <!-- Tier 4: Selected-Record Evidence Scope -->
        <div class="provenance-card bg-white p-3 rounded border border-slate-200">
          <div class="card-label flex items-center gap-1.5 text-xs font-semibold text-slate-700 mb-2">
            <CheckCircle2 class="w-3.5 h-3.5 text-amber-600" />
            <span>Tier 4: Evidence Scope</span>
          </div>
          <div class="text-xs space-y-1 text-slate-600">
            <div class="font-mono text-[11px]"><span class="text-slate-400">Scope:</span> {{ capability.evidence_scope }}</div>
            <div v-if="capability.limitations" class="text-[11px] text-slate-500 italic mt-1">
              {{ capability.limitations }}
            </div>
          </div>
        </div>
      </div>

      <!-- Code Excerpt -->
      <div class="code-excerpt-wrap">
        <span class="text-[11px] font-mono text-slate-500 block mb-1">Authoritative Code Excerpt:</span>
        <pre class="bg-slate-900 text-slate-100 p-3 rounded text-[11px] font-mono overflow-x-auto leading-relaxed border border-slate-800">{{ capability.excerpt }}</pre>
      </div>
    </div>
  </div>
</template>

<style scoped>
.capability-drawer {
  transition: all 0.2s ease;
}
.capability-drawer.is-open {
  border-color: rgba(6, 182, 212, 0.4);
  box-shadow: 0 2px 8px rgba(6, 182, 212, 0.08);
}
</style>
