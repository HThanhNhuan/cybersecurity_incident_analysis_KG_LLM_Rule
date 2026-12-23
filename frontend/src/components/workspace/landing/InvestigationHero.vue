<script setup lang="ts">
/**
 * InvestigationHero.vue (AW-01 V06 Compact Hero)
 * Compact Analysis Workspace Hero with:
 * - Single H1 semantic title: "Analysis Workspace"
 * - Eyebrow: "SIGMAGEN / GROUNDED DETECTION ENGINEERING"
 * - Subtitle: "Understand threats. Connect knowledge. Engineer detection."
 * - Evidence preview selector (Corpus, KG-assisted, No-KG, Selected)
 * - Compact investigation status (empty vs active focus with resume/clear)
 * - "Browse investigations ↓" button linking directly to #registry
 */
import { computed } from 'vue';

const props = withDefaults(
  defineProps<{
    evidenceScope?: 'corpus' | 'kg' | 'no' | 'selected';
    activeTicketId?: string | null;
    activeRunId?: string | null;
    activeStage?: string | null;
    activeResolution?: string | null;
  }>(),
  {
    evidenceScope: 'corpus',
    activeTicketId: null,
    activeRunId: null,
    activeStage: null,
    activeResolution: null,
  }
);

const emit = defineEmits<{
  (e: 'update:evidenceScope', scope: 'corpus' | 'kg' | 'no' | 'selected'): void;
  (e: 'browse-runs'): void;
  (e: 'resume-investigation'): void;
  (e: 'clear-investigation'): void;
}>();

const hasActive = computed(() => {
  return !!(props.activeTicketId || props.activeRunId);
});

function handleScopeChange(e: Event): void {
  const target = e.target as HTMLSelectElement;
  emit('update:evidenceScope', target.value as any);
}
</script>

<template>
  <section class="compact-hero-card" aria-label="Analysis Workspace Overview">
    <!-- Left: Identity & Research Direction -->
    <div class="hero-left">
      <div class="aw-eyebrow font-mono" data-testid="aw-eyebrow">
        SIGMAGEN / GROUNDED DETECTION ENGINEERING
      </div>
      <h1 class="aw-hero-title">Analysis Workspace</h1>
      <p class="aw-hero-subtitle">
        Understand threats. Connect knowledge. Engineer detection.
      </p>

      <div class="aw-tags-list">
        <span class="aw-tag tag-blue">CTI Analysis</span>
        <span class="aw-tag tag-purple">Knowledge Graph</span>
        <span class="aw-tag tag-teal">LLM Engineering</span>
      </div>
    </div>

    <!-- Right: Evidence Controls & Compact Status -->
    <div class="hero-right">
      <div class="evidence-selector-group">
        <label for="preview" class="selector-label">Evidence preview</label>
        <select
          id="preview"
          class="evidence-select font-mono"
          :value="evidenceScope"
          data-testid="evidence-preview-select"
          @change="handleScopeChange"
        >
          <option value="corpus">Recorded corpus</option>
          <option value="kg">KG-assisted · conceptual</option>
          <option value="no">No-KG · conceptual</option>
          <option v-if="hasActive" value="selected">Selected investigation</option>
        </select>
      </div>

      <!-- Compact Current Investigation Status -->
      <div class="compact-status-box">
        <div v-if="!hasActive" class="status-empty" data-testid="ws-no-context">
          <span class="empty-dot"></span>
          <span class="empty-text">No active investigation</span>
        </div>
        <div v-else class="status-active" data-testid="ws-context">
          <div class="active-meta">
            <span class="active-badge font-mono" data-testid="ws-resolution">
              {{ activeResolution || 'ACTIVE' }}
            </span>
            <span class="active-ticket font-mono">{{ activeTicketId || 'TICKET' }}</span>
            <span v-if="activeRunId" class="active-run font-mono">
              #{{ activeRunId.slice(0, 8) }}
            </span>
          </div>
          <div class="active-actions">
            <button
              type="button"
              class="resume-btn"
              data-testid="ws-resume-btn"
              @click="emit('resume-investigation')"
            >
              Resume
            </button>
            <button
              type="button"
              class="clear-btn"
              data-testid="ws-clear-btn"
              @click="emit('clear-investigation')"
            >
              Clear
            </button>
          </div>
        </div>
      </div>

      <!-- Primary Action: Browse Registry -->
      <button
        type="button"
        class="browse-registry-btn"
        data-testid="btn-browse-registry"
        @click="emit('browse-runs')"
      >
        <span>Browse investigations</span>
        <span class="btn-arrow">↓</span>
      </button>
    </div>
  </section>
</template>

<style scoped>
.compact-hero-card {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 24px;
  background: linear-gradient(110deg, rgba(244, 245, 255, 0.95) 0%, rgba(226, 233, 255, 0.92) 65%, rgba(201, 238, 245, 0.9) 100%);
  backdrop-filter: blur(20px);
  border: 1px solid rgba(255, 255, 255, 0.95);
  border-radius: 20px;
  padding: 24px 30px;
  box-shadow: 0 8px 24px rgba(52, 77, 133, 0.08);
  margin-bottom: 20px;
  flex-wrap: wrap;
}

.hero-left {
  flex: 1;
  min-width: 280px;
}

.aw-eyebrow {
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 1.5px;
  color: #3b5cb8;
  margin-bottom: 6px;
  text-transform: uppercase;
}

.aw-hero-title {
  margin: 0 0 6px 0;
  font-size: 30px;
  font-weight: 800;
  color: #0b1d43;
  letter-spacing: -0.6px;
  line-height: 1.2;
}

.aw-hero-subtitle {
  margin: 0 0 14px 0;
  font-size: 14.5px;
  line-height: 1.5;
  color: #475569;
  max-width: 640px;
}

.aw-tags-list {
  display: flex;
  gap: 8px;
  flex-wrap: wrap;
}

.aw-tag {
  font-size: 11.5px;
  font-weight: 600;
  border-radius: 6px;
  padding: 3px 9px;
  line-height: 1.3;
}

.tag-blue {
  background: #e1e8ff;
  color: #2f6bdb;
  border: 1px solid rgba(47, 107, 219, 0.2);
}

.tag-purple {
  background: #ede4ff;
  color: #7b4fd0;
  border: 1px solid rgba(123, 79, 208, 0.2);
}

.tag-teal {
  background: #d9f3f6;
  color: #0e8fa8;
  border: 1px solid rgba(14, 143, 168, 0.2);
}

.hero-right {
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-width: 260px;
  align-items: flex-start;
}

.evidence-selector-group {
  width: 100%;
}

.selector-label {
  display: block;
  font-size: 11px;
  font-weight: 700;
  color: #475569;
  margin-bottom: 4px;
  text-transform: uppercase;
  letter-spacing: 0.5px;
}

.evidence-select {
  width: 100%;
  padding: 8px 12px;
  font-size: 13px;
  color: #0b1d43;
  background: #ffffff;
  border: 1px solid #c6d5ed;
  border-radius: 8px;
  cursor: pointer;
  outline: none;
  transition: border-color 0.15s ease;
}

.evidence-select:focus {
  border-color: #2563eb;
  box-shadow: 0 0 0 2px rgba(37, 99, 235, 0.15);
}

.compact-status-box {
  width: 100%;
}

.status-empty {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 12.5px;
  color: #64748b;
}

.empty-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: #94a3b8;
}

.status-active {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  background: #ffffff;
  padding: 6px 10px;
  border-radius: 8px;
  border: 1px solid #c9d8fa;
  width: 100%;
  box-sizing: border-box;
}

.active-meta {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
}

.active-badge {
  font-size: 10px;
  font-weight: 700;
  padding: 2px 5px;
  border-radius: 4px;
  background: #dbeafe;
  color: #1e40af;
}

.active-ticket {
  font-weight: 600;
  color: #0b1d43;
}

.active-run {
  color: #64748b;
}

.active-actions {
  display: flex;
  gap: 6px;
}

.resume-btn {
  padding: 3px 8px;
  font-size: 11px;
  font-weight: 600;
  border-radius: 5px;
  background: #2563eb;
  color: #ffffff;
  border: none;
  cursor: pointer;
}

.clear-btn {
  padding: 3px 8px;
  font-size: 11px;
  font-weight: 600;
  border-radius: 5px;
  background: #f1f5f9;
  color: #475569;
  border: 1px solid #cbd5e1;
  cursor: pointer;
}

.browse-registry-btn {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  width: 100%;
  padding: 9px 16px;
  background: #2563eb;
  color: #ffffff;
  border: none;
  border-radius: 8px;
  font-size: 13.5px;
  font-weight: 600;
  cursor: pointer;
  box-shadow: 0 4px 12px rgba(37, 99, 235, 0.2);
  transition: background 0.15s ease, transform 0.1s ease;
}

.browse-registry-btn:hover {
  background: #1d4ed8;
  transform: translateY(-1px);
}

.btn-arrow {
  font-size: 14px;
  transition: transform 0.15s ease;
}

@media (max-width: 768px) {
  .compact-hero-card {
    padding: 20px;
    flex-direction: column;
    align-items: stretch;
  }

  .hero-right {
    min-width: 100%;
  }
}
</style>
