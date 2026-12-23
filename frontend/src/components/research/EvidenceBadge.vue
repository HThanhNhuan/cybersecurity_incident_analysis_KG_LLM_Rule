<script lang="ts">
export type EvidenceCategory =
  | 'CANONICAL_CASE_METADATA'
  | 'MATERIALIZED_ARTIFACT'
  | 'VERIFIED_RUNTIME_BEHAVIOR'
  | 'DESIGN_LEVEL_EXAMPLE';
</script>

<script setup lang="ts">
import { computed } from 'vue';
import { Database, Binary, ShieldCheck, Bookmark } from 'lucide-vue-next';

const props = withDefaults(
  defineProps<{
    category: EvidenceCategory;
    label?: string;
  }>(),
  {
    label: undefined,
  }
);

interface CategoryMeta {
  className: string;
  defaultLabel: string;
  icon: any;
}

const CATEGORY_MAP: Record<EvidenceCategory, CategoryMeta> = {
  CANONICAL_CASE_METADATA: {
    className: 'cat-canonical',
    defaultLabel: 'Canonical Case Metadata',
    icon: Database,
  },
  MATERIALIZED_ARTIFACT: {
    className: 'cat-artifact',
    defaultLabel: 'Materialized Artifact',
    icon: Binary,
  },
  VERIFIED_RUNTIME_BEHAVIOR: {
    className: 'cat-runtime',
    defaultLabel: 'Verified Runtime Behavior',
    icon: ShieldCheck,
  },
  DESIGN_LEVEL_EXAMPLE: {
    className: 'cat-design',
    defaultLabel: 'Design-Level Example',
    icon: Bookmark,
  },
};

const meta = computed(() => {
  return (
    CATEGORY_MAP[props.category] || {
      className: 'cat-unknown',
      defaultLabel: props.category,
      icon: Database,
    }
  );
});

const displayLabel = computed(() => props.label || meta.value.defaultLabel);
</script>

<template>
  <span
    class="evidence-badge"
    :class="meta.className"
    :title="`Category: ${displayLabel}`"
  >
    <component :is="meta.icon" class="badge-icon" aria-hidden="true" />
    <span class="badge-text">{{ displayLabel }}</span>
  </span>
</template>

<style scoped>
.evidence-badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 2px 8px;
  border-radius: var(--radius-sm);
  font-size: 11px;
  font-weight: 500;
  border: 1px solid transparent;
  user-select: none;
  white-space: nowrap;
}

.badge-icon {
  width: 12px;
  height: 12px;
  flex-shrink: 0;
}

/* Canonical Categories */
.cat-canonical {
  background: rgba(245, 158, 11, 0.14);
  border-color: rgba(245, 158, 11, 0.35);
  color: #FBBF24;
}

.cat-artifact {
  background: rgba(168, 85, 247, 0.14);
  border-color: rgba(168, 85, 247, 0.35);
  color: #C084FC;
}

.cat-runtime {
  background: rgba(34, 197, 94, 0.14);
  border-color: rgba(34, 197, 94, 0.35);
  color: #4ADE80;
}

.cat-design {
  background: rgba(34, 211, 238, 0.14);
  border-color: rgba(34, 211, 238, 0.35);
  color: #38BDF8;
}

.cat-unknown {
  background: rgba(100, 116, 139, 0.14);
  border-color: rgba(100, 116, 139, 0.35);
  color: #CBD5E1;
}
</style>

