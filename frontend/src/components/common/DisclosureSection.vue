<script setup lang="ts">
/**
 * Progressive disclosure container: exposes expanded/collapsed state to
 * assistive technology (aria-expanded + aria-controls) and is keyboard
 * operable through a native <button> (Enter and Space).
 */
import { ref } from 'vue';

const props = withDefaults(
  defineProps<{
    id: string;
    title: string;
    summary?: string;
    defaultOpen?: boolean;
  }>(),
  { summary: '', defaultOpen: false }
);

const open = ref(props.defaultOpen);

function toggle(): void {
  open.value = !open.value;
}
</script>

<template>
  <div class="disclosure">
    <h2 class="disclosure-heading">
      <button
        :id="`${props.id}-toggle`"
        type="button"
        class="sf-disclosure-toggle"
        :aria-expanded="open ? 'true' : 'false'"
        :aria-controls="`${props.id}-panel`"
        @click="toggle"
      >
        <span class="disclosure-title">{{ props.title }}</span>
        <span v-if="props.summary" class="sf-meta disclosure-summary">{{ props.summary }}</span>
        <span class="disclosure-chevron" aria-hidden="true">{{ open ? '▾' : '▸' }}</span>
      </button>
    </h2>
    <div
      v-show="open"
      :id="`${props.id}-panel`"
      class="sf-disclosure-body"
      role="region"
      :aria-labelledby="`${props.id}-toggle`"
    >
      <slot />
    </div>
  </div>
</template>

<style scoped>
.disclosure {
  min-width: 0;
}

.disclosure-heading {
  margin: 0;
  font-size: inherit;
}

.disclosure-title {
  flex: 1 1 auto;
  min-width: 0;
  line-height: 1.3;
}

.disclosure-summary {
  flex: 1 1 auto;
  min-width: 0;
  font-weight: 400;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.disclosure-chevron {
  flex: 0 0 auto;
  color: #CBD5E1;
}
</style>
