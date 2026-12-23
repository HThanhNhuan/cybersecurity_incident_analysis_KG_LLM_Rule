<script setup lang="ts">
withDefaults(
  defineProps<{
    variant?: 'horizontal' | 'compact' | 'symbol';
    showTagline?: boolean;
  }>(),
  {
    variant: 'horizontal',
    showTagline: true,
  }
);
</script>

<template>
  <div class="sg-logo" :class="`sg-logo-${variant}`">
    <svg
      class="sg-mark"
      :width="variant === 'symbol' ? 44 : 36"
      :height="variant === 'symbol' ? 44 : 36"
      viewBox="0 0 40 40"
      fill="none"
      aria-hidden="true"
    >
      <defs>
        <linearGradient id="sgLogoGrad" x1="6" y1="6" x2="34" y2="34" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stop-color="#4F67D8" />
          <stop offset="100%" stop-color="#8B7DD8" />
        </linearGradient>
      </defs>
      <rect x="2" y="2" width="36" height="36" rx="9" fill="#FFFFFF" stroke="#DCE3F5" stroke-width="1.5" />
      <path
        d="M27 11H13L21.5 20L13 29H27"
        stroke="url(#sgLogoGrad)"
        stroke-width="2.75"
        stroke-linecap="round"
        stroke-linejoin="round"
      />
      <line x1="21.5" y1="20" x2="29.5" y2="20" stroke="#8B7DD8" stroke-width="1.75" stroke-linecap="round" />
      <circle cx="27" cy="11" r="2.6" fill="#4F67D8" />
      <circle cx="21.5" cy="20" r="2.6" fill="#8B7DD8" />
      <circle cx="29.5" cy="20" r="2.1" fill="#303F69" />
      <circle cx="27" cy="29" r="2.6" fill="#4F67D8" />
    </svg>

    <div v-if="variant === 'horizontal'" class="sg-wordmark-wrap">
      <div class="sg-wordmark">
        <span class="sg-word-sigma">Sigma</span><span class="sg-word-gen">Gen</span>
      </div>
      <div v-if="showTagline" class="sg-tagline">Intelligence into Detection</div>
    </div>
  </div>
</template>

<style scoped>
.sg-logo {
  display: inline-flex;
  align-items: center;
  gap: 10px;
}

.sg-mark {
  flex-shrink: 0;
}

.sg-wordmark-wrap {
  display: flex;
  flex-direction: column;
  line-height: 1.1;
}

.sg-wordmark {
  font-size: 17px;
  font-weight: 700;
  letter-spacing: -0.02em;
}

.sg-word-sigma {
  color: #303F69;
}

.sg-word-gen {
  color: #4F67D8;
}

.sg-tagline {
  font-size: 10.5px;
  font-weight: 500;
  color: #475569;
  margin-top: 2px;
}
</style>
