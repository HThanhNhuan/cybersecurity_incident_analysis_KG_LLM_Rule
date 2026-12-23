<script setup lang="ts">
// CyberWaveAurora.vue - Flowing Neon Mesh Aurora Wave
</script>

<template>
  <div class="aurora-wave-wrap" aria-hidden="true">
    <svg viewBox="0 0 600 240" preserveAspectRatio="none" class="aurora-svg" fill="none" xmlns="http://www.w3.org/2000/svg">
      <defs>
        <filter id="aurora-glow" x="-30%" y="-30%" width="160%" height="160%">
          <feGaussianBlur stdDeviation="10" result="blur" />
          <feComposite in="SourceGraphic" in2="blur" operator="over" />
        </filter>
        <filter id="aurora-intense" x="-40%" y="-40%" width="180%" height="180%">
          <feGaussianBlur stdDeviation="16" result="blur" />
          <feComposite in="SourceGraphic" in2="blur" operator="over" />
        </filter>

        <linearGradient id="aurora-grad-1" x1="0%" y1="100%" x2="100%" y2="0%">
          <stop offset="0%" stop-color="#8B5CF6" stop-opacity="0.2" />
          <stop offset="30%" stop-color="#A855F7" stop-opacity="0.8" />
          <stop offset="65%" stop-color="#06B6D4" stop-opacity="0.95" />
          <stop offset="100%" stop-color="#22D3EE" stop-opacity="0.9" />
        </linearGradient>

        <linearGradient id="aurora-grad-2" x1="0%" y1="80%" x2="100%" y2="20%">
          <stop offset="0%" stop-color="#3B82F6" stop-opacity="0.4" />
          <stop offset="45%" stop-color="#22D3EE" stop-opacity="0.9" />
          <stop offset="80%" stop-color="#34D399" stop-opacity="0.85" />
          <stop offset="100%" stop-color="#06B6D4" stop-opacity="0.5" />
        </linearGradient>

        <linearGradient id="aurora-mesh" x1="0%" y1="100%" x2="100%" y2="0%">
          <stop offset="0%" stop-color="#8B5CF6" stop-opacity="0.35" />
          <stop offset="40%" stop-color="#06B6D4" stop-opacity="0.3" />
          <stop offset="70%" stop-color="#22D3EE" stop-opacity="0.4" />
          <stop offset="100%" stop-color="#14B8A6" stop-opacity="0.2" />
        </linearGradient>
      </defs>

      <!-- Soft Aurora Glow Fill -->
      <path
        d="M0 240
           C120 180 200 80 340 110
           C460 135 520 40 600 20
           L600 240 L0 240 Z"
        fill="url(#aurora-mesh)"
        filter="url(#aurora-intense)"
        opacity="0.75"
      />

      <!-- Wave Ribbon 1 (Primary Cyan/Violet Flow) -->
      <path
        d="M0 200
           C100 160 180 70 320 95
           C440 120 510 35 600 15"
        stroke="url(#aurora-grad-1)"
        stroke-width="5"
        stroke-linecap="round"
        filter="url(#aurora-glow)"
      />

      <!-- Wave Ribbon 2 (Bright Turquoise Accent Ribbon) -->
      <path
        d="M30 230
           C130 190 220 90 350 115
           C460 135 530 50 600 30"
        stroke="url(#aurora-grad-2)"
        stroke-width="3.5"
        stroke-linecap="round"
        filter="url(#aurora-glow)"
      />

      <!-- Accent Filament Lines -->
      <path
        d="M50 240 C150 170 250 80 370 100 C480 115 540 30 600 10"
        stroke="#22D3EE"
        stroke-width="1.5"
        stroke-dasharray="6 8"
        opacity="0.75"
      />
      <path
        d="M0 170 C90 140 170 60 290 85 C410 110 490 25 600 5"
        stroke="#A855F7"
        stroke-width="2"
        opacity="0.7"
      />
    </svg>
  </div>
</template>

<style scoped>
.aurora-wave-wrap {
  position: absolute;
  inset: 0;
  width: 100%;
  height: 100%;
  pointer-events: none;
  overflow: hidden;
}

.aurora-svg {
  width: 100%;
  height: 100%;
}
</style>
