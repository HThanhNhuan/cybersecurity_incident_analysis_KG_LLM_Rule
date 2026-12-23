<script setup lang="ts">
// HeroHologramBell.vue - 3D Isometric Neon Cyber Bell Hologram
</script>

<template>
  <div class="hologram-wrap" aria-hidden="true">
    <svg viewBox="0 0 160 140" class="hologram-svg" fill="none" xmlns="http://www.w3.org/2000/svg">
      <defs>
        <!-- Radial Glow Filter -->
        <filter id="bell-glow" x="-20%" y="-20%" width="140%" height="140%">
          <feGaussianBlur stdDeviation="6" result="blur" />
          <feComposite in="SourceGraphic" in2="blur" operator="over" />
        </filter>
        <filter id="intense-glow" x="-30%" y="-30%" width="160%" height="160%">
          <feGaussianBlur stdDeviation="9" result="blur" />
          <feComposite in="SourceGraphic" in2="blur" operator="over" />
        </filter>

        <!-- Gradients -->
        <linearGradient id="bell-body-grad" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="#38BDF8" stop-opacity="0.9" />
          <stop offset="40%" stop-color="#818CF8" stop-opacity="0.8" />
          <stop offset="100%" stop-color="#C084FC" stop-opacity="0.6" />
        </linearGradient>

        <linearGradient id="neon-cyan" x1="0%" y1="0%" x2="100%" y2="0%">
          <stop offset="0%" stop-color="#22D3EE" />
          <stop offset="100%" stop-color="#06B6D4" />
        </linearGradient>

        <linearGradient id="neon-magenta" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="#F43F5E" />
          <stop offset="100%" stop-color="#D946EF" />
        </linearGradient>

        <linearGradient id="base-rings" x1="0%" y1="0%" x2="100%" y2="0%">
          <stop offset="0%" stop-color="#06B6D4" stop-opacity="0.1" />
          <stop offset="50%" stop-color="#22D3EE" stop-opacity="0.8" />
          <stop offset="100%" stop-color="#8B5CF6" stop-opacity="0.2" />
        </linearGradient>
      </defs>

      <!-- 1. Hologram Base Pedestal / Concentric Glowing Rings -->
      <ellipse cx="80" cy="115" rx="55" ry="16" stroke="url(#base-rings)" stroke-width="1.5" stroke-dasharray="3 5" />
      <ellipse cx="80" cy="115" rx="42" ry="12" stroke="#22D3EE" stroke-width="2" filter="url(#bell-glow)" opacity="0.85" />
      <ellipse cx="80" cy="115" rx="26" ry="7" stroke="#EC4899" stroke-width="1.5" opacity="0.7" />

      <!-- Perspective Radial Lines on Grid -->
      <line x1="80" y1="115" x2="35" y2="124" stroke="rgba(34, 211, 238, 0.4)" stroke-width="1" />
      <line x1="80" y1="115" x2="125" y2="124" stroke="rgba(34, 211, 238, 0.4)" stroke-width="1" />
      <line x1="80" y1="115" x2="80" y2="130" stroke="rgba(34, 211, 238, 0.5)" stroke-width="1" />

      <!-- 2. Cyber Bell Floating Silhouette & Body -->
      <!-- Top hanger ring -->
      <path
        d="M74 34 C74 29 86 29 86 34"
        stroke="#22D3EE"
        stroke-width="3"
        stroke-linecap="round"
        filter="url(#bell-glow)"
      />

      <!-- Outer Bell Body Shape (Glassmorphic Translucent Gradient) -->
      <path
        d="M80 34
           C70 34 68 50 63 68
           C60 78 52 86 48 92
           C58 97 102 97 112 92
           C108 86 100 78 97 68
           C92 50 90 34 80 34 Z"
        fill="url(#bell-body-grad)"
        fill-opacity="0.35"
        stroke="#38BDF8"
        stroke-width="2.5"
        filter="url(#bell-glow)"
      />

      <!-- Internal Neon Accent Ribs -->
      <path
        d="M80 36 C77 50 72 70 66 90"
        stroke="#A855F7"
        stroke-width="1.75"
        stroke-linecap="round"
        opacity="0.8"
      />
      <path
        d="M80 36 C83 50 88 70 94 90"
        stroke="#22D3EE"
        stroke-width="1.75"
        stroke-linecap="round"
        opacity="0.8"
      />

      <!-- Horizontal Neon Waist Ring -->
      <path
        d="M60 70 C70 76 90 76 100 70"
        stroke="#F43F5E"
        stroke-width="2"
        stroke-linecap="round"
        filter="url(#bell-glow)"
      />

      <!-- Glowing Bell Bottom Rim (Double Neon Edge) -->
      <ellipse
        cx="80"
        cy="92"
        rx="32"
        ry="8"
        fill="rgba(15, 23, 42, 0.6)"
        stroke="#22D3EE"
        stroke-width="3"
        filter="url(#intense-glow)"
      />
      <ellipse
        cx="80"
        cy="92"
        rx="28"
        ry="6.5"
        stroke="#F43F5E"
        stroke-width="1.5"
        opacity="0.9"
      />

      <!-- Clapper Ball suspended at bottom -->
      <circle cx="80" cy="100" r="5" fill="#22D3EE" filter="url(#bell-glow)" />
      <circle cx="80" cy="100" r="2.5" fill="#FFFFFF" />

      <!-- Floating Cyber Energy Particles -->
      <circle cx="45" cy="48" r="1.5" fill="#22D3EE" opacity="0.9" filter="url(#bell-glow)" />
      <circle cx="118" cy="55" r="2" fill="#EC4899" opacity="0.8" filter="url(#bell-glow)" />
      <circle cx="36" cy="85" r="1.5" fill="#38BDF8" opacity="0.7" />
      <circle cx="122" cy="80" r="1.5" fill="#A855F7" opacity="0.8" />
    </svg>
  </div>
</template>

<style scoped>
.hologram-wrap {
  width: 140px;
  height: 120px;
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
  position: relative;
}

.hologram-svg {
  width: 100%;
  height: 100%;
  overflow: visible;
  filter: drop-shadow(0 0 20px rgba(34, 211, 238, 0.35));
}
</style>

