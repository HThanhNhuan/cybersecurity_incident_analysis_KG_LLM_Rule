<script setup lang="ts">
// HeroHologramShield.vue - High-Fidelity 3D Isometric Neon Cyber Shield matching user mockup
</script>

<template>
  <div class="hologram-wrap" aria-hidden="true">
    <svg viewBox="0 0 200 160" class="hologram-svg" fill="none" xmlns="http://www.w3.org/2000/svg">
      <defs>
        <filter id="shield-glow" x="-30%" y="-30%" width="160%" height="160%">
          <feGaussianBlur stdDeviation="5" result="blur" />
          <feComposite in="SourceGraphic" in2="blur" operator="over" />
        </filter>
        <filter id="intense-glow" x="-50%" y="-50%" width="200%" height="200%">
          <feGaussianBlur stdDeviation="12" result="blur" />
          <feComposite in="SourceGraphic" in2="blur" operator="over" />
        </filter>

        <!-- Glassmorphic Body Gradient -->
        <linearGradient id="shield-face-grad" x1="20%" y1="0%" x2="80%" y2="100%">
          <stop offset="0%" stop-color="#38BDF8" stop-opacity="0.85" />
          <stop offset="40%" stop-color="#4F46E5" stop-opacity="0.75" />
          <stop offset="85%" stop-color="#7C3AED" stop-opacity="0.70" />
          <stop offset="100%" stop-color="#06B6D4" stop-opacity="0.80" />
        </linearGradient>

        <!-- Outer Glowing Rim -->
        <linearGradient id="shield-rim-grad" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="#22D3EE" />
          <stop offset="35%" stop-color="#60A5FA" />
          <stop offset="70%" stop-color="#A855F7" />
          <stop offset="100%" stop-color="#38BDF8" />
        </linearGradient>

        <!-- Base Pedestal Glow -->
        <radialGradient id="base-disc-glow" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stop-color="#22D3EE" stop-opacity="0.65" />
          <stop offset="50%" stop-color="#3B82F6" stop-opacity="0.30" />
          <stop offset="100%" stop-color="transparent" stop-opacity="0" />
        </radialGradient>
      </defs>

      <!-- 1. Holographic Base Pedestal (Layered Neon Rings) -->
      <!-- Radial energy field -->
      <ellipse cx="100" cy="132" rx="76" ry="18" fill="url(#base-disc-glow)" />
      <!-- Outer dotted ring -->
      <ellipse cx="100" cy="132" rx="80" ry="20" stroke="rgba(34, 211, 238, 0.35)" stroke-width="1.5" stroke-dasharray="4 6" />
      <!-- Middle neon cyan ring -->
      <ellipse cx="100" cy="132" rx="64" ry="16" stroke="#22D3EE" stroke-width="2.5" filter="url(#shield-glow)" />
      <!-- Inner magenta accent ring -->
      <ellipse cx="100" cy="132" rx="38" ry="9" stroke="#EC4899" stroke-width="1.5" opacity="0.9" />

      <!-- Horizontal Laser Grid Ticks -->
      <line x1="24" y1="132" x2="42" y2="132" stroke="#22D3EE" stroke-width="2" />
      <line x1="158" y1="132" x2="176" y2="132" stroke="#22D3EE" stroke-width="2" />

      <!-- 2. Cyber Heater Shield Outer Shell -->
      <!-- Back Shadow / Glow Plate -->
      <path
        d="M100 12
           L146 16
           C152 46 150 78 126 104
           L100 122
           L74 104
           C50 78 48 46 54 16
           Z"
        fill="url(#shield-face-grad)"
        stroke="url(#shield-rim-grad)"
        stroke-width="3.5"
        stroke-linejoin="round"
        filter="url(#shield-glow)"
      />

      <!-- Inner Beveled Facet (Left lighter side) -->
      <path
        d="M100 18
           L140 22
           C144 48 142 74 122 96
           L100 114
           Z"
        fill="rgba(56, 189, 248, 0.2)"
        stroke="rgba(34, 211, 238, 0.5)"
        stroke-width="1.5"
      />

      <!-- Inner Beveled Facet (Right darker side) -->
      <path
        d="M100 18
           L60 22
           C56 48 58 74 78 96
           L100 114
           Z"
        fill="rgba(124, 58, 237, 0.2)"
        stroke="rgba(168, 85, 247, 0.5)"
        stroke-width="1.5"
      />

      <!-- Vertical Center Crease Line -->
      <line x1="100" y1="18" x2="100" y2="114" stroke="#22D3EE" stroke-width="1.5" opacity="0.75" />

      <!-- 3. Central Target Crosshair / Radar Reticle -->
      <!-- Outer target ring -->
      <circle cx="100" cy="58" r="24" stroke="#22D3EE" stroke-width="2.5" filter="url(#shield-glow)" />
      <!-- Middle ring -->
      <circle cx="100" cy="58" r="15" stroke="#A855F7" stroke-width="1.5" stroke-dasharray="3 3" />
      <!-- Center bullseye dot -->
      <circle cx="100" cy="58" r="4.5" fill="#FFFFFF" filter="url(#shield-glow)" />

      <!-- Crosshairs -->
      <line x1="68" y1="58" x2="84" y2="58" stroke="#22D3EE" stroke-width="2" />
      <line x1="116" y1="58" x2="132" y2="58" stroke="#22D3EE" stroke-width="2" />
      <line x1="100" y1="26" x2="100" y2="42" stroke="#22D3EE" stroke-width="2" />
      <line x1="100" y1="74" x2="100" y2="90" stroke="#22D3EE" stroke-width="2" />

      <!-- 4. Floating Cyber Sparks & Light Orbs -->
      <circle cx="34" cy="32" r="2" fill="#22D3EE" filter="url(#shield-glow)" />
      <circle cx="166" cy="38" r="2.5" fill="#EC4899" filter="url(#shield-glow)" />
      <circle cx="28" cy="84" r="1.5" fill="#38BDF8" />
      <circle cx="172" cy="92" r="2" fill="#C084FC" />
    </svg>
  </div>
</template>

<style scoped>
.hologram-wrap {
  width: 175px;
  height: 140px;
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
  filter: drop-shadow(0 0 26px rgba(34, 211, 238, 0.45));
}
</style>
