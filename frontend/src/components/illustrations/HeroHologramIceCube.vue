<script setup lang="ts">
// HeroHologramIceCube.vue - 3D Isometric Neon Frozen Research Ice Cube Hologram
</script>

<template>
  <div class="hologram-wrap" aria-hidden="true">
    <svg viewBox="0 0 160 140" class="hologram-svg" fill="none" xmlns="http://www.w3.org/2000/svg">
      <defs>
        <filter id="ice-glow" x="-20%" y="-20%" width="140%" height="140%">
          <feGaussianBlur stdDeviation="5" result="blur" />
          <feComposite in="SourceGraphic" in2="blur" operator="over" />
        </filter>
        <filter id="ice-intense" x="-30%" y="-30%" width="160%" height="160%">
          <feGaussianBlur stdDeviation="8" result="blur" />
          <feComposite in="SourceGraphic" in2="blur" operator="over" />
        </filter>

        <linearGradient id="ice-top" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="#38BDF8" stop-opacity="0.6" />
          <stop offset="100%" stop-color="#22D3EE" stop-opacity="0.3" />
        </linearGradient>

        <linearGradient id="ice-left" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="#0284C7" stop-opacity="0.75" />
          <stop offset="100%" stop-color="#1E1B4B" stop-opacity="0.5" />
        </linearGradient>

        <linearGradient id="ice-right" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="#6366F1" stop-opacity="0.6" />
          <stop offset="100%" stop-color="#0F172A" stop-opacity="0.7" />
        </linearGradient>
      </defs>

      <!-- 1. Holographic Base Pedestal -->
      <ellipse cx="80" cy="118" rx="55" ry="16" stroke="rgba(34, 211, 238, 0.35)" stroke-width="1.5" stroke-dasharray="3 5" />
      <ellipse cx="80" cy="118" rx="40" ry="12" stroke="#22D3EE" stroke-width="2" filter="url(#ice-glow)" opacity="0.85" />
      <ellipse cx="80" cy="118" rx="24" ry="7" stroke="#A855F7" stroke-width="1.5" opacity="0.8" />

      <!-- 2. 3D Isometric Crystal Cube Faces -->
      <!-- Top Face -->
      <polygon
        points="80,26 116,46 80,66 44,46"
        fill="url(#ice-top)"
        stroke="#38BDF8"
        stroke-width="2"
        filter="url(#ice-glow)"
      />

      <!-- Left Face -->
      <polygon
        points="44,46 80,66 80,108 44,88"
        fill="url(#ice-left)"
        stroke="#22D3EE"
        stroke-width="2"
      />

      <!-- Right Face -->
      <polygon
        points="80,66 116,46 116,88 80,108"
        fill="url(#ice-right)"
        stroke="#818CF8"
        stroke-width="2"
      />

      <!-- Inner Crystal Refraction Lines -->
      <line x1="80" y1="26" x2="80" y2="66" stroke="rgba(255, 255, 255, 0.6)" stroke-width="1.5" />
      <line x1="44" y1="46" x2="116" y2="88" stroke="rgba(34, 211, 238, 0.4)" stroke-width="1" stroke-dasharray="2 3" />
      <line x1="116" y1="46" x2="44" y2="88" stroke="rgba(34, 211, 238, 0.4)" stroke-width="1" stroke-dasharray="2 3" />

      <!-- 3. Suspended Glowing Cryogenic Snowflake Inside Cube -->
      <!-- Vertical and Horizontal Bars -->
      <g filter="url(#ice-intense)">
        <line x1="80" y1="48" x2="80" y2="86" stroke="#FFFFFF" stroke-width="2.5" stroke-linecap="round" />
        <line x1="61" y1="57" x2="99" y2="77" stroke="#FFFFFF" stroke-width="2.5" stroke-linecap="round" />
        <line x1="61" y1="77" x2="99" y2="57" stroke="#FFFFFF" stroke-width="2.5" stroke-linecap="round" />

        <!-- Snowflake Branch Feathers -->
        <!-- Vertical branch v's -->
        <path d="M74 53 L80 57 L86 53" stroke="#22D3EE" stroke-width="1.75" stroke-linecap="round" />
        <path d="M74 81 L80 77 L86 81" stroke="#22D3EE" stroke-width="1.75" stroke-linecap="round" />

        <!-- Diagonal branch v's -->
        <path d="M68 55 L71 61 L65 64" stroke="#22D3EE" stroke-width="1.75" stroke-linecap="round" />
        <path d="M92 79 L89 73 L95 70" stroke="#22D3EE" stroke-width="1.75" stroke-linecap="round" />
        <path d="M65 70 L71 73 L68 79" stroke="#22D3EE" stroke-width="1.75" stroke-linecap="round" />
        <path d="M95 64 L89 61 L92 55" stroke="#22D3EE" stroke-width="1.75" stroke-linecap="round" />

        <!-- Central Sparkle Node -->
        <circle cx="80" cy="67" r="3.5" fill="#FFFFFF" />
        <circle cx="80" cy="67" r="6" stroke="#22D3EE" stroke-width="1.5" />
      </g>

      <!-- Floating Ice Crystal Particles -->
      <circle cx="35" cy="42" r="1.5" fill="#38BDF8" filter="url(#ice-glow)" />
      <circle cx="128" cy="40" r="2" fill="#22D3EE" filter="url(#ice-glow)" />
      <circle cx="28" cy="78" r="1.5" fill="#818CF8" />
      <circle cx="128" cy="90" r="1.5" fill="#EC4899" />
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
  filter: drop-shadow(0 0 20px rgba(34, 211, 238, 0.4));
}
</style>

