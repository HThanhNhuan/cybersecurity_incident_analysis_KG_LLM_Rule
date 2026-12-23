<script setup lang="ts">
// HeroHologramWebhook.vue - 3D Isometric Neon Webhook / Outbound Delivery Hologram
</script>

<template>
  <div class="hologram-wrap" aria-hidden="true">
    <svg viewBox="0 0 160 140" class="hologram-svg" fill="none" xmlns="http://www.w3.org/2000/svg">
      <defs>
        <filter id="hook-glow" x="-20%" y="-20%" width="140%" height="140%">
          <feGaussianBlur stdDeviation="5" result="blur" />
          <feComposite in="SourceGraphic" in2="blur" operator="over" />
        </filter>
        <filter id="hook-intense" x="-30%" y="-30%" width="160%" height="160%">
          <feGaussianBlur stdDeviation="8" result="blur" />
          <feComposite in="SourceGraphic" in2="blur" operator="over" />
        </filter>

        <linearGradient id="tube-grad1" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="#22D3EE" />
          <stop offset="100%" stop-color="#818CF8" />
        </linearGradient>

        <linearGradient id="tube-grad2" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="#EC4899" />
          <stop offset="100%" stop-color="#22D3EE" />
        </linearGradient>

        <linearGradient id="node-cyan" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="#22D3EE" />
          <stop offset="100%" stop-color="#0284C7" />
        </linearGradient>
      </defs>

      <!-- 1. Holographic Base Pedestal -->
      <ellipse cx="80" cy="118" rx="56" ry="16" stroke="rgba(34, 211, 238, 0.35)" stroke-width="1.5" stroke-dasharray="3 5" />
      <ellipse cx="80" cy="118" rx="42" ry="12" stroke="#22D3EE" stroke-width="2" filter="url(#hook-glow)" opacity="0.85" />
      <ellipse cx="80" cy="118" rx="24" ry="7" stroke="#EC4899" stroke-width="1.5" opacity="0.8" />

      <!-- 2. Tri-Node Webhook Constellation -->
      <!-- Connecting Energy Channels (Curved Neon Tubes) -->
      <!-- Top to Bottom-Left -->
      <path
        d="M80 38 C60 55 45 70 54 86"
        stroke="url(#tube-grad1)"
        stroke-width="5"
        stroke-linecap="round"
        filter="url(#hook-glow)"
      />
      <path
        d="M80 38 C60 55 45 70 54 86"
        stroke="#FFFFFF"
        stroke-width="1.5"
        stroke-linecap="round"
      />

      <!-- Top to Bottom-Right -->
      <path
        d="M80 38 C100 55 115 70 106 86"
        stroke="url(#tube-grad2)"
        stroke-width="5"
        stroke-linecap="round"
        filter="url(#hook-glow)"
      />
      <path
        d="M80 38 C100 55 115 70 106 86"
        stroke="#FFFFFF"
        stroke-width="1.5"
        stroke-linecap="round"
      />

      <!-- Bottom-Left to Bottom-Right -->
      <path
        d="M54 86 C70 94 90 94 106 86"
        stroke="#22D3EE"
        stroke-width="5"
        stroke-linecap="round"
        filter="url(#hook-glow)"
      />
      <path
        d="M54 86 C70 94 90 94 106 86"
        stroke="#FFFFFF"
        stroke-width="1.5"
        stroke-linecap="round"
      />

      <!-- 3. The 3 Glowing Nodes -->
      <!-- Node 1: Top Node (Server/Origin) -->
      <g filter="url(#hook-intense)">
        <circle cx="80" cy="38" r="14" fill="url(#node-cyan)" stroke="#FFFFFF" stroke-width="2" />
        <circle cx="80" cy="38" r="6" fill="#FFFFFF" />
        <circle cx="80" cy="38" r="17" stroke="#22D3EE" stroke-width="1.5" stroke-dasharray="2 3" />
      </g>

      <!-- Node 2: Bottom-Left Node (Destination A) -->
      <g filter="url(#hook-glow)">
        <circle cx="54" cy="86" r="12" fill="url(#node-cyan)" stroke="#22D3EE" stroke-width="2" />
        <circle cx="54" cy="86" r="5" fill="#FFFFFF" />
        <circle cx="54" cy="86" r="15" stroke="#EC4899" stroke-width="1.5" stroke-dasharray="2 3" />
      </g>

      <!-- Node 3: Bottom-Right Node (Destination B) -->
      <g filter="url(#hook-glow)">
        <circle cx="106" cy="86" r="12" fill="url(#node-cyan)" stroke="#22D3EE" stroke-width="2" />
        <circle cx="106" cy="86" r="5" fill="#FFFFFF" />
        <circle cx="106" cy="86" r="15" stroke="#A855F7" stroke-width="1.5" stroke-dasharray="2 3" />
      </g>

      <!-- Floating Data Packets -->
      <circle cx="68" cy="58" r="3" fill="#FFFFFF" filter="url(#hook-glow)" />
      <circle cx="92" cy="58" r="3" fill="#22D3EE" filter="url(#hook-glow)" />
      <circle cx="80" cy="91" r="3" fill="#EC4899" filter="url(#hook-glow)" />

      <!-- Ambient Cyber Particles -->
      <circle cx="34" cy="45" r="1.5" fill="#22D3EE" filter="url(#hook-glow)" />
      <circle cx="126" cy="42" r="2" fill="#EC4899" filter="url(#hook-glow)" />
      <circle cx="132" cy="92" r="1.5" fill="#38BDF8" />
      <circle cx="28" cy="95" r="1.5" fill="#818CF8" />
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

