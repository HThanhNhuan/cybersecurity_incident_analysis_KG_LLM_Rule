<script setup lang="ts">
// HeroHologramTicket.vue - 3D Isometric Neon Cyber Security Ticket Hologram
</script>

<template>
  <div class="hologram-wrap" aria-hidden="true">
    <svg viewBox="0 0 160 140" class="hologram-svg" fill="none" xmlns="http://www.w3.org/2000/svg">
      <defs>
        <filter id="ticket-glow" x="-20%" y="-20%" width="140%" height="140%">
          <feGaussianBlur stdDeviation="5" result="blur" />
          <feComposite in="SourceGraphic" in2="blur" operator="over" />
        </filter>
        <filter id="ticket-intense" x="-30%" y="-30%" width="160%" height="160%">
          <feGaussianBlur stdDeviation="8" result="blur" />
          <feComposite in="SourceGraphic" in2="blur" operator="over" />
        </filter>

        <linearGradient id="ticket-body" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="#0284C7" stop-opacity="0.85" />
          <stop offset="50%" stop-color="#6366F1" stop-opacity="0.75" />
          <stop offset="100%" stop-color="#A855F7" stop-opacity="0.9" />
        </linearGradient>

        <linearGradient id="neon-cyan-grad" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="#22D3EE" />
          <stop offset="100%" stop-color="#38BDF8" />
        </linearGradient>
      </defs>

      <!-- 1. Holographic Base Pedestal -->
      <ellipse cx="80" cy="118" rx="56" ry="16" stroke="rgba(34, 211, 238, 0.4)" stroke-width="1.5" stroke-dasharray="3 5" />
      <ellipse cx="80" cy="118" rx="42" ry="12" stroke="#22D3EE" stroke-width="2" filter="url(#ticket-glow)" opacity="0.8" />
      <ellipse cx="80" cy="118" rx="24" ry="7" stroke="#A855F7" stroke-width="1.5" opacity="0.9" />

      <!-- 2. Isometric Angled Cyber Ticket Body -->
      <!-- Back Drop Shadow Geometry -->
      <path
        d="M38 48 L114 26 L126 78 L50 100 Z"
        fill="rgba(15, 23, 42, 0.8)"
        stroke="rgba(34, 211, 238, 0.3)"
        stroke-width="1"
      />

      <!-- Main Glowing Ticket Card (Translucent Glass with Neon Border) -->
      <path
        d="M35 44
           L80 32
           C80 37 86 40 91 38
           C96 37 98 32 98 27
           L120 22
           L130 82
           L108 88
           C108 83 102 80 97 82
           C92 83 90 88 90 93
           L45 104 Z"
        fill="url(#ticket-body)"
        fill-opacity="0.45"
        stroke="#22D3EE"
        stroke-width="2.5"
        filter="url(#ticket-glow)"
      />

      <!-- Ticket Interior Cyan Notch / Perforation Line -->
      <line
        x1="94"
        y1="34"
        x2="100"
        y2="86"
        stroke="rgba(255, 255, 255, 0.6)"
        stroke-width="1.5"
        stroke-dasharray="3 4"
      />

      <!-- Target Crosshair Hologram on Left section of ticket -->
      <circle cx="65" cy="65" r="18" stroke="#22D3EE" stroke-width="2" filter="url(#ticket-glow)" />
      <circle cx="65" cy="65" r="10" stroke="#EC4899" stroke-width="1.5" />
      <circle cx="65" cy="65" r="3" fill="#FFFFFF" />
      <!-- Crosshair reticles -->
      <line x1="42" y1="65" x2="52" y2="65" stroke="#22D3EE" stroke-width="2" />
      <line x1="78" y1="65" x2="88" y2="65" stroke="#22D3EE" stroke-width="2" />
      <line x1="65" y1="42" x2="65" y2="52" stroke="#22D3EE" stroke-width="2" />
      <line x1="65" y1="78" x2="65" y2="88" stroke="#22D3EE" stroke-width="2" />

      <!-- Digital Barcode / Security Strip on Right stub -->
      <line x1="108" y1="44" x2="118" y2="41" stroke="#22D3EE" stroke-width="2" />
      <line x1="109" y1="50" x2="119" y2="47" stroke="#EC4899" stroke-width="1.5" />
      <line x1="110" y1="56" x2="120" y2="53" stroke="#22D3EE" stroke-width="3" />
      <line x1="111" y1="63" x2="121" y2="60" stroke="#FFFFFF" stroke-width="1" />
      <line x1="112" y1="70" x2="122" y2="67" stroke="#22D3EE" stroke-width="2" />

      <!-- Floating Cyber Particles -->
      <circle cx="28" cy="60" r="1.5" fill="#22D3EE" filter="url(#ticket-glow)" />
      <circle cx="138" cy="35" r="2" fill="#EC4899" filter="url(#ticket-glow)" />
      <circle cx="125" cy="102" r="1.5" fill="#38BDF8" />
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

