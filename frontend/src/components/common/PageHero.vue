<script setup lang="ts">
import { computed } from 'vue';
import { Lock, Cpu, Network, ArrowRight } from 'lucide-vue-next';
import HeroHologramBell from '@/components/illustrations/HeroHologramBell.vue';
import HeroHologramTicket from '@/components/illustrations/HeroHologramTicket.vue';
import HeroHologramShield from '@/components/illustrations/HeroHologramShield.vue';
import HeroHologramIceCube from '@/components/illustrations/HeroHologramIceCube.vue';
import HeroHologramWebhook from '@/components/illustrations/HeroHologramWebhook.vue';
import CyberWaveAurora from '@/components/illustrations/CyberWaveAurora.vue';

const props = withDefaults(
  defineProps<{
    title: string;
    subtitle?: string;
    eyebrow?: string;
    processSteps?: string[];
    mode?: 'FROZEN_RESEARCH' | 'LIVE_GENERATION' | 'CONTROLLED_ABLATION';
    compact?: boolean;
    icon?: any;
    hologram?: 'bell' | 'ticket' | 'shield' | 'ice-cube' | 'webhook';
  }>(),
  {
    subtitle: undefined,
    eyebrow: undefined,
    processSteps: undefined,
    mode: undefined,
    compact: false,
    icon: undefined,
    hologram: undefined,
  }
);

interface ModeConfig {
  label: string;
  className: string;
  icon: any;
}

const modeConfig = computed<ModeConfig | null>(() => {
  if (!props.mode) return null;
  switch (props.mode) {
    case 'FROZEN_RESEARCH':
      return {
        label: 'Frozen Research (f38dd00)',
        className: 'mode-frozen',
        icon: Lock,
      };
    case 'LIVE_GENERATION':
      return {
        label: '12-Stage Pipeline (FastAPI)',
        className: 'mode-live',
        icon: Cpu,
      };
    case 'CONTROLLED_ABLATION':
      return {
        label: 'Flat vs. KG-Assisted Ablation',
        className: 'mode-ablation',
        icon: Network,
      };
    default:
      return null;
  }
});
</script>

<template>
  <div
    class="page-hero glass-panel"
    :class="{ 'is-compact': props.compact, [`mode-${props.mode?.toLowerCase()}`]: props.mode }"
  >
    <!-- Top illuminated gradient line -->
    <div class="hero-top-highlight" aria-hidden="true"></div>

    <!-- Background Atmospheric Glow Zones & Cyber Aurora Stream -->
    <div class="hero-glow hero-glow-violet" aria-hidden="true"></div>
    <div class="hero-glow hero-glow-cyan" aria-hidden="true"></div>
    <div class="hero-aurora-stream" aria-hidden="true">
      <CyberWaveAurora />
    </div>

    <div class="hero-inner">
      <!-- Left Zone: 3D Cyber Hologram Illustration -->
      <div v-if="props.hologram || $slots.hologram" class="hero-hologram-zone">
        <slot name="hologram">
          <HeroHologramBell v-if="props.hologram === 'bell'" />
          <HeroHologramTicket v-else-if="props.hologram === 'ticket'" />
          <HeroHologramShield v-else-if="props.hologram === 'shield'" />
          <HeroHologramIceCube v-else-if="props.hologram === 'ice-cube'" />
          <HeroHologramWebhook v-else-if="props.hologram === 'webhook'" />
        </slot>
      </div>

      <div class="hero-main">
        <!-- Eyebrow & Mode Badge -->
        <div v-if="props.eyebrow || modeConfig" class="hero-eyebrow-row">
          <span v-if="props.eyebrow" class="hero-eyebrow font-mono">
            {{ props.eyebrow }}
          </span>

          <span
            v-if="modeConfig"
            class="mode-badge"
            :class="modeConfig.className"
          >
            <component :is="modeConfig.icon" class="mode-icon" aria-hidden="true" />
            <span>{{ modeConfig.label }}</span>
          </span>
        </div>

        <!-- Title & Leading Icon -->
        <div class="hero-title-row">
          <slot name="icon">
            <div v-if="props.icon && !props.hologram && !$slots.hologram" class="hero-icon-pill" aria-hidden="true">
              <component :is="props.icon" class="w-6 h-6 text-violet" />
            </div>
          </slot>
          <h1 class="hero-title">{{ props.title }}</h1>
        </div>

        <!-- Subtitle -->
        <p v-if="props.subtitle" class="hero-subtitle">
          {{ props.subtitle }}
        </p>

        <!-- Hero Actions Slot (e.g. + Ingest Ticket, Create Ticket, Bulk Ingest) -->
        <div v-if="$slots.actions" class="hero-actions-bar">
          <slot name="actions" />
        </div>

        <!-- Inline Process Flow (e.g. Dashboard 6-step flow, Webhooks 4-step flow) -->
        <div v-if="$slots.flow" class="hero-inline-flow">
          <slot name="flow" />
        </div>

        <!-- Optional Metadata Slot -->
        <div v-if="$slots.metadata" class="hero-metadata">
          <slot name="metadata" />
        </div>
      </div>

      <!-- Right Zone: Side Flow (e.g. Tickets 3-step mini flow on top-right) or Decorative Art -->
      <div v-if="$slots.sideFlow || $slots.art || (!props.hologram && !$slots.hologram && !$slots.sideFlow)" class="hero-right-zone">
        <div v-if="$slots.sideFlow" class="hero-side-flow-wrap">
          <slot name="sideFlow" />
        </div>

        <!-- Decorative Art / Radar Area (fallback if no hologram) -->
        <div v-else-if="!props.hologram && !$slots.hologram" class="hero-art-area">
          <slot name="art">
            <div class="default-hero-radar" aria-hidden="true">
              <svg viewBox="0 0 160 160" class="radar-svg" fill="none">
                <circle cx="80" cy="80" r="70" stroke="rgba(139, 92, 246, 0.22)" stroke-width="1.5" stroke-dasharray="4 6" />
                <circle cx="80" cy="80" r="50" stroke="rgba(34, 211, 238, 0.35)" stroke-width="1" />
                <circle cx="80" cy="80" r="28" stroke="rgba(168, 85, 247, 0.45)" stroke-width="1.5" />
                <circle cx="80" cy="80" r="8" fill="rgba(34, 211, 238, 0.6)" />
                <line x1="10" y1="80" x2="150" y2="80" stroke="rgba(148, 163, 184, 0.15)" stroke-width="1" />
                <line x1="80" y1="10" x2="80" y2="150" stroke="rgba(148, 163, 184, 0.15)" stroke-width="1" />
                <circle cx="115" cy="55" r="3.5" fill="#22D3EE" opacity="0.8" />
                <circle cx="50" cy="105" r="2.5" fill="#A855F7" opacity="0.7" />
              </svg>
            </div>
          </slot>
        </div>
      </div>
    </div>

    <!-- Optional Default Slot Content -->
    <div v-if="$slots.default" class="hero-extra">
      <slot />
    </div>

    <!-- Process Steps Strip (when provided) -->
    <div v-if="props.processSteps && props.processSteps.length > 0" class="hero-process-strip">
      <span class="process-strip-label font-mono">LIFECYCLE PIPELINE:</span>
      <div class="process-steps-list">
        <template v-for="(step, index) in props.processSteps" :key="index">
          <div class="step-item font-mono">
            <span class="step-idx">{{ index + 1 }}</span>
            <span class="step-text">{{ step }}</span>
          </div>
          <ArrowRight
            v-if="index < props.processSteps.length - 1"
            class="step-arrow text-dim"
            aria-hidden="true"
          />
        </template>
      </div>
    </div>
  </div>
</template>

<style scoped>
.page-hero {
  position: relative;
  overflow: hidden;
  min-height: 120px;
  padding: var(--space-lg) var(--space-2xl);
  border-radius: var(--radius-2xl, 20px);
  border: 1px solid rgba(255, 255, 255, 0.85);
  background: rgba(255, 255, 255, 0.68);
  backdrop-filter: blur(var(--glass-blur, 20px));
  -webkit-backdrop-filter: blur(var(--glass-blur, 20px));
  box-shadow: 0 10px 32px 0 rgba(30, 41, 75, 0.08);
  margin-bottom: var(--space-xl);
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: var(--space-lg);
}

.page-hero.is-compact {
  min-height: auto;
  padding: var(--space-lg) var(--space-xl);
  margin-bottom: var(--space-lg);
}

.hero-top-highlight {
  position: absolute;
  top: 0;
  left: 0;
  right: 0;
  height: 2px;
  background: linear-gradient(90deg, rgba(37, 99, 235, 0.4) 0%, rgba(168, 85, 247, 0.4) 50%, rgba(56, 189, 248, 0.4) 100%);
}

.hero-glow {
  position: absolute;
  border-radius: var(--radius-full);
  pointer-events: none;
  filter: blur(44px);
  opacity: 0.3;
}

.hero-glow-violet {
  top: -80px;
  right: 180px;
  width: 380px;
  height: 380px;
  background: radial-gradient(circle, rgba(168, 85, 247, 0.25) 0%, transparent 70%);
}

.hero-glow-cyan {
  top: -60px;
  right: -30px;
  width: 420px;
  height: 420px;
  background: radial-gradient(circle, rgba(56, 189, 248, 0.25) 0%, transparent 70%);
}

.hero-aurora-stream {
  position: absolute;
  top: 0;
  right: 0;
  bottom: 0;
  width: 62%;
  height: 100%;
  pointer-events: none;
  opacity: 0.45;
  overflow: hidden;
  z-index: 0;
}

.hero-hologram-zone {
  flex-shrink: 0;
  display: flex;
  align-items: center;
  justify-content: center;
}

.hero-actions-bar {
  margin-top: var(--space-md);
  display: flex;
  align-items: center;
  gap: var(--space-sm);
  flex-wrap: wrap;
}

.hero-inline-flow {
  margin-top: var(--space-md);
  width: 100%;
}

.hero-side-flow-wrap {
  display: flex;
  align-items: center;
}

.hero-inner {
  position: relative;
  z-index: 1;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-xl);
  flex-wrap: wrap;
}

.hero-main {
  flex: 1;
  min-width: 300px;
}

.hero-eyebrow-row {
  display: flex;
  align-items: center;
  gap: var(--space-sm);
  margin-bottom: var(--space-xs);
  flex-wrap: wrap;
}

.hero-eyebrow {
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.1em;
  text-transform: uppercase;
  color: var(--accent-primary, #2563EB);
}

.mode-badge {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 11px;
  font-family: var(--font-mono);
  padding: 3px 10px;
  border-radius: var(--radius-full);
  font-weight: 600;
  border: 1px solid transparent;
}

.mode-frozen {
  background: rgba(37, 99, 235, 0.10);
  border-color: rgba(37, 99, 235, 0.35);
  color: #1D4ED8;
}

.mode-live {
  background: rgba(16, 185, 129, 0.10);
  border-color: rgba(16, 185, 129, 0.35);
  color: #047857;
}

.mode-ablation {
  background: rgba(168, 85, 247, 0.10);
  border-color: rgba(168, 85, 247, 0.35);
  color: #7C3AED;
}

.mode-icon {
  width: 13px;
  height: 13px;
}

.hero-title-row {
  display: flex;
  align-items: center;
  gap: var(--space-md);
  margin-bottom: var(--space-xs);
}

.hero-title {
  font-size: 28px;
  font-weight: 800;
  color: var(--text-primary, #0B1D43);
  line-height: 1.2;
  letter-spacing: -0.025em;
}

.hero-subtitle {
  font-size: 14.5px;
  line-height: 1.5;
  color: var(--text-secondary, #475569);
  max-width: 760px;
  margin: 0;
}

.hero-metadata {
  margin-top: var(--space-md);
  display: flex;
  align-items: center;
  gap: var(--space-md);
  flex-wrap: wrap;
}

/* Right Zone */
.hero-right-zone {
  display: flex;
  align-items: center;
  gap: var(--space-lg);
  flex-wrap: wrap;
}

.hero-art-area {
  position: relative;
  display: flex;
  align-items: center;
  justify-content: center;
}

.default-hero-radar {
  width: 110px;
  height: 110px;
  display: flex;
  align-items: center;
  justify-content: center;
}

.radar-svg {
  width: 100%;
  height: 100%;
}

.hero-actions {
  display: flex;
  align-items: center;
  gap: var(--space-sm);
  flex-wrap: wrap;
}

/* Extra Content */
.hero-extra {
  position: relative;
  z-index: 1;
  margin-top: var(--space-sm);
}

/* Process Steps Strip */
.hero-process-strip {
  position: relative;
  z-index: 1;
  display: flex;
  align-items: center;
  gap: var(--space-md);
  padding: 10px var(--space-lg);
  border-radius: var(--radius-md);
  background: rgba(8, 12, 32, 0.75);
  border: 1px solid rgba(139, 92, 246, 0.22);
  flex-wrap: wrap;
  box-shadow: inset 0 1px 4px rgba(0, 0, 0, 0.4);
}

.process-strip-label {
  font-size: 10px;
  font-weight: 700;
  color: #94A3B8;
  letter-spacing: 0.08em;
  white-space: nowrap;
}

.process-steps-list {
  display: flex;
  align-items: center;
  gap: var(--space-sm);
  flex-wrap: wrap;
}

.step-item {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 11.5px;
  color: #E2E8F0;
  background: rgba(139, 92, 246, 0.12);
  border: 1px solid rgba(139, 92, 246, 0.3);
  padding: 3px 10px;
  border-radius: var(--radius-sm);
}

.step-idx {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 16px;
  height: 16px;
  border-radius: var(--radius-full);
  background: rgba(34, 211, 238, 0.2);
  color: #22D3EE;
  font-weight: 800;
  font-size: 10px;
}

.step-text {
  font-weight: 500;
  white-space: nowrap;
}

.step-arrow {
  width: 13px;
  height: 13px;
  color: #64748B;
  flex-shrink: 0;
}

@media (max-width: 900px) {
  .hero-right-zone {
    width: 100%;
    justify-content: space-between;
  }
  .default-hero-radar {
    display: none;
  }
}
</style>
