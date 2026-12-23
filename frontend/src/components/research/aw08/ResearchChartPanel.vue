<script setup lang="ts">
import { computed } from 'vue';
import { inspectNumericState } from '@/utils/aw08Formatting';
import type {
  Aw08ChartBarItem,
  Aw08GroupedBarGroup,
  InspectorTarget,
} from '@/types/aw08Research';

const props = withDefaults(
  defineProps<{
    mode: 'horizontal' | 'vertical';
    ariaLabel?: string;
    bars?: Aw08ChartBarItem[];
    groups?: Aw08GroupedBarGroup[];
    width?: number;
    height?: number;
    rowH?: number;
    labelW?: number;
    valW?: number;
    maxVal?: number;
    maxAllowed?: number;
    isPct?: boolean;
  }>(),
  {
    ariaLabel: 'Research chart',
    bars: () => [],
    groups: () => [],
    width: 580,
    height: 235,
    rowH: 28,
    labelW: 185,
    valW: 105,
    maxVal: undefined,
    maxAllowed: undefined,
    isPct: false,
  },
);

const emit = defineEmits<{
  (e: 'inspect', target: InspectorTarget, triggerEl: HTMLElement | null): void;
}>();

// Horizontal chart geometry
const effectiveMaxH = computed(() => {
  if (props.maxVal && props.maxVal > 0) return props.maxVal;
  const valid = props.bars
    .map((d) => inspectNumericState(d.value, { min: 0, max: d.maxAllowed ?? props.maxAllowed ?? Infinity }))
    .filter((s) => s.ok && s.value !== null)
    .map((s) => s.value as number);
  return Math.max(...valid, 1);
});

const hSvgHeight = computed(() => 16 + props.bars.length * props.rowH);
const barMaxW = computed(() => Math.max(80, props.width - props.labelW - props.valW - 16));

const processedBars = computed(() =>
  props.bars.map((item, idx) => {
    const y = 8 + idx * props.rowH;
    const maxBound = item.maxAllowed ?? props.maxAllowed ?? Infinity;
    const st = inspectNumericState(item.value, { min: 0, max: maxBound });
    const displayVal = item.displayValue ?? (st.ok && st.value !== null ? String(st.value) : st.display);
    // Clamp displayed bar ratio strictly to [0, 1] relative to scale
    const ratio = st.ok && st.value !== null ? Math.max(0, Math.min(1, st.value / effectiveMaxH.value)) : null;
    const barW = ratio !== null ? ratio * barMaxW.value : null;
    return {
      ...item,
      y,
      st,
      displayVal,
      barW,
      isZero: st.ok && st.value === 0,
      color: item.color ?? '#2563eb',
    };
  }),
);

// Vertical grouped bar chart geometry
const padL = 44;
const padR = 16;
const padT = 18;
const padB = 46;
const plotW = computed(() => props.width - padL - padR);
const plotH = computed(() => props.height - padT - padB);
const effectiveMaxV = computed(() => (props.maxVal && props.maxVal > 0 ? props.maxVal : 1.0));

const gridTicks = computed(() =>
  [0, 0.25, 0.5, 0.75, 1.0].map((frac) => {
    const gy = padT + plotH.value * (1 - frac);
    const val = frac * effectiveMaxV.value;
    const label = props.isPct
      ? `${(val * 100).toFixed(0)}%`
      : effectiveMaxV.value <= 1.05
      ? val.toFixed(2)
      : String(Math.round(val));
    return { frac, gy, label };
  }),
);

const processedGroups = computed(() => {
  const gLen = Math.max(props.groups.length, 1);
  const groupW = plotW.value / gLen;
  return props.groups.map((g, gi) => {
    const gx = padL + gi * groupW;
    const innerW = groupW * 0.76;
    const startX = gx + (groupW - innerW) / 2;
    const bLen = Math.max(g.bars.length, 1);
    const slotW = innerW / bLen;
    const barW = Math.min(28, Math.max(8, slotW - 4));
    const maxBound = props.maxAllowed ?? (props.isPct ? 1.0 : Infinity);

    const rects = g.bars.map((b, bi) => {
      const bx = startX + bi * slotW + (slotW - barW) / 2;
      const st = inspectNumericState(b.value, { min: 0, max: maxBound });
      const valText =
        b.displayValue ??
        (st.ok && st.value !== null
          ? props.isPct
            ? `${(st.value * 100).toFixed(1)}%`
            : String(st.value)
          : st.display);
      const frac = st.ok && st.value !== null ? Math.max(0, Math.min(1, st.value / effectiveMaxV.value)) : null;
      const barH = frac !== null ? frac * plotH.value : null;
      const by = barH !== null ? padT + (plotH.value - barH) : padT + plotH.value - 12;
      return {
        ...b,
        bx,
        barW,
        st,
        valText,
        barH,
        by,
        isZero: st.ok && st.value === 0,
        color: b.color ?? '#2563eb',
      };
    });

    return {
      ...g,
      centerX: gx + groupW / 2,
      rects,
    };
  });
});

function handleActivate(target: InspectorTarget | undefined, ev: Event) {
  if (!target) return;
  emit('inspect', target, ev.currentTarget as HTMLElement | null);
}
</script>

<template>
  <div class="aw08-svg-chart-wrap">
    <svg
      v-if="props.mode === 'horizontal'"
      :viewBox="`0 0 ${props.width} ${hSvgHeight}`"
      class="aw08-svg-chart"
      role="img"
      :aria-label="props.ariaLabel"
    >
      <g
        v-for="row in processedBars"
        :key="row.id"
        :tabindex="row.target ? 0 : undefined"
        :role="row.target ? 'button' : undefined"
        :style="{ cursor: row.target ? 'pointer' : 'default' }"
        @click="handleActivate(row.target, $event)"
        @keydown.enter.prevent="handleActivate(row.target, $event)"
        @keydown.space.prevent="handleActivate(row.target, $event)"
      >
        <title>{{ row.label }}: {{ row.displayVal }}</title>
        <text
          x="4"
          :y="row.y + 16"
          fill="#334155"
          font-size="11.5"
          font-weight="500"
          font-family="Inter, Segoe UI, sans-serif"
        >
          {{ row.label }}
        </text>

        <!-- Invalid / Missing -->
        <template v-if="!row.st.ok || row.barW === null">
          <rect
            :x="props.labelW"
            :y="row.y + 5"
            :width="barMaxW"
            height="14"
            rx="5"
            fill="rgba(245,158,11,0.08)"
            stroke="rgba(217,119,6,0.55)"
            stroke-dasharray="4 3"
          />
          <text
            :x="props.labelW + 8"
            :y="row.y + 15"
            fill="#b45309"
            font-size="10"
            font-weight="600"
            font-family="Inter, Segoe UI, sans-serif"
          >
            {{ row.st.display }}
          </text>
        </template>

        <!-- Genuine Zero: exact 0px bar width + origin tick -->
        <template v-else-if="row.isZero">
          <rect
            :x="props.labelW"
            :y="row.y + 5"
            :width="barMaxW"
            height="14"
            rx="5"
            fill="rgba(148,163,184,0.18)"
          />
          <rect
            :x="props.labelW"
            :y="row.y + 5"
            width="0"
            height="14"
            rx="0"
            :fill="row.color"
            data-zero-bar="true"
          />
          <line
            :x1="props.labelW"
            :y1="row.y + 4"
            :x2="props.labelW"
            :y2="row.y + 20"
            stroke="#64748b"
            stroke-width="2"
          />
        </template>

        <!-- Positive Numeric Bar -->
        <template v-else>
          <rect
            :x="props.labelW"
            :y="row.y + 5"
            :width="barMaxW"
            height="14"
            rx="5"
            fill="rgba(148,163,184,0.18)"
          />
          <rect
            :x="props.labelW"
            :y="row.y + 5"
            :width="row.barW.toFixed(1)"
            height="14"
            rx="5"
            :fill="row.color"
          />
        </template>

        <text
          :x="props.labelW + barMaxW + 8"
          :y="row.y + 16"
          :fill="row.st.ok ? '#0b1d43' : '#b45309'"
          font-size="11.5"
          font-weight="600"
          font-family="Inter, Segoe UI, sans-serif"
        >
          {{ row.displayVal }}
        </text>
      </g>
    </svg>

    <svg
      v-else
      :viewBox="`0 0 ${props.width} ${props.height}`"
      class="aw08-svg-chart"
      role="img"
      :aria-label="props.ariaLabel"
    >
      <g v-for="t in gridTicks" :key="t.frac">
        <line
          :x1="padL"
          :y1="t.gy.toFixed(1)"
          :x2="props.width - padR"
          :y2="t.gy.toFixed(1)"
          stroke="rgba(100,116,139,0.22)"
          stroke-width="1"
        />
        <text
          :x="padL - 6"
          :y="(t.gy + 4).toFixed(1)"
          text-anchor="end"
          fill="#64748b"
          font-size="10"
          font-family="Inter, Segoe UI, sans-serif"
        >
          {{ t.label }}
        </text>
      </g>

      <g v-for="grp in processedGroups" :key="grp.label">
        <g
          v-for="(bar, bi) in grp.rects"
          :key="`${grp.label}-${bi}`"
          :tabindex="bar.target ? 0 : undefined"
          :role="bar.target ? 'button' : undefined"
          :style="{ cursor: bar.target ? 'pointer' : 'default' }"
          @click="handleActivate(bar.target, $event)"
          @keydown.enter.prevent="handleActivate(bar.target, $event)"
          @keydown.space.prevent="handleActivate(bar.target, $event)"
        >
          <title>{{ grp.label }} · {{ bar.name }}: {{ bar.valText }}</title>
          <template v-if="!bar.st.ok || bar.barH === null">
            <rect
              :x="bar.bx.toFixed(1)"
              :y="(padT + plotH - 12).toFixed(1)"
              :width="bar.barW.toFixed(1)"
              height="12"
              rx="2"
              fill="rgba(245,158,11,0.08)"
              stroke="#d97706"
              stroke-dasharray="3 2"
            />
            <text
              :x="(bar.bx + bar.barW / 2).toFixed(1)"
              :y="(padT + plotH - 15).toFixed(1)"
              text-anchor="middle"
              fill="#b45309"
              font-size="9"
              font-weight="600"
              font-family="Inter, Segoe UI, sans-serif"
            >
              ?
            </text>
          </template>
          <template v-else-if="bar.isZero">
            <rect
              :x="bar.bx.toFixed(1)"
              :y="(padT + plotH).toFixed(1)"
              :width="bar.barW.toFixed(1)"
              height="0"
              :fill="bar.color"
              data-zero-bar="true"
            />
            <line
              :x1="bar.bx.toFixed(1)"
              :y1="(padT + plotH).toFixed(1)"
              :x2="(bar.bx + bar.barW).toFixed(1)"
              :y2="(padT + plotH).toFixed(1)"
              :stroke="bar.color"
              stroke-width="2"
            />
          </template>
          <template v-else>
            <rect
              :x="bar.bx.toFixed(1)"
              :y="bar.by.toFixed(1)"
              :width="bar.barW.toFixed(1)"
              :height="bar.barH.toFixed(1)"
              rx="3"
              :fill="bar.color"
            />
          </template>
        </g>

        <text
          :x="grp.centerX.toFixed(1)"
          :y="props.height - 24"
          text-anchor="middle"
          fill="#0b1d43"
          font-size="11"
          font-weight="600"
          font-family="Inter, Segoe UI, sans-serif"
        >
          {{ grp.label }}
        </text>
        <text
          v-if="grp.subLabel"
          :x="grp.centerX.toFixed(1)"
          :y="props.height - 10"
          text-anchor="middle"
          fill="#64748b"
          font-size="9.8"
          font-family="Inter, Segoe UI, sans-serif"
        >
          {{ grp.subLabel }}
        </text>
      </g>
    </svg>
  </div>
</template>
