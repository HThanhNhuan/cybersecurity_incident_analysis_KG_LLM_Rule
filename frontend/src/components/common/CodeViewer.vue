<script setup lang="ts">
import { ref, computed } from 'vue';
import { Copy, Check, Download, FileCode } from 'lucide-vue-next';
import IconButton from '@/components/common/IconButton.vue';

const props = withDefaults(
  defineProps<{
    content?: string | null;
    language?: 'yaml' | 'json' | 'text';
    fileName?: string;
    copyable?: boolean;
    downloadable?: boolean;
    downloadName?: string;
  }>(),
  {
    content: undefined,
    language: 'yaml',
    fileName: undefined,
    copyable: true,
    downloadable: false,
    downloadName: undefined,
  }
);

const copied = ref(false);

const lines = computed<string[]>(() => {
  if (!props.content) return [];
  return props.content.split('\n');
});

const isAvailable = computed(() => {
  return typeof props.content === 'string' && props.content.trim().length > 0;
});

async function handleCopy() {
  if (!props.content) return;
  try {
    await navigator.clipboard.writeText(props.content);
    copied.value = true;
    setTimeout(() => {
      copied.value = false;
    }, 2000);
  } catch {
    // fallback if clipboard api fails
  }
}

function handleDownload() {
  if (!props.content) return;
  const name = props.downloadName || props.fileName || `artifact.${props.language}`;
  const mimeType =
    props.language === 'json'
      ? 'application/json'
      : props.language === 'yaml'
      ? 'text/yaml'
      : 'text/plain';

  const blob = new Blob([props.content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
</script>

<template>
  <div class="code-viewer-container glass-panel">
    <!-- Header Bar -->
    <div class="viewer-header">
      <div class="viewer-meta">
        <FileCode class="file-icon text-cyan" aria-hidden="true" />
        <span class="file-name font-mono">{{ props.fileName || `${props.language.toUpperCase()} Artifact` }}</span>
        <span class="language-badge font-mono text-dim">{{ props.language.toUpperCase() }}</span>
      </div>

      <div class="viewer-actions">
        <IconButton
          v-if="props.copyable && isAvailable"
          :icon="copied ? Check : Copy"
          :aria-label="copied ? 'Copied to clipboard' : 'Copy code to clipboard'"
          :tooltip="copied ? 'Copied!' : 'Copy Code'"
          size="sm"
          variant="ghost"
          @click="handleCopy"
        />

        <IconButton
          v-if="props.downloadable && isAvailable"
          :icon="Download"
          aria-label="Download code file"
          tooltip="Download Artifact"
          size="sm"
          variant="ghost"
          @click="handleDownload"
        />
      </div>
    </div>

    <!-- Code Body or Empty State -->
    <div v-if="!isAvailable" class="viewer-empty text-dim font-mono">
      No code content available.
    </div>

    <div v-else class="viewer-body">
      <!-- Line Number Gutter -->
      <div class="line-numbers" aria-hidden="true">
        <span v-for="(_, idx) in lines" :key="idx" class="line-num font-mono">
          {{ idx + 1 }}
        </span>
      </div>

      <!-- Code Text Stream (Preformatted, Safe Text Nodes, No Unsafe v-html) -->
      <pre class="code-pre"><code class="code-content font-mono"><span
          v-for="(line, idx) in lines"
          :key="idx"
          class="code-line"
        >{{ line }}
</span></code></pre>
    </div>
  </div>
</template>

<style scoped>
.code-viewer-container {
  overflow: hidden;
  background: var(--color-code-background, #F5F7FD);
  border: 1px solid var(--color-border, #DCE3F5);
  border-radius: var(--radius-md);
  display: flex;
  flex-direction: column;
}

.viewer-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 8px 14px;
  background: var(--color-surface, #FFFFFF);
  border-bottom: 1px solid var(--color-border, #DCE3F5);
}

.viewer-meta {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.file-icon {
  width: 14px;
  height: 14px;
  flex-shrink: 0;
}

.file-name {
  font-size: 12px;
  font-weight: 500;
  color: var(--color-text-primary);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.language-badge {
  font-size: 11px;
  padding: 2px 6px;
  background: var(--color-active-surface, #E3E9FF);
  color: var(--color-primary, #4F67D8);
  border-radius: var(--radius-sm);
  border: 1px solid var(--color-border-strong, #B4C4F0);
  font-weight: 600;
}

.viewer-actions {
  display: flex;
  align-items: center;
  gap: 4px;
}

.viewer-empty {
  padding: var(--space-xl);
  text-align: center;
  font-size: 13px;
}

.viewer-body {
  display: flex;
  max-height: 520px;
  overflow: auto;
  position: relative;
}

.line-numbers {
  display: flex;
  flex-direction: column;
  padding: 12px 10px;
  user-select: none;
  text-align: right;
  border-right: 1px solid var(--color-border, #DCE3F5);
  background: var(--color-surface, #FFFFFF);
  min-width: 44px;
}

.line-num {
  font-size: 12px;
  line-height: 20px;
  color: var(--color-text-muted, #64748B);
}

.code-pre {
  margin: 0;
  padding: 12px 16px;
  flex: 1;
  overflow-x: auto;
  background: transparent;
}

.code-content {
  font-size: 12.5px;
  line-height: 20px;
  color: var(--color-text-primary, #303F69);
  display: block;
}

.code-line {
  display: block;
  white-space: pre;
}
</style>

