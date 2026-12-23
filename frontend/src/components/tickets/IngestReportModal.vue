<script setup lang="ts">
import { ref, computed } from 'vue';
import { X, Loader2 } from 'lucide-vue-next';
import type { TicketSeverity, TicketCreateRequest } from '@/types/tickets';

const props = defineProps<{
  isOpen: boolean;
  loading: boolean;
  error: unknown;
}>();

const emit = defineEmits<{
  (e: 'close'): void;
  (e: 'submit', payload: TicketCreateRequest): void;
}>();

const form = ref<{
  ticket_id: string;
  title: string;
  severity: TicketSeverity | '';
  raw_content: string;
}>({
  ticket_id: '',
  title: '',
  severity: 'HIGH',
  raw_content: '',
});

const isFormValid = computed(() => {
  return (
    form.value.ticket_id.trim().length > 0 &&
    form.value.title.trim().length > 0 &&
    Boolean(form.value.severity) &&
    form.value.raw_content.trim().length > 0
  );
});

function handleLoadExample(): void {
  form.value = {
    ticket_id: 'TICKET-LLM-001',
    title: 'Suspicious PowerShell encoded command execution',
    severity: 'HIGH',
    raw_content: `Endpoint security alert from WS-0492: Suspicious process execution was observed on a Windows endpoint.

Process Image: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe
Command Line: powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -enc aW52b2tlLWV4cHJlc3Npb24=
Parent Process: C:\\Windows\\System32\\cmd.exe
MITRE ATT&CK: T1059.001 (Command and Scripting Interpreter: PowerShell)

Behavior matches Living-off-the-Land obfuscated execution. Generate detection rule targeting Sysmon Event ID 1.`,
  };
}

function handleReset(): void {
  form.value = {
    ticket_id: '',
    title: '',
    severity: 'HIGH',
    raw_content: '',
  };
}

function handleClose(): void {
  handleReset();
  emit('close');
}

function handleSubmit(): void {
  if (!isFormValid.value || props.loading) return;

  emit('submit', {
    ticket_id: form.value.ticket_id.trim(),
    title: form.value.title.trim(),
    severity: form.value.severity as TicketSeverity,
    raw_content: form.value.raw_content.trim(),
  });
}
</script>

<template>
  <div v-if="isOpen" class="modal-backdrop" @click="handleClose">
    <div class="modal-dialog glass-panel" role="dialog" aria-modal="true" @click.stop>
      <!-- Modal Header -->
      <div class="modal-header">
        <div>
          <h2 class="modal-title">Ingest Security Report</h2>
          <p class="modal-subtitle">ST-1 raw ingestion, sanitization, and quality validation</p>
        </div>
        <button
          type="button"
          class="close-btn"
          aria-label="Close modal"
          @click="handleClose"
        >
          <X class="close-icon" aria-hidden="true" />
        </button>
      </div>

      <!-- Form Body -->
      <form class="modal-body" @submit.prevent="handleSubmit">
        <!-- Error Banner -->
        <div v-if="error" class="modal-error-wrap error-banner">
          <div class="font-bold">Ticket Ingestion Failed</div>
          <div class="text-xs mt-1">{{ String((error as any)?.message || error) }}</div>
        </div>

        <!-- CTI Ingestion Guidance -->
        <div class="guidance-box mb-4 p-3 rounded-lg bg-sky-50/50 border border-sky-100">
          <div class="guidance-title font-bold text-xs uppercase tracking-wide text-primary">
            CTI INGESTION GUIDANCE
          </div>
          <div class="guidance-desc text-xs text-secondary mt-1">
            Provide concrete behavior in the raw content where available (e.g. process command-line, file hashes, network targets) to enable automated observable extraction and ST-1 quality gate validation.
          </div>
        </div>

        <!-- Ticket ID -->
        <div class="form-group">
          <label class="form-label" for="field-ticket-id">
            Ticket ID <span class="req">*</span>
          </label>
          <input
            id="field-ticket-id"
            v-model="form.ticket_id"
            type="text"
            class="form-input font-mono"
            placeholder="e.g. TC-003 or TICKET-CUSTOM-001"
            required
          />
        </div>

        <!-- Severity -->
        <div class="form-group">
          <label class="form-label" for="field-severity">
            Severity <span class="req">*</span>
          </label>
          <select
            id="field-severity"
            v-model="form.severity"
            class="form-select"
            required
          >
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
            <option value="INFO">INFO</option>
          </select>
        </div>

        <!-- Incident Title -->
        <div class="form-group">
          <label class="form-label" for="field-title">
            Incident Title <span class="req">*</span>
          </label>
          <input
            id="field-title"
            v-model="form.title"
            type="text"
            class="form-input"
            placeholder="Incident or threat advisory title"
            required
          />
        </div>

        <!-- Raw CTI Report Narrative -->
        <div class="form-group">
          <label class="form-label" for="field-raw-content">
            Raw CTI Report <span class="req">*</span>
          </label>
          <textarea
            id="field-raw-content"
            v-model="form.raw_content"
            class="form-textarea font-mono"
            placeholder="Paste raw unstructured security report or log narrative..."
            required
          ></textarea>
        </div>

        <!-- Modal Actions Footer -->
        <div class="modal-footer">
          <button
            type="button"
            class="st-btn-secondary"
            :disabled="loading"
            @click="handleLoadExample"
          >
            Load Process Demo Example
          </button>

          <button
            type="button"
            class="st-btn-secondary"
            :disabled="loading"
            @click="handleClose"
          >
            Cancel
          </button>

          <button
            type="submit"
            class="st-btn-primary"
            :disabled="!isFormValid || loading"
          >
            <Loader2 v-if="loading" class="btn-spinner animate-spin" aria-hidden="true" />
            <span>{{ loading ? 'Ingesting...' : 'Ingest Ticket' }}</span>
          </button>
        </div>
      </form>
    </div>
  </div>
</template>

<style scoped>
.modal-backdrop {
  position: fixed;
  inset: 0;
  background: rgba(20, 43, 82, 0.45);
  backdrop-filter: blur(5px);
  -webkit-backdrop-filter: blur(5px);
  z-index: 1100;
  display: grid;
  place-items: center;
  padding: 16px;
}

.modal-dialog {
  border: 1px solid white;
  border-radius: 22px;
  background: #f5f8ff;
  color: #0b1d43;
  padding: 28px;
  width: min(600px, 95vw);
  box-shadow: 0 20px 80px rgba(36, 58, 101, 0.35);
  max-height: 90vh;
  overflow-y: auto;
}

.modal-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  margin-bottom: 20px;
}

.modal-title {
  font-size: 20px;
  font-weight: 700;
  color: var(--text-primary, #0B1D43);
  margin: 0;
}

.modal-subtitle {
  font-size: 13px;
  color: var(--text-secondary, #536580);
  margin: 4px 0 0 0;
}

.close-btn {
  background: transparent;
  border: 1px solid #d4def0;
  border-radius: 8px;
  padding: 6px;
  cursor: pointer;
  color: #536580;
  display: flex;
  align-items: center;
  justify-content: center;
}

.close-icon {
  width: 16px;
  height: 16px;
}

.error-banner {
  padding: 10px 14px;
  background: #fee2e2;
  border: 1px solid #ef4444;
  border-radius: 8px;
  color: #991b1b;
  font-size: 13px;
  margin-bottom: 14px;
}

.form-group {
  margin-bottom: 14px;
}

.form-label {
  display: block;
  font-size: 13px;
  font-weight: 600;
  color: var(--text-primary, #0B1D43);
  margin-bottom: 6px;
}

.req {
  color: #ef4444;
}

.form-input, .form-select, .form-textarea {
  width: 100%;
  box-sizing: border-box;
  font: inherit;
  border: 1px solid #d4def0;
  border-radius: 10px;
  padding: 10px 14px;
  background: #fff;
  color: #18365f;
  font-size: 13.5px;
}

.form-textarea {
  min-height: 140px;
  resize: vertical;
}

.note-box {
  padding: 12px;
  background: #e7edfb;
  border-radius: 10px;
  margin: 18px 0;
  font-size: 12px;
  color: #475569;
  line-height: 1.4;
}

.modal-footer {
  display: flex;
  justify-content: flex-end;
  gap: 10px;
  margin-top: 20px;
  flex-wrap: wrap;
}

.st-btn-secondary {
  font: inherit;
  font-weight: 600;
  border: 1px solid #d4def0;
  border-radius: 10px;
  padding: 10px 16px;
  background: #fff;
  color: var(--text-primary, #0B1D43);
  font-size: 13px;
  cursor: pointer;
}

.st-btn-primary {
  font: inherit;
  font-weight: 600;
  border: 1px solid var(--accent-primary, #2563EB);
  border-radius: 10px;
  padding: 10px 18px;
  background: var(--accent-primary, #2563EB);
  color: #fff;
  font-size: 13px;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 8px;
}

.st-btn-primary:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}

.btn-spinner {
  width: 14px;
  height: 14px;
}

.animate-spin {
  animation: spin 1s linear infinite;
}

@keyframes spin {
  from { transform: rotate(0deg); }
  to { transform: rotate(360deg); }
}
</style>
