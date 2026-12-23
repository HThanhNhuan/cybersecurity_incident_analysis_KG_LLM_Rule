import {
  CheckCircle2,
  Clock,
  AlertTriangle,
  AlertOctagon,
  AlertCircle,
  Loader2,
  MinusCircle,
  HelpCircle,
  Lock,
  Network,
  FileText,
  Slash,
  Wifi,
  WifiOff,
  Activity,
  type LucideIcon,
} from 'lucide-vue-next';

export type StatusVariant =
  | 'success'
  | 'teal'
  | 'cyan'
  | 'amber'
  | 'danger'
  | 'muted'
  | 'neutral'
  | 'deep-blue'
  | 'purple'
  | 'indigo';

export interface StatusMeta {
  variant: StatusVariant;
  icon: any;
  label: string;
  spin?: boolean;
}

export const CANONICAL_STATUS_MAP: Record<string, { variant: StatusVariant; icon: any; spin?: boolean; label?: string }> = {
  // Success / Available (Green)
  AVAILABLE: { variant: 'success', icon: CheckCircle2 },
  PASS: { variant: 'success', icon: CheckCircle2 },
  ACTIVE: { variant: 'success', icon: CheckCircle2 },
  SUCCESS: { variant: 'success', icon: CheckCircle2 },
  DELIVERED: { variant: 'success', icon: CheckCircle2 },
  HEALTHY: { variant: 'success', icon: Activity },
  CONNECTED: { variant: 'success', icon: Wifi },

  // Completed / Ready (Teal)
  COMPLETED: { variant: 'teal', icon: CheckCircle2 },
  RULE_READY: { variant: 'teal', icon: CheckCircle2 },
  CONFORMANCE_VERIFIED: { variant: 'teal', icon: CheckCircle2 },
  EVALUATED: { variant: 'teal', icon: CheckCircle2, label: 'EVALUATED' },
  CLEAN: { variant: 'teal', icon: CheckCircle2, label: 'CLEAN' },

  // In Flight (Cyan + Spinning Loader)
  RUNNING: { variant: 'cyan', icon: Loader2, spin: true },

  // Queued / Pending (Violet / Amber waiting treatment)
  QUEUED: { variant: 'purple', icon: Clock },
  PENDING: { variant: 'purple', icon: Clock },

  // Warnings / Limited / Partial (Amber)
  CONTROLLED_ONLY: { variant: 'amber', icon: AlertTriangle, label: 'CONTROLLED ONLY' },
  WARNING: { variant: 'amber', icon: AlertTriangle },
  LIMITED: { variant: 'amber', icon: AlertTriangle },
  NOT_CONFIGURED: { variant: 'amber', icon: AlertTriangle },
  PARTIALLY_EVALUATED: { variant: 'amber', icon: AlertCircle, label: 'PARTIALLY EVALUATED' },
  UNRESOLVED: { variant: 'amber', icon: AlertTriangle, label: 'UNRESOLVED' },
  DEGRADED: { variant: 'amber', icon: WifiOff },

  // Danger / Errors (Red)
  FAILED: { variant: 'danger', icon: AlertOctagon },
  INVALID: { variant: 'danger', icon: AlertOctagon },
  CONFORMANCE_FAILED: { variant: 'danger', icon: AlertOctagon },
  TOOL_ERROR: { variant: 'danger', icon: AlertOctagon, label: 'TOOL ERROR' },
  LEAKAGE_CONFIRMED: { variant: 'danger', icon: AlertOctagon, label: 'LEAKAGE CONFIRMED' },
  CRITICAL: { variant: 'danger', icon: AlertOctagon },
  REJECTED_TARGET: { variant: 'danger', icon: AlertOctagon },
  DISCONNECTED: { variant: 'danger', icon: WifiOff },

  // Inactive / Disabled / Muted (Slate)
  DISABLED: { variant: 'muted', icon: MinusCircle },
  NOT_AVAILABLE: { variant: 'muted', icon: MinusCircle },

  // Informational / Non-Error Blue-Gray Neutral
  NO_MATCH: { variant: 'neutral', icon: Slash, label: 'NO MATCH' },
  NOT_EVALUATED: { variant: 'neutral', icon: HelpCircle },
  GROUND_TRUTH_UNAVAILABLE: { variant: 'neutral', icon: HelpCircle, label: 'GROUND TRUTH UNAVAILABLE' },

  // Research Modes & Methodologies
  FROZEN: { variant: 'deep-blue', icon: Lock },
  KG_ASSISTED: { variant: 'purple', icon: Network },
  FLAT_RETRIEVAL_NO_KG: { variant: 'indigo', icon: FileText },
};

export function resolveStatusMeta(rawStatus?: string | null, customLabel?: string): StatusMeta {
  if (!rawStatus || typeof rawStatus !== 'string' || !rawStatus.trim()) {
    return {
      variant: 'neutral',
      icon: HelpCircle,
      label: customLabel || '—',
    };
  }

  const normalized = rawStatus.trim().toUpperCase();
  const entry = CANONICAL_STATUS_MAP[normalized];

  if (entry) {
    return {
      variant: entry.variant,
      icon: entry.icon,
      spin: entry.spin,
      label: customLabel || entry.label || humanizeStatus(normalized),
    };
  }

  // Fallback for unmapped status: neutral badge with help circle, never throws
  return {
    variant: 'neutral',
    icon: HelpCircle,
    label: customLabel || rawStatus,
  };
}

function humanizeStatus(status: string): string {
  // Convert SCREAMING_SNAKE to Title Words (e.g. RULE_READY -> Rule Ready)
  return status
    .split('_')
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1).toLowerCase())
    .join(' ');
}

