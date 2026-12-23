/**
 * Canonical 12-Stage Pipeline Definitions & Normalizer
 * Modeled after backend/application/services/generation_workflow_service.py:1799-1812
 *
 * Grounded CTI Detection Engineering Research Demonstrator (SigmaGen)
 */

import type { PipelineStageName } from '@/types/generation';

export interface CanonicalStageDefinition {
  order: number;
  name: PipelineStageName;
  label: string;
}

export const CANONICAL_STAGES: readonly CanonicalStageDefinition[] = [
  { order: 1, name: 'CREATED', label: 'Created' },
  { order: 2, name: 'TICKET_INGESTED', label: 'Ticket Ingested' },
  { order: 3, name: 'ENRICHMENT_COMPLETED', label: 'Ticket Enriched' },
  { order: 4, name: 'RETRIEVAL_COMPLETED', label: 'Retrieval Completed' },
  { order: 5, name: 'KG_COMPLETED', label: 'KG Completed' },
  { order: 6, name: 'FUSION_COMPLETED', label: 'Fusion Completed' },
  { order: 7, name: 'CONTEXT_BUILT', label: 'Context Built' },
  { order: 8, name: 'DRAFT_GENERATED', label: 'Draft Generated' },
  { order: 9, name: 'SPEC_VERIFIED', label: 'Spec Verified' },
  { order: 10, name: 'RULE_COMPILED', label: 'Rule Compiled' },
  { order: 11, name: 'RULE_VALIDATED', label: 'Rule Validated' },
  { order: 12, name: 'RULE_READY', label: 'Rule Ready' },
] as const;

/**
 * Normalizes stage names on input only, mapping legacy aliases to canonical backend names.
 * Never outputs a legacy alias as the canonical name.
 */
export function normalizeStageName(rawName: string | null | undefined): string {
  if (!rawName) return '';
  const trimmedUpper = rawName.trim().toUpperCase();
  if (trimmedUpper === 'TICKET_ENRICHED') {
    return 'ENRICHMENT_COMPLETED';
  }
  if (trimmedUpper === 'DETECTION_DRAFT_GENERATED') {
    return 'DRAFT_GENERATED';
  }
  return trimmedUpper;
}

/**
 * Returns true if the candidate stage name matches the canonical target stage name,
 * taking input aliases into account.
 */
export function isStageMatch(
  candidate: string | null | undefined,
  canonicalTarget: PipelineStageName
): boolean {
  if (!candidate) return false;
  return normalizeStageName(candidate) === canonicalTarget;
}
