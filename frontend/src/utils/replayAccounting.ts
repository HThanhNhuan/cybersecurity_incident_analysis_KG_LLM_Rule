/**
 * Replay Non-Match Accounting and Raw Matches Validation Helper.
 * Production implementation adhering to AW-07 B2 & B3 directives.
 */

import type { ReplayRunResponse } from '@/types/replay';

export type RawMatchesEvidenceState = 'RECORDED' | 'RECORDED_EMPTY' | 'NOT_RECORDED' | 'MALFORMED';

export interface ValidatedRawMatch {
  event_id: string;
  timestamp: string;
  command_or_image: string;
  matched_predicates: string[] | null;
  predicate_state: 'RECORDED' | 'RECORDED_EMPTY' | 'NOT_RECORDED';
  notice: string;
}

export interface RawMatchesValidationResult {
  state: RawMatchesEvidenceState;
  matches: ValidatedRawMatch[];
  rawCount: number;
}

/**
 * Derives the count of non-matched events under strict binary partition semantics (B3).
 * 
 * Requirements:
 * 1. Non-negative safe integer counts for events_evaluated, match_count, execution_error_count.
 * 2. Explicit execution_error_count === 0.
 * 3. Permissible recorded replay status ('PASS' or 'NO_MATCH').
 * 4. Consistent counts: events_evaluated >= match_count.
 * 5. Returns safe integer non-matches or null (NOT_RECORDED).
 */
export function deriveReplayNonMatches(replay: ReplayRunResponse | null | undefined): number | null {
  if (!replay || typeof replay !== 'object') {
    return null;
  }

  const { events_evaluated, match_count, execution_error_count, replay_status } = replay;

  // 1. Strict safe integer validation
  if (
    typeof events_evaluated !== 'number' ||
    !Number.isSafeInteger(events_evaluated) ||
    events_evaluated < 0
  ) {
    return null;
  }

  if (
    typeof match_count !== 'number' ||
    !Number.isSafeInteger(match_count) ||
    match_count < 0
  ) {
    return null;
  }

  if (
    typeof execution_error_count !== 'number' ||
    !Number.isSafeInteger(execution_error_count) ||
    execution_error_count !== 0
  ) {
    return null;
  }

  // 2. Permissible replay status ('PASS' or 'NO_MATCH')
  // Rejects malformed or unexpected status values without throwing
  if (typeof replay_status !== 'string') {
    return null;
  }

  const normStatus = replay_status.trim().toUpperCase();
  if (normStatus !== 'PASS' && normStatus !== 'NO_MATCH') {
    return null;
  }

  // 3. Count consistency & non-contradiction
  if (events_evaluated < match_count) {
    return null;
  }

  if (normStatus === 'NO_MATCH' && match_count !== 0) {
    return null;
  }

  const derived = events_evaluated - match_count;
  return Number.isSafeInteger(derived) && derived >= 0 ? derived : null;
}

/**
 * Validates raw matches payload with explicit evidence states (B2, MF-04).
 * 
 * Requirements:
 * - Distinguishes missing fields from malformed fields.
 * - Removes arbitrary object-to-string coercion for event identities, timestamps, predicate names, and selected field values.
 * - Preserves genuine numeric zero where permitted.
 * - Does not represent malformed entries as valid recorded evidence.
 * - Retains the 4 canonical evidence states: RECORDED, RECORDED_EMPTY, NOT_RECORDED, MALFORMED.
 */
export function validateRawMatches(raw: unknown): RawMatchesValidationResult {
  if (raw === undefined || raw === null) {
    return { state: 'NOT_RECORDED', matches: [], rawCount: 0 };
  }

  if (!Array.isArray(raw)) {
    return { state: 'MALFORMED', matches: [], rawCount: 0 };
  }

  if (raw.length === 0) {
    return { state: 'RECORDED_EMPTY', matches: [], rawCount: 0 };
  }

  const validated: ValidatedRawMatch[] = [];

  for (const item of raw) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      return { state: 'MALFORMED', matches: [], rawCount: raw.length };
    }

    const m = item as Record<string, unknown>;

    // 1. Event ID: string or finite number (preserves genuine 0)
    let eventId = 'NOT_RECORDED';
    if (m.event_id === undefined || m.event_id === null) {
      eventId = 'NOT_RECORDED';
    } else if (typeof m.event_id === 'string') {
      const s = m.event_id.trim();
      eventId = s !== '' ? s : 'NOT_RECORDED';
    } else if (typeof m.event_id === 'number' && Number.isFinite(m.event_id)) {
      eventId = String(m.event_id);
    } else {
      // Reject objects, booleans, arrays, NaN as malformed
      return { state: 'MALFORMED', matches: [], rawCount: raw.length };
    }

    // 2. Timestamp: string or finite number (preserves genuine 0)
    let timestamp = 'NOT_RECORDED';
    if (m.timestamp === undefined || m.timestamp === null) {
      timestamp = 'NOT_RECORDED';
    } else if (typeof m.timestamp === 'string') {
      const s = m.timestamp.trim();
      timestamp = s !== '' ? s : 'NOT_RECORDED';
    } else if (typeof m.timestamp === 'number' && Number.isFinite(m.timestamp)) {
      timestamp = String(m.timestamp);
    } else {
      // Reject objects, booleans, arrays as malformed
      return { state: 'MALFORMED', matches: [], rawCount: raw.length };
    }

    // 3. CommandLine / Image in selected_field_values
    let cmdOrImage = 'NOT_RECORDED';
    if (m.selected_field_values === undefined || m.selected_field_values === null) {
      cmdOrImage = 'NOT_RECORDED';
    } else if (typeof m.selected_field_values === 'object' && !Array.isArray(m.selected_field_values)) {
      const sf = m.selected_field_values as Record<string, unknown>;
      const val = sf.CommandLine !== undefined && sf.CommandLine !== null
        ? sf.CommandLine
        : sf.Image;
      if (val === undefined || val === null) {
        cmdOrImage = 'NOT_RECORDED';
      } else if (typeof val === 'string') {
        const s = val.trim();
        cmdOrImage = s !== '' ? s : 'NOT_RECORDED';
      } else if (typeof val === 'number' && Number.isFinite(val)) {
        cmdOrImage = String(val);
      } else {
        // Arbitrary object or boolean in selected fields is malformed
        return { state: 'MALFORMED', matches: [], rawCount: raw.length };
      }
    } else {
      // Non-object selected_field_values is malformed
      return { state: 'MALFORMED', matches: [], rawCount: raw.length };
    }

    // 4. Matched Predicates (strict distinction between missing and empty array)
    let matchedPreds: string[] | null = null;
    let predState: 'RECORDED' | 'RECORDED_EMPTY' | 'NOT_RECORDED' = 'NOT_RECORDED';

    if (m.matched_predicates === undefined || m.matched_predicates === null) {
      matchedPreds = null;
      predState = 'NOT_RECORDED';
    } else if (Array.isArray(m.matched_predicates)) {
      if (m.matched_predicates.length === 0) {
        matchedPreds = [];
        predState = 'RECORDED_EMPTY';
      } else {
        const preds: string[] = [];
        for (const p of m.matched_predicates) {
          if (typeof p !== 'string') {
            // Non-string predicate name is malformed
            return { state: 'MALFORMED', matches: [], rawCount: raw.length };
          }
          preds.push(p.trim());
        }
        matchedPreds = preds;
        predState = 'RECORDED';
      }
    } else {
      // Malformed predicate entry (e.g. non-array object or primitive)
      return { state: 'MALFORMED', matches: [], rawCount: raw.length };
    }

    // 5. Notice
    let notice = 'Raw match only';
    if (m.notice === undefined || m.notice === null) {
      notice = 'Raw match only';
    } else if (typeof m.notice === 'string') {
      const s = m.notice.trim();
      notice = s !== '' ? s : 'Raw match only';
    } else {
      // Malformed notice type
      return { state: 'MALFORMED', matches: [], rawCount: raw.length };
    }

    validated.push({
      event_id: eventId,
      timestamp,
      command_or_image: cmdOrImage,
      matched_predicates: matchedPreds,
      predicate_state: predState,
      notice,
    });
  }

  return {
    state: 'RECORDED',
    matches: validated,
    rawCount: raw.length,
  };
}
