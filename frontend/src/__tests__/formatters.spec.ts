import { describe, it, expect } from 'vitest';
import {
  formatTimestamp,
  formatDuration,
  formatCount,
  formatScientificMetric,
  formatPercent,
  formatNullable,
} from '@/utils/formatters';

describe('formatters utility', () => {
  describe('formatTimestamp', () => {
    it('returns — for null or undefined or empty', () => {
      expect(formatTimestamp(null)).toBe('—');
      expect(formatTimestamp(undefined)).toBe('—');
      expect(formatTimestamp('')).toBe('—');
    });

    it('formats ISO timestamp into readable UTC string', () => {
      const formatted = formatTimestamp('2026-11-05T12:00:00.000Z');
      expect(formatted).toBe('2026-11-05 12:00:00 UTC');
    });
  });

  describe('formatDuration', () => {
    it('returns — for null or undefined', () => {
      expect(formatDuration(null)).toBe('—');
      expect(formatDuration(undefined)).toBe('—');
    });

    it('returns 0ms for legitimate zero (Scientific Null Rule)', () => {
      expect(formatDuration(0)).toBe('0ms');
    });

    it('formats durations < 1s as ms', () => {
      expect(formatDuration(450)).toBe('450ms');
    });

    it('formats durations between 1s and 60s as seconds', () => {
      expect(formatDuration(12500)).toBe('12.50s');
    });

    it('formats durations >= 60s as Xm Ys', () => {
      expect(formatDuration(65000)).toBe('1m 5s');
    });
  });

  describe('formatCount', () => {
    it('returns — for null or undefined', () => {
      expect(formatCount(null)).toBe('—');
      expect(formatCount(undefined)).toBe('—');
    });

    it('returns 0 for legitimate zero', () => {
      expect(formatCount(0)).toBe('0');
    });

    it('formats large numbers with commas', () => {
      expect(formatCount(1234567)).toBe('1,234,567');
    });
  });

  describe('formatScientificMetric', () => {
    it('returns — for null or undefined', () => {
      expect(formatScientificMetric(null)).toBe('—');
      expect(formatScientificMetric(undefined)).toBe('—');
    });

    it('returns 0.0000 for legitimate zero with 4 decimals by default', () => {
      expect(formatScientificMetric(0)).toBe('0.0000');
    });

    it('formats numbers with requested decimal precision', () => {
      expect(formatScientificMetric(0.876543, 4)).toBe('0.8765');
      expect(formatScientificMetric(0.876543, 2)).toBe('0.88');
    });
  });

  describe('formatPercent', () => {
    it('returns — for null or undefined', () => {
      expect(formatPercent(null)).toBe('—');
      expect(formatPercent(undefined)).toBe('—');
    });

    it('returns 0.0% for legitimate zero', () => {
      expect(formatPercent(0)).toBe('0.0%');
    });

    it('converts 0..1 ratio to percentage string', () => {
      expect(formatPercent(0.954)).toBe('95.4%');
    });
  });

  describe('formatNullable', () => {
    it('returns fallback for null, undefined, or empty string', () => {
      expect(formatNullable(null)).toBe('—');
      expect(formatNullable(undefined)).toBe('—');
      expect(formatNullable('')).toBe('—');
      expect(formatNullable(null, 'N/A')).toBe('N/A');
    });

    it('returns string representation of valid value, including zero and false', () => {
      expect(formatNullable(0)).toBe('0');
      expect(formatNullable(false)).toBe('false');
      expect(formatNullable('SigmaGen')).toBe('SigmaGen');
    });
  });
});

