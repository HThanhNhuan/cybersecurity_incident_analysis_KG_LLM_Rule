import { ref, computed } from 'vue';
import { ticketService } from '@/services/ticketService';
import type { TicketResponse, TicketSeverity, TicketStatus } from '@/types/tickets';

export interface SeverityStat {
  severity: TicketSeverity;
  label: string;
  count: number;
  percentage: number;
  color: string;
}

export interface StatusStat {
  status: string;
  label: string;
  count: number;
  percentage: number;
  color: string;
}

export interface DailyIngestionStat {
  date: string;
  dayLabel: string;
  count: number;
  heightPercent: number;
}

export interface QualityGateAnalytics {
  meanScore: number | null;
  minScore: number | null;
  maxScore: number | null;
  scoredReportsCount: number;
  passCount: number;
  passWithWarningsCount: number;
  rejectCount: number;
  legacyUnscoredCount: number;
  noGateRecordCount: number;
  nonEmptyPayloadCount: number;
}

export interface ThreatIntelligenceAnalytics {
  totalObservables: number;
  reportsWithObservables: number;
  reportsWithoutObservables: number;
  attackTechniqueCount: number;
  ctiReferenceCount: number;
  otherTypeCount: number;
  techniquePercentage: number;
  referencePercentage: number;
  observableTypes: Record<string, number>;
  extractedTechniques: string[];
  extractedCtiReferences: string[];
}

export interface TicketCorpusAnalytics {
  totalReports: number;
  highCount: number;
  criticalCount: number;
  mediumCount: number;
  lowCount: number;
  infoCount: number;
  highAndCriticalCount: number;
  qualityGateRecordsCount: number;
  totalObservables: number;
  reportsWithObservables: number;
  reportsWithoutObservables: number;
  severityStats: SeverityStat[];
  statusStats: StatusStat[];
  dailyIngestion: DailyIngestionStat[];
  ingestionDateRange: string;
  activeIngestionDays: number;
  peakDailyCount: number;
  qualityGate: QualityGateAnalytics;
  intelligence: ThreatIntelligenceAnalytics;
}

export type AggregationState = 'IDLE' | 'LOADING' | 'AVAILABLE' | 'INCOMPLETE' | 'NOT_AVAILABLE' | 'ERROR';

export function useTicketAnalytics() {
  const state = ref<AggregationState>('IDLE');
  const error = ref<string | null>(null);
  const allTickets = ref<TicketResponse[]>([]);
  const totalExpected = ref<number | null>(null);
  const activeRequestId = ref<number>(0);

  /**
   * Authoritative Corpus Aggregation Engine.
   * Traverses backend pagination contracts, deduplicates by ticket identifier,
   * advances offset by returned record count, and verifies completeness against total.
   */
  async function fetchCorpusAnalytics(): Promise<void> {
    const currentReq = ++activeRequestId.value;
    state.value = 'LOADING';
    error.value = null;

    try {
      // Backend pagination limit clamp is [1, 200]
      const pageSize = 100;
      let currentOffset = 0;
      let expected = 0;
      const collected: TicketResponse[] = [];
      const seenIds = new Set<string>();

      // Fetch first page
      const firstPage = await ticketService.list({ limit: pageSize, offset: 0 });
      if (currentReq !== activeRequestId.value) return; // Stale request discard

      expected = firstPage.total ?? 0;
      totalExpected.value = expected;

      // Handle verified empty corpus
      if (expected === 0 || !firstPage.items || firstPage.items.length === 0) {
        allTickets.value = [];
        state.value = 'AVAILABLE';
        return;
      }

      for (const item of firstPage.items) {
        const key = item.ticket_id || item.id;
        if (key && !seenIds.has(key)) {
          seenIds.add(key);
          collected.push(item);
        }
      }

      // Increment offset by actual items returned from server
      currentOffset = firstPage.items.length;

      // Exhaustively retrieve remaining pages if expected > collected
      while (collected.length < expected && currentOffset < expected) {
        const nextPage = await ticketService.list({ limit: pageSize, offset: currentOffset });
        if (currentReq !== activeRequestId.value) return; // Stale request discard

        if (!nextPage.items || nextPage.items.length === 0) {
          break; // Avoid infinite loop on backend anomaly
        }

        for (const item of nextPage.items) {
          const key = item.ticket_id || item.id;
          if (key && !seenIds.has(key)) {
            seenIds.add(key);
            collected.push(item);
          }
        }

        currentOffset += nextPage.items.length;
      }

      if (currentReq !== activeRequestId.value) return;

      allTickets.value = collected;

      // Completeness validation against backend total
      if (expected > 0 && collected.length === 0) {
        state.value = 'NOT_AVAILABLE';
      } else if (expected > 0 && collected.length < expected) {
        state.value = 'INCOMPLETE';
      } else {
        state.value = 'AVAILABLE';
      }
    } catch (err: any) {
      if (currentReq !== activeRequestId.value) return;
      error.value = err?.message || 'Failed to aggregate ticket corpus analytics.';
      state.value = 'ERROR';
    }
  }

  const analytics = computed<TicketCorpusAnalytics>(() => {
    const list = allTickets.value;
    const total = totalExpected.value !== null && totalExpected.value > 0 ? totalExpected.value : list.length;

    // Severity mapping
    const sevCounts: Record<TicketSeverity, number> = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
      INFO: 0,
    };

    // Status mapping
    const statusCounts: Record<string, number> = {
      INGESTED: 0,
      ENRICHED: 0,
      QUEUED: 0,
      GENERATING: 0,
      COMPLETED: 0,
    };

    // Daily ingestion mapping
    const dailyCounts: Record<string, number> = {};

    // Quality gate metrics
    const qualityScores: number[] = [];
    let passCount = 0;
    let passWithWarningsCount = 0;
    let rejectCount = 0;
    let legacyUnscoredCount = 0;
    let nonEmptyPayloadCount = 0;

    // Threat intelligence observables
    let totalObservables = 0;
    let reportsWithObservables = 0;
    let attackTechniqueCount = 0;
    let ctiReferenceCount = 0;
    let otherTypeCount = 0;
    const obsTypesMap: Record<string, number> = {};
    const techniquesSet = new Set<string>();
    const ctiRefSet = new Set<string>();

    for (const ticket of list) {
      // 1. Severity
      const sev = (ticket.severity || '').toUpperCase() as TicketSeverity;
      if (sev in sevCounts) {
        sevCounts[sev]++;
      }

      // 2. Status
      const st = (ticket.status || '').toUpperCase();
      if (st in statusCounts) {
        statusCounts[st]++;
      } else if (st) {
        statusCounts[st] = 1;
      }

      // 3. Daily Ingestion (UTC YYYY-MM-DD)
      if (ticket.created_at) {
        const dayStr = ticket.created_at.slice(0, 10);
        dailyCounts[dayStr] = (dailyCounts[dayStr] || 0) + 1;
      }

      // 4. Quality Gate Classification
      const qg = ticket.quality_gate_result as Record<string, any> | undefined;
      if (qg && typeof qg === 'object' && Object.keys(qg).length > 0) {
        nonEmptyPayloadCount++;

        // Valid finite numeric score extraction (quality_score or confidence in [0.0, 1.0])
        const rawScore = typeof qg.quality_score === 'number'
          ? qg.quality_score
          : (typeof qg.confidence === 'number' ? qg.confidence : null);

        if (rawScore !== null && Number.isFinite(rawScore) && rawScore >= 0 && rawScore <= 1) {
          qualityScores.push(rawScore);
        }

        // Outcome classification according to verified backend schema:
        // Priority 1: Explicit contract status enum
        if (qg.status === 'PASS') {
          passCount++;
        } else if (qg.status === 'PASS_WITH_WARNINGS') {
          passWithWarningsCount++;
        } else if (qg.status === 'REJECT') {
          rejectCount++;
        }
        // Priority 2: Non-empty payload without contract status enum -> classified as Legacy
        else {
          legacyUnscoredCount++;
        }
      }

      // 5. Threat Intelligence Observables
      const obs = ticket.observables;
      if (Array.isArray(obs) && obs.length > 0) {
        reportsWithObservables++;
        totalObservables += obs.length;

        for (const item of obs) {
          const rawItem = item as Record<string, unknown>;
          const otype = String(rawItem.type || 'unknown').toLowerCase();
          obsTypesMap[otype] = (obsTypesMap[otype] || 0) + 1;

          const valStr = typeof rawItem.value === 'string' ? rawItem.value : '';
          const normStr = typeof rawItem.normalized_value === 'string' ? rawItem.normalized_value : '';

          if (otype === 'attack_technique_id' || otype.includes('attack') || /^T\d{4}/i.test(valStr)) {
            attackTechniqueCount++;
            if (valStr) techniquesSet.add(valStr);
            if (normStr) techniquesSet.add(normStr);
          } else if (otype === 'cti_reference' || otype.includes('cve') || otype.includes('reference')) {
            ctiReferenceCount++;
            if (valStr) ctiRefSet.add(valStr);
          } else {
            otherTypeCount++;
          }
        }
      }
    }

    const noGateRecordCount = Math.max(0, total - nonEmptyPayloadCount);
    const reportsWithoutObservables = Math.max(0, total - reportsWithObservables);

    // Compute mean, min, max scores
    const scoredReportsCount = qualityScores.length;
    const meanScore = scoredReportsCount > 0
      ? qualityScores.reduce((acc, v) => acc + v, 0) / scoredReportsCount
      : null;
    const minScore = scoredReportsCount > 0 ? Math.min(...qualityScores) : null;
    const maxScore = scoredReportsCount > 0 ? Math.max(...qualityScores) : null;

    // Severity Stats Array
    const denom = total > 0 ? total : 1;
    const severityStats: SeverityStat[] = [
      {
        severity: 'CRITICAL',
        label: 'Critical',
        count: sevCounts.CRITICAL,
        percentage: Number(((sevCounts.CRITICAL / denom) * 100).toFixed(1)),
        color: '#dc5261',
      },
      {
        severity: 'HIGH',
        label: 'High',
        count: sevCounts.HIGH,
        percentage: Number(((sevCounts.HIGH / denom) * 100).toFixed(1)),
        color: '#eab45d',
      },
      {
        severity: 'MEDIUM',
        label: 'Medium',
        count: sevCounts.MEDIUM,
        percentage: Number(((sevCounts.MEDIUM / denom) * 100).toFixed(1)),
        color: '#9a82e6',
      },
      {
        severity: 'LOW',
        label: 'Low',
        count: sevCounts.LOW,
        percentage: Number(((sevCounts.LOW / denom) * 100).toFixed(1)),
        color: '#94a3b8',
      },
      {
        severity: 'INFO',
        label: 'Info',
        count: sevCounts.INFO,
        percentage: Number(((sevCounts.INFO / denom) * 100).toFixed(1)),
        color: '#94a3b8',
      },
    ];

    // Status Stats Array
    const statusStats: StatusStat[] = [
      {
        status: 'INGESTED',
        label: 'Ingested',
        count: statusCounts.INGESTED,
        percentage: Math.round((statusCounts.INGESTED / denom) * 100),
        color: '#8193b6',
      },
      {
        status: 'ENRICHED',
        label: 'Enriched',
        count: statusCounts.ENRICHED,
        percentage: Math.round((statusCounts.ENRICHED / denom) * 100),
        color: '#4c83ed',
      },
      {
        status: 'QUEUED',
        label: 'Queued',
        count: statusCounts.QUEUED,
        percentage: Number(((statusCounts.QUEUED / denom) * 100).toFixed(1)),
        color: '#f5b75d',
      },
      {
        status: 'GENERATING',
        label: 'Generating',
        count: statusCounts.GENERATING,
        percentage: Number(((statusCounts.GENERATING / denom) * 100).toFixed(1)),
        color: '#a78bfa',
      },
      {
        status: 'COMPLETED',
        label: 'Completed',
        count: statusCounts.COMPLETED,
        percentage: Math.round((statusCounts.COMPLETED / denom) * 100),
        color: '#30b89b',
      },
    ];

    // Daily Ingestion Stats (UTC date range calculation)
    const sortedDates = Object.keys(dailyCounts).sort();
    const dailyIngestion: DailyIngestionStat[] = [];
    let dateRangeLabel = 'No ingestion activity recorded';
    let activeDays = 0;
    let peakCount = 0;

    if (sortedDates.length > 0) {
      const minDate = new Date(sortedDates[0] + 'T00:00:00Z');
      const maxDate = new Date(sortedDates[sortedDates.length - 1] + 'T00:00:00Z');

      const minMonth = minDate.toLocaleDateString('en-US', { month: 'short', timeZone: 'UTC' });
      const maxMonth = maxDate.toLocaleDateString('en-US', { month: 'short', timeZone: 'UTC' });
      const minDay = minDate.getUTCDate();
      const maxDay = maxDate.getUTCDate();
      const year = minDate.getUTCFullYear();

      if (minMonth === maxMonth) {
        dateRangeLabel = `${minMonth} ${minDay} – ${maxDay}, ${year} · UTC`;
      } else {
        dateRangeLabel = `${minMonth} ${minDay} – ${maxMonth} ${maxDay}, ${year} · UTC`;
      }

      // Generate all consecutive days in range
      const curr = new Date(minDate);
      const allSpanDates: string[] = [];
      while (curr <= maxDate) {
        allSpanDates.push(curr.toISOString().slice(0, 10));
        curr.setUTCDate(curr.getUTCDate() + 1);
      }

      // Find peak count for scale
      for (const d of allSpanDates) {
        const c = dailyCounts[d] || 0;
        if (c > peakCount) peakCount = c;
        if (c > 0) activeDays++;
      }

      const peakScale = peakCount > 0 ? peakCount : 1;

      for (const d of allSpanDates) {
        const count = dailyCounts[d] || 0;
        const dObj = new Date(d + 'T00:00:00Z');
        const monthName = dObj.toLocaleDateString('en-US', { month: 'short', timeZone: 'UTC' });
        const dayNum = dObj.getUTCDate();

        dailyIngestion.push({
          date: d,
          dayLabel: `${monthName} ${dayNum}`,
          count,
          heightPercent: count > 0 ? (count / peakScale) * 100 : 0,
        });
      }
    }

    // Intelligence summary
    const obsDenom = totalObservables > 0 ? totalObservables : 1;
    const intelligence: ThreatIntelligenceAnalytics = {
      totalObservables,
      reportsWithObservables,
      reportsWithoutObservables,
      attackTechniqueCount,
      ctiReferenceCount,
      otherTypeCount,
      techniquePercentage: totalObservables > 0 ? Number(((attackTechniqueCount / obsDenom) * 100).toFixed(1)) : 0,
      referencePercentage: totalObservables > 0 ? Number(((ctiReferenceCount / obsDenom) * 100).toFixed(1)) : 0,
      observableTypes: obsTypesMap,
      extractedTechniques: Array.from(techniquesSet).sort(),
      extractedCtiReferences: Array.from(ctiRefSet).sort(),
    };

    const qualityGate: QualityGateAnalytics = {
      meanScore,
      minScore,
      maxScore,
      scoredReportsCount,
      passCount,
      passWithWarningsCount,
      rejectCount,
      legacyUnscoredCount,
      noGateRecordCount,
      nonEmptyPayloadCount,
    };

    return {
      totalReports: total,
      highCount: sevCounts.HIGH,
      criticalCount: sevCounts.CRITICAL,
      mediumCount: sevCounts.MEDIUM,
      lowCount: sevCounts.LOW,
      infoCount: sevCounts.INFO,
      highAndCriticalCount: sevCounts.HIGH + sevCounts.CRITICAL,
      qualityGateRecordsCount: nonEmptyPayloadCount,
      totalObservables,
      reportsWithObservables,
      reportsWithoutObservables,
      severityStats,
      statusStats,
      dailyIngestion,
      ingestionDateRange: dateRangeLabel,
      activeIngestionDays: activeDays,
      peakDailyCount: peakCount,
      qualityGate,
      intelligence,
    };
  });

  return {
    state,
    error,
    allTickets,
    totalExpected,
    analytics,
    fetchCorpusAnalytics,
  };
}
