/**
 * In-memory anonymized telemetry counter and latency store.
 * Stores strictly aggregate operational counts and bounded duration distributionsâ€”
 * never raw submitted messages, URLs, or client IPs.
 */

/**
 * Creates a fixed-capacity rolling duration window (no dynamic allocations past capacity).
 * @param {number} [maxSamples=250]
 */
function createLatencyTracker(maxSamples = 250) {
  const samples = [];
  let cursor = 0;

  return {
    record(durationMs) {
      if (typeof durationMs !== 'number' || !Number.isFinite(durationMs) || durationMs < 0) {
        return;
      }
      const rounded = Number(durationMs.toFixed(2));
      if (samples.length < maxSamples) {
        samples.push(rounded);
      } else {
        samples[cursor] = rounded;
        cursor = (cursor + 1) % maxSamples;
      }
    },

    /** @returns {import('../contracts.js').LatencySummary} */
    summary() {
      const count = samples.length;
      if (count === 0) {
        return { count: 0, avgMs: 0, p95Ms: 0, maxMs: 0 };
      }
      const sorted = [...samples].sort((a, b) => a - b);
      const sum = sorted.reduce((acc, v) => acc + v, 0);
      const p95Index = Math.min(count - 1, Math.floor(count * 0.95));
      return {
        count,
        avgMs: Number((sum / count).toFixed(2)),
        p95Ms: sorted[p95Index],
        maxMs: sorted[count - 1]
      };
    }
  };
}

/**
 * Creates ScamShield's anonymized telemetry metrics store.
 */
export function createMetricsStore() {
  const startedAt = new Date().toISOString();
  const apiLatency = createLatencyTracker();
  const analysisLatency = createLatencyTracker();
  const localEngineLatency = createLatencyTracker();

  const state = {
    assessments: {
      total: 0,
      byCategory: {
        lowSignals: 0,
        caution: 0,
        highRisk: 0
      },
      byInputType: {
        message: 0,
        email: 0,
        url: 0,
        offer: 0,
        social_engineering: 0
      }
    },
    analysisModes: {
      localRules: 0,
      hybridAi: 0,
      localFallback: 0
    },
    reputation: {
      totalLookups: 0,
      byStatus: {
        unavailable: 0,
        unknown: 0,
        clean: 0,
        suspicious: 0,
        malicious: 0
      },
      timeouts: 0,
      errors: 0,
      blockedUnsafeUrls: 0
    },
    feedback: {
      total: 0,
      helpful: 0,
      falsePositive: 0,
      falseNegative: 0,
      withContentOptIn: 0,
      moderationRejected: 0
    },
    images: {
      total: 0,
      completedOcr: 0,
      fallbackOrUnavailable: 0,
      rejected: 0,
      visualSignalsDetected: 0
    },
    errors: {
      totalApiRequests: 0,
      validation4xx: 0,
      rateLimited429: 0,
      internal5xx: 0
    }
  };

  return {
    /**
     * Records an API response latency sample for aggregate telemetry.
     * @param {{ durationMs: number }} params
     */
    recordApiLatency({ durationMs }) {
      state.errors.totalApiRequests += 1;
      apiLatency.record(durationMs);
    },

    /**
     * Records anonymized assessment outcome counts and analysis durations.
     * @param {{ inputType: string, category: string, analysisMode: string, analysisDurationMs?: number, localDurationMs?: number }} params
     */
    recordAssessment({ inputType, category, analysisMode, analysisDurationMs, localDurationMs }) {
      state.assessments.total += 1;
      if (category === 'High risk') state.assessments.byCategory.highRisk += 1;
      else if (category === 'Caution') state.assessments.byCategory.caution += 1;
      else state.assessments.byCategory.lowSignals += 1;

      if (Object.hasOwn(state.assessments.byInputType, inputType)) {
        state.assessments.byInputType[inputType] += 1;
      }

      if (analysisMode === 'hybrid_ai') state.analysisModes.hybridAi += 1;
      else if (analysisMode === 'local_fallback') state.analysisModes.localFallback += 1;
      else state.analysisModes.localRules += 1;

      analysisLatency.record(analysisDurationMs);
      localEngineLatency.record(localDurationMs);
    },

    /**
     * Records anonymized external URL reputation outcome counts.
     * @param {{ status: string, errorType?: string | null, blockedUnsafe?: boolean }} params
     */
    recordReputationCheck({ status, errorType = null, blockedUnsafe = false }) {
      state.reputation.totalLookups += 1;
      if (Object.hasOwn(state.reputation.byStatus, status)) {
        state.reputation.byStatus[status] += 1;
      }
      if (errorType === 'TIMEOUT') state.reputation.timeouts += 1;
      else if (errorType) state.reputation.errors += 1;
      if (blockedUnsafe) state.reputation.blockedUnsafeUrls += 1;
    },

    /**
     * Records feedback outcome counts without message payloads.
     * @param {{ rating?: string, contentIncluded?: boolean, rejected?: boolean }} params
     */
    recordFeedback({ rating, contentIncluded = false, rejected = false }) {
      if (rejected) {
        state.feedback.moderationRejected += 1;
        return;
      }
      state.feedback.total += 1;
      if (rating === 'helpful') state.feedback.helpful += 1;
      else if (rating === 'false_positive') state.feedback.falsePositive += 1;
      else if (rating === 'false_negative') state.feedback.falseNegative += 1;

      if (contentIncluded) {
        state.feedback.withContentOptIn += 1;
      }
    },

    /**
     * Records error status bucket directly when API finishing is handled explicitly.
     * @param {number} statusCode
     */
    recordError(statusCode) {
      if (statusCode === 429) state.errors.rateLimited429 += 1;
      else if (statusCode >= 500) state.errors.internal5xx += 1;
      else if (statusCode >= 400) state.errors.validation4xx += 1;
    },

    /**
     * Records screenshot upload/OCR operational metrics.
     * @param {{ ocrStatus?: string, visualSignalsCount?: number, rejected?: boolean }} params
     */
    recordImageAnalysis({ ocrStatus, visualSignalsCount = 0, rejected = false }) {
      if (rejected) {
        state.images.rejected += 1;
        return;
      }
      state.images.total += 1;
      if (ocrStatus === 'completed') state.images.completedOcr += 1;
      else state.images.fallbackOrUnavailable += 1;
      state.images.visualSignalsDetected += Number(visualSignalsCount) || 0;
    },

    /**
     * Returns a snapshot of anonymized operational telemetry.
     * @returns {import('../contracts.js').MetricsSnapshot}
     */
    getSnapshot() {
      const aiAttempts = state.analysisModes.hybridAi + state.analysisModes.localFallback;
      const aiFallbackRate =
        aiAttempts > 0 ? Number((state.analysisModes.localFallback / aiAttempts).toFixed(4)) : 0;
      const reputationFailures = state.reputation.timeouts + state.reputation.errors;
      const reputationFailureRate =
        state.reputation.totalLookups > 0
          ? Number((reputationFailures / state.reputation.totalLookups).toFixed(4))
          : 0;
      const totalErrorCount =
        state.errors.validation4xx + state.errors.rateLimited429 + state.errors.internal5xx;
      const errorRate =
        state.errors.totalApiRequests > 0
          ? Number((totalErrorCount / state.errors.totalApiRequests).toFixed(4))
          : 0;

      const feedbackTotal = state.feedback.total;
      const falsePositiveRate =
        feedbackTotal > 0 ? Number((state.feedback.falsePositive / feedbackTotal).toFixed(4)) : 0;
      const falseNegativeRate =
        feedbackTotal > 0 ? Number((state.feedback.falseNegative / feedbackTotal).toFixed(4)) : 0;

      return {
        startedAt,
        assessments: {
          ...state.assessments,
          byCategory: { ...state.assessments.byCategory },
          byInputType: { ...state.assessments.byInputType }
        },
        analysisModes: {
          ...state.analysisModes,
          aiFallbackRate
        },
        reputation: {
          ...state.reputation,
          byStatus: { ...state.reputation.byStatus },
          failureRate: reputationFailureRate
        },
        feedback: {
          ...state.feedback,
          falsePositiveRate,
          falseNegativeRate
        },
        images: { ...state.images },
        errors: {
          ...state.errors,
          errorRate
        },
        latency: {
          apiMs: apiLatency.summary(),
          analysisMs: analysisLatency.summary(),
          localEngineMs: localEngineLatency.summary()
        }
      };
    }
  };
}
