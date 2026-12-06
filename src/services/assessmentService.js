import { assessContentLocally, categorizeScore } from '../engine/riskEngine.js';
import {
  REPUTATION_SCORE_FLOORS,
  SCORE_LIMITS,
  VISUAL_SEVERITY_WEIGHTS
} from '../engine/riskConfig.js';
import { buildRecommendations } from '../engine/recommendations.js';
import { defangUrl } from '../utils/security.js';
import { checkUrlReputation } from './urlReputation.js';
import { assessWithOptionalAi } from './aiAnalyzer.js';

const MAX_REPUTATION_URLS = 3;

function computeOverallReputationStatus(reports, provider) {
  if (reports.length === 0) {
    return provider === 'disabled' ? 'unavailable' : 'not_applicable';
  }
  if (reports.some((r) => r.status === 'malicious')) return 'malicious';
  if (reports.some((r) => r.status === 'suspicious')) return 'suspicious';
  if (reports.some((r) => r.status === 'clean')) return 'clean';
  if (reports.some((r) => r.status === 'unknown')) return 'unknown';
  return 'unavailable';
}

function buildReputationSignals(reports) {
  const repSignals = [];
  for (const report of reports) {
    if (report.status === 'malicious') {
      repSignals.push({
        title: `Threat intelligence match: ${report.defangedUrl}`,
        whyRisky: `${report.reason} External threat feeds corroborate malicious activity on this URL.`,
        severity: 'critical',
        category: 'url_reputation',
        source: 'url_reputation',
        confidence: report.confidence
      });
    } else if (report.status === 'suspicious') {
      repSignals.push({
        title: `External reputation warning: ${report.defangedUrl}`,
        whyRisky: `${report.reason} Verify through independent channels rather than opening this URL.`,
        severity: 'high',
        category: 'url_reputation',
        source: 'url_reputation',
        confidence: report.confidence
      });
    }
  }
  return repSignals;
}

/**
 * Full server-side assessment pipeline:
 * 1. Deterministic local rule & lexical URL engine
 * 2. Optional SSRF-safe external URL reputation lookup (never visits the URL itself)
 * 3. Optional prompt-injection-hardened AI contextual analysis
 *
 * Neither reputation failures/unknowns nor AI outputs can lower local deterministic scores.
 * @param {{ content: string, inputType?: import('../contracts.js').InputType, visualSignals?: Array<object>, config?: Partial<import('../contracts.js').AppConfig>, fetchFn?: typeof fetch, logger?: object | null, metrics?: any, reputationCache?: object | null }} params
 * @returns {Promise<import('../contracts.js').AssessmentResult>}
 */
export async function assessSubmission({
  content,
  inputType = 'message',
  visualSignals = [],
  config = {},
  fetchFn = fetch,
  logger = null,
  metrics = null,
  reputationCache = null
}) {
  const totalStartMs = performance.now();
  const localStartMs = performance.now();
  const localResult = assessContentLocally({ content, inputType });
  const localDurationMs = performance.now() - localStartMs;
  // Reuse candidate URLs extracted during localResult to avoid duplicate regex scanning.
  const rawCandidates = (localResult.rawCandidates || []).slice(0, MAX_REPUTATION_URLS);

  const repResults = await Promise.all(
    rawCandidates.map(async (rawUrl) => {
      const rep = await checkUrlReputation(rawUrl, {
        config,
        fetchFn,
        logger,
        cache: reputationCache
      });
      metrics?.recordReputationCheck({
        status: rep.status,
        errorType: rep.errorCode === 'UNSAFE_OR_INVALID_URL' ? null : rep.errorCode,
        blockedUnsafe: Boolean(rep.rejectedReason)
      });
      return {
        defangedUrl: defangUrl(rep.normalizedUrl || rawUrl),
        status: rep.status,
        provider: rep.provider,
        confidence: rep.confidence,
        reason: rep.reason,
        matchedThreats: rep.matchedThreats,
        rejectedReason: rep.rejectedReason
      };
    })
  );

  const reputationSignals = buildReputationSignals(repResults);
  const overallReputationStatus = computeOverallReputationStatus(
    repResults,
    config.urlReputationProvider || 'disabled'
  );

  const safeVisualSignals = Array.isArray(visualSignals) ? visualSignals : [];
  let visualBoost = 0;
  for (const vs of safeVisualSignals) {
    visualBoost += VISUAL_SEVERITY_WEIGHTS[vs.severity] ?? VISUAL_SEVERITY_WEIGHTS.medium;
  }

  let mergedScore = localResult.score;
  if (overallReputationStatus === 'malicious') {
    mergedScore = Math.min(
      SCORE_LIMITS.max,
      Math.max(
        localResult.score + REPUTATION_SCORE_FLOORS.maliciousAdd,
        REPUTATION_SCORE_FLOORS.maliciousMinFloor
      )
    );
  } else if (overallReputationStatus === 'suspicious') {
    mergedScore = Math.min(
      SCORE_LIMITS.max,
      Math.max(
        localResult.score + REPUTATION_SCORE_FLOORS.suspiciousAdd,
        REPUTATION_SCORE_FLOORS.suspiciousMinFloor
      )
    );
  }
  if (visualBoost > 0) {
    mergedScore = Math.min(
      SCORE_LIMITS.max,
      mergedScore + Math.min(VISUAL_SEVERITY_WEIGHTS.maxTotalBoost, visualBoost)
    );
  }
  // Never lower localResult.score on clean, unknown, or unavailable reputation states.
  const mergedCategory = categorizeScore(mergedScore);

  const detectedCategories = new Set([
    ...localResult.localSignals.map((s) => s.category),
    ...(reputationSignals.length > 0 ? ['suspicious_url'] : []),
    ...(safeVisualSignals.some((v) => v.tactic === 'payment_qr_code')
      ? ['suspicious_payment']
      : []),
    ...(safeVisualSignals.some(
      (v) => v.tactic === 'impersonation' || v.tactic === 'fake_brand_logo'
    )
      ? ['impersonation']
      : []),
    ...(safeVisualSignals.some((v) => v.tactic === 'suspicious_visual_link')
      ? ['suspicious_url']
      : [])
  ]);

  const mergedRecommendations =
    reputationSignals.length > 0 || safeVisualSignals.length > 0
      ? buildRecommendations({
          category: mergedCategory,
          detectedCategories,
          inputType,
          hasUntrustedUrl: true
        })
      : localResult.recommendations;

  let mergedExplanation = localResult.explanation;
  if (overallReputationStatus === 'malicious') {
    mergedExplanation = `External threat-intelligence feeds flagged a submitted URL as malicious alongside local analysis. Treat this content as high risk and do not interact with it. Score: ${mergedScore}/100.`;
  } else if (overallReputationStatus === 'suspicious' && mergedScore > localResult.score) {
    mergedExplanation = `External URL reputation checks flagged suspicious activity on a submitted URL. Score: ${mergedScore}/100 (${mergedCategory}).`;
  } else if (safeVisualSignals.length > 0 && mergedScore > localResult.score) {
    mergedExplanation = `Visual screenshot indicators combined with extracted text show suspicious scam tactics (${mergedCategory}). Image analysis cannot confirm authenticityâ€”verify independently. Score: ${mergedScore}/100.`;
  }

  const preAiResult = {
    ...localResult,
    score: mergedScore,
    category: mergedCategory,
    explanation: mergedExplanation,
    signals: [...localResult.localSignals, ...reputationSignals, ...safeVisualSignals],
    localSignals: localResult.localSignals,
    reputationSignals,
    visualSignals: safeVisualSignals,
    recommendations: mergedRecommendations,
    reputationSummary: {
      provider: config.urlReputationProvider || 'disabled',
      overallStatus: overallReputationStatus,
      checkedCount: repResults.length,
      reports: repResults,
      safetyNote:
        'An "unknown", "unavailable", or "clean" reputation result never guarantees a link is safe.'
    }
  };

  const finalResult = await assessWithOptionalAi({
    content,
    inputType,
    localResult: preAiResult,
    config,
    fetchFn
  });

  const analysisDurationMs = performance.now() - totalStartMs;
  metrics?.recordAssessment({
    inputType,
    category: finalResult.category,
    analysisMode: finalResult.analysisMode,
    analysisDurationMs,
    localDurationMs
  });

  // Remove internal candidate lists before returning API response
  const { rawCandidates: _unusedRaw, ...cleanResult } = finalResult;
  return /** @type {import('../contracts.js').AssessmentResult} */ (cleanResult);
}
