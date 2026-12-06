import { analyzeUrlsInText } from './urlAnalyzer.js';
import { TEXT_RULES, evaluateImpersonationRule } from './rules.js';
import { buildRecommendations } from './recommendations.js';
import {
  COMPOUND_TACTIC_BONUSES,
  SCORE_LIMITS,
  SCORE_THRESHOLDS,
  SEVERITY_WEIGHTS,
  TECHNICAL_HIGH_RISK_FLOOR,
  TRUSTED_ALERT_SCORE_CAP,
  URL_SECONDARY_SIGNAL_MULTIPLIER
} from './riskConfig.js';
import { detectSensitiveDataWarning, sanitizeControlChars } from '../utils/security.js';

export const ASSESSMENT_DISCLAIMER =
  'This is an automated risk assessment, not confirmed proof. A High risk or Caution verdict indicates suspicious patterns commonly seen in scamsâ€”not definitive proofâ€”and Low signals does not guarantee safety. Always verify through trusted independent channels.';

function mapSeverityToConfidence(severity) {
  if (severity === 'critical' || severity === 'high') return 'high';
  if (severity === 'medium') return 'medium';
  return 'low';
}

/**
 * Categorizes a 0-100 risk score into Low signals, Caution, or High risk.
 * @param {number} score
 * @returns {import('../contracts.js').VerdictCategory}
 */
export function categorizeScore(score) {
  if (score >= SCORE_THRESHOLDS.highRisk) return 'High risk';
  if (score >= SCORE_THRESHOLDS.caution) return 'Caution';
  return 'Low signals';
}

function splitSentences(text) {
  return text.split(/(?<=[.!?])\s+|\r?\n/).filter(Boolean);
}

function findMatchedSentence(sentences, patterns) {
  for (const sentence of sentences) {
    if (patterns.some((pattern) => pattern.test(sentence))) {
      return sentence;
    }
  }
  return null;
}

function buildSummary({ category, score, signals, urlReport, inputType }) {
  if (signals.length === 0) {
    if (urlReport.hasTrustedUrlOnly) {
      return `No common scam tactics were detected, and the referenced domain matches a known official domain. Score: ${score}/100 (${category}).`;
    }
    if (inputType === 'url' && urlReport.inspectedUrls.length === 0) {
      return `No clear high-risk scam patterns were detected in the submitted text. Score: ${score}/100 (${category}).`;
    }
    return `No strong scam indicators were detected by the local rule engine, though unfamiliar requests should still be verified independently. Score: ${score}/100 (${category}).`;
  }

  const topTitles = signals.slice(0, 3).map((s) => s.title.toLowerCase());
  const joinList =
    topTitles.length === 1
      ? topTitles[0]
      : `${topTitles.slice(0, -1).join(', ')}, and ${topTitles.at(-1)}`;

  if (category === 'High risk') {
    return `Strong suspicious scam indicators were detected (${joinList}). Treat this ${inputType.replace('_', ' ')} as suspicious and high riskâ€”verify independently rather than acting on its instructions. Score: ${score}/100.`;
  }
  if (category === 'Caution') {
    return `Several suspicious patterns appeared (${joinList}). This is not confirmed proof of a scam, so verify independently before acting. Score: ${score}/100.`;
  }
  return `Only minor signals were detected (${joinList}). Continue exercising normal caution before interacting. Score: ${score}/100.`;
}

/**
 * Assesses submitted suspicious content locally without network requests or persistence.
 * @param {{ content: string, inputType?: import('../contracts.js').InputType }} params
 * @returns {import('../contracts.js').LocalAssessmentResult}
 */
export function assessContentLocally({ content, inputType = 'message' }) {
  const cleanText = sanitizeControlChars(content).trim();
  const sentences = splitSentences(cleanText);

  const urlReport = analyzeUrlsInText(cleanText, inputType);
  const signals = [...urlReport.signals];
  const detectedCategories = new Set(signals.map((s) => s.category));

  for (const rule of TEXT_RULES) {
    const matchedSentence = findMatchedSentence(sentences, rule.patterns);
    const fullMatch = rule.patterns.some((pattern) => pattern.test(cleanText));
    if (!matchedSentence && !fullMatch) {
      continue;
    }
    if (typeof rule.guard === 'function' && !rule.guard(cleanText, matchedSentence || '')) {
      continue;
    }
    detectedCategories.add(rule.category);
    signals.push({
      id: rule.id,
      category: rule.category,
      title: rule.title,
      whyRisky: rule.whyRisky,
      severity: rule.severity
    });
  }

  const impersonationSignal = evaluateImpersonationRule(cleanText, {
    detectedCategories,
    urlReport
  });
  if (impersonationSignal) {
    detectedCategories.add(impersonationSignal.category);
    signals.push(impersonationSignal);
  }

  // Calculate bounded 0-100 risk score with diminishing returns per URL-only secondary attribute
  // and compound synergy bonus when multiple distinct scam tactics combine.
  let rawScore = 0;
  let urlSignalCount = 0;
  for (const signal of signals) {
    const baseWeight = SEVERITY_WEIGHTS[signal.severity] ?? SEVERITY_WEIGHTS.low;
    if (signal.category === 'suspicious_url') {
      urlSignalCount += 1;
      rawScore +=
        urlSignalCount === 1
          ? baseWeight
          : Math.round(baseWeight * URL_SECONDARY_SIGNAL_MULTIPLIER);
    } else {
      rawScore += baseWeight;
    }
  }

  const distinctTactics = detectedCategories.size;
  if (distinctTactics >= 3) {
    rawScore += COMPOUND_TACTIC_BONUSES.threeOrMoreTactics;
  } else if (distinctTactics === 2) {
    rawScore += COMPOUND_TACTIC_BONUSES.twoDistinctTactics;
  }

  // Raw IP, lookalike, Punycode, @-userinfo, or dangerous non-web URI schemes are strong technical indicators;
  // combined with sensitive paths or standalone URL mode they warrant High risk.
  const hasStrongTechnicalUrlSignal = signals.some((s) =>
    [
      'url_raw_ip',
      'url_lookalike_domain',
      'url_punycode_homoglyph',
      'url_userinfo_at',
      'url_dangerous_scheme'
    ].includes(s.id)
  );
  if (hasStrongTechnicalUrlSignal && rawScore < SCORE_THRESHOLDS.highRisk) {
    if (signals.length >= 2 || inputType === 'url') {
      rawScore = Math.max(rawScore, TECHNICAL_HIGH_RISK_FLOOR);
    }
  }

  // Informational security alerts that link exclusively to an official trusted domain
  // without any credential/payment/secrecy traps should remain Low signals.
  if (urlReport.hasTrustedUrlOnly && signals.length === 1 && signals[0].id === 'urgency_threats') {
    rawScore = Math.min(rawScore, TRUSTED_ALERT_SCORE_CAP);
  }

  const score = Math.max(SCORE_LIMITS.min, Math.min(SCORE_LIMITS.max, Math.round(rawScore)));
  const category = categorizeScore(score);

  const recommendations = buildRecommendations({
    category,
    detectedCategories,
    inputType,
    hasUntrustedUrl: urlReport.hasUntrustedUrl
  });

  const sensitiveDataWarning = detectSensitiveDataWarning(cleanText);
  const explanation = buildSummary({
    category,
    score,
    signals,
    urlReport,
    inputType
  });

  /** @type {import('../contracts.js').AssessmentSignal[]} */
  const normalizedSignals = signals.map(
    ({ title, whyRisky, severity, category: signalCategory }) => ({
      title,
      whyRisky,
      severity: /** @type {import('../contracts.js').SignalSeverity} */ (severity),
      category: signalCategory,
      source: 'local_rules',
      confidence: mapSeverityToConfidence(severity)
    })
  );

  return {
    score,
    category,
    explanation,
    disclaimer: ASSESSMENT_DISCLAIMER,
    signals: normalizedSignals,
    localSignals: normalizedSignals,
    reputationSignals: [],
    recommendations,
    inspectedUrls: urlReport.inspectedUrls,
    rawCandidates: urlReport.rawCandidates,
    sensitiveDataWarning,
    analysisMode: 'local_rules',
    aiUsed: false
  };
}
