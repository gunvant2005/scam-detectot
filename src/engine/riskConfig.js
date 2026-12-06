/**
 * Centralized risk scoring configuration: severity weights, score thresholds,
 * multi-tactic synergy bonuses, and external reputation score floors.
 */

export const SCORE_LIMITS = Object.freeze({
  min: 0,
  max: 100
});

export const SCORE_THRESHOLDS = Object.freeze({
  highRisk: 65,
  caution: 30
});

export const SEVERITY_WEIGHTS = Object.freeze({
  low: 12,
  medium: 22,
  high: 36,
  critical: 48
});

export const VISUAL_SEVERITY_WEIGHTS = Object.freeze({
  low: 8,
  medium: 15,
  high: 24,
  critical: 34,
  maxTotalBoost: 45
});

export const URL_SECONDARY_SIGNAL_MULTIPLIER = 0.55;

export const COMPOUND_TACTIC_BONUSES = Object.freeze({
  twoDistinctTactics: 8,
  threeOrMoreTactics: 14
});

export const TECHNICAL_HIGH_RISK_FLOOR = 68;
export const TRUSTED_ALERT_SCORE_CAP = 15;

export const REPUTATION_SCORE_FLOORS = Object.freeze({
  maliciousAdd: 35,
  maliciousMinFloor: 85,
  suspiciousAdd: 20,
  suspiciousMinFloor: 55
});

export const REPUTATION_CACHE_CONFIG = Object.freeze({
  maxEntries: 500,
  ttlMs: 5 * 60 * 1000
});
