import crypto from 'node:crypto';
import { REPUTATION_CACHE_CONFIG } from '../engine/riskConfig.js';

/**
 * Bounded short-TTL cache storing strictly non-sensitive reputation verdict metadata
 * keyed by SHA-256 hash of provider + normalized public URL.
 * Never caches failed/unavailable states or raw user submission content.
 */
export function createReputationCache({
  maxEntries = REPUTATION_CACHE_CONFIG.maxEntries,
  ttlMs = REPUTATION_CACHE_CONFIG.ttlMs
} = {}) {
  const entries = new Map();

  function buildKey(provider, normalizedUrl) {
    return crypto.createHash('sha256').update(`${provider}:${normalizedUrl}`).digest('hex');
  }

  function pruneExpired(now) {
    for (const [key, entry] of entries.entries()) {
      if (now >= entry.expiresAt) {
        entries.delete(key);
      }
    }
  }

  return {
    get(provider, normalizedUrl, now = Date.now()) {
      const key = buildKey(provider, normalizedUrl);
      const entry = entries.get(key);
      if (!entry) return null;
      if (now >= entry.expiresAt) {
        entries.delete(key);
        return null;
      }
      return { ...entry.value };
    },

    set(provider, normalizedUrl, report, now = Date.now()) {
      if (!report || report.status === 'unavailable') {
        return;
      }
      if (entries.size >= maxEntries) {
        pruneExpired(now);
        if (entries.size >= maxEntries) {
          const oldestKey = entries.keys().next().value;
          if (oldestKey) entries.delete(oldestKey);
        }
      }

      const key = buildKey(provider, normalizedUrl);
      entries.set(key, {
        expiresAt: now + ttlMs,
        value: {
          status: report.status,
          provider: report.provider,
          confidence: report.confidence,
          normalizedUrl: report.normalizedUrl,
          rejectedReason: null,
          matchedThreats: [...(report.matchedThreats || [])],
          reason: report.reason,
          errorCode: null
        }
      });
    },

    size() {
      return entries.size;
    }
  };
}
