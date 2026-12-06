import crypto from 'node:crypto';
import { redactSensitiveText } from '../utils/security.js';
import { ValidationError } from './validateInput.js';

const SCRIPT_INJECTION_PATTERN = /<\s*script\b|javascript:|onerror\s*=|onload\s*=/i;
const URL_LINK_BURST_PATTERN = /https?:\/\/[^\s]+/gi;

/**
 * Moderates opted-in feedback submissions against spam floods, script injection,
 * and accidental credential disclosure before any optional server handler receives them.
 * Never publishes feedback into any public scam database.
 */
export function createFeedbackModerator({ burstWindowMs = 60_000, maxSameBurst = 3 } = {}) {
  const recentFingerprints = new Map();

  function pruneOld(now) {
    for (const [key, entry] of recentFingerprints.entries()) {
      if (now >= entry.resetAt) {
        recentFingerprints.delete(key);
      }
    }
  }

  return function moderateFeedback(validatedFeedback, clientKey = 'unknown', now = Date.now()) {
    if (recentFingerprints.size > 5000) {
      pruneOld(now);
    }

    const fingerprintInput = `${clientKey}:${validatedFeedback.rating}:${validatedFeedback.category}:${validatedFeedback.score}`;
    const fingerprint = crypto
      .createHash('sha256')
      .update(fingerprintInput)
      .digest('hex')
      .slice(0, 24);
    const existing = recentFingerprints.get(fingerprint);

    if (existing && now < existing.resetAt) {
      if (existing.count >= maxSameBurst) {
        throw new ValidationError(
          'Duplicate feedback submission throttled. Thank you—your earlier feedback was already recorded.',
          429,
          'FEEDBACK_DUPLICATE_BURST'
        );
      }
      existing.count += 1;
    } else {
      recentFingerprints.set(fingerprint, { count: 1, resetAt: now + burstWindowMs });
    }

    let sanitizedContent = null;
    let moderationNote = 'metadata_only';

    if (validatedFeedback.contentIncluded && validatedFeedback.content) {
      const raw = validatedFeedback.content;
      if (SCRIPT_INJECTION_PATTERN.test(raw)) {
        throw new ValidationError(
          'Opted-in feedback text was rejected by automated moderation because it contains script-like markup.',
          400,
          'FEEDBACK_MODERATION_REJECTED'
        );
      }

      const urlMatches = raw.match(URL_LINK_BURST_PATTERN) || [];
      if (urlMatches.length > 5) {
        throw new ValidationError(
          'Opted-in feedback text exceeded link-spam moderation limits (max 5 URLs).',
          400,
          'FEEDBACK_LINK_SPAM'
        );
      }

      // Redact any accidental payment card/account numbers or labeled secrets before passing onward.
      sanitizedContent = redactSensitiveText(raw);
      moderationNote = sanitizedContent !== raw ? 'redacted_for_privacy' : 'moderated_clean';
    }

    return {
      ...validatedFeedback,
      content: sanitizedContent,
      moderationNote,
      publiclyListed: false
    };
  };
}
