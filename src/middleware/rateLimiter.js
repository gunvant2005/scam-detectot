/**
 * Fixed-window per-client rate limiter with a pluggable store interface.
 *
 * Production placeholder note:
 * Replace the default InMemoryRateLimitStore with a Redis/distributed store
 * implementing `{ increment(key, windowMs): Promise<{ count, resetAt }> }`
 * when scaling across multiple application instances.
 */

const MAX_TRACKED_CLIENTS = 10_000;

export class InMemoryRateLimitStore {
  constructor() {
    this.buckets = new Map();
  }

  increment(key, windowMs, now = Date.now()) {
    if (this.buckets.size > MAX_TRACKED_CLIENTS) {
      this.prune(now);
    }

    const existing = this.buckets.get(key);
    if (!existing || now >= existing.resetAt) {
      const fresh = { count: 1, resetAt: now + windowMs };
      this.buckets.set(key, fresh);
      return fresh;
    }

    existing.count += 1;
    return existing;
  }

  prune(now = Date.now()) {
    for (const [key, entry] of this.buckets.entries()) {
      if (now >= entry.resetAt) {
        this.buckets.delete(key);
      }
    }
  }
}

/**
 * Derives a client identifier safely without trusting spoofable forwarding headers
 * unless TRUST_PROXY=true (or running behind Vercel's sanitized edge proxy).
 * @param {import('node:http').IncomingMessage} req
 * @returns {string}
 */
export function getClientIdentifier(req) {
  if (process.env.TRUST_PROXY === 'true' || process.env.VERCEL === '1') {
    const vercelIp = String(req.headers['x-vercel-forwarded-for'] || '')
      .split(',')[0]
      .trim();
    if (vercelIp) {
      return vercelIp;
    }
    const forwarded = String(req.headers['x-forwarded-for'] || '')
      .split(',')[0]
      .trim();
    if (forwarded) {
      return forwarded;
    }
  }
  return req.socket?.remoteAddress || 'unknown';
}

export function createRateLimiter({
  windowMs = 60_000,
  maxRequests = 30,
  store = new InMemoryRateLimitStore()
} = {}) {
  return function checkRateLimit(req, res, now = Date.now()) {
    const clientKey = getClientIdentifier(req);
    const bucket = store.increment(clientKey, windowMs, now);
    const remaining = Math.max(0, maxRequests - bucket.count);
    const resetSeconds = Math.max(1, Math.ceil((bucket.resetAt - now) / 1000));

    res.setHeader('X-RateLimit-Limit', String(maxRequests));
    res.setHeader('X-RateLimit-Remaining', String(remaining));
    res.setHeader('X-RateLimit-Reset', String(resetSeconds));

    if (bucket.count > maxRequests) {
      res.setHeader('Retry-After', String(resetSeconds));
      return { allowed: false, retryAfterSeconds: resetSeconds };
    }

    return { allowed: true, remaining, retryAfterSeconds: 0 };
  };
}
