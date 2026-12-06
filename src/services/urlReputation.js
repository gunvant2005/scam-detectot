import net from 'node:net';
import {
  isInternalHostname,
  isPrivateOrReservedIp,
  isSafeHttpsEndpoint
} from '../utils/endpointValidation.js';

export { isInternalHostname, isPrivateOrReservedIp, isSafeHttpsEndpoint };

const ALLOWED_PROVIDERS = new Set([
  'disabled',
  'google_safe_browsing',
  'virustotal',
  'custom_json'
]);

function hasControlOrWhitespace(str) {
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code <= 32 || code === 127 || /\s/.test(str[i])) {
      return true;
    }
  }
  return false;
}

/**
 * Normalizes and validates a submitted URL purely in memory before any reputation check.
 * Rejects private/internal IPs, localhost, internal hostnames, credentials, and non-HTTP(S) schemes.
 */
export function normalizeUrlForReputation(rawCandidate) {
  if (typeof rawCandidate !== 'string') {
    return { valid: false, reason: 'URL must be a string.' };
  }

  const trimmed = rawCandidate.trim();
  if (!trimmed || trimmed.length > 2048) {
    return { valid: false, reason: 'URL is empty or exceeds maximum length.' };
  }

  if (hasControlOrWhitespace(trimmed)) {
    return { valid: false, reason: 'URL contains whitespace or control characters.' };
  }

  const hasExplicitScheme = /^[a-z][a-z0-9+.-]*:/i.test(trimmed);
  const canonicalScheme = trimmed
    .replace(/^hxxps:\/\//i, 'https://')
    .replace(/^hxxp:\/\//i, 'http://');

  if (hasExplicitScheme && !/^https?:\/\//i.test(canonicalScheme)) {
    return { valid: false, reason: 'Unsupported URI scheme; only http and https are permitted.' };
  }

  const parseTarget = hasExplicitScheme ? canonicalScheme : `https://${canonicalScheme}`;
  const afterScheme = parseTarget.slice(parseTarget.indexOf('://') + 3);
  const authorityEnd = afterScheme.search(/[/?#]/);
  const rawAuthority = authorityEnd >= 0 ? afterScheme.slice(0, authorityEnd) : afterScheme;

  if (
    !rawAuthority ||
    rawAuthority.includes('@') ||
    rawAuthority.includes('\\') ||
    /%40|%5c/i.test(rawAuthority)
  ) {
    return { valid: false, reason: 'URL contains deceptive authority or userinfo syntax.' };
  }

  let parsed;
  try {
    parsed = new URL(parseTarget);
  } catch {
    return { valid: false, reason: 'Invalid URL syntax.' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { valid: false, reason: 'Unsupported protocol.' };
  }

  if (parsed.username || parsed.password) {
    return { valid: false, reason: 'Embedded URL credentials are not permitted.' };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  const hostIpCandidate = hostname.replace(/^\[|\]$/g, '');

  if (net.isIP(hostIpCandidate) !== 0) {
    if (isPrivateOrReservedIp(hostIpCandidate)) {
      return {
        valid: false,
        reason: 'Private, loopback, link-local, or reserved IP addresses are blocked.'
      };
    }
    return {
      valid: false,
      reason: 'Raw IP addresses are not eligible for external URL reputation lookups.'
    };
  }

  if (isInternalHostname(hostname)) {
    return { valid: false, reason: 'Localhost and internal hostnames are blocked.' };
  }

  parsed.hash = '';
  return {
    valid: true,
    normalizedUrl: parsed.href,
    hostname,
    reason: null
  };
}

function mapProviderResult(provider, normalizedUrl, payload) {
  if (provider === 'google_safe_browsing') {
    const matches = Array.isArray(payload?.matches) ? payload.matches : [];
    if (matches.length > 0) {
      const threats = [...new Set(matches.map((m) => String(m.threatType || 'UNSPECIFIED')))];
      return {
        status: 'malicious',
        provider,
        confidence: 'high',
        normalizedUrl,
        rejectedReason: null,
        matchedThreats: threats,
        reason: `Threat intelligence feed reported active threat match (${threats.join(', ')}).`
      };
    }
    return {
      status: 'unknown',
      provider,
      confidence: 'low',
      normalizedUrl,
      rejectedReason: null,
      matchedThreats: [],
      reason:
        'No match found in threat intelligence feed; absence from a feed does not prove the URL is safe.'
    };
  }

  if (provider === 'virustotal') {
    const stats = payload?.data?.attributes?.last_analysis_stats;
    if (!stats || typeof stats !== 'object') {
      return {
        status: 'unknown',
        provider,
        confidence: 'low',
        normalizedUrl,
        rejectedReason: null,
        matchedThreats: [],
        reason: 'URL has no prior reputation verdict in external feed.'
      };
    }
    const malicious = Number(stats.malicious) || 0;
    const suspicious = Number(stats.suspicious) || 0;
    if (malicious >= 2) {
      return {
        status: 'malicious',
        provider,
        confidence: 'high',
        normalizedUrl,
        rejectedReason: null,
        matchedThreats: [`malicious:${malicious}`],
        reason: `Multiple security engines (${malicious}) classified this URL as malicious.`
      };
    }
    if (malicious === 1 || suspicious >= 1) {
      return {
        status: 'suspicious',
        provider,
        confidence: 'medium',
        normalizedUrl,
        rejectedReason: null,
        matchedThreats: [`malicious:${malicious}`, `suspicious:${suspicious}`],
        reason: 'External threat feed flagged suspicious detections on this URL.'
      };
    }
    return {
      status: 'clean',
      provider,
      confidence: 'medium',
      normalizedUrl,
      rejectedReason: null,
      matchedThreats: [],
      reason: 'No detections reported in external feed; treat unfamiliar links with caution anyway.'
    };
  }

  const allowedStates = new Set(['clean', 'unknown', 'suspicious', 'malicious']);
  const rawState = String(payload?.status);
  const state = /** @type {import('../contracts.js').ReputationStatus} */ (
    allowedStates.has(rawState) ? rawState : 'unknown'
  );
  const threats = Array.isArray(payload?.threats)
    ? payload.threats.map((t) => String(t)).slice(0, 5)
    : [];
  /** @type {import('../contracts.js').SignalConfidence} */
  const defaultConfidence =
    state === 'malicious' ? 'high' : state === 'suspicious' || state === 'clean' ? 'medium' : 'low';

  return {
    status: state,
    provider,
    confidence: defaultConfidence,
    normalizedUrl,
    rejectedReason: null,
    matchedThreats: threats,
    reason:
      state === 'malicious'
        ? 'External threat intelligence provider classified this URL as malicious.'
        : state === 'suspicious'
          ? 'External threat intelligence provider classified this URL as suspicious.'
          : state === 'clean'
            ? 'Provider reported clean status; always verify context independently.'
            : 'URL is unknown to the configured threat intelligence provider.'
  };
}

function buildProviderRequest(provider, normalizedUrl, config, signal) {
  if (provider === 'google_safe_browsing') {
    const endpoint =
      config.urlReputationEndpoint || 'https://safebrowsing.googleapis.com/v4/threatMatches:find';
    if (!isSafeHttpsEndpoint(endpoint)) {
      throw new Error('INVALID_PROVIDER_ENDPOINT');
    }
    return {
      endpoint,
      fetchOptions: {
        method: 'POST',
        redirect: /** @type {'manual'} */ ('manual'),
        headers: {
          'Content-Type': 'application/json',
          'X-Goog-Api-Key': config.urlReputationApiKey
        },
        body: JSON.stringify({
          client: { clientId: 'scamshield', clientVersion: '1.0.0' },
          threatInfo: {
            threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE'],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url: normalizedUrl }]
          }
        }),
        signal
      }
    };
  }

  if (provider === 'virustotal') {
    const vtId = Buffer.from(normalizedUrl).toString('base64url');
    const baseEndpoint = config.urlReputationEndpoint || 'https://www.virustotal.com/api/v3/urls';
    if (!isSafeHttpsEndpoint(baseEndpoint)) {
      throw new Error('INVALID_PROVIDER_ENDPOINT');
    }
    return {
      endpoint: `${baseEndpoint.replace(/\/$/, '')}/${vtId}`,
      fetchOptions: {
        method: 'GET',
        redirect: /** @type {'manual'} */ ('manual'),
        headers: {
          'x-apikey': config.urlReputationApiKey
        },
        signal
      }
    };
  }

  const endpoint = config.urlReputationEndpoint || '';
  if (!isSafeHttpsEndpoint(endpoint)) {
    throw new Error('INVALID_PROVIDER_ENDPOINT');
  }
  return {
    endpoint,
    fetchOptions: {
      method: 'POST',
      redirect: /** @type {'manual'} */ ('manual'),
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${config.urlReputationApiKey}`
      },
      body: JSON.stringify({ url: normalizedUrl }),
      signal
    }
  };
}

function isRetryableStatus(status) {
  return status === 429 || status === 502 || status === 503 || status === 504;
}

/**
 * Checks a URL against an optional, env-configured threat-intelligence provider.
 * NEVER fetches or connects to the submitted URL itself, NEVER follows redirects,
 * retries at most once on transient read errors within budget, and falls back safely to `unavailable`.
 * @param {string} rawUrl
 * @param {{ config?: Partial<import('../contracts.js').AppConfig>, fetchFn?: typeof fetch, logger?: object | null, cache?: any }} [options]
 * @returns {Promise<import('../contracts.js').ReputationReport & { checkedAt: string, errorCode?: string | null, cached?: boolean }>}
 */
export async function checkUrlReputation(
  rawUrl,
  { config = {}, fetchFn = fetch, logger = null, cache = null } = {}
) {
  const checkedAt = new Date().toISOString();
  const provider = ALLOWED_PROVIDERS.has(config.urlReputationProvider)
    ? config.urlReputationProvider
    : 'disabled';

  const normalized = normalizeUrlForReputation(rawUrl);
  if (!normalized.valid) {
    logger?.info('url_reputation_skipped', { reasonCode: 'unsafe_or_invalid_url', provider });
    return {
      status: 'unavailable',
      provider,
      confidence: 'none',
      normalizedUrl: null,
      rejectedReason: normalized.reason,
      errorCode: 'UNSAFE_OR_INVALID_URL',
      matchedThreats: [],
      reason: `Skipped external reputation check: ${normalized.reason}`,
      checkedAt
    };
  }

  if (provider === 'disabled' || !config.urlReputationApiKey) {
    return {
      status: 'unavailable',
      provider: provider === 'disabled' ? 'disabled' : provider,
      confidence: 'none',
      normalizedUrl: normalized.normalizedUrl,
      rejectedReason: null,
      errorCode: null,
      matchedThreats: [],
      reason: 'External URL reputation lookup is disabled or unconfigured.',
      checkedAt
    };
  }

  if (cache) {
    const cached = cache.get(provider, normalized.normalizedUrl);
    if (cached) {
      return { ...cached, checkedAt, cached: true };
    }
  }

  const totalTimeoutMs = config.urlReputationTimeoutMs || 4000;
  const maxRetries = Math.max(0, Math.min(2, Number(config.urlReputationMaxRetries ?? 1)));
  const deadlineMs = Date.now() + totalTimeoutMs;
  let lastErrorCode = 'FETCH_ERROR';

  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    const remainingMs = deadlineMs - Date.now();
    if (remainingMs <= 50) {
      lastErrorCode = 'TIMEOUT';
      break;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), remainingMs);

    try {
      const { endpoint, fetchOptions } = buildProviderRequest(
        provider,
        normalized.normalizedUrl,
        config,
        controller.signal
      );

      const response = await fetchFn(endpoint, fetchOptions);
      if (response.status >= 300 && response.status < 400) {
        logger?.warn('url_reputation_redirect_blocked', { provider, statusCode: response.status });
        return {
          status: 'unavailable',
          provider,
          confidence: 'none',
          normalizedUrl: normalized.normalizedUrl,
          rejectedReason: null,
          errorCode: 'REDIRECT_BLOCKED',
          matchedThreats: [],
          reason: 'Reputation provider response redirected and was safely rejected.',
          checkedAt
        };
      }

      if (!response.ok) {
        if (
          attempt < maxRetries &&
          isRetryableStatus(response.status) &&
          deadlineMs - Date.now() > 150
        ) {
          lastErrorCode = 'HTTP_ERROR';
          await new Promise((resolve) => setTimeout(resolve, 25));
          continue;
        }
        logger?.warn('url_reputation_http_error', { provider, statusCode: response.status });
        return {
          status: 'unavailable',
          provider,
          confidence: 'none',
          normalizedUrl: normalized.normalizedUrl,
          rejectedReason: null,
          errorCode: 'HTTP_ERROR',
          matchedThreats: [],
          reason: 'External reputation provider is temporarily unavailable.',
          checkedAt
        };
      }

      const payload = await response.json();
      const mapped = mapProviderResult(provider, normalized.normalizedUrl, payload);
      const finalReport = {
        ...mapped,
        status: /** @type {import('../contracts.js').ReputationStatus} */ (mapped.status),
        confidence: /** @type {import('../contracts.js').SignalConfidence} */ (mapped.confidence),
        errorCode: null,
        checkedAt
      };
      cache?.set(provider, normalized.normalizedUrl, finalReport);
      logger?.info('url_reputation_checked', { provider, status: mapped.status });
      return finalReport;
    } catch (err) {
      if (err?.message === 'INVALID_PROVIDER_ENDPOINT') {
        lastErrorCode = 'INVALID_ENDPOINT';
        break;
      }
      lastErrorCode = err?.name === 'AbortError' ? 'TIMEOUT' : 'FETCH_ERROR';
      if (attempt < maxRetries && deadlineMs - Date.now() > 150) {
        await new Promise((resolve) => setTimeout(resolve, 25));
        continue;
      }
      break;
    } finally {
      clearTimeout(timer);
    }
  }

  logger?.warn('url_reputation_failed', { provider, errorCode: lastErrorCode });
  return {
    status: 'unavailable',
    provider,
    confidence: 'none',
    normalizedUrl: normalized.normalizedUrl,
    rejectedReason: null,
    errorCode: lastErrorCode,
    matchedThreats: [],
    reason: 'External reputation lookup timed out or failed; falling back to local analysis.',
    checkedAt
  };
}
