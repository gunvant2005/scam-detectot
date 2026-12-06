import { loadLocalEnv } from './env.js';
import { isSafeHttpsEndpoint } from './utils/endpointValidation.js';

loadLocalEnv();

const ALLOWED_REPUTATION_PROVIDERS = new Set([
  'disabled',
  'google_safe_browsing',
  'virustotal',
  'custom_json'
]);

function parsePositiveInt(rawValue, fallback, { min = 1, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (rawValue === undefined || rawValue === '') {
    return fallback;
  }
  const parsed = Number.parseInt(String(rawValue), 10);
  if (!Number.isFinite(parsed) || parsed < min || parsed > max) {
    return fallback;
  }
  return parsed;
}

function parseBoolean(rawValue, fallback) {
  if (rawValue === undefined || rawValue === '') return fallback;
  const normalized = String(rawValue).trim().toLowerCase();
  if (normalized === 'true' || normalized === '1') return true;
  if (normalized === 'false' || normalized === '0') return false;
  return fallback;
}

/**
 * Validates environment variable configuration at startup without leaking secret values.
 * @param {Record<string, string | undefined>} [env=process.env]
 * @returns {import('./contracts.js').EnvValidationResult}
 */
export function validateEnvConfig(env = process.env) {
  const errors = [];
  const warnings = [];

  if (env.PORT !== undefined && env.PORT !== '') {
    const portNum = Number.parseInt(String(env.PORT), 10);
    if (!Number.isFinite(portNum) || portNum < 1 || portNum > 65535) {
      errors.push('PORT must be an integer between 1 and 65535.');
    }
  }

  const provider = String(env.URL_REPUTATION_PROVIDER || 'disabled')
    .trim()
    .toLowerCase();
  if (!ALLOWED_REPUTATION_PROVIDERS.has(provider)) {
    errors.push(
      `URL_REPUTATION_PROVIDER must be one of: ${[...ALLOWED_REPUTATION_PROVIDERS].join(', ')}.`
    );
  }

  const endpoint = String(env.URL_REPUTATION_ENDPOINT || '').trim();
  if (endpoint && !isSafeHttpsEndpoint(endpoint)) {
    errors.push(
      'URL_REPUTATION_ENDPOINT must use https:// and must not target localhost or private/internal networks.'
    );
  } else if (!endpoint && provider === 'custom_json') {
    errors.push('URL_REPUTATION_ENDPOINT is required when URL_REPUTATION_PROVIDER is custom_json.');
  }

  if (provider !== 'disabled' && !String(env.URL_REPUTATION_API_KEY || '').trim()) {
    warnings.push(
      `URL_REPUTATION_PROVIDER is "${provider}" without URL_REPUTATION_API_KEY; lookups will stay unavailable.`
    );
  }

  const ocrEndpoint = String(env.OCR_ENDPOINT || '').trim();
  if (ocrEndpoint && !isSafeHttpsEndpoint(ocrEndpoint)) {
    errors.push(
      'OCR_ENDPOINT must use https:// and must not target localhost or private/internal networks.'
    );
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings
  };
}

/**
 * Builds typed runtime configuration from environment variables with safe defaults.
 * @param {Record<string, string | undefined>} [env=process.env]
 * @returns {import('./contracts.js').AppConfig}
 */
export function getConfig(env = process.env) {
  const rawProvider = String(env.URL_REPUTATION_PROVIDER || 'disabled')
    .trim()
    .toLowerCase();
  const urlReputationProvider =
    /** @type {import('./contracts.js').AppConfig['urlReputationProvider']} */ (
      ALLOWED_REPUTATION_PROVIDERS.has(rawProvider) ? rawProvider : 'disabled'
    );

  return {
    port: parsePositiveInt(env.PORT, 3000, { min: 1, max: 65535 }),
    host: env.HOST || '127.0.0.1',
    maxInputLength: 8000,
    maxBodyBytes: 24 * 1024,
    maxImageBytes: parsePositiveInt(env.MAX_IMAGE_BYTES, 4 * 1024 * 1024, {
      min: 1024,
      max: 10 * 1024 * 1024
    }),
    maxImageRequestBytes: 6 * 1024 * 1024,
    ocrEndpoint: (env.OCR_ENDPOINT || '').trim(),
    ocrApiKey: (env.OCR_API_KEY || '').trim(),
    ocrTimeoutMs: parsePositiveInt(env.OCR_TIMEOUT_MS, 8000, { min: 500, max: 30_000 }),
    imageVisionAiEnabled: parseBoolean(env.ENABLE_IMAGE_VISION_AI, true),
    allowedOrigins: String(env.ALLOWED_ORIGINS || '')
      .split(',')
      .map((item) => item.trim())
      .filter(Boolean),
    rateLimitWindowMs: parsePositiveInt(env.RATE_LIMIT_WINDOW_MS, 60_000, { min: 1000 }),
    rateLimitMaxRequests: parsePositiveInt(env.RATE_LIMIT_MAX, 30, { min: 1 }),
    feedbackRateLimitMaxRequests: parsePositiveInt(env.FEEDBACK_RATE_LIMIT_MAX, 20, { min: 1 }),
    feedbackEnabled: parseBoolean(env.ENABLE_FEEDBACK_ENDPOINT, true),
    metricsToken: (env.METRICS_TOKEN || '').trim(),
    openAiApiKey: (env.OPENAI_API_KEY || '').trim(),
    openAiModel: (env.OPENAI_MODEL || 'gpt-4o-mini').trim() || 'gpt-4o-mini',
    openAiTimeoutMs: parsePositiveInt(env.OPENAI_TIMEOUT_MS, 12_000, { min: 500, max: 60_000 }),
    urlReputationProvider,
    urlReputationApiKey: (env.URL_REPUTATION_API_KEY || '').trim(),
    urlReputationEndpoint: (env.URL_REPUTATION_ENDPOINT || '').trim(),
    urlReputationTimeoutMs: parsePositiveInt(env.URL_REPUTATION_TIMEOUT_MS, 4000, {
      min: 500,
      max: 20_000
    }),
    urlReputationMaxRetries: parsePositiveInt(env.URL_REPUTATION_MAX_RETRIES, 1, {
      min: 0,
      max: 2
    }),
    strictConfig: parseBoolean(env.STRICT_CONFIG, false)
  };
}
