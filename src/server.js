import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { getConfig, validateEnvConfig } from './config.js';
import { assessSubmission } from './services/assessmentService.js';
import { extractImageForReview } from './services/imageAnalyzer.js';
import { ImageValidationError } from './services/imageProcessor.js';
import { createMetricsStore } from './services/metrics.js';
import { createReputationCache } from './services/reputationCache.js';
import { createRateLimiter, getClientIdentifier } from './middleware/rateLimiter.js';
import { createFeedbackModerator } from './middleware/feedbackModeration.js';
import {
  ValidationError,
  readImageUploadPayload,
  readJsonBody,
  validateAssessmentPayload,
  validateFeedbackPayload
} from './middleware/validateInput.js';
import { createLogger } from './utils/logger.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function resolvePublicDir() {
  const candidates = [
    path.resolve(__dirname, '..', 'public'),
    path.resolve(process.cwd(), 'public')
  ];
  for (const candidate of candidates) {
    try {
      if (fs.existsSync(candidate)) {
        return fs.realpathSync(candidate);
      }
    } catch {
      // Ignore inaccessible candidate directories and try fallback.
    }
  }
  return null;
}

const REAL_PUBLIC_DIR = resolvePublicDir();

const MIME_TYPES = new Map([
  ['.html', 'text/html; charset=utf-8'],
  ['.css', 'text/css; charset=utf-8'],
  ['.js', 'application/javascript; charset=utf-8'],
  ['.svg', 'image/svg+xml'],
  ['.json', 'application/json; charset=utf-8'],
  ['.ico', 'image/x-icon']
]);

function applySecurityHeaders(res, isApi = false) {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  if (isApi) {
    res.setHeader('Cache-Control', 'no-store');
  }
}

const MAX_RESPONSE_BYTES = 256 * 1024;

function sendJson(res, statusCode, payload) {
  let body = JSON.stringify(payload);
  let byteLength = Buffer.byteLength(body);
  if (byteLength > MAX_RESPONSE_BYTES) {
    body = JSON.stringify({
      error: 'Response exceeded maximum allowed size.',
      code: 'RESPONSE_TOO_LARGE'
    });
    statusCode = 500;
    byteLength = Buffer.byteLength(body);
  }
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Content-Length', byteLength);
  res.end(body);
}

function isOriginAllowed(origin, req, config) {
  const allowedList = Array.isArray(config.allowedOrigins) ? config.allowedOrigins : [];
  if (allowedList.includes(origin)) {
    return true;
  }
  const hostHeader = String(req.headers.host || '').trim();
  if (!hostHeader) {
    return false;
  }
  return origin === `http://${hostHeader}` || origin === `https://${hostHeader}`;
}

function enforceCorsAndOrigin(req, res, method, config) {
  const origin = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
  const fetchSite = String(req.headers['sec-fetch-site'] || '')
    .trim()
    .toLowerCase();

  if (origin) {
    if (!isOriginAllowed(origin, req, config)) {
      return { allowed: false, origin };
    }
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
    res.setHeader('Access-Control-Max-Age', '600');
  } else if (method === 'POST' && fetchSite === 'cross-site') {
    return { allowed: false, origin: '' };
  }

  return { allowed: true, origin };
}

function resolveStaticPath(requestPathname) {
  if (!REAL_PUBLIC_DIR) {
    return null;
  }

  let decodedPath;
  try {
    decodedPath = decodeURIComponent(requestPathname);
  } catch {
    return null;
  }

  const relativePath = decodedPath === '/' ? 'index.html' : decodedPath.replace(/^\/+/, '');
  if (!relativePath || relativePath.includes('\0')) {
    return null;
  }

  const resolved = path.resolve(REAL_PUBLIC_DIR, relativePath);
  if (resolved !== REAL_PUBLIC_DIR && !resolved.startsWith(`${REAL_PUBLIC_DIR}${path.sep}`)) {
    return null;
  }

  if (!fs.existsSync(resolved)) {
    return null;
  }

  try {
    const canonical = fs.realpathSync(resolved);
    if (canonical !== REAL_PUBLIC_DIR && !canonical.startsWith(`${REAL_PUBLIC_DIR}${path.sep}`)) {
      return null;
    }
    return fs.statSync(canonical).isFile() ? canonical : null;
  } catch {
    return null;
  }
}

function handleHealthRoute(res, method, config) {
  if (method !== 'GET') {
    res.setHeader('Allow', 'GET');
    sendJson(res, 405, { error: 'Method not allowed.' });
    return;
  }
  sendJson(res, 200, {
    status: 'ok',
    service: 'ScamShield',
    aiConfigured: Boolean(config.openAiApiKey),
    reputationProvider: config.urlReputationProvider || 'disabled',
    reputationConfigured:
      Boolean(config.urlReputationProvider && config.urlReputationProvider !== 'disabled') &&
      Boolean(config.urlReputationApiKey),
    feedbackEnabled: config.feedbackEnabled !== false,
    imageUploadMaxBytes: config.maxImageBytes,
    ocrConfigured: Boolean(
      config.ocrEndpoint || (config.openAiApiKey && config.imageVisionAiEnabled !== false)
    ),
    maxInputLength: config.maxInputLength
  });
}

function handleReadyRoute(res, method, configValidation) {
  if (method !== 'GET') {
    res.setHeader('Allow', 'GET');
    sendJson(res, 405, { error: 'Method not allowed.' });
    return;
  }

  const indexExists = Boolean(resolveStaticPath('/'));
  const cdnManagedStatic = process.env.VERCEL === '1';
  const configOk = configValidation.valid;
  const ready = (indexExists || cdnManagedStatic) && configOk;

  sendJson(res, ready ? 200 : 503, {
    ready,
    checks: {
      config: configOk ? 'ok' : 'invalid',
      staticAssets: indexExists ? 'ok' : cdnManagedStatic ? 'cdn' : 'missing',
      localEngine: 'ok'
    }
  });
}

function hasValidMetricsToken(req, expectedToken) {
  if (!expectedToken) {
    return true;
  }
  const authHeader = String(req.headers.authorization || '');
  if (!authHeader.startsWith('Bearer ')) {
    return false;
  }
  const providedBuf = Buffer.from(authHeader.slice(7).trim(), 'utf8');
  const expectedBuf = Buffer.from(expectedToken, 'utf8');
  if (providedBuf.length !== expectedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(providedBuf, expectedBuf);
}

function handleMetricsRoute(req, res, method, { config, metrics, rateLimiter }) {
  if (method !== 'GET') {
    res.setHeader('Allow', 'GET');
    sendJson(res, 405, { error: 'Method not allowed.' });
    return;
  }
  const rateResult = rateLimiter(req, res);
  if (!rateResult.allowed) {
    metrics.recordError(429);
    sendJson(res, 429, {
      error: `Too many metrics requests. Please wait ${rateResult.retryAfterSeconds} seconds.`,
      code: 'RATE_LIMITED',
      retryAfterSeconds: rateResult.retryAfterSeconds
    });
    return;
  }
  if (!hasValidMetricsToken(req, config.metricsToken)) {
    metrics.recordError(401);
    sendJson(res, 401, { error: 'Unauthorized metrics access.' });
    return;
  }
  sendJson(res, 200, metrics.getSnapshot());
}

async function handleAssessRoute(
  req,
  res,
  method,
  { config, rateLimiter, fetchFn, logger, metrics, reputationCache }
) {
  if (method !== 'POST') {
    res.setHeader('Allow', 'POST');
    sendJson(res, 405, { error: 'Method not allowed.' });
    return;
  }

  const rateResult = rateLimiter(req, res);
  if (!rateResult.allowed) {
    metrics.recordError(429);
    logger.warn('assess_rate_limited', { retryAfterSeconds: rateResult.retryAfterSeconds });
    sendJson(res, 429, {
      error: `Too many assessment requests. Please wait ${rateResult.retryAfterSeconds} seconds and try again.`,
      code: 'RATE_LIMITED',
      retryAfterSeconds: rateResult.retryAfterSeconds
    });
    return;
  }

  try {
    const body = await readJsonBody(req, config.maxBodyBytes);
    const validated = validateAssessmentPayload(body, config.maxInputLength);
    const finalResult = await assessSubmission({
      content: validated.content,
      inputType: validated.inputType,
      visualSignals: validated.visualSignals,
      config,
      fetchFn,
      logger,
      metrics,
      reputationCache
    });

    logger.info('assessment_completed', {
      inputType: validated.inputType,
      category: finalResult.category,
      score: finalResult.score,
      analysisMode: finalResult.analysisMode,
      reputationStatus: finalResult.reputationSummary?.overallStatus || 'unavailable'
    });

    sendJson(res, 200, finalResult);
  } catch (err) {
    if (err instanceof ValidationError) {
      metrics.recordError(err.statusCode);
      logger.info('assessment_validation_error', { code: err.code, statusCode: err.statusCode });
      sendJson(res, err.statusCode, { error: err.message, code: err.code });
      return;
    }
    metrics.recordError(500);
    logger.error('assessment_internal_error', { errorName: err?.name || 'Error' });
    sendJson(res, 500, {
      error: 'An unexpected error occurred while assessing this content.',
      code: 'INTERNAL_ERROR'
    });
  }
}

async function handleImageExtractRoute(
  req,
  res,
  method,
  { config, rateLimiter, fetchFn, ocrFn, logger, metrics }
) {
  if (method !== 'POST') {
    res.setHeader('Allow', 'POST');
    sendJson(res, 405, { error: 'Method not allowed.' });
    return;
  }

  const rateResult = rateLimiter(req, res);
  if (!rateResult.allowed) {
    metrics.recordError(429);
    logger.warn('image_rate_limited', { retryAfterSeconds: rateResult.retryAfterSeconds });
    sendJson(res, 429, {
      error: `Too many image requests. Please wait ${rateResult.retryAfterSeconds} seconds and try again.`,
      code: 'RATE_LIMITED',
      retryAfterSeconds: rateResult.retryAfterSeconds
    });
    return;
  }

  try {
    const { buffer, declaredMimeType } = await readImageUploadPayload(
      req,
      config.maxImageRequestBytes
    );
    const result = await extractImageForReview({
      buffer,
      declaredMimeType,
      config,
      fetchFn,
      ocrFn,
      logger,
      metrics
    });
    sendJson(res, 200, result);
  } catch (err) {
    if (err instanceof ValidationError || err instanceof ImageValidationError) {
      metrics.recordError(err.statusCode);
      metrics.recordImageAnalysis({ rejected: true });
      logger.info('image_validation_error', { code: err.code, statusCode: err.statusCode });
      sendJson(res, err.statusCode, { error: err.message, code: err.code });
      return;
    }
    metrics.recordError(500);
    logger.error('image_internal_error', { errorName: err?.name || 'Error' });
    sendJson(res, 500, {
      error: 'An unexpected error occurred while processing the screenshot.',
      code: 'INTERNAL_ERROR'
    });
  }
}

async function handleFeedbackRoute(
  req,
  res,
  method,
  { config, feedbackRateLimiter, feedbackModerator, logger, metrics, onFeedback }
) {
  if (config.feedbackEnabled === false) {
    sendJson(res, 404, { error: 'Feedback submission endpoint is disabled.' });
    return;
  }

  if (method !== 'POST') {
    res.setHeader('Allow', 'POST');
    sendJson(res, 405, { error: 'Method not allowed.' });
    return;
  }

  const rateResult = feedbackRateLimiter(req, res);
  if (!rateResult.allowed) {
    metrics.recordError(429);
    logger.warn('feedback_rate_limited', { retryAfterSeconds: rateResult.retryAfterSeconds });
    sendJson(res, 429, {
      error: `Too many feedback submissions. Please wait ${rateResult.retryAfterSeconds} seconds and try again.`,
      code: 'RATE_LIMITED',
      retryAfterSeconds: rateResult.retryAfterSeconds
    });
    return;
  }

  try {
    const body = await readJsonBody(req, config.maxBodyBytes);
    const validated = validateFeedbackPayload(body, config.maxInputLength);
    const moderated = feedbackModerator(validated, getClientIdentifier(req));

    if (typeof onFeedback === 'function') {
      await onFeedback(moderated);
    }

    metrics.recordFeedback({
      rating: moderated.rating,
      contentIncluded: moderated.contentIncluded
    });

    logger.info('feedback_accepted', {
      rating: moderated.rating,
      inputType: moderated.inputType,
      category: moderated.category,
      score: moderated.score,
      contentIncluded: moderated.contentIncluded,
      moderationNote: moderated.moderationNote
    });

    sendJson(res, 202, {
      accepted: true,
      rating: moderated.rating,
      contentIncluded: moderated.contentIncluded,
      moderationNote: moderated.moderationNote,
      publiclyListed: false,
      message: moderated.contentIncluded
        ? 'Feedback and moderated content metadata recorded (not published publicly).'
        : 'Feedback rating recorded without submitting original content.'
    });
  } catch (err) {
    if (err instanceof ValidationError) {
      metrics.recordError(err.statusCode);
      if (err.code?.startsWith('FEEDBACK_')) {
        metrics.recordFeedback({ rejected: true });
      }
      sendJson(res, err.statusCode, { error: err.message, code: err.code });
      return;
    }
    metrics.recordError(500);
    logger.error('feedback_internal_error', { errorName: err?.name || 'Error' });
    sendJson(res, 500, {
      error: 'Unable to process feedback right now.',
      code: 'INTERNAL_ERROR'
    });
  }
}

function handleStaticRoute(res, method, pathname) {
  if (method !== 'GET' && method !== 'HEAD') {
    res.setHeader('Allow', 'GET, HEAD');
    sendJson(res, 405, { error: 'Method not allowed.' });
    return;
  }

  const staticFilePath = resolveStaticPath(pathname);
  if (!staticFilePath) {
    res.statusCode = 404;
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.end('Not found');
    return;
  }

  const ext = path.extname(staticFilePath).toLowerCase();
  res.statusCode = 200;
  res.setHeader('Content-Type', MIME_TYPES.get(ext) || 'application/octet-stream');

  if (method === 'HEAD') {
    res.end();
    return;
  }

  fs.createReadStream(staticFilePath).pipe(res);
}

/**
 * Creates ScamShield's Node.js HTTP request listener without binding a TCP socket.
 * @param {object} [options]
 * @returns {(req: import('node:http').IncomingMessage, res: import('node:http').ServerResponse) => Promise<void>}
 */
export function createRequestHandler({
  config = getConfig(),
  configValidation = validateEnvConfig(),
  rateLimiter = createRateLimiter({
    windowMs: config.rateLimitWindowMs,
    maxRequests: config.rateLimitMaxRequests
  }),
  feedbackRateLimiter = createRateLimiter({
    windowMs: config.rateLimitWindowMs,
    maxRequests: config.feedbackRateLimitMaxRequests || 20
  }),
  feedbackModerator = createFeedbackModerator(),
  metrics = createMetricsStore(),
  reputationCache = createReputationCache(),
  fetchFn = fetch,
  ocrFn = null,
  logger = createLogger({ silent: Boolean(process.env.NODE_TEST_CONTEXT) }),
  onFeedback = null
} = {}) {
  return async function handleRequest(req, res) {
    const method = req.method || 'GET';
    const rawUrl = req.url || '/';

    let parsedUrl;
    try {
      parsedUrl = new URL(rawUrl, 'http://localhost');
    } catch {
      applySecurityHeaders(res, true);
      sendJson(res, 400, { error: 'Malformed request URL.' });
      return;
    }

    const pathname = parsedUrl.pathname;

    if (pathname.startsWith('/api/')) {
      const apiStartedAt = performance.now();
      res.once('finish', () => {
        metrics.recordApiLatency({ durationMs: performance.now() - apiStartedAt });
      });
      applySecurityHeaders(res, true);

      const corsCheck = enforceCorsAndOrigin(req, res, method, config);
      if (!corsCheck.allowed) {
        metrics.recordError(403);
        logger.warn('api_origin_rejected', { pathname, method });
        sendJson(res, 403, {
          error: 'Cross-origin request blocked by strict CORS/origin policy.',
          code: 'FORBIDDEN_ORIGIN'
        });
        return;
      }

      if (method === 'OPTIONS') {
        res.statusCode = 204;
        res.end();
        return;
      }

      if (pathname === '/api/health') {
        handleHealthRoute(res, method, config);
        return;
      }
      if (pathname === '/api/ready') {
        handleReadyRoute(res, method, configValidation);
        return;
      }
      if (pathname === '/api/metrics') {
        handleMetricsRoute(req, res, method, { config, metrics, rateLimiter: feedbackRateLimiter });
        return;
      }
      if (pathname === '/api/assess') {
        await handleAssessRoute(req, res, method, {
          config,
          rateLimiter,
          fetchFn,
          logger,
          metrics,
          reputationCache
        });
        return;
      }
      if (pathname === '/api/image/extract') {
        await handleImageExtractRoute(req, res, method, {
          config,
          rateLimiter,
          fetchFn,
          ocrFn,
          logger,
          metrics
        });
        return;
      }
      if (pathname === '/api/feedback') {
        await handleFeedbackRoute(req, res, method, {
          config,
          feedbackRateLimiter,
          feedbackModerator,
          logger,
          metrics,
          onFeedback
        });
        return;
      }

      sendJson(res, 404, { error: 'API endpoint not found.' });
      return;
    }

    applySecurityHeaders(res, false);
    handleStaticRoute(res, method, pathname);
  };
}

/**
 * Creates ScamShield's configured Node.js HTTP server.
 * @param {object} [options]
 * @returns {http.Server}
 */
export function createAppServer(options = {}) {
  // Local HTTP server; terminate TLS (HTTPS) at a reverse proxy in production deployments.
  const server = http.createServer(createRequestHandler(options));
  server.requestTimeout = 15_000;
  server.headersTimeout = 10_000;
  return server;
}

let cachedDefaultHandler = null;

/**
 * Default HTTP request handler entrypoint for Vercel and serverless Node runtimes.
 * Lazily initializes configuration and middleware without calling .listen() on import.
 * @param {import('node:http').IncomingMessage} req
 * @param {import('node:http').ServerResponse} res
 * @returns {Promise<void>}
 */
export default async function vercelHandler(req, res) {
  if (!cachedDefaultHandler) {
    cachedDefaultHandler = createRequestHandler({
      logger: createLogger({ silent: Boolean(process.env.NODE_TEST_CONTEXT) })
    });
  }
  return cachedDefaultHandler(req, res);
}

const isMainModule =
  Boolean(process.argv[1]) && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isMainModule) {
  const config = getConfig();
  const configValidation = validateEnvConfig();
  const logger = createLogger();

  for (const warning of configValidation.warnings) {
    logger.warn('config_warning', { message: warning });
  }
  if (!configValidation.valid) {
    for (const errMsg of configValidation.errors) {
      logger.error('config_validation_error', { message: errMsg });
    }
    if (config.strictConfig) {
      process.exitCode = 1;
    }
  }

  if (process.exitCode !== 1) {
    const server = createAppServer({ config, configValidation, logger });
    server.on('error', (err) => {
      const errno = /** @type {NodeJS.ErrnoException} */ (err);
      if (errno.code === 'EADDRINUSE') {
        logger.error('server_port_in_use', { port: config.port, host: config.host });
      } else {
        logger.error('server_startup_error', { errorCode: errno.code || 'UNKNOWN' });
      }
      process.exitCode = 1;
    });
    server.listen(config.port, config.host, () => {
      logger.info('server_listening', {
        host: config.host,
        port: config.port,
        aiEnabled: Boolean(config.openAiApiKey),
        reputationProvider: config.urlReputationProvider
      });
    });
  }
}
