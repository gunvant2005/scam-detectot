import test from 'node:test';
import assert from 'node:assert/strict';
import { createMetricsStore } from '../../src/services/metrics.js';
import { createFeedbackModerator } from '../../src/middleware/feedbackModeration.js';
import { createAppServer } from '../../src/server.js';
import { TRANSLATIONS, translate } from '../../public/i18n/translations.js';

async function startServer(opts = {}) {
  const server = createAppServer(opts);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  return { server, baseUrl: `http://127.0.0.1:${addr.port}` };
}

test('telemetry metrics track fallback rates, reputation failures, and feedback without storing user text', () => {
  const metrics = createMetricsStore();
  metrics.recordAssessment({
    inputType: 'message',
    category: 'High risk',
    analysisMode: 'hybrid_ai'
  });
  metrics.recordAssessment({
    inputType: 'url',
    category: 'Caution',
    analysisMode: 'local_fallback'
  });
  metrics.recordAssessment({
    inputType: 'email',
    category: 'Low signals',
    analysisMode: 'local_rules'
  });

  metrics.recordReputationCheck({
    status: 'unavailable',
    errorType: 'TIMEOUT',
    blockedUnsafe: false
  });
  metrics.recordReputationCheck({ status: 'unavailable', errorType: null, blockedUnsafe: true });

  metrics.recordFeedback({ rating: 'helpful', contentIncluded: false });
  metrics.recordFeedback({ rating: 'false_positive', contentIncluded: true });
  metrics.recordFeedback({ rating: 'false_negative', contentIncluded: false });
  metrics.recordFeedback({ rejected: true });

  metrics.recordError(400);
  metrics.recordError(429);
  metrics.recordError(500);

  const snap = metrics.getSnapshot();
  assert.equal(snap.assessments.total, 3);
  assert.equal(snap.analysisModes.hybridAi, 1);
  assert.equal(snap.analysisModes.localFallback, 1);
  assert.equal(snap.analysisModes.aiFallbackRate, 0.5);
  assert.equal(snap.reputation.timeouts, 1);
  assert.equal(snap.reputation.blockedUnsafeUrls, 1);
  assert.equal(snap.feedback.total, 3);
  assert.equal(snap.feedback.falsePositive, 1);
  assert.equal(snap.feedback.falseNegative, 1);
  assert.equal(snap.feedback.moderationRejected, 1);
  assert.equal(snap.errors.validation4xx, 1);
  assert.equal(snap.errors.rateLimited429, 1);
  assert.equal(snap.errors.internal5xx, 1);

  const serialized = JSON.stringify(snap);
  assert.equal(serialized.includes('http://'), false);
  assert.equal(serialized.includes('password'), false);
});

test('GET /api/metrics enforces bearer token when METRICS_TOKEN is configured and never leaks content', async () => {
  const { server, baseUrl } = await startServer({
    config: {
      port: 0,
      host: '127.0.0.1',
      maxInputLength: 8000,
      maxBodyBytes: 24 * 1024,
      rateLimitWindowMs: 60_000,
      rateLimitMaxRequests: 30,
      feedbackRateLimitMaxRequests: 20,
      feedbackEnabled: true,
      metricsToken: 'beta-metrics-secret-token',
      openAiApiKey: '',
      openAiModel: 'gpt-4o-mini',
      openAiTimeoutMs: 5000,
      urlReputationProvider: 'disabled',
      urlReputationApiKey: ''
    }
  });

  try {
    await fetch(`${baseUrl}/api/assess`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inputType: 'message', content: 'Sensitive canary string xyz123' })
    });

    const unauth = await fetch(`${baseUrl}/api/metrics`);
    assert.equal(unauth.status, 401);

    const authOk = await fetch(`${baseUrl}/api/metrics`, {
      headers: { Authorization: 'Bearer beta-metrics-secret-token' }
    });
    assert.equal(authOk.status, 200);
    const bodyText = await authOk.text();
    assert.equal(bodyText.includes('Sensitive canary string xyz123'), false);
    const json = JSON.parse(bodyText);
    assert.equal(json.assessments.total, 1);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('feedback moderation blocks script payloads, spam bursts, and exposes no public feedback feed', async () => {
  const moderate = createFeedbackModerator({ burstWindowMs: 60_000, maxSameBurst: 2 });

  assert.throws(
    () =>
      moderate(
        {
          rating: 'false_negative',
          category: 'Low signals',
          score: 0,
          contentIncluded: true,
          content: '<script>alert(1)</script>'
        },
        '127.0.0.1'
      ),
    (err) => err.code === 'FEEDBACK_MODERATION_REJECTED'
  );

  const redacted = moderate(
    {
      rating: 'false_positive',
      category: 'High risk',
      score: 75,
      contentIncluded: true,
      content: 'My OTP is 482910 and card 4532-1234-5678-9012'
    },
    '127.0.0.2'
  );
  assert.equal(redacted.publiclyListed, false);
  assert.equal(redacted.content.includes('482910'), false);
  assert.equal(redacted.content.includes('4532-1234-5678-9012'), false);
  assert.equal(redacted.moderationNote, 'redacted_for_privacy');

  // Verify no public GET endpoint lists user feedback/scam reports
  const { server, baseUrl } = await startServer();
  try {
    const getFeedback = await fetch(`${baseUrl}/api/feedback`);
    assert.equal(getFeedback.status, 405);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('multilingual and simple-language dictionaries have complete keys', () => {
  const requiredKeys = Object.keys(TRANSLATIONS.en);
  for (const bucket of ['en_simple', 'hi', 'es']) {
    for (const key of requiredKeys) {
      assert.ok(
        typeof TRANSLATIONS[bucket][key] === 'string' && TRANSLATIONS[bucket][key].length > 0,
        `Missing translation key "${key}" in "${bucket}"`
      );
    }
  }
  assert.match(translate('betaBannerText', { lang: 'en', simple: true }), /not proof of fraud/i);
});
