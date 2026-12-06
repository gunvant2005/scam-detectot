import test from 'node:test';
import assert from 'node:assert/strict';
import { createAppServer } from '../../src/server.js';

async function startServer(options = {}) {
  const server = createAppServer(options);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  return {
    server,
    baseUrl: `http://127.0.0.1:${address.port}`
  };
}

test('API integration: handles malformed input, oversized requests, rate limits, provider timeouts/failures, and latency telemetry', async () => {
  const { server, baseUrl } = await startServer({
    config: {
      port: 0,
      host: '127.0.0.1',
      maxInputLength: 500,
      maxBodyBytes: 1024,
      maxImageBytes: 256 * 1024,
      maxImageRequestBytes: 512 * 1024,
      ocrEndpoint: '',
      ocrApiKey: '',
      ocrTimeoutMs: 500,
      imageVisionAiEnabled: false,
      allowedOrigins: [],
      rateLimitWindowMs: 60_000,
      rateLimitMaxRequests: 6,
      feedbackRateLimitMaxRequests: 4,
      feedbackEnabled: true,
      metricsToken: 'integration-metrics-token',
      openAiApiKey: 'fake-openai-key',
      openAiModel: 'gpt-4o-mini',
      openAiTimeoutMs: 120,
      urlReputationProvider: 'google_safe_browsing',
      urlReputationApiKey: 'fake-rep-key',
      urlReputationEndpoint: 'https://safebrowsing.googleapis.com/v4/threatMatches:find',
      urlReputationTimeoutMs: 250,
      urlReputationMaxRetries: 0,
      strictConfig: false
    },
    fetchFn: async (url) => {
      if (String(url).includes('safebrowsing')) {
        return { ok: false, status: 503 };
      }
      // Simulate OpenAI provider timeout / network failure
      const err = new Error('Simulated provider timeout');
      err.name = 'AbortError';
      throw err;
    }
  });

  try {
    // 1. Malformed JSON -> 400 MALFORMED_JSON
    const badJsonRes = await fetch(`${baseUrl}/api/assess`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{"inputType":"message", "content":'
    });
    assert.equal(badJsonRes.status, 400);
    const badJsonBody = await badJsonRes.json();
    assert.equal(badJsonBody.code, 'MALFORMED_JSON');

    // 2. Oversized request body -> 413 PAYLOAD_TOO_LARGE
    const largeRes = await fetch(`${baseUrl}/api/assess`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inputType: 'message', content: 'A'.repeat(2000) })
    });
    assert.equal(largeRes.status, 413);
    const largeBody = await largeRes.json();
    assert.equal(largeBody.code, 'PAYLOAD_TOO_LARGE');

    // 3. External AI + reputation failures fall back gracefully without lowering High risk verdict
    const assessRes = await fetch(`${baseUrl}/api/assess`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        inputType: 'message',
        content:
          'URGENT Chase alert: Pay 500 via gift card and enter OTP at https://chase-login-check.xyz/auth'
      })
    });
    assert.equal(assessRes.status, 200);
    const assessed = await assessRes.json();
    assert.equal(assessed.category, 'High risk');
    assert.equal(assessed.analysisMode, 'local_fallback');
    assert.equal(assessed.reputationSummary.overallStatus, 'unavailable');

    // 4. Exhaust remaining assess rate-limit quota (6 total; 3 used above) -> 429 RATE_LIMITED
    for (let i = 0; i < 3; i += 1) {
      const okStep = await fetch(`${baseUrl}/api/assess`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ inputType: 'message', content: 'Hello colleague.' })
      });
      assert.equal(okStep.status, 200);
    }
    const rateLimited = await fetch(`${baseUrl}/api/assess`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inputType: 'message', content: 'Extra attempt.' })
    });
    assert.equal(rateLimited.status, 429);
    const rateBody = await rateLimited.json();
    assert.equal(rateBody.code, 'RATE_LIMITED');
    assert.ok(rateLimited.headers.get('retry-after'));

    // 5. Metrics snapshot exposes latency distributions, error rate, and fallback rate without leaking content
    const metricsRes = await fetch(`${baseUrl}/api/metrics`, {
      headers: { Authorization: 'Bearer integration-metrics-token' }
    });
    assert.equal(metricsRes.status, 200);
    const snapshot = await metricsRes.json();
    assert.ok(snapshot.latency.apiMs.count >= 7);
    assert.ok(snapshot.latency.analysisMs.count >= 4);
    assert.ok(snapshot.latency.localEngineMs.count >= 4);
    assert.ok(snapshot.errors.errorRate > 0);
    assert.equal(snapshot.analysisModes.aiFallbackRate, 1);
    assert.equal(snapshot.reputation.failureRate, 1);
    assert.equal(JSON.stringify(snapshot).includes('chase-login-check.xyz'), false);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
