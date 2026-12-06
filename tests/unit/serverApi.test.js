import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { Writable } from 'node:stream';
import defaultHandler, { createAppServer } from '../../src/server.js';
import { validateEnvConfig } from '../../src/config.js';
import { createLogger } from '../../src/utils/logger.js';
import {
  createRateLimiter,
  getClientIdentifier,
  InMemoryRateLimitStore
} from '../../src/middleware/rateLimiter.js';

async function startTestServer(options = {}) {
  const server = createAppServer(options);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return { server, baseUrl };
}

test('health endpoint sets security headers and never exposes API keys', async () => {
  const { server, baseUrl } = await startTestServer({
    config: {
      port: 0,
      host: '127.0.0.1',
      maxInputLength: 8000,
      maxBodyBytes: 24 * 1024,
      rateLimitWindowMs: 60_000,
      rateLimitMaxRequests: 30,
      openAiApiKey: 'sk-secret-value-should-never-leak',
      openAiModel: 'gpt-4o-mini',
      openAiTimeoutMs: 5000
    }
  });

  try {
    const res = await fetch(`${baseUrl}/api/health`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    assert.equal(res.headers.get('cross-origin-resource-policy'), 'same-origin');
    assert.ok(res.headers.get('content-security-policy'));

    const text = await res.text();
    assert.equal(text.includes('sk-secret-value-should-never-leak'), false);
    const data = JSON.parse(text);
    assert.equal(data.aiConfigured, true);
    assert.equal(data.status, 'ok');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('POST /api/assess validates inputs, rejects oversized payloads, and returns structured assessment', async () => {
  const { server, baseUrl } = await startTestServer({
    config: {
      port: 0,
      host: '127.0.0.1',
      maxInputLength: 500,
      maxBodyBytes: 4096,
      rateLimitWindowMs: 60_000,
      rateLimitMaxRequests: 30,
      openAiApiKey: '',
      openAiModel: 'gpt-4o-mini',
      openAiTimeoutMs: 5000
    }
  });

  try {
    const emptyRes = await fetch(`${baseUrl}/api/assess`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inputType: 'message', content: '   ' })
    });
    assert.equal(emptyRes.status, 400);

    const badTypeRes = await fetch(`${baseUrl}/api/assess`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inputType: 'invalid_category', content: 'Hello' })
    });
    assert.equal(badTypeRes.status, 400);

    const largeRes = await fetch(`${baseUrl}/api/assess`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inputType: 'message', content: 'a'.repeat(600) })
    });
    assert.equal(largeRes.status, 413);

    const okRes = await fetch(`${baseUrl}/api/assess`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        inputType: 'message',
        content: 'Urgent: Send Apple gift card codes on WhatsApp immediately.'
      })
    });
    assert.equal(okRes.status, 200);
    const data = await okRes.json();
    assert.equal(data.category, 'High risk');
    assert.ok(data.score >= 65);
    assert.ok(Array.isArray(data.signals) && data.signals.length > 0);
    assert.ok(Array.isArray(data.recommendations) && data.recommendations.length >= 3);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('enforces per-client rate limiting with 429 and Retry-After header', async () => {
  const rateLimiter = createRateLimiter({
    windowMs: 60_000,
    maxRequests: 2,
    store: new InMemoryRateLimitStore()
  });

  const { server, baseUrl } = await startTestServer({
    config: {
      port: 0,
      host: '127.0.0.1',
      maxInputLength: 8000,
      maxBodyBytes: 24 * 1024,
      rateLimitWindowMs: 60_000,
      rateLimitMaxRequests: 2,
      openAiApiKey: '',
      openAiModel: 'gpt-4o-mini',
      openAiTimeoutMs: 5000
    },
    rateLimiter
  });

  try {
    for (let i = 0; i < 2; i += 1) {
      const ok = await fetch(`${baseUrl}/api/assess`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ inputType: 'message', content: 'Hello test' })
      });
      assert.equal(ok.status, 200);
    }

    const limited = await fetch(`${baseUrl}/api/assess`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inputType: 'message', content: 'Hello test 3' })
    });
    assert.equal(limited.status, 429);
    assert.ok(limited.headers.get('retry-after'));
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('blocks static path traversal outside public directory', async () => {
  const { server, baseUrl } = await startTestServer();
  try {
    const res = await fetch(`${baseUrl}/%2e%2e/package.json`);
    assert.equal(res.status, 404);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('readiness endpoint checks configuration and static assets', async () => {
  const { server: okServer, baseUrl: okUrl } = await startTestServer({
    configValidation: { valid: true, errors: [], warnings: [] }
  });
  try {
    const res = await fetch(`${okUrl}/api/ready`);
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.ready, true);
  } finally {
    await new Promise((resolve) => okServer.close(resolve));
  }

  const { server: badServer, baseUrl: badUrl } = await startTestServer({
    configValidation: { valid: false, errors: ['Invalid config'], warnings: [] }
  });
  try {
    const res = await fetch(`${badUrl}/api/ready`);
    assert.equal(res.status, 503);
    const data = await res.json();
    assert.equal(data.ready, false);
  } finally {
    await new Promise((resolve) => badServer.close(resolve));
  }
});

test('feedback endpoint enforces consent, rate limits, and excludes content unless opted in', async () => {
  const captured = [];
  const feedbackRateLimiter = createRateLimiter({
    windowMs: 60_000,
    maxRequests: 3,
    store: new InMemoryRateLimitStore()
  });

  const { server, baseUrl } = await startTestServer({
    feedbackRateLimiter,
    onFeedback: async (entry) => {
      captured.push(entry);
    }
  });

  try {
    const noConsent = await fetch(`${baseUrl}/api/feedback`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        rating: 'helpful',
        consentGiven: false,
        content: 'should not pass'
      })
    });
    assert.equal(noConsent.status, 400);

    const withoutContentOptIn = await fetch(`${baseUrl}/api/feedback`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        rating: 'false_positive',
        inputType: 'message',
        score: 70,
        category: 'High risk',
        consentGiven: true,
        includeContent: false,
        content: 'Secret user text that must be discarded'
      })
    });
    assert.equal(withoutContentOptIn.status, 202);
    assert.equal(captured[0].contentIncluded, false);
    assert.equal(captured[0].content, null);

    const withContentOptIn = await fetch(`${baseUrl}/api/feedback`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        rating: 'false_negative',
        inputType: 'email',
        score: 12,
        category: 'Low signals',
        consentGiven: true,
        includeContent: true,
        content: 'User opted in sample text'
      })
    });
    assert.equal(withContentOptIn.status, 202);
    assert.equal(captured[1].contentIncluded, true);
    assert.equal(captured[1].content, 'User opted in sample text');

    const rateLimited = await fetch(`${baseUrl}/api/feedback`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ rating: 'helpful', consentGiven: true })
    });
    assert.equal(rateLimited.status, 429);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('validates environment variables and redacts sensitive fields from structured logs', () => {
  const valid = validateEnvConfig({ PORT: '3000', URL_REPUTATION_PROVIDER: 'disabled' });
  assert.equal(valid.valid, true);

  const invalid = validateEnvConfig({
    PORT: '99999',
    URL_REPUTATION_PROVIDER: 'custom_json',
    URL_REPUTATION_ENDPOINT: 'http://127.0.0.1:8080/check'
  });
  assert.equal(invalid.valid, false);
  assert.ok(invalid.errors.length >= 2);

  let logged = '';
  const memStream = new Writable({
    write(chunk, _enc, cb) {
      logged += chunk.toString();
      cb();
    }
  });
  const logger = createLogger({ stream: memStream, errorStream: memStream });
  logger.info('test_event', {
    category: 'High risk',
    content: 'raw user scam content',
    rawUrl: 'http://secret.example.com',
    openAiApiKey: 'should-never-log',
    urlReputationApiKey: 'should-never-log-either'
  });

  assert.equal(logged.includes('raw user scam content'), false);
  assert.equal(logged.includes('secret.example.com'), false);
  assert.equal(logged.includes('should-never-log'), false);
  assert.ok(logged.includes('High risk'));
});

test('enforces strict CORS and cross-origin CSRF protections on API routes', async () => {
  const { server, baseUrl } = await startTestServer({
    config: {
      port: 0,
      host: '127.0.0.1',
      maxInputLength: 8000,
      maxBodyBytes: 24 * 1024,
      rateLimitWindowMs: 60_000,
      rateLimitMaxRequests: 30,
      allowedOrigins: ['https://trusted-client.example'],
      openAiApiKey: '',
      openAiModel: 'gpt-4o-mini',
      openAiTimeoutMs: 5000
    }
  });

  try {
    const blockedPost = await fetch(`${baseUrl}/api/assess`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://evil-attacker.example'
      },
      body: JSON.stringify({ inputType: 'message', content: 'Test' })
    });
    assert.equal(blockedPost.status, 403);

    const blockedPreflight = await fetch(`${baseUrl}/api/assess`, {
      method: 'OPTIONS',
      headers: { Origin: 'https://evil-attacker.example' }
    });
    assert.equal(blockedPreflight.status, 403);

    const crossSiteFetchMetadata = await fetch(`${baseUrl}/api/assess`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Sec-Fetch-Site': 'cross-site'
      },
      body: JSON.stringify({ inputType: 'message', content: 'Test' })
    });
    assert.equal(crossSiteFetchMetadata.status, 403);

    const allowedPreflight = await fetch(`${baseUrl}/api/assess`, {
      method: 'OPTIONS',
      headers: { Origin: 'https://trusted-client.example' }
    });
    assert.equal(allowedPreflight.status, 204);
    assert.equal(
      allowedPreflight.headers.get('access-control-allow-origin'),
      'https://trusted-client.example'
    );

    const sameOriginPost = await fetch(`${baseUrl}/api/assess`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: baseUrl
      },
      body: JSON.stringify({ inputType: 'message', content: 'Hello safe test' })
    });
    assert.equal(sameOriginPost.status, 200);
    assert.equal(sameOriginPost.headers.get('access-control-allow-origin'), baseUrl);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('default serverless handler entrypoint serves UI, health/ready, and assess routes cleanly', async () => {
  const prevVercel = process.env.VERCEL;
  process.env.VERCEL = '1';
  const server = http.createServer((req, res) => defaultHandler(req, res));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    const homeRes = await fetch(`${baseUrl}/`);
    assert.equal(homeRes.status, 200);
    assert.match(homeRes.headers.get('content-type') || '', /text\/html/i);
    assert.ok(homeRes.headers.get('content-security-policy'));

    const readyRes = await fetch(`${baseUrl}/api/ready`);
    assert.equal(readyRes.status, 200);
    const readyBody = await readyRes.json();
    assert.equal(readyBody.ready, true);

    const assessRes = await fetch(`${baseUrl}/api/assess`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        inputType: 'message',
        content:
          'Chase Security Alert: Your account will be suspended. Share your OTP code immediately at https://chase-verify-login.xyz/auth'
      })
    });
    assert.equal(assessRes.status, 200);
    const body = await assessRes.json();
    assert.equal(body.category, 'High risk');

    const forwardedIp = getClientIdentifier({
      headers: { 'x-vercel-forwarded-for': '203.0.113.10, 10.0.0.1' },
      socket: { remoteAddress: '127.0.0.1' }
    });
    assert.equal(forwardedIp, '203.0.113.10');
  } finally {
    if (prevVercel === undefined) delete process.env.VERCEL;
    else process.env.VERCEL = prevVercel;
    await new Promise((resolve) => server.close(resolve));
  }
});
