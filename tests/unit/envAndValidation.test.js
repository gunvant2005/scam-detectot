import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import test from 'node:test';
import assert from 'node:assert/strict';
import { loadLocalEnv } from '../../src/env.js';
import {
  ValidationError,
  readImageUploadPayload,
  readJsonBody,
  validateAssessmentPayload,
  validateFeedbackPayload
} from '../../src/middleware/validateInput.js';
import { extractImageForReview } from '../../src/services/imageAnalyzer.js';
import { createMetricsStore } from '../../src/services/metrics.js';
import { checkUrlReputation } from '../../src/services/urlReputation.js';
import { redactSensitiveText } from '../../src/utils/security.js';

function createMockRequest(bodyChunks, headers = {}) {
  const iterable = Readable.from(bodyChunks);
  iterable.headers = headers;
  iterable.socket = { remoteAddress: '127.0.0.1' };
  return iterable;
}

function makeTinyPngWithText() {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(80, 0);
  ihdr.writeUInt32BE(60, 4);
  ihdr[8] = 8;
  ihdr[9] = 2;
  const chunk = (type, data) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    return Buffer.concat([len, Buffer.from(type, 'ascii'), data, Buffer.alloc(4)]);
  };
  return Buffer.concat([
    sig,
    chunk('IHDR', ihdr),
    chunk('IDAT', Buffer.from([0x78, 0x9c, 0x63, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01])),
    chunk('IEND', Buffer.alloc(0))
  ]);
}

test('loadLocalEnv parses quoted values, ignores comments/invalid keys, and preserves existing env vars', () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'scamshield-env-'));
  const envFile = path.join(tempDir, '.env');
  const missingFile = path.join(tempDir, '.missing.env');

  // Missing .env should no-op quietly
  loadLocalEnv(missingFile);

  fs.writeFileSync(
    envFile,
    [
      '# comment line',
      '',
      'INVALID LINE WITHOUT EQUALS',
      '123INVALID_KEY=ignored',
      'SCAMSHIELD_TEST_QUOTED="hello world"',
      "SCAMSHIELD_TEST_SINGLE='single value'",
      'SCAMSHIELD_TEST_EXISTING=from_file'
    ].join('\n'),
    'utf8'
  );

  process.env.SCAMSHIELD_TEST_EXISTING = 'from_process';
  delete process.env.SCAMSHIELD_TEST_QUOTED;
  delete process.env.SCAMSHIELD_TEST_SINGLE;

  try {
    loadLocalEnv(envFile);
    assert.equal(process.env.SCAMSHIELD_TEST_QUOTED, 'hello world');
    assert.equal(process.env.SCAMSHIELD_TEST_SINGLE, 'single value');
    assert.equal(process.env.SCAMSHIELD_TEST_EXISTING, 'from_process');
  } finally {
    delete process.env.SCAMSHIELD_TEST_QUOTED;
    delete process.env.SCAMSHIELD_TEST_SINGLE;
    delete process.env.SCAMSHIELD_TEST_EXISTING;
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('validateInput rejects malformed JSON, wrong media types, oversized payloads, invalid base64, and missing consent', async () => {
  assert.throws(() => validateAssessmentPayload(null), ValidationError);
  assert.throws(
    () => validateAssessmentPayload({ inputType: 123, content: 'hi' }),
    ValidationError
  );
  assert.throws(
    () => validateAssessmentPayload({ inputType: 'unknown_type', content: 'hi' }),
    ValidationError
  );
  assert.throws(
    () => validateAssessmentPayload({ inputType: 'message', content: 42 }),
    ValidationError
  );
  assert.throws(
    () => validateAssessmentPayload({ inputType: 'message', content: '   ' }),
    ValidationError
  );

  assert.throws(() => validateFeedbackPayload([]), ValidationError);
  assert.throws(
    () => validateFeedbackPayload({ consentGiven: false, rating: 'helpful' }),
    ValidationError
  );
  assert.throws(
    () => validateFeedbackPayload({ consentGiven: true, rating: 'bad_rating' }),
    ValidationError
  );
  assert.throws(
    () =>
      validateFeedbackPayload(
        { consentGiven: true, rating: 'helpful', includeContent: true, content: 'x'.repeat(25) },
        10
      ),
    ValidationError
  );

  await assert.rejects(
    readJsonBody(createMockRequest([], { 'content-type': 'text/plain' })),
    (err) => err instanceof ValidationError && err.statusCode === 415
  );
  await assert.rejects(
    readJsonBody(
      createMockRequest([Buffer.from('{"a":1}')], {
        'content-type': 'application/json',
        'content-length': '99999'
      }),
      100
    ),
    (err) => err instanceof ValidationError && err.code === 'PAYLOAD_TOO_LARGE'
  );
  await assert.rejects(
    readJsonBody(
      createMockRequest([Buffer.from('x'.repeat(120))], { 'content-type': 'application/json' }),
      100
    ),
    (err) => err instanceof ValidationError && err.code === 'PAYLOAD_TOO_LARGE'
  );
  await assert.rejects(
    readJsonBody(createMockRequest([Buffer.from('   ')], { 'content-type': 'application/json' })),
    (err) => err instanceof ValidationError && err.code === 'EMPTY_BODY'
  );
  await assert.rejects(
    readJsonBody(
      createMockRequest([Buffer.from('{bad-json')], { 'content-type': 'application/json' })
    ),
    (err) => err instanceof ValidationError && err.code === 'MALFORMED_JSON'
  );

  await assert.rejects(
    readImageUploadPayload(createMockRequest([], { 'content-type': 'multipart/form-data' })),
    (err) => err instanceof ValidationError && err.code === 'INVALID_MULTIPART'
  );
  await assert.rejects(
    readImageUploadPayload(
      createMockRequest([Buffer.from('{"dataBase64":"!!!invalid-base64!!!"}')], {
        'content-type': 'application/json'
      })
    ),
    (err) => err instanceof ValidationError && err.code === 'INVALID_IMAGE_ENCODING'
  );
  await assert.rejects(
    readImageUploadPayload(createMockRequest([], { 'content-type': 'application/octet-stream' })),
    (err) => err instanceof ValidationError && err.statusCode === 415
  );
});

test('imageAnalyzer exercises HTTP OCR endpoint and Vision AI fallback, redirect blocking, and identity strip', async () => {
  const pngBuffer = makeTinyPngWithText();

  // 1. Custom HTTP OCR endpoint success
  const httpSuccess = await extractImageForReview({
    buffer: pngBuffer,
    declaredMimeType: 'image/png',
    config: {
      ocrEndpoint: 'https://ocr.example.com/extract',
      ocrApiKey: 'ocr-secret',
      ocrTimeoutMs: 2000
    },
    fetchFn: async (_url, opts) => {
      assert.equal(opts.redirect, 'manual');
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            extractedText: 'Urgent bank message: pay via gift card.',
            visualSignals: [{ tactic: 'payment_qr_code', severity: 'high' }]
          };
        }
      };
    }
  });
  assert.equal(httpSuccess.ocrStatus, 'completed');
  assert.equal(httpSuccess.visualSignals.length, 1);

  // 2. HTTP OCR redirect rejected safely
  const httpRedirect = await extractImageForReview({
    buffer: pngBuffer,
    declaredMimeType: 'image/png',
    config: { ocrEndpoint: 'https://ocr.example.com/extract' },
    fetchFn: async () => ({ ok: false, status: 302 })
  });
  assert.equal(httpRedirect.ocrStatus, 'fallback');

  // 3. Vision AI success strips forbidden facial recognition claims while preserving valid visual tactics
  const visionSuccess = await extractImageForReview({
    buffer: pngBuffer,
    declaredMimeType: 'image/png',
    config: { openAiApiKey: 'key', imageVisionAiEnabled: true },
    fetchFn: async (_url, opts) => {
      assert.equal(opts.redirect, 'manual');
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    extractedText: 'Verify account immediately.',
                    visualSignals: [
                      {
                        tactic: 'impersonation',
                        title: 'Facial recognition confirmed CEO identity',
                        whyRisky: 'Face match verified authentic CEO.',
                        severity: 'high'
                      },
                      {
                        tactic: 'urgency_banner',
                        title: 'Red countdown warning banner',
                        whyRisky: 'Pressures users into immediate transfers.',
                        severity: 'medium'
                      }
                    ]
                  })
                }
              }
            ]
          };
        }
      };
    }
  });
  assert.equal(visionSuccess.ocrStatus, 'completed');
  assert.equal(visionSuccess.visualSignals.length, 1);
  assert.equal(visionSuccess.visualSignals[0].tactic, 'urgency_banner');
});

test('urlReputation retries transient 503 once safely within budget and never retries redirects or 401', async () => {
  let transientAttempts = 0;
  const retryResult = await checkUrlReputation('https://verify-bonus-claim.xyz/login', {
    config: {
      urlReputationProvider: 'custom_json',
      urlReputationApiKey: 'secret',
      urlReputationEndpoint: 'https://rep.example.com/check',
      urlReputationTimeoutMs: 2000,
      urlReputationMaxRetries: 1
    },
    fetchFn: async () => {
      transientAttempts += 1;
      if (transientAttempts === 1) {
        return { ok: false, status: 503 };
      }
      return {
        ok: true,
        status: 200,
        async json() {
          return { status: 'malicious', threats: ['PHISHING'] };
        }
      };
    }
  });
  assert.equal(transientAttempts, 2);
  assert.equal(retryResult.status, 'malicious');

  // 401 client/auth error must not retry
  let authAttempts = 0;
  const authFail = await checkUrlReputation('https://verify-bonus-claim.xyz/login', {
    config: {
      urlReputationProvider: 'custom_json',
      urlReputationApiKey: 'bad-key',
      urlReputationEndpoint: 'https://rep.example.com/check',
      urlReputationMaxRetries: 1
    },
    fetchFn: async () => {
      authAttempts += 1;
      return { ok: false, status: 401 };
    }
  });
  assert.equal(authAttempts, 1);
  assert.equal(authFail.status, 'unavailable');

  // 302 redirect must not retry
  let redirectAttempts = 0;
  const redirFail = await checkUrlReputation('https://verify-bonus-claim.xyz/login', {
    config: {
      urlReputationProvider: 'custom_json',
      urlReputationApiKey: 'key',
      urlReputationEndpoint: 'https://rep.example.com/check',
      urlReputationMaxRetries: 1
    },
    fetchFn: async () => {
      redirectAttempts += 1;
      return { ok: false, status: 302 };
    }
  });
  assert.equal(redirectAttempts, 1);
  assert.equal(redirFail.errorCode, 'REDIRECT_BLOCKED');
});

test('redactSensitiveText and latency metrics compute bounded distributions accurately', () => {
  const cleaned = redactSensitiveText('OTP: 492011 password=MySecret99 card 4111-1111-1111-4444');
  assert.equal(cleaned.includes('492011'), false);
  assert.equal(cleaned.includes('MySecret99'), false);
  assert.equal(cleaned.includes('4444'), false);

  const metrics = createMetricsStore();
  metrics.recordApiLatency({ durationMs: 12.5 });
  metrics.recordApiLatency({ durationMs: 37.5 });
  metrics.recordError(400);
  metrics.recordAssessment({
    inputType: 'message',
    category: 'High risk',
    analysisMode: 'local_fallback',
    analysisDurationMs: 25,
    localDurationMs: 3
  });
  metrics.recordReputationCheck({ status: 'unavailable', errorType: 'TIMEOUT' });

  const snap = metrics.getSnapshot();
  assert.equal(snap.latency.apiMs.count, 2);
  assert.equal(snap.latency.apiMs.avgMs, 25);
  assert.equal(snap.latency.apiMs.maxMs, 37.5);
  assert.equal(snap.latency.analysisMs.avgMs, 25);
  assert.equal(snap.latency.localEngineMs.avgMs, 3);
  assert.equal(snap.errors.errorRate, 0.5);
  assert.equal(snap.reputation.failureRate, 1);
});
