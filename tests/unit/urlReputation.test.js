import test from 'node:test';
import assert from 'node:assert/strict';
import {
  checkUrlReputation,
  isPrivateOrReservedIp,
  normalizeUrlForReputation
} from '../../src/services/urlReputation.js';
import { createReputationCache } from '../../src/services/reputationCache.js';
import { assessSubmission } from '../../src/services/assessmentService.js';

test('rejects private/internal IPs, localhost, credentials, and unsupported schemes before any provider lookup', async () => {
  const unsafeInputs = [
    'http://127.0.0.1/admin',
    'http://10.0.0.5/internal',
    'http://169.254.169.254/latest/meta-data/',
    'http://172.16.12.1/login',
    'http://192.168.1.1/router',
    'http://100.64.0.1/cgnat',
    'http://[::1]/local',
    'http://[fe80::1]/link-local',
    'http://[::ffff:127.0.0.1]/mapped',
    'http://localhost:3000/api',
    'http://service.internal/secret',
    'http://printer.local/setup',
    'file:///etc/passwd',
    'data:text/html,<script>alert(1)</script>',
    'javascript:alert(1)',
    'https://user:pass@example.com/login',
    'https://paypal.com@evil.com/login'
  ];

  let fetchCalled = false;
  for (const input of unsafeInputs) {
    const norm = normalizeUrlForReputation(input);
    assert.equal(norm.valid, false, `Expected rejection for ${input}`);

    const rep = await checkUrlReputation(input, {
      config: { urlReputationProvider: 'google_safe_browsing', urlReputationApiKey: 'test-key' },
      fetchFn: async () => {
        fetchCalled = true;
        throw new Error('Should never fetch unsafe URLs');
      }
    });
    assert.equal(rep.status, 'unavailable');
    assert.ok(rep.rejectedReason);
  }

  assert.equal(fetchCalled, false);
  assert.equal(isPrivateOrReservedIp('8.8.8.8'), false);
  assert.equal(isPrivateOrReservedIp('169.254.169.254'), true);
});

test('defaults to disabled / unavailable without external calls', async () => {
  let called = false;
  const result = await checkUrlReputation('https://example.com/verify', {
    config: { urlReputationProvider: 'disabled', urlReputationApiKey: '' },
    fetchFn: async () => {
      called = true;
      return {
        ok: true,
        status: 200,
        async json() {
          return {};
        }
      };
    }
  });

  assert.equal(called, false);
  assert.equal(result.status, 'unavailable');
  assert.equal(result.provider, 'disabled');
});

test('blocks redirects, timeouts, and provider HTTP failures safely', async () => {
  const redirectRes = await checkUrlReputation('https://suspicious-example.xyz/login', {
    config: {
      urlReputationProvider: 'custom_json',
      urlReputationApiKey: 'k',
      urlReputationEndpoint: 'https://rep.example.com/check'
    },
    fetchFn: async (_url, opts) => {
      assert.equal(opts.redirect, 'manual');
      return { status: 302, ok: false };
    }
  });
  assert.equal(redirectRes.status, 'unavailable');

  const timeoutRes = await checkUrlReputation('https://suspicious-example.xyz/login', {
    config: {
      urlReputationProvider: 'google_safe_browsing',
      urlReputationApiKey: 'k',
      urlReputationTimeoutMs: 500
    },
    fetchFn: async () => {
      const err = new Error('Timeout');
      err.name = 'AbortError';
      throw err;
    }
  });
  assert.equal(timeoutRes.status, 'unavailable');
});

test('merges malicious reputation results while never lowering local score on clean, unknown, or unavailable states', async () => {
  const phishingContent =
    'Chase Security: Enter your OTP and password at https://chase-verify-account.xyz/login';

  const maliciousFetch = async () => ({
    ok: true,
    status: 200,
    async json() {
      return {
        matches: [{ threatType: 'SOCIAL_ENGINEERING' }]
      };
    }
  });

  const withMalicious = await assessSubmission({
    content: phishingContent,
    inputType: 'message',
    config: { urlReputationProvider: 'google_safe_browsing', urlReputationApiKey: 'key' },
    fetchFn: maliciousFetch
  });

  assert.equal(withMalicious.reputationSummary.overallStatus, 'malicious');
  assert.ok(withMalicious.localSignals.length > 0);
  assert.ok(withMalicious.reputationSignals.length === 1);
  assert.equal(withMalicious.reputationSignals[0].source, 'url_reputation');
  assert.equal(withMalicious.localSignals[0].source, 'local_rules');
  assert.ok(withMalicious.score >= 85);

  const cleanFetch = async () => ({
    ok: true,
    status: 200,
    async json() {
      return { status: 'clean' };
    }
  });

  const withCleanOnPhishing = await assessSubmission({
    content: phishingContent,
    inputType: 'message',
    config: {
      urlReputationProvider: 'custom_json',
      urlReputationApiKey: 'key',
      urlReputationEndpoint: 'https://rep.example.com/check'
    },
    fetchFn: cleanFetch
  });

  assert.equal(withCleanOnPhishing.category, 'High risk');
  assert.ok(
    withCleanOnPhishing.score >= 65,
    'Clean reputation must never lower local High risk score'
  );
  assert.match(
    withCleanOnPhishing.reputationSummary.safetyNote,
    /never guarantees a link is safe/i
  );
});

test('caches only non-sensitive successful reputation verdicts briefly and never caches unavailable failures', async () => {
  const cache = createReputationCache({ maxEntries: 10, ttlMs: 1000 });
  let fetchCount = 0;

  const okFetch = async () => {
    fetchCount += 1;
    return {
      ok: true,
      status: 200,
      async json() {
        return { status: 'suspicious', threats: ['PHISHING'] };
      }
    };
  };

  const first = await checkUrlReputation('https://unknown-check.xyz/login', {
    config: {
      urlReputationProvider: 'custom_json',
      urlReputationApiKey: 'key',
      urlReputationEndpoint: 'https://rep.example.com/check'
    },
    fetchFn: okFetch,
    cache
  });
  assert.equal(first.status, 'suspicious');
  assert.equal(fetchCount, 1);
  assert.equal(cache.size(), 1);

  const second = await checkUrlReputation('https://unknown-check.xyz/login', {
    config: {
      urlReputationProvider: 'custom_json',
      urlReputationApiKey: 'key',
      urlReputationEndpoint: 'https://rep.example.com/check'
    },
    fetchFn: okFetch,
    cache
  });
  assert.equal(second.status, 'suspicious');
  assert.equal(second.cached, true);
  assert.equal(fetchCount, 1);

  // Unavailable results must NOT be cached
  const failingFetch = async () => ({ ok: false, status: 503 });
  const failRes = await checkUrlReputation('https://other-check.xyz/login', {
    config: {
      urlReputationProvider: 'custom_json',
      urlReputationApiKey: 'key',
      urlReputationEndpoint: 'https://rep.example.com/check'
    },
    fetchFn: failingFetch,
    cache
  });
  assert.equal(failRes.status, 'unavailable');
  assert.equal(cache.size(), 1);
});
