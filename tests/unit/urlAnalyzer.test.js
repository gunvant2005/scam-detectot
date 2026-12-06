import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSingleUrl, analyzeUrlsInText } from '../../src/engine/urlAnalyzer.js';

test('safely parses invalid and malformed URLs and flags dangerous non-web schemes without throwing', () => {
  const invalidUrls = [
    'http://256.256.256.256/login',
    'http://[::1/bad-ipv6',
    'ht!tp://broken url with spaces',
    'not-even-a-url'
  ];

  for (const bad of invalidUrls) {
    const res = analyzeSingleUrl(bad);
    assert.equal(res.isTrusted, false);
    assert.ok(res.signals.some((s) => s.id === 'url_malformed_url'));
    assert.ok(typeof res.defangedUrl === 'string');
  }

  const jsScheme = analyzeSingleUrl('javascript:alert(1)');
  assert.equal(jsScheme.isTrusted, false);
  assert.ok(jsScheme.signals.some((s) => s.id === 'url_dangerous_scheme'));
});

test('flags Punycode (xn--) and non-ASCII homoglyph domains', () => {
  const punycode = analyzeSingleUrl('https://xn--pple-43d.com/verify');
  assert.equal(punycode.isTrusted, false);
  assert.ok(punycode.signals.some((s) => s.id === 'url_punycode_homoglyph'));

  const cyrillic = analyzeSingleUrl('https://аpple.com/account');
  assert.equal(cyrillic.isTrusted, false);
  assert.ok(cyrillic.signals.some((s) => s.id === 'url_punycode_homoglyph'));
});

test('flags @ and %40 userinfo deception and backslash authority tricks even with trusted brand prefix', () => {
  const atTrick = analyzeSingleUrl('https://paypal.com@evil-verify.xyz/signin');
  assert.equal(atTrick.isTrusted, false);
  assert.ok(atTrick.signals.some((s) => s.id === 'url_userinfo_at'));

  const encodedAtTrick = analyzeSingleUrl('https://rbi.org.in%40evil-verify.xyz/kyc');
  assert.equal(encodedAtTrick.isTrusted, false);
  assert.ok(encodedAtTrick.signals.some((s) => s.id === 'url_userinfo_at'));

  const slashTrick = analyzeSingleUrl('https://paypal.com\\@evil-verify.xyz/signin');
  assert.equal(slashTrick.isTrusted, false);
  assert.ok(slashTrick.signals.some((s) => s.id === 'url_authority_backslash'));
});

test('prevents subdomain suffix bypass on trusted domains and catches lookalike brand spoofs', () => {
  const fakeSubdomain = analyzeSingleUrl('https://paypal.com.account-check.top/login');
  assert.equal(fakeSubdomain.isTrusted, false);
  assert.ok(fakeSubdomain.signals.some((s) => s.id === 'url_lookalike_domain'));
  assert.ok(fakeSubdomain.signals.some((s) => s.id === 'url_risky_tld'));

  const leetspeak = analyzeSingleUrl('https://paypa1-support.com/verify');
  assert.equal(leetspeak.isTrusted, false);
  assert.ok(leetspeak.signals.some((s) => s.id === 'url_lookalike_domain'));

  const compoundSpoof = analyzeSingleUrl('https://chaseverify.xyz/login');
  assert.equal(compoundSpoof.isTrusted, false);
  assert.ok(compoundSpoof.signals.some((s) => s.id === 'url_lookalike_domain'));

  const rbiSpoof = analyzeSingleUrl('https://rbi-kyc-update.top/verify');
  assert.equal(rbiSpoof.isTrusted, false);
  assert.ok(rbiSpoof.signals.some((s) => s.id === 'url_lookalike_domain'));
});

test('flags deep subdomains, IPv6, decimal IP, and open redirect abuse on trusted domains', () => {
  const deepSub = analyzeSingleUrl('https://a.b.c.d.example.top/update');
  assert.ok(deepSub.signals.some((s) => s.id === 'url_deep_subdomain'));

  const deepOrgIn = analyzeSingleUrl('https://login.verify.account.evil.org.in/kyc');
  assert.ok(deepOrgIn.signals.some((s) => s.id === 'url_deep_subdomain'));

  const ipv6 = analyzeSingleUrl('http://[2001:db8::1]/login');
  assert.ok(ipv6.signals.some((s) => s.id === 'url_raw_ip'));

  const decimalIp = analyzeSingleUrl('http://3232235777/login');
  assert.ok(decimalIp.signals.some((s) => s.id === 'url_raw_ip'));

  const openRedirect = analyzeSingleUrl('https://www.google.com/url?q=http://198.51.100.9/phish');
  assert.equal(openRedirect.isTrusted, false);
  assert.ok(openRedirect.signals.some((s) => s.id === 'url_open_redirect'));
});

test('does not allow a trusted URL in the same text to mask a second malicious URL', () => {
  const mixed = analyzeUrlsInText(
    'Official info at https://www.rbi.org.in, urgent verify at https://rbi-verify-kyc.xyz/otp',
    'message'
  );
  assert.equal(mixed.hasTrustedUrlOnly, false);
  assert.equal(mixed.hasUntrustedUrl, true);
  assert.ok(mixed.signals.some((s) => s.id === 'url_lookalike_domain'));
});

test('defangs nested query URLs cleanly without performing network calls', () => {
  const report = analyzeUrlsInText(
    'Check hxxps://micros0ft-login.xyz/auth?next=https://evil.top for update',
    'message'
  );
  assert.equal(report.inspectedUrls.length, 1);
  assert.equal(report.hasUntrustedUrl, true);
  assert.equal(report.inspectedUrls[0].defangedUrl.includes('https://'), false);
  assert.ok(report.inspectedUrls[0].defangedUrl.includes('hxxps://'));
});

test('flags high-abuse risky TLDs (.tk, .xyz, .top) consistently', () => {
  for (const url of [
    'https://portal-update.tk/auth',
    'https://claim-reward.xyz',
    'https://account-check.top/verify'
  ]) {
    const res = analyzeSingleUrl(url);
    assert.equal(res.isTrusted, false);
    assert.ok(
      res.signals.some((s) => s.id === 'url_risky_tld'),
      `Missing url_risky_tld for ${url}`
    );
  }
});
