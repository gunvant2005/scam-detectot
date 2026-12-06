import test from 'node:test';
import assert from 'node:assert/strict';
import { assessContentLocally } from '../../src/engine/riskEngine.js';
import { containsUnsafeClickAdvice } from '../../src/utils/security.js';

test('detects phishing bank message with OTP and password request as High risk', () => {
  const result = assessContentLocally({
    inputType: 'message',
    content:
      'Chase Security Alert: Unauthorized login detected. Your account will be suspended within 24 hours. Send me your OTP code and enter your debit card PIN at https://chase-verify-account.xyz/login'
  });

  assert.equal(result.category, 'High risk');
  assert.ok(result.score >= 65 && result.score <= 100, `Expected score >= 65, got ${result.score}`);

  const categories = new Set(result.signals.map((s) => s.category));
  assert.ok(categories.has('urgency_threats'));
  assert.ok(categories.has('credential_request'));
  assert.ok(categories.has('impersonation'));
  assert.ok(categories.has('suspicious_url'));

  for (const signal of result.signals) {
    assert.ok(signal.title.length > 0);
    assert.ok(signal.whyRisky.length > 0);
    assert.ok(['low', 'medium', 'high', 'critical'].includes(signal.severity));
  }

  assert.ok(result.recommendations.length >= 3 && result.recommendations.length <= 4);
  for (const rec of result.recommendations) {
    assert.equal(containsUnsafeClickAdvice(rec), false, `Unsafe link advice found: ${rec}`);
  }
  assert.match(result.disclaimer, /not confirmed proof/i);
  assert.match(result.explanation, /suspicious/i);
});

test('detects cryptocurrency payment request and fake prize advance-fee scam', () => {
  const cryptoPrize = assessContentLocally({
    inputType: 'offer',
    content:
      'Congratulations! You have won $50,000 in an unclaimed lottery reward. Pay a $150 processing fee via Bitcoin wallet address or USDT payment required to claim your prize.'
  });

  assert.equal(cryptoPrize.category, 'High risk');
  assert.ok(cryptoPrize.score >= 65 && cryptoPrize.score <= 100);
  const categories = new Set(cryptoPrize.signals.map((s) => s.category));
  assert.ok(categories.has('fake_rewards_offers'));
  assert.ok(categories.has('suspicious_payment'));
});

test('detects gift-card and CEO impersonation with secrecy and WhatsApp migration', () => {
  const result = assessContentLocally({
    inputType: 'social_engineering',
    content:
      'Hi, this is the CEO. I am stuck in a meeting and cannot take calls. Keep this confidential and do not tell finance. Buy 5 Apple gift cards or Steam cards and send the card codes on WhatsApp right away.'
  });

  assert.equal(result.category, 'High risk');
  assert.ok(result.score >= 65 && result.score <= 100);
  const categories = new Set(result.signals.map((s) => s.category));
  assert.ok(categories.has('impersonation'));
  assert.ok(categories.has('suspicious_payment'));
  assert.ok(categories.has('secrecy_offplatform'));
});

test('detects remote-access software request (AnyDesk / TeamViewer / screen share)', () => {
  const result = assessContentLocally({
    inputType: 'email',
    content:
      'Microsoft Support: Urgent refund notice. Install AnyDesk and share your screen with our technician using the session code so we can process your refund.'
  });

  assert.equal(result.category, 'High risk');
  assert.ok(result.score >= 65 && result.score <= 100);
  assert.ok(result.signals.some((s) => s.category === 'remote_access'));
  assert.ok(result.recommendations.some((r) => /AnyDesk|TeamViewer|remote-access/i.test(r)));
});

test('detects raw-IP URL as High risk and defangs it cleanly', () => {
  const result = assessContentLocally({
    inputType: 'url',
    content: 'http://198.51.100.42:8443/secure/verify-otp'
  });

  assert.equal(result.category, 'High risk');
  assert.ok(result.score >= 65 && result.score <= 100);
  assert.ok(result.signals.some((s) => s.title.toLowerCase().includes('ip')));
  assert.equal(result.inspectedUrls.length, 1);
  assert.ok(result.inspectedUrls[0].defangedUrl.startsWith('hxxp://'));
  assert.ok(result.inspectedUrls[0].defangedUrl.includes('[.]'));
});

test('protects trusted official domains including rbi.org.in and legitimate security alerts from false positives', () => {
  const trustedDomains = [
    'https://www.rbi.org.in',
    'https://rbi.org.in/Scripts/NotificationUser.aspx',
    'https://www.paypal.com/signin',
    'https://accounts.google.com/ServiceLogin',
    'https://login.microsoftonline.com/',
    'https://www.irs.gov/refunds',
    'https://www.chase.com'
  ];

  for (const url of trustedDomains) {
    const res = assessContentLocally({ inputType: 'url', content: url });
    assert.equal(res.category, 'Low signals', `False positive for ${url}: score=${res.score}`);
    assert.equal(res.score, 0, `Expected score 0 for ${url}`);
    assert.equal(res.inspectedUrls[0].isTrusted, true, `Expected trusted=true for ${url}`);
  }

  const benignSecurityNotice = assessContentLocally({
    inputType: 'message',
    content:
      'Chase Security: Unusual sign-in detected on your account. Review your activity in our app or at https://www.chase.com. We will never ask you for your password, OTP, or PIN.'
  });
  assert.equal(benignSecurityNotice.category, 'Low signals');
  assert.ok(
    benignSecurityNotice.score < 30,
    `Expected Low signals (<30), got ${benignSecurityNotice.score}`
  );

  const rbiNotice = assessContentLocally({
    inputType: 'message',
    content:
      'Read the official Reserve Bank of India (RBI) customer awareness circular at https://www.rbi.org.in. RBI never asks for OTP or PIN.'
  });
  assert.equal(rbiNotice.category, 'Low signals');
  assert.equal(rbiNotice.score, 0);
});

test('avoids false positives on benign domains containing brand substrings like purchase.com or startups.com', () => {
  const benignUrls = [
    'https://www.purchase.com/orders',
    'https://startups.com/guides',
    'https://orbit.com/schedule'
  ];

  for (const url of benignUrls) {
    const res = assessContentLocally({ inputType: 'url', content: url });
    assert.equal(res.category, 'Low signals', `False positive brand match on ${url}`);
    assert.equal(
      res.signals.some((s) => s.title.includes('Look-alike')),
      false
    );
  }
});

test('warns user without storing when sensitive credentials appear pasted', () => {
  const result = assessContentLocally({
    inputType: 'message',
    content: 'My PIN is 4829 and OTP is 918273, is this a scam?'
  });
  assert.ok(result.sensitiveDataWarning, 'Expected warning when PIN/OTP value is pasted');
});
