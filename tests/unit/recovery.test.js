import test from 'node:test';
import assert from 'node:assert/strict';
import {
  INTERACTION_OPTIONS,
  SAFETY_CHECKLIST_ITEMS,
  formatIncidentExport,
  generateRecoveryPlan,
  normalizeInteractionSelections,
  redactSensitiveNotes
} from '../../public/recovery/recoveryEngine.js';
import {
  COUNTRY_REPORTING_CONFIG,
  getReportingGuidance
} from '../../public/recovery/reportingConfig.js';

test('recovery steps change based on selected incident type', () => {
  const linkOnly = generateRecoveryPlan(['clicked_link']);
  const passwordOnly = generateRecoveryPlan(['entered_password']);
  const remoteOnly = generateRecoveryPlan(['installed_remote']);
  const viewedOnly = generateRecoveryPlan(['viewed_only']);

  assert.equal(linkOnly.highestSeverity, 'medium');
  assert.ok(linkOnly.steps.some((s) => s.id === 'clicked_link_containment'));
  assert.equal(
    linkOnly.steps.some((s) => s.id === 'remove_remote_software'),
    false
  );

  assert.equal(passwordOnly.highestSeverity, 'high');
  assert.ok(passwordOnly.steps.some((s) => s.id === 'change_passwords_trusted_device'));

  assert.equal(remoteOnly.highestSeverity, 'critical');
  assert.ok(remoteOnly.steps.some((s) => s.id === 'remove_remote_software'));

  assert.equal(viewedOnly.highestSeverity, 'low');
  assert.ok(viewedOnly.steps.some((s) => s.id === 'viewed_only_guidance'));
  assert.equal(viewedOnly.steps.length, 1);
});

test('critical actions appear first before high and medium steps for multi-severity incidents', () => {
  const plan = generateRecoveryPlan([
    'clicked_link',
    'entered_password',
    'sent_payment',
    'shared_secret'
  ]);

  assert.equal(plan.highestSeverity, 'critical');
  assert.ok(plan.steps.length >= 4);

  const rank = { low: 1, medium: 2, high: 3, critical: 4 };
  for (let i = 1; i < plan.steps.length; i += 1) {
    assert.ok(
      rank[plan.steps[i - 1].priority] >= rank[plan.steps[i].priority],
      `Expected step ${i - 1} (${plan.steps[i - 1].priority}) >= step ${i} (${plan.steps[i].priority})`
    );
  }

  assert.equal(plan.steps[0].priority, 'critical');
  assert.ok(plan.steps.some((s) => /recovery fees/i.test(s.title)));
});

test('viewed_only selection stays mutually exclusive with active interactions', () => {
  assert.deepEqual(normalizeInteractionSelections(['viewed_only', 'clicked_link']), [
    'clicked_link'
  ]);
  assert.deepEqual(normalizeInteractionSelections(['viewed_only']), ['viewed_only']);
  assert.equal(INTERACTION_OPTIONS.length, 8);
  assert.equal(SAFETY_CHECKLIST_ITEMS.length, 6);
});

test('sensitive values are redacted from local notes and exported incident text', () => {
  const rawNotes = [
    'Called bank after scam at 10:15am.',
    'Card number: 4532 1234 5678 9012',
    'OTP was 482910, bank ref #9912',
    'PIN: 4829',
    'CVV = 847',
    'password is MySecretPassword99',
    'recovery code: ABCD-1234-EFGH',
    'seed phrase: alpha bravo charlie delta echo foxtrot'
  ].join('\n');

  const { redactedText, wasRedacted } = redactSensitiveNotes(rawNotes);
  assert.equal(wasRedacted, true);
  assert.equal(redactedText.includes('4532 1234 5678 9012'), false);
  assert.equal(redactedText.includes('482910'), false);
  assert.equal(redactedText.includes('4829'), false);
  assert.equal(redactedText.includes('847'), false);
  assert.equal(redactedText.includes('MySecretPassword99'), false);
  assert.equal(redactedText.includes('ABCD-1234-EFGH'), false);
  assert.equal(redactedText.includes('alpha bravo charlie'), false);
  assert.ok(redactedText.includes('bank ref #9912'));

  const exported = formatIncidentExport({
    notes: rawNotes,
    selectedIds: ['shared_secret', 'sent_payment'],
    checklistState: { stop_contact: true, secure_accounts: true },
    countryCode: 'US',
    exportedAt: '2026-12-06T00:00:00.000Z'
  });

  assert.equal(exported.wasRedacted, true);
  assert.equal(exported.content.includes('4532 1234 5678 9012'), false);
  assert.equal(exported.content.includes('MySecretPassword99'), false);
  assert.ok(exported.content.includes('[x] Stop contact'));
  assert.ok(exported.content.includes('[ ] Monitor accounts'));
});

test('no reporting link is shown unless explicitly configured as HTTPS in reporting config', () => {
  for (const country of COUNTRY_REPORTING_CONFIG) {
    const res = getReportingGuidance(country.code);
    assert.equal(
      res.officialReportUrl,
      null,
      `Unexpected default reporting URL for ${country.code}`
    );
    assert.equal(res.hasConfiguredRoute, false);
    assert.match(res.verificationReminder, /verify official reporting routes for your country/i);
  }

  const customConfig = [
    {
      code: 'TEST_HTTPS',
      label: 'Configured Country',
      agencyHint: 'Official portal',
      guidance: 'Use configured official portal.',
      officialReportUrl: 'https://official-reporting.example.gov/report'
    },
    {
      code: 'TEST_INSECURE',
      label: 'Insecure URL Rejected',
      agencyHint: 'Official portal',
      guidance: 'Ignore non-HTTPS.',
      officialReportUrl: 'http://insecure.example.gov/report'
    }
  ];

  const configured = getReportingGuidance('TEST_HTTPS', customConfig);
  assert.equal(configured.hasConfiguredRoute, true);
  assert.equal(configured.officialReportUrl, 'https://official-reporting.example.gov/report');

  const insecure = getReportingGuidance('TEST_INSECURE', customConfig);
  assert.equal(insecure.hasConfiguredRoute, false);
  assert.equal(insecure.officialReportUrl, null);
});
