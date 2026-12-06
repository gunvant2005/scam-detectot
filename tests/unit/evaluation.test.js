import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateDataset } from '../../src/evaluation/evaluator.js';

test('labelled evaluation dataset achieves high precision, high recall, and zero trusted-domain false positives', () => {
  const report = evaluateDataset();

  assert.ok(report.total >= 30, `Expected >= 30 labelled samples, got ${report.total}`);
  assert.equal(
    report.trustedDomainFalsePositives,
    0,
    `Trusted domain false positives found: ${JSON.stringify(report.misclassified)}`
  );
  assert.ok(report.precision >= 0.95, `Expected precision >= 0.95, got ${report.precision}`);
  assert.ok(report.recall >= 0.95, `Expected recall >= 0.95, got ${report.recall}`);

  for (const requiredCat of [
    'phishing',
    'fake_delivery',
    'banking_scam',
    'job_scam',
    'fake_prize',
    'romance_investment',
    'ceo_fraud',
    'legitimate_transactional'
  ]) {
    assert.ok(report.byCategory[requiredCat], `Missing dataset category: ${requiredCat}`);
  }
});
