import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { assessContentLocally } from '../engine/riskEngine.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export function loadDefaultEvaluationDataset() {
  const datasetPath = path.resolve(__dirname, '..', '..', 'evaluation', 'dataset.json');
  return JSON.parse(fs.readFileSync(datasetPath, 'utf8'));
}

export function evaluateDataset(dataset = loadDefaultEvaluationDataset()) {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;

  const byCategory = {};
  const misclassified = [];
  let trustedDomainFalsePositives = 0;

  for (const item of dataset) {
    const assessment = assessContentLocally({
      content: item.content,
      inputType: item.inputType
    });

    const predictedRisky = assessment.category !== 'Low signals';
    const expectedRisky = Boolean(item.expectedRisky);

    if (!byCategory[item.category]) {
      byCategory[item.category] = { total: 0, tp: 0, fp: 0, tn: 0, fn: 0 };
    }
    byCategory[item.category].total += 1;

    if (expectedRisky && predictedRisky) {
      tp += 1;
      byCategory[item.category].tp += 1;
    } else if (!expectedRisky && predictedRisky) {
      fp += 1;
      byCategory[item.category].fp += 1;
      if (item.category === 'legitimate_transactional') {
        trustedDomainFalsePositives += 1;
      }
      misclassified.push({
        id: item.id,
        category: item.category,
        expectedRisky,
        predictedCategory: assessment.category,
        score: assessment.score
      });
    } else if (!expectedRisky && !predictedRisky) {
      tn += 1;
      byCategory[item.category].tn += 1;
    } else {
      fn += 1;
      byCategory[item.category].fn += 1;
      misclassified.push({
        id: item.id,
        category: item.category,
        expectedRisky,
        predictedCategory: assessment.category,
        score: assessment.score
      });
    }
  }

  const total = dataset.length;
  const precision = tp + fp > 0 ? tp / (tp + fp) : 1;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 1;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const accuracy = total > 0 ? (tp + tn) / total : 1;

  return {
    total,
    tp,
    fp,
    tn,
    fn,
    precision,
    recall,
    f1,
    accuracy,
    trustedDomainFalsePositives,
    byCategory,
    misclassified
  };
}
