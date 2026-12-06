import { evaluateDataset } from '../src/evaluation/evaluator.js';

function pct(val) {
  return `${(val * 100).toFixed(1)}%`;
}

const report = evaluateDataset();

console.log('=== ScamShield Evaluation Report ===');
console.log(`Total labelled cases : ${report.total}`);
console.log(`True Positives  (TP) : ${report.tp}`);
console.log(`False Positives (FP) : ${report.fp}`);
console.log(`True Negatives  (TN) : ${report.tn}`);
console.log(`False Negatives (FN) : ${report.fn}`);
console.log(`Precision            : ${pct(report.precision)}`);
console.log(`Recall               : ${pct(report.recall)}`);
console.log(`F1 Score             : ${pct(report.f1)}`);
console.log(`Accuracy             : ${pct(report.accuracy)}`);
console.log(`Trusted FP count     : ${report.trustedDomainFalsePositives}`);
console.log('');
console.log('Per-category breakdown:');
for (const [cat, stats] of Object.entries(report.byCategory)) {
  console.log(
    `  - ${cat.padEnd(25)} total=${stats.total} tp=${stats.tp} fp=${stats.fp} tn=${stats.tn} fn=${stats.fn}`
  );
}

if (report.misclassified.length > 0) {
  console.log('');
  console.log('Misclassified items:');
  for (const item of report.misclassified) {
    console.log(
      `  * ${item.id} (${item.category}): expectedRisky=${item.expectedRisky}, got=${item.predictedCategory} (${item.score})`
    );
  }
}

if (report.trustedDomainFalsePositives > 0 || report.precision < 0.9 || report.recall < 0.9) {
  process.exitCode = 1;
}
