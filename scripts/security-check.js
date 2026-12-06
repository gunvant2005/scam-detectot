import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

const SCAN_DIRS = ['src', 'public'];
const FORBIDDEN_PATTERNS = [
  { name: 'innerHTML assignment', regex: /\.innerHTML\s*=/g },
  { name: 'outerHTML assignment', regex: /\.outerHTML\s*=/g },
  { name: 'insertAdjacentHTML call', regex: /\.insertAdjacentHTML\s*\(/g },
  { name: 'document.write call', regex: /document\.write\s*\(/g },
  { name: 'eval call', regex: /\beval\s*\(/g },
  { name: 'new Function constructor', regex: /\bnew\s+Function\s*\(/g },
  { name: 'hardcoded OpenAI key', regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g },
  { name: 'child_process execution', regex: /\bnode:child_process\b|\bchild_process\b/g }
];

const ENGINE_FORBIDDEN = [
  { name: 'network fetch in local engine', regex: /\bfetch\s*\(/g },
  {
    name: 'http/https client in local engine',
    regex: /\bnode:https?\b|\bhttps?\.(?:get|request)\s*\(/g
  },
  { name: 'dns lookup in local engine', regex: /\bnode:dns\b|\bdns\./g }
];

const PUBLIC_FORBIDDEN = [
  {
    name: 'API key reference in frontend',
    regex: /\b(?:OPENAI_API_KEY|URL_REPUTATION_API_KEY|METRICS_TOKEN|OCR_API_KEY)\b/g
  },
  { name: 'window.open navigation in frontend', regex: /\bwindow\.open\s*\(/g },
  {
    name: 'location redirect assignment in frontend',
    regex: /\blocation\.(?:href|assign|replace)\s*=/g
  }
];

const SERVER_LOG_FORBIDDEN = [
  {
    name: 'logging submitted content or secrets',
    regex:
      /console\.(?:log|info|warn|error)\([^)]*\b(?:content|body\.content|validated\.content|openAiApiKey|urlReputationApiKey|metricsToken|ocrApiKey)\b/g
  }
];

function walkJsFiles(dirPath) {
  if (!fs.existsSync(dirPath)) return [];
  const results = [];
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkJsFiles(full));
    } else if (entry.isFile() && /\.(js|mjs|html)$/i.test(entry.name)) {
      results.push(full);
    }
  }
  return results;
}

function runChecks() {
  const issues = [];

  const pkgPath = path.join(ROOT_DIR, 'package.json');
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
  const runtimeDeps = Object.keys(pkg.dependencies || {});
  if (runtimeDeps.length > 0) {
    issues.push(
      `Expected zero runtime dependencies for minimal attack surface, found: ${runtimeDeps.join(', ')}`
    );
  }

  for (const relDir of SCAN_DIRS) {
    const files = walkJsFiles(path.join(ROOT_DIR, relDir));
    for (const filePath of files) {
      const content = fs.readFileSync(filePath, 'utf8');
      const relFile = path.relative(ROOT_DIR, filePath);

      for (const rule of FORBIDDEN_PATTERNS) {
        if (rule.regex.test(content)) {
          issues.push(`${relFile}: detected forbidden pattern (${rule.name})`);
        }
        rule.regex.lastIndex = 0;
      }

      if (relFile.startsWith(`src${path.sep}engine`)) {
        for (const rule of ENGINE_FORBIDDEN) {
          if (rule.regex.test(content)) {
            issues.push(`${relFile}: engine must never perform network/DNS calls (${rule.name})`);
          }
          rule.regex.lastIndex = 0;
        }
      }

      if (relFile.startsWith(`public${path.sep}`)) {
        for (const rule of PUBLIC_FORBIDDEN) {
          if (rule.regex.test(content)) {
            issues.push(`${relFile}: forbidden frontend pattern (${rule.name})`);
          }
          rule.regex.lastIndex = 0;
        }
      }

      if (relFile.startsWith(`src${path.sep}`)) {
        for (const rule of SERVER_LOG_FORBIDDEN) {
          if (rule.regex.test(content)) {
            issues.push(`${relFile}: forbidden server logging of sensitive data (${rule.name})`);
          }
          rule.regex.lastIndex = 0;
        }
      }
    }
  }

  if (issues.length > 0) {
    console.error('Security check FAILED:');
    for (const issue of issues) {
      console.error(`  - ${issue}`);
    }
    process.exitCode = 1;
    return;
  }

  console.log(
    'Security static checks passed: 0 runtime dependencies, no unsafe DOM sinks, no engine network calls, no hardcoded secrets.'
  );
}

runChecks();
