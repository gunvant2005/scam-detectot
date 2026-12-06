import net from 'node:net';
import {
  PROTECTED_BRANDS,
  RISKY_TLDS,
  URL_SHORTENERS,
  isTrustedHostname
} from './trustedDomains.js';
import { defangUrl, hasHiddenUnicodeControls } from '../utils/security.js';

const EXPLICIT_URL_REGEX = /(?:https?|hxxps?):\/\/[^\s<>"'`]{1,2000}/gi;
const BARE_IPV4_URL_REGEX =
  /(?<![@\w.])(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:\/[^\s<>"'`]{0,1000})?/g;
const BARE_IPV6_URL_REGEX = /\[[0-9a-fA-F:]{2,45}\](?::\d{1,5})?(?:\/[^\s<>"'`]{0,1000})?/g;
const BARE_DOMAIN_URL_REGEX =
  /(?<![@\w.-])(?:[a-z0-9-]{1,63}\.){1,8}(?:com|net|org|gov|edu|io|co|uk|de|in|tk|ml|ga|cf|gq|top|xyz|click|work|zip|mov|cam|loan|win|bid|support|icu|buzz|rest|sbs|cfd|mom|quest|ly|gl|gd|gy)(?::\d{1,5})?(?:\/[^\s<>"'`]{0,1000})?/gi;

const DANGEROUS_SCHEME_REGEX = /^(javascript|data|vbscript|file):/i;

const TWO_PART_PUBLIC_SUFFIXES = new Set([
  'co.uk',
  'org.uk',
  'gov.uk',
  'ac.uk',
  'co.in',
  'org.in',
  'net.in',
  'gov.in',
  'ac.in',
  'com.au',
  'org.au',
  'gov.au',
  'com.br',
  'co.jp',
  'co.nz',
  'gc.ca'
]);

const REDIRECT_PARAM_NAMES = new Set([
  'url',
  'u',
  'q',
  'redirect',
  'redirect_url',
  'redirect_uri',
  'next',
  'target',
  'dest',
  'destination',
  'continue',
  'return',
  'return_to'
]);

const SENSITIVE_PATH_REGEX =
  /(?:^|[/?&._-])(login|signin|sign-in|verify|verification|otp|pin|cvv|password|passcode|wallet|kyc|refund|claim|webscr|update-?billing|unlock|suspend|auth)(?:[/?&._-]|$)/i;

const COMPOUND_BRAND_AFFIXES = [
  'verify',
  'verification',
  'login',
  'signin',
  'secure',
  'security',
  'support',
  'alert',
  'update',
  'kyc',
  'account',
  'accounts',
  'billing',
  'refund',
  'tracking',
  'track',
  'delivery',
  'portal',
  'online',
  'bank',
  'pay',
  'help',
  'official',
  'service',
  'check',
  'auth',
  'wallet',
  'recover',
  'recovery',
  'id'
];

const MULTI_LABEL_SHORTENER_SUFFIX = new Set([...URL_SHORTENERS]);

function stripTrailingPunctuation(token) {
  return token.replace(/[),.;:!?'"\]>]+$/, '');
}

/**
 * Generates simple leetspeak-normalized variants to detect look-alike brand spoofing
 * (e.g. paypa1 -> paypal, micros0ft -> microsoft, arnazon -> amazon).
 */
function normalizeLookalikeVariants(input) {
  const base = input.toLowerCase();
  const common = base
    .replace(/0/g, 'o')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/7/g, 't')
    .replace(/8/g, 'b')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');

  return [...new Set([base, common, common.replace(/1/g, 'l'), common.replace(/1/g, 'i')])];
}

/**
 * Computes Damerau-Levenshtein distance between two short strings (bounded for safety).
 */
function damerauLevenshtein(a, b) {
  const lenA = a.length;
  const lenB = b.length;
  if (Math.abs(lenA - lenB) > 3) {
    return 99;
  }

  const dp = Array.from({ length: lenA + 1 }, () => new Array(lenB + 1).fill(0));
  for (let i = 0; i <= lenA; i += 1) dp[i][0] = i;
  for (let j = 0; j <= lenB; j += 1) dp[0][j] = j;

  for (let i = 1; i <= lenA; i += 1) {
    for (let j = 1; j <= lenB; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let best = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        best = Math.min(best, dp[i - 2][j - 2] + cost);
      }
      dp[i][j] = best;
    }
  }
  return dp[lenA][lenB];
}

function getRegistrableParts(hostname) {
  const labels = hostname.toLowerCase().split('.').filter(Boolean);
  if (labels.length < 2) {
    return { labels, tld: labels[0] || '', sld: labels[0] || '', subdomainCount: 0 };
  }

  const lastTwo = `${labels.at(-2)}.${labels.at(-1)}`;
  const suffixLen = TWO_PART_PUBLIC_SUFFIXES.has(lastTwo) && labels.length >= 3 ? 2 : 1;
  const sldIndex = labels.length - suffixLen - 1;
  const sld = sldIndex >= 0 ? labels[sldIndex] : labels[0];
  const subdomainCount = Math.max(0, sldIndex);

  return {
    labels,
    tld: labels.at(-1) || '',
    sld,
    subdomainCount
  };
}

function matchesCompoundBrandToken(variant, brand) {
  if (variant === brand) {
    return true;
  }
  if (!variant.includes(brand)) {
    return false;
  }
  // Longer brand names (>= 7 chars, e.g. microsoft, wellsfargo, bankofamerica) are strong matches directly.
  if (brand.length >= 7) {
    return true;
  }
  // For shorter brand names (e.g. chase, apple, ups, rbi), require compound auth/service affixes
  // so benign words like purchase.com, pineapple.com, startups.com, or orbit.com are never flagged.
  return COMPOUND_BRAND_AFFIXES.some(
    (affix) => variant.startsWith(`${brand}${affix}`) || variant.endsWith(`${affix}${brand}`)
  );
}

function detectBrandSpoof(hostname, sld) {
  const labels = hostname.toLowerCase().split('.').filter(Boolean);
  const dotAndHyphenTokens = hostname.toLowerCase().split(/[.-]+/).filter(Boolean);
  const tokenVariants = dotAndHyphenTokens.flatMap((tok) =>
    normalizeLookalikeVariants(tok.replace(/[^a-z0-9]/g, ''))
  );
  const sldVariants = normalizeLookalikeVariants(sld.replace(/[^a-z0-9]/g, ''));

  for (const entry of PROTECTED_BRANDS) {
    const isOfficial = entry.officialDomains.some(
      (official) => hostname === official || hostname.endsWith(`.${official}`)
    );
    if (isOfficial) {
      continue;
    }

    if (tokenVariants.some((variant) => matchesCompoundBrandToken(variant, entry.brand))) {
      return {
        brand: entry.displayName,
        reason: `Domain embeds or mimics "${entry.displayName}" without being an official domain (${entry.officialDomains.join(', ')}).`
      };
    }

    const maxDist = entry.brand.length >= 9 ? 2 : entry.brand.length >= 5 ? 1 : 0;
    if (maxDist > 0) {
      const candidateTokens = new Set([
        ...sldVariants,
        ...labels.flatMap((label) => normalizeLookalikeVariants(label.replace(/[^a-z0-9]/g, '')))
      ]);

      for (const token of candidateTokens) {
        if (token.length < 4) continue;
        const dist = damerauLevenshtein(token, entry.brand);
        if (dist > 0 && dist <= maxDist) {
          return {
            brand: entry.displayName,
            reason: `Domain closely resembles "${entry.displayName}" (possible typosquatting) while not matching an official domain.`
          };
        }
      }
    }
  }

  return null;
}

/**
 * Extracts URL candidates from submitted text purely lexically (no network calls).
 */
export function extractCandidateUrls(text, inputType = 'message') {
  if (typeof text !== 'string' || !text.trim()) {
    return [];
  }

  const found = new Map();
  const addCandidate = (rawToken) => {
    const cleaned = stripTrailingPunctuation(rawToken.trim());
    if (!cleaned || cleaned.length < 4) return;
    const key = cleaned.toLowerCase();
    if (!found.has(key)) {
      found.set(key, cleaned);
    }
  };

  for (const match of text.matchAll(EXPLICIT_URL_REGEX)) {
    addCandidate(match[0]);
  }

  for (const match of text.matchAll(BARE_IPV4_URL_REGEX)) {
    const candidate = match[0];
    const start = match.index ?? 0;
    const prefix = text.slice(Math.max(0, start - 3), start);
    if (!prefix.endsWith('://')) {
      addCandidate(candidate);
    }
  }

  for (const match of text.matchAll(BARE_IPV6_URL_REGEX)) {
    const start = match.index ?? 0;
    const prefix = text.slice(Math.max(0, start - 3), start);
    if (!prefix.endsWith('://')) {
      addCandidate(match[0]);
    }
  }

  for (const match of text.matchAll(BARE_DOMAIN_URL_REGEX)) {
    const token = stripTrailingPunctuation(match[0]);
    const start = match.index ?? 0;
    const prevChunk = text.slice(Math.max(0, start - 8), start);
    if (/:\/\/$/.test(prevChunk) || prevChunk.endsWith('@')) {
      continue;
    }
    const alreadyCovered = [...found.values()].some((existing) => existing.includes(token));
    if (!alreadyCovered) {
      const lower = token.toLowerCase();
      const hasPathOrPort = token.includes('/') || token.includes(':');
      const hostOnly = lower.split(/[/:?#]/)[0];
      const tld = hostOnly.split('.').pop() || '';
      if (
        hasPathOrPort ||
        RISKY_TLDS.has(tld) ||
        URL_SHORTENERS.has(hostOnly) ||
        inputType === 'url'
      ) {
        addCandidate(token);
      }
    }
  }

  if (inputType === 'url' && found.size === 0) {
    const singleToken = stripTrailingPunctuation(text.trim().split(/\s+/)[0]);
    if (singleToken && (singleToken.includes('.') || singleToken.includes(':'))) {
      addCandidate(singleToken);
    }
  }

  return [...found.values()].slice(0, 15);
}

function createSignalCollector() {
  const signals = [];
  const addedCodes = new Set();

  function pushSignal(code, title, whyRisky, severity) {
    if (addedCodes.has(code)) return;
    addedCodes.add(code);
    signals.push({
      id: `url_${code}`,
      category: 'suspicious_url',
      title,
      whyRisky,
      severity
    });
  }

  return { signals, pushSignal };
}

function inspectRawAuthority(parseTarget, pushSignal) {
  const schemeSeparatorIndex = parseTarget.indexOf('://');
  const afterScheme =
    schemeSeparatorIndex >= 0 ? parseTarget.slice(schemeSeparatorIndex + 3) : parseTarget;
  const authorityEndIndex = afterScheme.search(/[/?#]/);
  const rawAuthority =
    authorityEndIndex >= 0 ? afterScheme.slice(0, authorityEndIndex) : afterScheme;

  const hasUserinfoAt = rawAuthority.includes('@') || /%40/i.test(rawAuthority);
  const hasBackslash = rawAuthority.includes('\\') || /%5c/i.test(rawAuthority);
  const hasNonAsciiAuthority = /[^\x20-\x7E]/.test(rawAuthority);

  if (hasUserinfoAt) {
    pushSignal(
      'userinfo_at',
      'Deceptive "@" credential syntax in URL',
      'Everything before "@" in a web address is treated as a username, while your browser actually connects to the domain after "@". Attackers use this to show a trusted brand before "@".',
      'high'
    );
  }

  if (hasBackslash) {
    pushSignal(
      'authority_backslash',
      'Obfuscated backslash characters in URL host',
      'Backslashes in the host portion of a URL can cause different parsers and browsers to disagree on the true destination.',
      'high'
    );
  }

  if (/^(?:\d{8,12}|0x[0-9a-f]{6,10})(?::\d+)?$/i.test(rawAuthority)) {
    pushSignal(
      'raw_ip',
      'Obfuscated numeric or hex IP address URL',
      'This URL encodes a raw IP address in decimal or hexadecimal form rather than a normal domain name, a common evasion technique.',
      'high'
    );
  }

  return { hasUserinfoAt, hasBackslash, hasNonAsciiAuthority };
}

function inspectEmbeddedRedirects(parsed, depth, pushSignal) {
  if (depth !== 0) {
    return false;
  }

  let hasSuspiciousRedirect = false;
  for (const [paramKey, paramValue] of parsed.searchParams.entries()) {
    if (!REDIRECT_PARAM_NAMES.has(paramKey.toLowerCase())) continue;
    const trimmedVal = paramValue.trim();
    if (!/^(?:https?:|hxxps?:)?\/\//i.test(trimmedVal)) continue;

    const redirectTarget = trimmedVal.startsWith('//') ? `https:${trimmedVal}` : trimmedVal;
    const nested = analyzeSingleUrl(redirectTarget, depth + 1);
    if (!nested.isTrusted) {
      hasSuspiciousRedirect = true;
      pushSignal(
        'open_redirect',
        'Link redirects through parameters to an unverified destination',
        `The "${paramKey}" parameter points to an external address (${nested.defangedUrl}) rather than staying on an official destination.`,
        nested.signals.some((s) => s.severity === 'high') ? 'high' : 'medium'
      );
    }
  }
  return hasSuspiciousRedirect;
}

function inspectDomainStructure(hostname, pushSignal) {
  const { tld, sld, subdomainCount } = getRegistrableParts(hostname);

  const spoof = detectBrandSpoof(hostname, sld);
  if (spoof) {
    pushSignal(
      'lookalike_domain',
      `Look-alike domain impersonating ${spoof.brand}`,
      spoof.reason,
      'high'
    );
  }

  if (subdomainCount >= 3) {
    pushSignal(
      'deep_subdomain',
      'Deeply nested subdomain structure',
      `This host has ${subdomainCount} subdomain levels before the main domain, a tactic used to bury the real owner behind familiar-looking prefixes.`,
      'medium'
    );
  }

  if (RISKY_TLDS.has(tld)) {
    pushSignal(
      'risky_tld',
      `High-abuse top-level domain (.${tld})`,
      `Links ending in ".${tld}" are frequently used for disposable phishing and scam pages because they are cheap or free to register.`,
      'medium'
    );
  }

  if (MULTI_LABEL_SHORTENER_SUFFIX.has(hostname)) {
    pushSignal(
      'url_shortener',
      'Shortened URL hides final destination',
      'URL shorteners obscure the real website domain until visited, making it easy to conceal phishing or malware sites.',
      'medium'
    );
  }
}

/**
 * Performs pure static lexical inspection on a single URL candidate.
 * NEVER resolves DNS or performs any outbound HTTP requests.
 */
export function analyzeSingleUrl(rawCandidate, depth = 0) {
  const normalizedInput = rawCandidate.trim();
  const { signals, pushSignal } = createSignalCollector();

  if (hasHiddenUnicodeControls(normalizedInput)) {
    pushSignal(
      'hidden_unicode',
      'Hidden Unicode characters in URL',
      'The link contains invisible or directional override characters that can disguise the visible destination.',
      'high'
    );
  }

  if (DANGEROUS_SCHEME_REGEX.test(normalizedInput)) {
    pushSignal(
      'dangerous_scheme',
      'Executable or non-web URI scheme',
      'Links starting with javascript:, data:, vbscript:, or file: can execute unintended script or expose local content instead of loading a legitimate website.',
      'high'
    );
    return {
      rawUrl: normalizedInput,
      defangedUrl: defangUrl(normalizedInput),
      hostname: '',
      isTrusted: false,
      signals
    };
  }

  const hasExplicitScheme = /^(?:https?|hxxps?):\/\//i.test(normalizedInput);
  const canonicalScheme = normalizedInput
    .replace(/^hxxps:\/\//i, 'https://')
    .replace(/^hxxp:\/\//i, 'http://');
  const parseTarget = hasExplicitScheme ? canonicalScheme : `http://${canonicalScheme}`;

  const authorityFlags = inspectRawAuthority(parseTarget, pushSignal);

  let parsed;
  try {
    parsed = new URL(parseTarget);
  } catch {
    pushSignal(
      'malformed_url',
      'Malformed or unparseable URL structure',
      'The submitted link does not follow standard web address syntax and may be intentionally obfuscated.',
      'medium'
    );
    return {
      rawUrl: normalizedInput,
      defangedUrl: defangUrl(normalizedInput),
      hostname: '',
      isTrusted: false,
      signals
    };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  const hostWithoutBrackets = hostname.replace(/^\[|\]$/g, '');
  const isIpHost = net.isIP(hostWithoutBrackets) !== 0;

  if (isIpHost) {
    pushSignal(
      'raw_ip',
      'Raw IP-address URL instead of a domain name',
      'Legitimate banks, agencies, and businesses direct customers to named domains, not raw IP addresses.',
      'high'
    );
  }

  const hasPunycode = hostname.split('.').some((label) => label.startsWith('xn--'));
  if (hasPunycode || authorityFlags.hasNonAsciiAuthority) {
    pushSignal(
      'punycode_homoglyph',
      'Punycode or look-alike internationalized domain',
      'The domain uses Punycode (xn--) or non-ASCII characters, which scammers use to impersonate trusted brands with visually similar letters.',
      'high'
    );
  }

  const hasSuspiciousRedirect = inspectEmbeddedRedirects(parsed, depth, pushSignal);

  const trusted =
    !authorityFlags.hasUserinfoAt &&
    !authorityFlags.hasBackslash &&
    !isIpHost &&
    !hasPunycode &&
    !authorityFlags.hasNonAsciiAuthority &&
    !hasSuspiciousRedirect &&
    isTrustedHostname(hostname);

  if (trusted) {
    return {
      rawUrl: normalizedInput,
      defangedUrl: defangUrl(normalizedInput),
      hostname,
      isTrusted: true,
      signals
    };
  }

  if (!isIpHost && !hostname.includes('.')) {
    pushSignal(
      'malformed_url',
      'Incomplete or non-public URL host',
      'The submitted address lacks a valid domain extension (for example ".com" or ".org") and may be malformed or obfuscated.',
      'medium'
    );
  }

  if (!isIpHost) {
    inspectDomainStructure(hostname, pushSignal);
  }

  if (SENSITIVE_PATH_REGEX.test(`${parsed.pathname}${parsed.search}`)) {
    pushSignal(
      'sensitive_path',
      'Login, verification, or payment keywords on an unverified URL',
      'The address path asks for login, verification, OTP, wallet, or billing actions on a domain that is not on the verified trusted list.',
      'medium'
    );
  }

  if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
    pushSignal(
      'non_standard_port',
      `Non-standard network port (:${parsed.port})`,
      'Legitimate public websites and portals almost never direct users to custom port numbers.',
      'medium'
    );
  }

  if (
    hasExplicitScheme &&
    parsed.protocol === 'http:' &&
    (isIpHost || SENSITIVE_PATH_REGEX.test(`${parsed.pathname}${parsed.search}`))
  ) {
    pushSignal(
      'insecure_http',
      'Unencrypted HTTP link for sensitive action',
      'This link uses plain HTTP without TLS encryption, which legitimate banks and login portals do not use.',
      'low'
    );
  }

  if (
    normalizedInput.length > 180 ||
    (normalizedInput.match(/%[0-9A-Fa-f]{2}/g) || []).length >= 8
  ) {
    pushSignal(
      'obfuscated_length',
      'Unusually long or heavily encoded URL',
      'Long URLs with heavy percent-encoding are often designed to obscure suspicious destinations or tracking payloads.',
      'low'
    );
  }

  return {
    rawUrl: normalizedInput,
    defangedUrl: defangUrl(normalizedInput),
    hostname,
    isTrusted: false,
    signals
  };
}

/**
 * Analyzes all URLs found in the submitted content without making any network requests.
 */
export function analyzeUrlsInText(text, inputType = 'message') {
  const candidates = extractCandidateUrls(text, inputType);
  const inspectedUrls = candidates.map((candidate) => analyzeSingleUrl(candidate));

  const aggregatedSignals = [];
  const seenIds = new Set();
  for (const item of inspectedUrls) {
    for (const signal of item.signals) {
      if (!seenIds.has(signal.id)) {
        seenIds.add(signal.id);
        aggregatedSignals.push(signal);
      }
    }
  }

  return {
    rawCandidates: candidates,
    inspectedUrls: inspectedUrls.map((item) => ({
      defangedUrl: item.defangedUrl,
      hostname: item.hostname,
      isTrusted: item.isTrusted,
      signalCount: item.signals.length
    })),
    signals: aggregatedSignals,
    hasTrustedUrlOnly:
      inspectedUrls.length > 0 &&
      inspectedUrls.every((item) => item.isTrusted) &&
      aggregatedSignals.length === 0,
    hasUntrustedUrl: inspectedUrls.some((item) => !item.isTrusted)
  };
}
