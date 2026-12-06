/**
 * Security utilities for untrusted text handling, defanging URLs,
 * detecting accidentally pasted secrets, and enforcing safe guidance.
 */

const INVISIBLE_UNICODE_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]/g;

const CARD_NUMBER_LIKE_REGEX = /\b(?:\d[ -]?){13,19}\b/;
const EXPLICIT_SECRET_VALUE_REGEX =
  /\b(?:my\s+)?(?:otp|pin|cvv|cvc|password|passcode|recovery\s+code|seed\s+phrase)\s*(?:is|:|=)\s*['"]?[A-Za-z0-9!@#$%^&*_-]{3,24}/i;

const UNSAFE_CLICK_PATTERN =
  /\b(click|open|visit|follow|tap|browse\s+to)\b[^.!?\n]{0,45}\b(link|url|website|site|domain)\b/i;
const NEGATED_CLICK_PATTERN =
  /\b(never|do\s+not|don't|avoid|refuse\s+to|should\s+not|shouldn't|not)\b[^.!?\n]{0,30}\b(click|open|visit|follow|tap|browse\s+to)\b/i;

/**
 * Removes dangerous ASCII control bytes while preserving normal whitespace (\t, \n, \r).
 */
export function sanitizeControlChars(input) {
  if (typeof input !== 'string') {
    return '';
  }
  let output = '';
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    const isAllowedWhitespace = code === 9 || code === 10 || code === 13;
    const isAsciiControl = code < 32 || code === 127;
    if (!isAsciiControl || isAllowedWhitespace) {
      output += input[i];
    }
  }
  return output;
}

/**
 * Checks whether the string contains zero-width or bidirectional override characters
 * often used to disguise phishing links or text.
 */
export function hasHiddenUnicodeControls(input) {
  if (typeof input !== 'string') {
    return false;
  }
  INVISIBLE_UNICODE_REGEX.lastIndex = 0;
  return INVISIBLE_UNICODE_REGEX.test(input);
}

/**
 * Defangs a URL so it cannot be accidentally rendered or interpreted as a clickable link.
 */
export function defangUrl(rawUrl) {
  if (typeof rawUrl !== 'string') {
    return '';
  }
  const trimmed = rawUrl.trim();
  const schemeReplaced = trimmed
    .replace(/https:\/\//gi, 'hxxps://')
    .replace(/http:\/\//gi, 'hxxp://');

  const schemeMatch = /^(hxxps?:\/\/)([^/?#]+)(.*)$/i.exec(schemeReplaced);
  if (!schemeMatch) {
    return schemeReplaced.replace(/\./g, '[.]');
  }

  const [, prefix, authority, rest] = schemeMatch;
  return `${prefix}${authority.replace(/\./g, '[.]')}${rest}`;
}

/**
 * Redacts long numeric sequences (such as payment card or account numbers)
 * before placing excerpts into any diagnostic message or log.
 */
export function redactSensitiveNumbers(text) {
  if (typeof text !== 'string') {
    return '';
  }
  return text.replace(/\b(?:\d[ -]?){12,19}\b/g, '[REDACTED-NUMBER]');
}

const LABELED_SECRET_REDACTION_REGEX =
  /\b(password|passcode|otp|one[- ]time\s+(?:code|password|pin)|pin|cvv|cvc|recovery\s+code|seed\s+phrase|private\s+key)\b(\s*(?:is|was|:|=)\s*)(['"]?)([^\r\n'",;]{1,40})\3/gi;

/**
 * Redacts both card/account digit sequences and explicitly labeled secrets
 * (passwords, OTPs, PINs, CVVs, recovery codes, seed phrases).
 */
export function redactSensitiveText(text) {
  if (typeof text !== 'string') {
    return '';
  }
  const numbersRedacted = redactSensitiveNumbers(text);
  return numbersRedacted.replace(
    LABELED_SECRET_REDACTION_REGEX,
    (_match, label, sep) => `${label}${sep}[REDACTED]`
  );
}

/**
 * Detects if a user appears to have pasted an actual secret value (card number, PIN, OTP, CVV)
 * so we can warn them immediately without storing the input.
 */
export function detectSensitiveDataWarning(text) {
  if (typeof text !== 'string' || !text.trim()) {
    return null;
  }

  if (CARD_NUMBER_LIKE_REGEX.test(text) || EXPLICIT_SECRET_VALUE_REGEX.test(text)) {
    return 'Your input appears to contain a sensitive credential or numeric code. Never share passwords, OTPs, PINs, CVVs, recovery codes, or full account numbers. ScamShield does not store submitted content.';
  }

  return null;
}

/**
 * Verifies that guidance never tells the user to click, open, or visit an unknown link.
 */
export function containsUnsafeClickAdvice(text) {
  if (typeof text !== 'string') {
    return false;
  }
  const sentences = text.split(/(?<=[.!?])\s+|\r?\n/);
  for (const sentence of sentences) {
    if (UNSAFE_CLICK_PATTERN.test(sentence) && !NEGATED_CLICK_PATTERN.test(sentence)) {
      return true;
    }
  }
  return false;
}

/**
 * Replaces unsafe link-clicking instructions with safe out-of-band verification advice.
 */
export function enforceSafeRecommendation(text) {
  if (typeof text !== 'string' || !text.trim()) {
    return '';
  }
  const cleaned = sanitizeControlChars(text).trim();
  if (containsUnsafeClickAdvice(cleaned)) {
    return 'Verify the request independently using an official website address you type yourself or the phone number on your card or statement—never open links from a suspicious message.';
  }
  return cleaned;
}
