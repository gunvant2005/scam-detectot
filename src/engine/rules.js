/**
 * Rule-based detection rules for scam & social-engineering tactics.
 * All patterns avoid nested quantifiers to prevent catastrophic backtracking (ReDoS).
 */

const NEGATED_CREDENTIAL_WARNING_REGEX =
  /\b(?:will\s+never|never|do\s+not|don't|cannot|won't)\s+(?:ask|request|require|share|give)\b[^.!?\n]{0,60}\b(?:password|passcode|otp|pin|cvv|code|recovery)\b/i;

const CREDENTIAL_ASK_PATTERN_1 =
  /\b(?:enter|verify|confirm|send|forward|reply\s+with|provide|share|submit|update|tell\s+me|read\s+out|need)\b(?:\s+(?:me|us))?\s+(?:(?:your|the)\s+)?(?:[a-z0-9-]+\s+){0,2}(?:password|passcode|otp|one[- ]time\s+(?:code|password|pin)|2fa\s+code|verification\s+code|pin|cvv|cvc|security\s+code|recovery\s+code|seed\s+phrase|private\s+key)\b/i;
const CREDENTIAL_ASK_PATTERN_2 =
  /\b(?:share|send|forward|read\s+out|text\s+me|reply\s+with)\s+(?:the\s+)?(?:6[- ]digit|4[- ]digit|verification|otp|security)\s+code\b/i;
const CREDENTIAL_ASK_PATTERN_3 =
  /\b(?:card\s+number|cvv|cvc|atm\s+pin|debit\s+card\s+pin|social\s+security\s+number|ssn)\b[^.!?\n]{0,45}\b(?:verify|confirm|enter|required|update|send|need)\b/i;

export const TEXT_RULES = [
  {
    id: 'urgency_threats',
    category: 'urgency_threats',
    title: 'Urgency, pressure, or account threats',
    severity: 'medium',
    whyRisky:
      'Scammers create artificial time pressure or threaten suspension, fines, or legal trouble so you act before verifying the message.',
    patterns: [
      /\b(?:urgent\s*:|urgent\s+action\s+required|urgent\s+(?:notice|request|alert)|immediate\s+attention|act\s+now|respond\s+immediately)\b/i,
      /\b(?:send|pay|reply|verify|complete)\b[^.!?\n]{0,35}\b(?:immediately|right\s+away|asap)\b/i,
      /\b(?:account\s+(?:will\s+be\s+|has\s+been\s+)?(?:suspended|locked|frozen|closed|terminated|restricted|deactivated))\b/i,
      /\bkyc\b[^.!?\n]{0,25}\b(?:suspended|expired|blocked|update\s+required)\b/i,
      /\b(?:within\s+(?:1|2|6|12|24|48)\s+hours?|expires?\s+(?:today|tonight|soon|in\s+\d+\s+(?:min|minutes|hrs|hours)))\b/i,
      /\b(?:final\s+(?:notice|warning|reminder)|last\s+chance|avoid\s+suspension)\b/i,
      /\b(?:legal\s+action|arrest\s+warrant|lawsuit|court\s+summons|penalty\s+fee)\b/i,
      /\b(?:unusual|unauthorized|suspicious)\s+(?:login|sign-?in|activity|transaction)\s+(?:detected|attempted)\b/i
    ]
  },
  {
    id: 'credential_request',
    category: 'credential_request',
    title: 'Request for passwords, OTPs, PINs, CVV, or recovery codes',
    severity: 'high',
    whyRisky:
      'Legitimate banks, employers, and support teams never ask you to send or enter your password, one-time passcode (OTP), card PIN/CVV, or wallet recovery phrase.',
    guard(text, matchedSentence) {
      if (matchedSentence && NEGATED_CREDENTIAL_WARNING_REGEX.test(matchedSentence)) {
        return false;
      }
      if (NEGATED_CREDENTIAL_WARNING_REGEX.test(text)) {
        const nonNegatedPart = text.replace(NEGATED_CREDENTIAL_WARNING_REGEX, '');
        if (
          !CREDENTIAL_ASK_PATTERN_1.test(nonNegatedPart) &&
          !CREDENTIAL_ASK_PATTERN_2.test(nonNegatedPart) &&
          !CREDENTIAL_ASK_PATTERN_3.test(nonNegatedPart)
        ) {
          return false;
        }
      }
      return true;
    },
    patterns: [CREDENTIAL_ASK_PATTERN_1, CREDENTIAL_ASK_PATTERN_2, CREDENTIAL_ASK_PATTERN_3]
  },
  {
    id: 'suspicious_payment_gift_card',
    category: 'suspicious_payment',
    title: 'Gift card or prepaid voucher payment demand',
    severity: 'critical',
    whyRisky:
      'Demanding payment via retail gift cards (Apple, Google Play, Steam, Amazon) is an unmistakable hallmark of scams because gift cards are untraceable and non-refundable.',
    patterns: [
      /\b(?:apple|google\s+play|steam|amazon|target|walmart|itunes|razer(?:\s+gold)?|sephora)\s+(?:gift\s+)?cards?\b/i,
      /\b(?:prepaid\s+(?:gift\s+|debit\s+)?cards?|vanilla\s+(?:visa|gift)\s+cards?)\b/i,
      /\b(?:buy|purchase|get|send)\b[^.!?\n]{0,40}\bgift\s+cards?\b/i,
      /\b(?:scratch\s+(?:the\s+)?back|send\s+(?:photos?\s+of\s+)?(?:the\s+)?(?:card|redeem|voucher)\s+codes?)\b/i
    ]
  },
  {
    id: 'suspicious_payment_crypto_wire',
    category: 'suspicious_payment',
    title: 'Cryptocurrency, wire transfer, or advance-fee payment request',
    severity: 'high',
    whyRisky:
      'Crypto transfers, wire payments, and upfront processing or clearance fees cannot be easily reversed and are commonly used to extract money before a victim realizes an offer or claim is fake.',
    patterns: [
      /\b(?:send|transfer|deposit|pay)\b[^.!?\n]{0,45}\b(?:bitcoin|btc|usdt|tether|ethereum|eth|crypto(?:currency)?|wallet\s+address)\b/i,
      /\b(?:pay(?:ment)?\s+(?:via|in|with|using)\s+(?:bitcoin|btc|usdt|crypto(?:currency)?|wire)|(?:bitcoin|usdt|crypto(?:currency)?)\s+payment\s+required)\b/i,
      /\b(?:wire\s+transfer|western\s+union|moneygram)\b/i,
      /\b(?:zelle|cash\s*app|venmo)\b[^.!?\n]{0,40}\b(?:to\s+(?:claim|unlock|release|verify)|fee|deposit)\b/i,
      /\b(?:advance\s+fee|processing\s+fee|clearance\s+fee|customs\s+fee|release\s+fee|activation\s+fee|re-?delivery\s+fee|reschedule\s+fee|shipping\s+fee|refundable\s+(?:security\s+)?deposit|training\s+fee|tax\s+fee\s+to\s+(?:claim|release))\b/i,
      /\b(?:pay\s+(?:a\s+)?small\s+fee|(?:send|pay|transfer)\s+\$?\d+(?:,\d{3})*(?:\.\d{2})?[^.!?\n]{0,25}\s+to\s+(?:claim|unlock|release|verify|re-?deliver|reschedule))\b/i,
      /\b(?:scan\s+(?:this\s+|the\s+)?qr(?:\s+code)?[^.!?\n]{0,35}\b(?:receive|claim|pay|refund|prize|cashback|unlock)|qr(?:\s+code)?\s+to\s+(?:receive|claim)\s+(?:money|payment|refund|prize))\b/i
    ]
  },
  {
    id: 'fake_rewards_offers',
    category: 'fake_rewards_offers',
    title: 'Fake prize, refund, grant, or guaranteed income promise',
    severity: 'high',
    whyRisky:
      'Unsolicited lottery wins, surprise tax refunds, or guaranteed high daily earnings for easy work are classic lures designed to collect fees or personal information.',
    patterns: [
      /\b(?:congratulations[,!]?\s+you(?:'ve|\s+have)?\s+(?:won|been\s+selected)|you\s+(?:have\s+)?won\s+(?:a\s+)?(?:prize|lottery|iphone|grant|reward|\$\d+))\b/i,
      /\b(?:unclaimed\s+(?:prize|reward|refund|grant|funds|inheritance)|claim\s+your\s+(?:prize|reward|bonus|tax\s+refund))\b/i,
      /\b(?:guaranteed\s+(?:income|profit|returns|daily\s+pay|weekly\s+(?:profit|returns?))|(?:guaranteed|assured)\s+\d{1,3}%\s+(?:daily|weekly|monthly)\s+(?:profit|return|returns)|risk[- ]free\s+(?:investment|profit)|double\s+your\s+(?:money|crypto|bitcoin|investment))\b/i,
      /\b(?:crypto|forex|gold)\s+trading\s+(?:mentor|strategy|platform)\b[^.!?\n]{0,45}\b(?:profit|returns?|telegram|whatsapp|private)\b/i,
      /\b(?:stranded\s+(?:abroad|overseas)|emergency\s+(?:medical|hospital|travel|customs)\s+(?:bill|fee|funds))\b/i,
      /\b(?:earn|make)\s+\$?\d{3,}(?:,\d{3})*\s*(?:per\s+day|a\s+day|daily|weekly|per\s+hour)\b[^.!?\n]{0,45}\b(?:no\s+experience|from\s+home|part[- ]time|simple\s+tasks)\b/i,
      /\b(?:remote\s+(?:job|position)|data\s+entry)\b[^.!?\n]{0,50}\b(?:no\s+interview|instant\s+hire|pay\s+\$?\d{2,}\/hr)\b/i
    ]
  },
  {
    id: 'secrecy_offplatform',
    category: 'secrecy_offplatform',
    title: 'Secrecy, bypassing policies, or moving to WhatsApp/Telegram',
    severity: 'high',
    whyRisky:
      'Attackers tell victims to keep requests secret, bypass normal verification, or move onto encrypted chat apps like WhatsApp or Telegram where corporate and bank protections cannot monitor them.',
    patterns: [
      /\b(?:keep\s+this\s+(?:between\s+us|confidential|secret|quiet|discreet)|do\s+not\s+(?:tell|mention|discuss)|don't\s+(?:tell|mention|discuss)\s+(?:anyone|hr|finance|accounting|your\s+manager|colleagues))\b/i,
      /\b(?:bypass|skip)\s+(?:the\s+)?(?:standard\s+)?(?:policy|approval|procedure|verification|protocol)\b/i,
      /\b(?:text|message|contact|reach|ping)\s+me\s+(?:only\s+)?(?:on|via|at)\s+(?:whatsapp|telegram|signal|my\s+personal\s+(?:number|cell|phone))\b/i,
      /\b(?:send|reply|respond|continue)\b[^.!?\n]{0,35}\b(?:on|via|through)\s+(?:whatsapp|telegram|signal)\b/i,
      /\b(?:move\s+(?:this\s+)?(?:conversation|chat)\s+to|continue\s+on)\s+(?:whatsapp|telegram|signal)\b/i
    ]
  },
  {
    id: 'remote_access',
    category: 'remote_access',
    title: 'Request to install remote-access software or share screen',
    severity: 'critical',
    whyRisky:
      'Tools like AnyDesk, TeamViewer, or Quick Assist give someone full control of your device, allowing them to drain bank accounts, intercept OTPs, or install malware.',
    patterns: [
      /\b(?:anydesk|teamviewer|quick\s+assist|ultraviewer|rustdesk|screenconnect|supremo|ammyy|logmein|zoho\s+assist)\b/i,
      /\b(?:install|download)\s+(?:the\s+|a\s+)?(?:remote\s+(?:access|support|desktop)|screen[- ]?sharing)\s+(?:app|software|tool|client)\b/i,
      /\b(?:share\s+your\s+screen|grant\s+remote\s+access|give\s+me\s+(?:the\s+)?(?:session|connection|access)\s+code)\b/i
    ]
  }
];

const AUTHORITY_ENTITY_PATTERNS = [
  {
    label: 'Executive or manager',
    pattern:
      /\b(?:i\s+am|this\s+is|from|regards,?\s*)\s*(?:the\s+)?(?:ceo|cfo|president|founder|managing\s+director|your\s+(?:boss|manager))\b|\b(?:ceo|manager)\b[^.!?\n]{0,40}\b(?:in\s+a\s+meeting|can't\s+talk|stuck\s+in\s+a\s+meeting|need\s+(?:a\s+)?favor)\b/i
  },
  {
    id: 'bank_payment',
    label: 'Bank or payment provider',
    pattern:
      /\b(?:chase|bank\s+of\s+america|wells\s+fargo|citibank|capital\s+one|american\s+express|hsbc|barclays|hdfc|icici|sbi|rbi|reserve\s+bank(?:\s+of\s+india)?|npci|paypal|venmo|coinbase|fraud\s+department|security\s+alert\s+team)\b/i
  },
  {
    id: 'gov_agency',
    label: 'Government or tax agency',
    pattern:
      /\b(?:irs|internal\s+revenue|hmrc|social\s+security\s+administration|customs\s+and\s+border|income\s+tax\s+department|sebi|uidai|tax\s+authority|police\s+department|federal\s+court)\b/i
  },
  {
    label: 'Delivery courier or major tech brand',
    pattern:
      /\b(?:usps|ups|fedex|dhl|royal\s+mail|microsoft\s+support|apple\s+support|amazon\s+security|netflix\s+billing|geek\s+squad)\b/i
  }
];

const FREE_WEBMAIL_SENDER_CLAIM_REGEX =
  /\b(?:from|reply[- ]to|contact|email)\s*[:<]?\s*[a-z0-9._%+-]+@(?:gmail\.com|yahoo\.com|hotmail\.com|outlook\.com|aol\.com|proton\.me)\b/i;

/**
 * Detects impersonation when an authority/brand claim appears alongside deceptive context
 * (untrusted links, suspicious payment/credential asks, urgency, secrecy, or personal webmail).
 * Prevents false positives when a benign message merely references a legitimate bank with an official link.
 */
export function evaluateImpersonationRule(text, context) {
  const matchedEntities = [];
  for (const entity of AUTHORITY_ENTITY_PATTERNS) {
    if (entity.pattern.test(text)) {
      matchedEntities.push(entity.label);
    }
  }

  if (matchedEntities.length === 0) {
    return null;
  }

  const hasFreeWebmailClaim = FREE_WEBMAIL_SENDER_CLAIM_REGEX.test(text);
  const hasExecutiveMeetingTrap =
    /\b(?:in\s+a\s+meeting|can't\s+talk|cannot\s+take\s+calls|need\s+(?:a\s+)?(?:quick\s+)?favor|are\s+you\s+(?:free|at\s+your\s+desk))\b/i.test(
      text
    );

  const hasDeceptiveAction =
    context.detectedCategories.has('credential_request') ||
    context.detectedCategories.has('suspicious_payment') ||
    context.detectedCategories.has('fake_rewards_offers') ||
    context.detectedCategories.has('secrecy_offplatform') ||
    context.detectedCategories.has('remote_access');

  // If the only referenced URL is a verified official domain and there are no deceptive asks,
  // do not mark an informational security notice as impersonation.
  const onlyTrustedReferenceWithUrgency =
    context.urlReport.hasTrustedUrlOnly &&
    !hasDeceptiveAction &&
    !hasFreeWebmailClaim &&
    !hasExecutiveMeetingTrap;

  const hasRiskContext =
    !onlyTrustedReferenceWithUrgency &&
    (context.detectedCategories.has('urgency_threats') ||
      hasDeceptiveAction ||
      context.urlReport.hasUntrustedUrl ||
      hasFreeWebmailClaim ||
      hasExecutiveMeetingTrap);

  if (!hasRiskContext) {
    return null;
  }

  const reasons = [
    `The content invokes ${matchedEntities.join(' / ')} while combining high-pressure or unverified scam indicators`
  ];
  if (hasFreeWebmailClaim) {
    reasons.push('uses a free personal webmail address for an official-sounding request');
  }
  if (context.urlReport.hasUntrustedUrl) {
    reasons.push(
      'points to an unverified or look-alike domain instead of the official organization site'
    );
  }

  return {
    id: 'impersonation',
    category: 'impersonation',
    title: `Potential impersonation (${matchedEntities[0]})`,
    whyRisky: `${reasons.join(', and ')}. Attackers routinely impersonate trusted institutions or executives to borrow credibility.`,
    severity: 'high'
  };
}
