/**
 * Curated allowlist of well-known legitimate domains and protected brands
 * for false-positive reduction and look-alike/typosquatting detection.
 *
 * Matching always verifies exact hostname equality or proper dot-prefixed subdomain boundaries.
 */

export const TRUSTED_DOMAINS = new Set([
  // Banking & payments
  'chase.com',
  'bankofamerica.com',
  'bofa.com',
  'wellsfargo.com',
  'citibank.com',
  'citi.com',
  'capitalone.com',
  'americanexpress.com',
  'amex.com',
  'hsbc.com',
  'hsbc.co.uk',
  'barclays.co.uk',
  'barclays.com',
  'lloydsbank.com',
  'hdfcbank.com',
  'icicibank.com',
  'sbi.co.in',
  'onlinesbi.sbi',
  'paypal.com',
  'stripe.com',
  'venmo.com',
  'squareup.com',
  'coinbase.com',
  'kraken.com',
  'schwab.com',
  'fidelity.com',
  'vanguard.com',

  // Major platforms & cloud providers
  'google.com',
  'gmail.com',
  'youtube.com',
  'microsoft.com',
  'microsoftonline.com',
  'live.com',
  'office.com',
  'outlook.com',
  'apple.com',
  'icloud.com',
  'amazon.com',
  'amazon.co.uk',
  'amazon.in',
  'amazon.ca',
  'amazon.de',
  'github.com',
  'gitlab.com',
  'linkedin.com',
  'netflix.com',
  'meta.com',
  'facebook.com',
  'instagram.com',
  'whatsapp.com',
  'telegram.org',
  't.me',
  'x.com',
  'twitter.com',
  'dropbox.com',
  'docusign.com',
  'docusign.net',
  'zoom.us',
  'adobe.com',

  // Delivery & logistics
  'usps.com',
  'ups.com',
  'fedex.com',
  'dhl.com',
  'royalmail.com',
  'canadapost-postescanada.ca',
  'indiapost.gov.in',

  // Government & Central Banks / Regulators
  'irs.gov',
  'ssa.gov',
  'usa.gov',
  'ftc.gov',
  'federalreserve.gov',
  'fdic.gov',
  'sec.gov',
  'gov.uk',
  'fca.org.uk',
  'canada.ca',
  'australia.gov.au',
  'rbi.org.in',
  'sebi.gov.in',
  'npci.org.in',
  'uidai.gov.in',
  'cybercrime.gov.in',
  'incometax.gov.in'
]);

export const PROTECTED_BRANDS = [
  { brand: 'paypal', displayName: 'PayPal', officialDomains: ['paypal.com'] },
  { brand: 'chase', displayName: 'Chase Bank', officialDomains: ['chase.com'] },
  {
    brand: 'bankofamerica',
    displayName: 'Bank of America',
    officialDomains: ['bankofamerica.com', 'bofa.com']
  },
  { brand: 'wellsfargo', displayName: 'Wells Fargo', officialDomains: ['wellsfargo.com'] },
  { brand: 'citibank', displayName: 'Citibank', officialDomains: ['citibank.com', 'citi.com'] },
  { brand: 'capitalone', displayName: 'Capital One', officialDomains: ['capitalone.com'] },
  {
    brand: 'americanexpress',
    displayName: 'American Express',
    officialDomains: ['americanexpress.com', 'amex.com']
  },
  { brand: 'hsbc', displayName: 'HSBC', officialDomains: ['hsbc.com', 'hsbc.co.uk'] },
  {
    brand: 'barclays',
    displayName: 'Barclays',
    officialDomains: ['barclays.co.uk', 'barclays.com']
  },
  { brand: 'hdfcbank', displayName: 'HDFC Bank', officialDomains: ['hdfcbank.com'] },
  { brand: 'icicibank', displayName: 'ICICI Bank', officialDomains: ['icicibank.com'] },
  { brand: 'rbi', displayName: 'Reserve Bank of India (RBI)', officialDomains: ['rbi.org.in'] },
  { brand: 'npci', displayName: 'NPCI', officialDomains: ['npci.org.in'] },
  { brand: 'irs', displayName: 'IRS', officialDomains: ['irs.gov'] },
  {
    brand: 'microsoft',
    displayName: 'Microsoft',
    officialDomains: [
      'microsoft.com',
      'microsoftonline.com',
      'live.com',
      'office.com',
      'outlook.com'
    ]
  },
  { brand: 'apple', displayName: 'Apple', officialDomains: ['apple.com', 'icloud.com'] },
  {
    brand: 'google',
    displayName: 'Google',
    officialDomains: ['google.com', 'gmail.com', 'youtube.com']
  },
  {
    brand: 'amazon',
    displayName: 'Amazon',
    officialDomains: ['amazon.com', 'amazon.co.uk', 'amazon.in', 'amazon.ca', 'amazon.de']
  },
  { brand: 'netflix', displayName: 'Netflix', officialDomains: ['netflix.com'] },
  { brand: 'fedex', displayName: 'FedEx', officialDomains: ['fedex.com'] },
  { brand: 'usps', displayName: 'USPS', officialDomains: ['usps.com'] },
  { brand: 'dhl', displayName: 'DHL', officialDomains: ['dhl.com'] },
  { brand: 'ups', displayName: 'UPS', officialDomains: ['ups.com'] },
  { brand: 'coinbase', displayName: 'Coinbase', officialDomains: ['coinbase.com'] },
  { brand: 'binance', displayName: 'Binance', officialDomains: ['binance.com'] },
  { brand: 'whatsapp', displayName: 'WhatsApp', officialDomains: ['whatsapp.com'] },
  { brand: 'telegram', displayName: 'Telegram', officialDomains: ['telegram.org', 't.me'] },
  { brand: 'docusign', displayName: 'DocuSign', officialDomains: ['docusign.com', 'docusign.net'] },
  { brand: 'dropbox', displayName: 'Dropbox', officialDomains: ['dropbox.com'] },
  { brand: 'linkedin', displayName: 'LinkedIn', officialDomains: ['linkedin.com'] },
  { brand: 'instagram', displayName: 'Instagram', officialDomains: ['instagram.com'] },
  { brand: 'facebook', displayName: 'Facebook', officialDomains: ['facebook.com', 'meta.com'] }
];

export const RISKY_TLDS = new Set([
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'top',
  'xyz',
  'click',
  'work',
  'zip',
  'mov',
  'cam',
  'loan',
  'win',
  'bid',
  'support',
  'icu',
  'buzz',
  'rest',
  'sbs',
  'cfd',
  'mom',
  'quest'
]);

export const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'rb.gy',
  'cutt.ly',
  'is.gd',
  'ow.ly',
  'shorturl.at',
  'rebrand.ly',
  'tiny.cc',
  'goo.gl',
  'lnkd.in',
  'buff.ly'
]);

/**
 * Checks whether hostname is an exact match or proper subdomain of an allowed root domain.
 * Rejects Punycode, non-ASCII characters, and empty labels.
 */
export function isTrustedHostname(hostname) {
  if (typeof hostname !== 'string' || !hostname) {
    return false;
  }

  const normalized = hostname.toLowerCase().replace(/\.$/, '');
  if (!normalized || /[^\x20-\x7E]/.test(normalized) || normalized.includes('xn--')) {
    return false;
  }

  for (const trusted of TRUSTED_DOMAINS) {
    if (normalized === trusted || normalized.endsWith(`.${trusted}`)) {
      return true;
    }
  }
  return false;
}
