/**
 * Separate reporting configuration file.
 *
 * Security & accuracy policy:
 * - Never invent or hardcode unverified government reporting URLs.
 * - Keep `officialReportUrl` as `null` unless an organization has explicitly
 *   verified and configured an official HTTPS reporting route here.
 * - When `officialReportUrl` is null, the UI instructs users to verify official
 *   reporting routes for their country via trusted independent channels.
 */

export const COUNTRY_REPORTING_CONFIG = [
  {
    code: 'global',
    label: 'Select country (optional)',
    agencyHint: 'Your bank fraud team, local law enforcement, or national cybercrime portal',
    guidance:
      'Report financial loss to your bank or card issuer first, report the message inside the platform where you received it, and verify official reporting routes for your country before submitting personal details.',
    officialReportUrl: null
  },
  {
    code: 'US',
    label: 'United States',
    agencyHint:
      'Financial institution fraud desk, local police, and national consumer/cyber reporting portals',
    guidance:
      'Contact your bank or card issuer directly using the number on your card, notify your mobile carrier for SMS scams, and verify official reporting routes for your country (such as federal fraud and cybercrime portals).',
    officialReportUrl: null
  },
  {
    code: 'IN',
    label: 'India',
    agencyHint:
      'Bank fraud helpline, card network, and official national cybercrime helpline/portal',
    guidance:
      'Notify your bank immediately to block compromised UPI/cards/netbanking, preserve transaction references, and verify official reporting routes for your country via your bank or trusted government directories.',
    officialReportUrl: null
  },
  {
    code: 'GB',
    label: 'United Kingdom',
    agencyHint: 'Bank fraud department and official national fraud reporting service',
    guidance:
      'Call your bank using the number on your card or official app, forward suspicious texts through your mobile provider if supported, and verify official reporting routes for your country.',
    officialReportUrl: null
  },
  {
    code: 'CA',
    label: 'Canada',
    agencyHint: 'Financial institution fraud team, local police, and national anti-fraud centre',
    guidance:
      'Alert your bank and credit bureaus if credentials or identity info were shared, and verify official reporting routes for your country before submitting a report.',
    officialReportUrl: null
  },
  {
    code: 'AU',
    label: 'Australia',
    agencyHint: 'Bank fraud team and national scam/cyber incident reporting bodies',
    guidance:
      'Contact your financial institution immediately if money or banking credentials were exposed, and verify official reporting routes for your country independently.',
    officialReportUrl: null
  },
  {
    code: 'OTHER',
    label: 'Other country / region',
    agencyHint: 'Local bank fraud team, telecom provider, and local police',
    guidance:
      'Contact your payment provider immediately, report the sender on the app/email service used, and verify official reporting routes for your country through trusted government directories.',
    officialReportUrl: null
  }
];

/**
 * Resolves reporting guidance for a country code.
 * Only returns a link URL if explicitly configured as a valid HTTPS URL in the config list.
 */
export function getReportingGuidance(
  countryCode = 'global',
  configList = COUNTRY_REPORTING_CONFIG
) {
  const safeList =
    Array.isArray(configList) && configList.length > 0 ? configList : COUNTRY_REPORTING_CONFIG;
  const entry = safeList.find((item) => item.code === countryCode) || safeList[0];

  let verifiedUrl = null;
  if (typeof entry.officialReportUrl === 'string' && entry.officialReportUrl.trim()) {
    try {
      const parsed = new URL(entry.officialReportUrl.trim());
      if (parsed.protocol === 'https:') {
        verifiedUrl = parsed.href;
      }
    } catch {
      verifiedUrl = null;
    }
  }

  return {
    code: entry.code,
    label: entry.label,
    agencyHint: entry.agencyHint,
    guidance: entry.guidance,
    officialReportUrl: verifiedUrl,
    hasConfiguredRoute: Boolean(verifiedUrl),
    verificationReminder: verifiedUrl
      ? 'Configured official route—always double-check the domain spelling before entering information.'
      : 'No reporting link is configured—verify official reporting routes for your country through your bank or trusted government directory.'
  };
}
