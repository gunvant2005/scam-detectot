import { COUNTRY_REPORTING_CONFIG, getReportingGuidance } from './reportingConfig.js';

export const INTERACTION_OPTIONS = [
  {
    id: 'sent_payment',
    label: 'Sent money / crypto / gift-card code',
    severity: 'critical',
    description: 'Transferred funds, sent cryptocurrency, or shared prepaid card codes'
  },
  {
    id: 'shared_secret',
    label: 'Shared OTP, PIN, CVV, or recovery code',
    severity: 'critical',
    description: 'Disclosed one-time passcodes, card security digits, or wallet seed phrases'
  },
  {
    id: 'installed_remote',
    label: 'Installed remote-access software',
    severity: 'critical',
    description: 'Installed AnyDesk, TeamViewer, Quick Assist, or shared device screen/control'
  },
  {
    id: 'entered_password',
    label: 'Entered a password',
    severity: 'high',
    description: 'Typed an account password into a linked form or shared it in a reply'
  },
  {
    id: 'replied_personal',
    label: 'Replied with personal information',
    severity: 'high',
    description: 'Sent ID numbers, home address, birth date, or account identifiers'
  },
  {
    id: 'downloaded_file',
    label: 'Downloaded a file or app',
    severity: 'high',
    description: 'Saved or opened an attachment, APK, installer, or document'
  },
  {
    id: 'clicked_link',
    label: 'Clicked a suspicious link',
    severity: 'medium',
    description: 'Opened a link from the message without submitting credentials or installing apps'
  },
  {
    id: 'viewed_only',
    label: 'Only viewed the message; took no action',
    severity: 'low',
    description: 'Read the message or inspected it without clicking, replying, or paying'
  }
];

export const SAFETY_CHECKLIST_ITEMS = [
  {
    id: 'stop_contact',
    label: 'Stop contact',
    hint: 'Stop replying immediately, block the sender, and ignore follow-up threats or "recovery fee" demands.'
  },
  {
    id: 'secure_accounts',
    label: 'Secure accounts',
    hint: 'Change passwords from a separate trusted device, log out active sessions, and enable MFA.'
  },
  {
    id: 'contact_provider',
    label: 'Contact bank/provider',
    hint: 'Call your bank, card issuer, or payment app directly using the official number on your card or statement.'
  },
  {
    id: 'preserve_evidence',
    label: 'Preserve evidence',
    hint: 'Save screenshots, sender IDs, transaction IDs, and defanged URLs without re-opening suspicious links.'
  },
  {
    id: 'report_scam',
    label: 'Report scam',
    hint: 'Report the message inside the platform and through verified official fraud-reporting routes.'
  },
  {
    id: 'monitor_accounts',
    label: 'Monitor accounts',
    hint: 'Watch bank statements, login alerts, email forwarding rules, and credit alerts over the coming weeks.'
  }
];

const SEVERITY_RANK = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4
};

const RECOVERY_STEP_CATALOG = [
  {
    id: 'contact_bank_payment',
    triggers: ['sent_payment', 'shared_secret'],
    priority: 'critical',
    title: 'Contact your bank, card provider, or payment service immediately',
    detail:
      'Call the official number on the back of your card or inside your banking app. Ask to freeze or replace compromised cards, block unauthorized transfers, and flag the transaction as fraud.'
  },
  {
    id: 'never_pay_recovery_fee',
    triggers: ['sent_payment', 'shared_secret', 'installed_remote'],
    priority: 'critical',
    title: 'Never share additional OTPs or pay "recovery fees"',
    detail:
      'Scammers often follow up posing as fraud investigators or recovery agents who demand new OTPs, deposits, or gift cards to reverse a loss. Reject every follow-up demand.'
  },
  {
    id: 'remove_remote_software',
    triggers: ['installed_remote'],
    priority: 'critical',
    title: 'Disconnect network, remove remote-access software, and scan your device',
    detail:
      'Close and uninstall any remote-access tool (such as AnyDesk, TeamViewer, or Quick Assist), disconnect the device from the internet while cleaning, and run a full security scan with trusted antivirus software.'
  },
  {
    id: 'freeze_cards_and_mfa',
    triggers: ['shared_secret'],
    priority: 'critical',
    title: 'Replace compromised credentials, cards, or crypto wallets right away',
    detail:
      'If you shared a card PIN/CVV, freeze and replace the card. If you shared an OTP or recovery seed phrase, sign out all active sessions, enable hardware/app-based MFA, and move remaining crypto assets to a newly generated wallet from a clean device.'
  },
  {
    id: 'change_passwords_trusted_device',
    triggers: ['entered_password', 'shared_secret', 'installed_remote'],
    priority: 'high',
    title: 'Change passwords from a trusted device and end active sessions',
    detail:
      'Using a separate clean device (not one that ran remote-access software), change the affected password and any other account where you reused that password, terminate all active sessions, and turn on multi-factor authentication (MFA).'
  },
  {
    id: 'quarantine_downloaded_file',
    triggers: ['downloaded_file'],
    priority: 'high',
    title: 'Do not run the downloaded file—remove it and scan your device',
    detail:
      'Delete the downloaded file or uninstall the unverified app without opening it further, then run a full malware scan. If you already executed an installer or APK, change passwords from another trusted device.'
  },
  {
    id: 'protect_personal_identity',
    triggers: ['replied_personal'],
    priority: 'high',
    title: 'Guard against follow-up impersonation and identity misuse',
    detail:
      'Alert your bank and consider placing a fraud alert or credit freeze if government IDs or sensitive identity details were shared. Watch for targeted follow-up messages referencing your leaked details.'
  },
  {
    id: 'clicked_link_containment',
    triggers: ['clicked_link'],
    priority: 'medium',
    title: 'Close the page, clear browser site data, and watch for sign-in prompts',
    detail:
      'Close the tab immediately without entering data or approving prompts. Clear site cookies/cache, confirm no unexpected downloads occurred, and monitor your email/account login history.'
  },
  {
    id: 'preserve_evidence_and_report',
    triggers: [
      'sent_payment',
      'shared_secret',
      'installed_remote',
      'entered_password',
      'replied_personal',
      'downloaded_file',
      'clicked_link'
    ],
    priority: 'medium',
    title: 'Preserve evidence and report through official channels',
    detail:
      'Take screenshots of the message, sender handle/phone/email, payment receipts, transaction IDs, and defanged URLs. Report the sender inside the app and through verified official fraud-reporting routes.'
  },
  {
    id: 'viewed_only_guidance',
    triggers: ['viewed_only'],
    priority: 'low',
    title: 'No compromise action taken—block the sender and delete the message',
    detail:
      'Simply viewing a text or email usually does not compromise your device. Do not reply or interact further, block/report the sender in your app, and keep MFA enabled on your accounts.'
  }
];

const CARD_OR_ACCOUNT_RUN_REGEX = /\b(?:\d[ -]?){13,19}\b/g;
const SEED_PHRASE_LINE_REGEX =
  /\b(seed\s+phrase|recovery\s+phrase|mnemonic)\b(\s*(?:is|was|:|=)\s*)(['"]?)([^\r\n.;]{2,160})\3/gi;
const LABELED_SECRET_LINE_REGEX =
  /\b(password|passcode|otp|one[- ]time\s+(?:code|password|pin)|pin|cvv|cvc|recovery\s+code|private\s+key)\b(\s*(?:is|was|:|=)\s*)(['"]?)([^\r\n'",;]{1,40})\3/gi;

/**
 * Normalizes user selections so "viewed_only" stays mutually exclusive with active interactions.
 */
export function normalizeInteractionSelections(selectedIds) {
  const validSet = new Set(INTERACTION_OPTIONS.map((o) => o.id));
  const filtered = [...new Set((selectedIds || []).filter((id) => validSet.has(id)))];
  if (filtered.length > 1 && filtered.includes('viewed_only')) {
    return filtered.filter((id) => id !== 'viewed_only');
  }
  return filtered;
}

/**
 * Builds prioritized, severity-ordered recovery steps for the selected interactions.
 */
export function generateRecoveryPlan(
  selectedIds,
  { countryCode = 'global', reportingConfig = COUNTRY_REPORTING_CONFIG } = {}
) {
  const normalizedIds = normalizeInteractionSelections(selectedIds);
  const selectedOptions = INTERACTION_OPTIONS.filter((opt) => normalizedIds.includes(opt.id));

  let highestSeverity = 'low';
  for (const opt of selectedOptions) {
    if (SEVERITY_RANK[opt.severity] > SEVERITY_RANK[highestSeverity]) {
      highestSeverity = opt.severity;
    }
  }

  const matchedSteps = RECOVERY_STEP_CATALOG.filter((step) =>
    step.triggers.some((trigger) => normalizedIds.includes(trigger))
  ).sort((a, b) => SEVERITY_RANK[b.priority] - SEVERITY_RANK[a.priority]);

  const reporting = getReportingGuidance(countryCode, reportingConfig);

  return {
    selectedIds: normalizedIds,
    selectedOptions,
    highestSeverity: selectedOptions.length === 0 ? null : highestSeverity,
    steps: matchedSteps.map(({ id, priority, title, detail }) => ({
      id,
      priority,
      title,
      detail
    })),
    reporting
  };
}

/**
 * Detects and redacts obvious sensitive values (passwords, OTPs, PINs, CVVs, recovery codes,
 * seed phrases, and full card/account number runs) before local storage or text export.
 */
export function redactSensitiveNotes(rawText) {
  if (typeof rawText !== 'string') {
    return { redactedText: '', wasRedacted: false };
  }

  let redacted = rawText;
  let wasRedacted = false;

  const afterCards = redacted.replace(CARD_OR_ACCOUNT_RUN_REGEX, () => {
    wasRedacted = true;
    return '[REDACTED-CARD-OR-ACCOUNT]';
  });
  redacted = afterCards;

  const afterSeeds = redacted.replace(SEED_PHRASE_LINE_REGEX, (_match, label, separator) => {
    wasRedacted = true;
    return `${label}${separator}[REDACTED]`;
  });
  redacted = afterSeeds;

  const afterSecrets = redacted.replace(LABELED_SECRET_LINE_REGEX, (_match, label, separator) => {
    wasRedacted = true;
    return `${label}${separator}[REDACTED]`;
  });
  redacted = afterSecrets;

  return {
    redactedText: redacted,
    wasRedacted
  };
}

/**
 * Formats a privacy-safe plain-text incident summary for local download.
 */
export function formatIncidentExport({
  notes = '',
  selectedIds = [],
  checklistState = {},
  countryCode = 'global',
  reportingConfig = COUNTRY_REPORTING_CONFIG,
  exportedAt = new Date().toISOString()
}) {
  const plan = generateRecoveryPlan(selectedIds, { countryCode, reportingConfig });
  const { redactedText, wasRedacted } = redactSensitiveNotes(notes);

  const selectedLabels =
    plan.selectedOptions.length > 0
      ? plan.selectedOptions.map((o) => `- [${o.severity.toUpperCase()}] ${o.label}`).join('\n')
      : '- None selected';

  const checklistLines = SAFETY_CHECKLIST_ITEMS.map((item) => {
    const done = Boolean(checklistState[item.id]);
    return `- [${done ? 'x' : ' '}] ${item.label}`;
  }).join('\n');

  const stepLines =
    plan.steps.length > 0
      ? plan.steps
          .map((s, idx) => `${idx + 1}. [${s.priority.toUpperCase()}] ${s.title}\n   ${s.detail}`)
          .join('\n')
      : 'None generated yet.';

  const lines = [
    'ScamShield — Local Incident Recovery Notes',
    `Exported: ${exportedAt}`,
    'Privacy notice: Generated locally in your browser. Sensitive credentials/numbers are redacted.',
    '',
    `Priority level: ${plan.highestSeverity ? plan.highestSeverity.toUpperCase() : 'UNSPECIFIED'}`,
    '',
    'Selected interactions:',
    selectedLabels,
    '',
    'Prioritized next steps:',
    stepLines,
    '',
    'Safety checklist:',
    checklistLines,
    '',
    `Reporting guidance (${plan.reporting.label}):`,
    plan.reporting.guidance,
    plan.reporting.verificationReminder,
    ...(plan.reporting.officialReportUrl
      ? [`Configured official URL: ${plan.reporting.officialReportUrl}`]
      : []),
    '',
    'Incident notes (redacted):',
    redactedText.trim() || '(No incident notes entered.)',
    ...(wasRedacted
      ? ['', '[Note: One or more sensitive values were automatically redacted.]']
      : [])
  ];

  return {
    content: lines.join('\n'),
    wasRedacted
  };
}
