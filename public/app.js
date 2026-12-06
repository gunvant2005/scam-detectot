import { initRecoveryFlow } from './recovery/recoveryUi.js';
import { initFeedbackFlow } from './feedback/feedbackUi.js';
import { initImageUploadFlow } from './image/imageUploadUi.js';
import { translate } from './i18n/translations.js';

const A11Y_PREFS_KEY = 'scamshield_a11y_prefs_v1';

const MAX_INPUT_CHARS = 8000;
const RING_CIRCUMFERENCE = 2 * Math.PI * 50;

const TAB_PLACEHOLDERS = {
  message: 'Paste a suspicious SMS, WhatsApp text, or chat message here...',
  email: 'Paste suspicious email headers/subject and body content here...',
  url: 'Paste a suspicious website URL or link (e.g., http://198.51.100.42/login)...',
  offer: 'Paste a suspicious prize claim, refund notice, or job/investment offer...',
  social_engineering:
    'Paste a suspicious message from someone claiming to be your CEO, manager, or IT support...'
};

const SAMPLE_SCENARIOS = [
  {
    id: 'bank-phishing',
    title: 'Bank Phishing SMS',
    meta: 'Message • Urgency + OTP + Look-alike URL',
    inputType: 'message',
    content:
      'Chase Security Alert: Unauthorized login detected. Your account will be suspended within 24 hours. Reply with your OTP code and confirm your password at https://chase-verify-account.xyz/login'
  },
  {
    id: 'ceo-giftcard',
    title: 'CEO Gift-Card Request',
    meta: 'Social Engineering • Secrecy + WhatsApp',
    inputType: 'social_engineering',
    content:
      'Hi, this is the CEO. I am stuck in a meeting and cannot take calls. Keep this confidential and do not tell finance. Please buy 5 Apple gift cards ($100 each) and message me the card codes on WhatsApp immediately.'
  },
  {
    id: 'fake-prize',
    title: 'Fake Prize & Advance Fee',
    meta: 'Offer • Prize lure + Wire/Crypto fee',
    inputType: 'offer',
    content:
      'Congratulations! You have won $50,000 in an unclaimed international grant reward! To release your funds, pay a $195 processing fee via Bitcoin wallet address or Western Union today.'
  },
  {
    id: 'raw-ip-url',
    title: 'Raw-IP Login Link',
    meta: 'Website/Link • Raw IP + Non-standard port',
    inputType: 'url',
    content: 'http://198.51.100.42:8443/secure-banking/verify-otp'
  },
  {
    id: 'remote-support',
    title: 'Tech Support Screen Share',
    meta: 'Email • Impersonation + AnyDesk request',
    inputType: 'email',
    content:
      'Subject: Urgent Microsoft Support Refund Notice. Reply-To: refunddesk199@gmail.com. Your subscription auto-renewed for $499. Install AnyDesk and give me the session code so we can issue your refund.'
  },
  {
    id: 'trusted-safe',
    title: 'Legitimate Bank Notice',
    meta: 'Message • Trusted domain reference',
    inputType: 'message',
    content:
      'Your monthly Chase statement is ready to view at https://www.chase.com or in our official app. Remember: we will never ask you for your password, OTP, or PIN.'
  }
];

const form = /** @type {HTMLFormElement} */ (document.getElementById('assess-form'));
const textarea = /** @type {HTMLTextAreaElement} */ (document.getElementById('suspicious-input'));
const charCounter = document.getElementById('char-counter');
const errorBanner = document.getElementById('input-error');
const assessBtn = /** @type {HTMLButtonElement} */ (document.getElementById('assess-btn'));
const clearBtn = /** @type {HTMLButtonElement} */ (document.getElementById('clear-btn'));
const tabButtons = /** @type {HTMLButtonElement[]} */ ([
  ...document.querySelectorAll('[role="tab"]')
]);
const tabPanel = document.getElementById('suspicious-panel');
const sampleContainer = document.getElementById('sample-buttons');
const engineStatusPill = document.getElementById('engine-status-pill');

const emptyState = document.getElementById('results-empty');
const loadingState = document.getElementById('results-loading');
const resultsContent = document.getElementById('results-content');
const sensitiveWarningBanner = document.getElementById('sensitive-warning-banner');
const scoreRingProgress = document.getElementById('score-ring-progress');
const scoreNumber = document.getElementById('score-number');
const scoreSrSummary = document.getElementById('score-sr-summary');
const verdictIcon = document.getElementById('verdict-icon');
const verdictBadge = document.getElementById('verdict-badge');
const verdictSubtitle = document.getElementById('verdict-subtitle');
const analysisModeBadge = document.getElementById('analysis-mode-badge');
const resultExplanation = document.getElementById('result-explanation');
const resultDisclaimer = document.getElementById('result-disclaimer');
const extractedUrlsSection = document.getElementById('extracted-urls-section');
const extractedUrlsList = document.getElementById('extracted-urls-list');
const reputationSection = document.getElementById('reputation-section');
const reputationSafetyNote = document.getElementById('reputation-safety-note');
const reputationList = document.getElementById('reputation-list');
const findingsCount = document.getElementById('findings-count');
const findingsList = document.getElementById('findings-list');
const recommendationsList = document.getElementById('recommendations-list');
const recoveryCtaBox = document.getElementById('recovery-cta-box');
const openRecoveryBtn = /** @type {HTMLButtonElement} */ (
  document.getElementById('open-recovery-btn')
);
const languageSelect = /** @type {HTMLSelectElement} */ (
  document.getElementById('language-select')
);
const simpleLanguageToggle = /** @type {HTMLButtonElement} */ (
  document.getElementById('simple-language-toggle')
);
const highContrastToggle = /** @type {HTMLButtonElement} */ (
  document.getElementById('high-contrast-toggle')
);

let lastAssessedContext = { inputType: 'message', category: 'Low signals', score: 0, content: '' };
const uiPrefs = loadUiPrefs();

function loadUiPrefs() {
  try {
    const raw = window.localStorage.getItem(A11Y_PREFS_KEY);
    if (!raw) return { lang: 'en', simple: false, highContrast: false };
    const parsed = JSON.parse(raw);
    return {
      lang: ['en', 'hi', 'es'].includes(parsed.lang) ? parsed.lang : 'en',
      simple: Boolean(parsed.simple),
      highContrast: Boolean(parsed.highContrast)
    };
  } catch {
    return { lang: 'en', simple: false, highContrast: false };
  }
}

function saveUiPrefs() {
  try {
    window.localStorage.setItem(A11Y_PREFS_KEY, JSON.stringify(uiPrefs));
  } catch {
    // Ignore storage quota/availability errors.
  }
}

function applyUiPreferences() {
  document.documentElement.lang = uiPrefs.lang;
  document.body.classList.toggle('high-contrast', uiPrefs.highContrast);
  document.body.classList.toggle('simple-language', uiPrefs.simple);

  languageSelect.value = uiPrefs.lang;
  simpleLanguageToggle.setAttribute('aria-pressed', uiPrefs.simple ? 'true' : 'false');
  highContrastToggle.setAttribute('aria-pressed', uiPrefs.highContrast ? 'true' : 'false');

  const opts = { lang: uiPrefs.lang, simple: uiPrefs.simple };
  document.querySelector('.brand-subtitle').textContent = translate('brandSubtitle', opts);
  document.getElementById('beta-banner-label').textContent = translate('betaBannerLabel', opts);
  document.getElementById('beta-banner-text').textContent = translate('betaBannerText', opts);
  document.getElementById('assess-heading').textContent = translate('assessHeading', opts);
  document.querySelector('.input-card .card-description').textContent = translate(
    'cardDescription',
    opts
  );
  document.getElementById('tab-message').textContent = translate('tabMessage', opts);
  document.getElementById('tab-email').textContent = translate('tabEmail', opts);
  document.getElementById('tab-url').textContent = translate('tabUrl', opts);
  document.getElementById('tab-offer').textContent = translate('tabOffer', opts);
  document.getElementById('tab-social').textContent = translate('tabSocial', opts);
  document.querySelector('label[for="suspicious-input"]').textContent = translate(
    'inputLabel',
    opts
  );
  document.getElementById('privacy-reminder-text').textContent = translate('privacyReminder', opts);
  if (!isSubmitting) {
    assessBtn.textContent = translate('assessBtn', opts);
  }
  clearBtn.textContent = translate('clearBtn', opts);
  document.getElementById('samples-heading').textContent = translate('samplesHeading', opts);
  document.getElementById('results-heading').textContent = translate('resultsHeading', opts);
  document.querySelector('#results-empty h3').textContent = translate('emptyHeading', opts);
  document.getElementById('disclaimer-prefix').textContent = translate('disclaimerPrefix', opts);
  document.getElementById('recovery-cta-title').textContent = translate('recoveryCtaTitle', opts);
  document.getElementById('recovery-cta-desc').textContent = translate('recoveryCtaDesc', opts);
  openRecoveryBtn.textContent = translate('recoveryCtaBtn', opts);
  document.getElementById('feedback-heading').textContent = translate('feedbackHeading', opts);

  if (lastAssessedContext && !resultsContent.hidden) {
    verdictSubtitle.textContent = formatVerdictSubtitle(lastAssessedContext.category);
  }
}

const recoveryController = initRecoveryFlow();
const feedbackController = initFeedbackFlow({
  getCurrentAssessmentContext: () => lastAssessedContext
});
const imageUploadController = initImageUploadFlow({
  onAssessReviewedText: ({ reviewedText, visualSignals }) => {
    textarea.value = reviewedText;
    updateCharCounter();
    clearError();
    runAssessment(visualSignals);
  }
});

let activeInputType = 'message';
let isSubmitting = false;

function selectTab(inputType, focusTab = false) {
  if (activeInputType === inputType && !focusTab) {
    return;
  }
  activeInputType = inputType;
  for (const btn of tabButtons) {
    const selected = btn.dataset.inputType === inputType;
    btn.setAttribute('aria-selected', selected ? 'true' : 'false');
    btn.tabIndex = selected ? 0 : -1;
    if (selected) {
      tabPanel.setAttribute('aria-labelledby', btn.id);
      if (focusTab) {
        btn.focus();
      }
    }
  }
  textarea.placeholder = TAB_PLACEHOLDERS[inputType] || TAB_PLACEHOLDERS.message;
}

function updateCharCounter() {
  const len = textarea.value.length;
  charCounter.textContent = `${len.toLocaleString()} / ${MAX_INPUT_CHARS.toLocaleString()}`;
  charCounter.classList.toggle('over-limit', len > MAX_INPUT_CHARS);
}

function showError(message) {
  errorBanner.textContent = message;
  errorBanner.hidden = false;
}

function clearError() {
  errorBanner.textContent = '';
  errorBanner.hidden = true;
}

function clearNodeChildren(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function getCategoryStyleKey(category) {
  if (category === 'High risk') return 'high';
  if (category === 'Caution') return 'caution';
  return 'low';
}

function formatModeLabel(mode) {
  if (mode === 'hybrid_ai') return 'Hybrid AI + Local Rules';
  if (mode === 'local_fallback') return 'Local Rules (AI Fallback)';
  return 'Local Rule Engine';
}

function formatVerdictSubtitle(category) {
  const opts = { lang: uiPrefs.lang, simple: uiPrefs.simple };
  if (category === 'High risk') {
    return translate('verdictSubtitleHigh', opts);
  }
  if (category === 'Caution') {
    return translate('verdictSubtitleCaution', opts);
  }
  return translate('verdictSubtitleLow', opts);
}

function updateScoreRing(score, styleKey) {
  const strokeOffset = RING_CIRCUMFERENCE * (1 - score / 100);
  scoreRingProgress.style.strokeDasharray = String(RING_CIRCUMFERENCE);
  scoreRingProgress.style.strokeDashoffset = String(strokeOffset);
  scoreRingProgress.style.stroke =
    styleKey === 'high' ? '#b91c1c' : styleKey === 'caution' ? '#b45309' : '#047857';
  scoreNumber.textContent = String(score);
}

function renderExtractedUrls(inspectedUrls) {
  clearNodeChildren(extractedUrlsList);
  if (!Array.isArray(inspectedUrls) || inspectedUrls.length === 0) {
    extractedUrlsSection.hidden = true;
    return;
  }

  extractedUrlsSection.hidden = false;
  for (const urlInfo of inspectedUrls) {
    const li = document.createElement('li');
    li.className = 'url-item';

    const code = document.createElement('code');
    code.className = 'defanged-code';
    code.textContent = urlInfo.defangedUrl;

    const status = document.createElement('span');
    status.className = `url-status ${urlInfo.isTrusted ? 'trusted' : 'untrusted'}`;
    status.textContent = urlInfo.isTrusted
      ? 'Trusted Official Domain'
      : 'Unverified / Inspect Carefully';

    li.appendChild(code);
    li.appendChild(status);
    extractedUrlsList.appendChild(li);
  }
}

function formatSourceLabel(source) {
  if (source === 'url_reputation') return 'URL reputation';
  if (source === 'vision_ai') return 'Vision AI';
  if (source === 'ai_contextual') return 'AI contextual';
  return 'Local rules';
}

function renderReputationChecks(reputationSummary) {
  clearNodeChildren(reputationList);
  const reports = reputationSummary?.reports;
  if (!Array.isArray(reports) || reports.length === 0) {
    reputationSection.hidden = true;
    return;
  }

  reputationSection.hidden = false;
  reputationSafetyNote.textContent =
    reputationSummary.safetyNote ||
    'An unknown, unavailable, or clean reputation result never guarantees a link is safe.';

  for (const rep of reports) {
    const li = document.createElement('li');
    li.className = 'reputation-item';

    const top = document.createElement('div');
    top.className = 'reputation-top';

    const code = document.createElement('code');
    code.className = 'defanged-code';
    code.textContent = rep.defangedUrl;

    const statusSpan = document.createElement('span');
    const safeState = ['malicious', 'suspicious', 'clean', 'unknown', 'unavailable'].includes(
      rep.status
    )
      ? rep.status
      : 'unavailable';
    statusSpan.className = `rep-status ${safeState}`;
    statusSpan.textContent = `${safeState} (${rep.provider || 'disabled'})`;

    top.appendChild(code);
    top.appendChild(statusSpan);

    const reasonEl = document.createElement('p');
    reasonEl.className = 'reputation-reason';
    reasonEl.textContent = rep.reason;

    li.appendChild(top);
    li.appendChild(reasonEl);
    reputationList.appendChild(li);
  }
}

function renderFindings(signals) {
  const safeSignals = Array.isArray(signals) ? signals : [];
  findingsCount.textContent = String(safeSignals.length);
  clearNodeChildren(findingsList);

  if (safeSignals.length === 0) {
    const calmCard = document.createElement('div');
    calmCard.className = 'finding-card severity-low';

    const titleEl = document.createElement('h4');
    titleEl.className = 'finding-title';
    titleEl.textContent = 'No suspicious rule triggers identified';

    const bodyEl = document.createElement('p');
    bodyEl.className = 'finding-why';
    bodyEl.textContent =
      'No common scam tactics or deceptive link patterns matched this input. Continue verifying unfamiliar senders independently.';

    calmCard.appendChild(titleEl);
    calmCard.appendChild(bodyEl);
    findingsList.appendChild(calmCard);
    return;
  }

  const fragment = document.createDocumentFragment();
  for (const signal of safeSignals) {
    const sev = ['low', 'medium', 'high', 'critical'].includes(signal.severity)
      ? signal.severity
      : 'medium';

    const card = document.createElement('article');
    card.className = `finding-card severity-${sev}`;

    const header = document.createElement('div');
    header.className = 'finding-header';

    const titleEl = document.createElement('h4');
    titleEl.className = 'finding-title';
    titleEl.textContent = signal.title;

    const badges = document.createElement('div');
    badges.className = 'finding-badges';

    const sourceBadge = document.createElement('span');
    sourceBadge.className = 'source-tag';
    sourceBadge.textContent = formatSourceLabel(signal.source);

    const confidenceBadge = document.createElement('span');
    confidenceBadge.className = 'confidence-tag';
    confidenceBadge.textContent = `${signal.confidence || 'medium'} confidence`;

    const sevBadge = document.createElement('span');
    sevBadge.className = `severity-tag ${sev}`;
    sevBadge.textContent = sev;

    badges.appendChild(sourceBadge);
    badges.appendChild(confidenceBadge);
    badges.appendChild(sevBadge);

    header.appendChild(titleEl);
    header.appendChild(badges);

    const whyEl = document.createElement('p');
    whyEl.className = 'finding-why';
    whyEl.textContent = signal.whyRisky;

    card.appendChild(header);
    card.appendChild(whyEl);
    fragment.appendChild(card);
  }
  findingsList.appendChild(fragment);
}

function renderRecommendations(recommendations) {
  clearNodeChildren(recommendationsList);
  const recs = Array.isArray(recommendations) ? recommendations : [];
  const fragment = document.createDocumentFragment();
  for (const rec of recs) {
    const li = document.createElement('li');
    li.textContent = rec;
    fragment.appendChild(li);
  }
  recommendationsList.appendChild(fragment);
}

function buildScreenReaderSummary({ score, category, signals, showRecoveryCta }) {
  const safeSignals = Array.isArray(signals) ? signals : [];
  const findingsPart =
    safeSignals.length > 0
      ? `${safeSignals.length} finding${safeSignals.length === 1 ? '' : 's'} detected: ${safeSignals
          .slice(0, 3)
          .map((s) => s.title)
          .join('; ')}.`
      : 'No suspicious rule triggers detected; still verify unexpected requests independently.';
  const recoveryPart = showRecoveryCta
    ? ' Urgent recovery steps are available via the I clicked / replied / paid button.'
    : '';
  return `Risk score ${score} out of 100, risk level ${category}. ${findingsPart}${recoveryPart}`;
}

function renderAssessmentResult(data) {
  emptyState.hidden = true;
  loadingState.hidden = true;
  resultsContent.hidden = false;

  const score = Math.max(0, Math.min(100, Number(data.score) || 0));
  const styleKey = getCategoryStyleKey(data.category);
  const showRecoveryCta = data.category === 'High risk' || data.category === 'Caution';

  updateScoreRing(score, styleKey);
  scoreSrSummary.textContent = buildScreenReaderSummary({
    score,
    category: data.category,
    signals: data.signals,
    showRecoveryCta
  });

  verdictIcon.className = `verdict-icon ${styleKey}`;
  verdictIcon.textContent = styleKey === 'high' ? '!' : styleKey === 'caution' ? '?' : '✓';
  verdictBadge.textContent = data.category;
  verdictBadge.className = `verdict-badge ${styleKey}`;
  verdictSubtitle.textContent = formatVerdictSubtitle(data.category);
  analysisModeBadge.textContent = formatModeLabel(data.analysisMode);
  resultExplanation.textContent = data.explanation;
  resultDisclaimer.textContent = data.disclaimer;

  if (data.sensitiveDataWarning) {
    sensitiveWarningBanner.textContent = data.sensitiveDataWarning;
    sensitiveWarningBanner.hidden = false;
  } else {
    sensitiveWarningBanner.textContent = '';
    sensitiveWarningBanner.hidden = true;
  }

  renderExtractedUrls(data.inspectedUrls);
  renderReputationChecks(data.reputationSummary);
  renderFindings(data.signals);
  renderRecommendations(data.recommendations);

  lastAssessedContext = {
    inputType: activeInputType,
    category: data.category,
    score,
    content: textarea.value.trim()
  };
  feedbackController.resetForNewAssessment();

  recoveryCtaBox.hidden = !showRecoveryCta;
}

async function runAssessment(visualSignals = []) {
  if (isSubmitting) return;
  clearError();

  const rawText = textarea.value.trim();
  if (!rawText) {
    showError('Please paste a suspicious message, email, offer, or URL before assessing.');
    textarea.focus();
    return;
  }

  if (rawText.length > MAX_INPUT_CHARS) {
    showError(
      `Content is too long (${rawText.length.toLocaleString()} characters). Please keep it under ${MAX_INPUT_CHARS.toLocaleString()} characters.`
    );
    textarea.focus();
    return;
  }

  isSubmitting = true;
  assessBtn.disabled = true;
  assessBtn.textContent = 'Assessing...';
  emptyState.hidden = true;
  resultsContent.hidden = true;
  loadingState.hidden = false;

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 20_000);

  try {
    if (typeof navigator !== 'undefined' && navigator.onLine === false) {
      throw new Error('You appear to be offline. Reconnect to run an assessment.');
    }

    const response = await fetch('/api/assess', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        inputType: activeInputType,
        content: rawText,
        ...(Array.isArray(visualSignals) && visualSignals.length > 0 ? { visualSignals } : {})
      }),
      signal: controller.signal
    });

    const data = await response.json().catch(() => null);
    if (!response.ok) {
      throw new Error(data?.error || `Assessment failed (HTTP ${response.status}).`);
    }

    renderAssessmentResult(data);
  } catch (err) {
    loadingState.hidden = true;
    emptyState.hidden = false;
    if (err?.name === 'AbortError') {
      showError('Assessment timed out. Please try again in a moment.');
    } else if (err?.name === 'TypeError') {
      showError('Network connection unavailable. Check your connection and try again.');
    } else {
      showError(err?.message || 'Unable to complete the assessment right now. Please try again.');
    }
  } finally {
    clearTimeout(timeoutId);
    isSubmitting = false;
    assessBtn.disabled = false;
    assessBtn.textContent = translate('assessBtn', { lang: uiPrefs.lang, simple: uiPrefs.simple });
  }
}

function renderSampleButtons() {
  clearNodeChildren(sampleContainer);
  const fragment = document.createDocumentFragment();
  for (const sample of SAMPLE_SCENARIOS) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'sample-btn';
    btn.dataset.sampleId = sample.id;

    const title = document.createElement('span');
    title.className = 'sample-title';
    title.textContent = sample.title;

    const meta = document.createElement('span');
    meta.className = 'sample-meta';
    meta.textContent = sample.meta;

    btn.appendChild(title);
    btn.appendChild(meta);

    btn.addEventListener('click', () => {
      selectTab(sample.inputType);
      textarea.value = sample.content;
      updateCharCounter();
      clearError();
      runAssessment();
    });

    fragment.appendChild(btn);
  }
  sampleContainer.appendChild(fragment);
}

async function fetchHealthStatus() {
  try {
    const res = await fetch('/api/health');
    if (!res.ok) return;
    const data = await res.json();
    engineStatusPill.textContent = data.aiConfigured
      ? 'Local + Optional AI ready'
      : 'Local explainable engine';
    feedbackController.setServerEnabled(data.feedbackEnabled !== false);
    imageUploadController.setMaxImageBytes(data.imageUploadMaxBytes);
  } catch {
    // Non-critical status check; keep default label.
  }
}

for (const [index, btn] of tabButtons.entries()) {
  btn.addEventListener('click', () => {
    selectTab(btn.dataset.inputType);
    clearError();
  });

  btn.addEventListener('keydown', (event) => {
    const keyEvent = /** @type {KeyboardEvent} */ (event);
    let targetIndex = null;
    if (keyEvent.key === 'ArrowRight') {
      targetIndex = (index + 1) % tabButtons.length;
    } else if (keyEvent.key === 'ArrowLeft') {
      targetIndex = (index - 1 + tabButtons.length) % tabButtons.length;
    } else if (keyEvent.key === 'Home') {
      targetIndex = 0;
    } else if (keyEvent.key === 'End') {
      targetIndex = tabButtons.length - 1;
    }

    if (targetIndex !== null) {
      keyEvent.preventDefault();
      const target = tabButtons[targetIndex];
      selectTab(target.dataset.inputType, true);
    }
  });
}

textarea.addEventListener('input', () => {
  updateCharCounter();
  if (errorBanner.hidden === false) {
    clearError();
  }
});

textarea.addEventListener('keydown', (event) => {
  const keyEvent = /** @type {KeyboardEvent} */ (event);
  if ((keyEvent.ctrlKey || keyEvent.metaKey) && keyEvent.key === 'Enter') {
    keyEvent.preventDefault();
    runAssessment();
  }
});

form.addEventListener('submit', (event) => {
  event.preventDefault();
  runAssessment();
});

clearBtn.addEventListener('click', () => {
  textarea.value = '';
  updateCharCounter();
  clearError();
  sensitiveWarningBanner.textContent = '';
  sensitiveWarningBanner.hidden = true;
  verdictSubtitle.textContent = '';
  recoveryCtaBox.hidden = true;
  recoveryController.hide();
  feedbackController.hide();
  imageUploadController.reset();
  reputationSection.hidden = true;
  loadingState.hidden = true;
  resultsContent.hidden = true;
  emptyState.hidden = false;
  textarea.focus();
});

openRecoveryBtn.addEventListener('click', () => {
  recoveryController.open();
});

languageSelect.addEventListener('change', () => {
  uiPrefs.lang = languageSelect.value;
  saveUiPrefs();
  applyUiPreferences();
});

simpleLanguageToggle.addEventListener('click', () => {
  uiPrefs.simple = !uiPrefs.simple;
  saveUiPrefs();
  applyUiPreferences();
});

highContrastToggle.addEventListener('click', () => {
  uiPrefs.highContrast = !uiPrefs.highContrast;
  saveUiPrefs();
  applyUiPreferences();
});

window.addEventListener('unhandledrejection', (event) => {
  event.preventDefault();
  if (!isSubmitting) {
    showError('An unexpected client error occurred. Please try again or reload the page.');
  }
});

applyUiPreferences();
renderSampleButtons();
updateCharCounter();
fetchHealthStatus();
