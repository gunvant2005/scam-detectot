const FEEDBACK_STORAGE_KEY = 'scamshield_feedback_v1';

const RATING_LABELS = {
  helpful: 'Helpful',
  false_positive: 'Incorrectly risky',
  false_negative: 'Missed a risk'
};

function saveFeedbackLocally(entry) {
  try {
    const raw = window.localStorage.getItem(FEEDBACK_STORAGE_KEY);
    const list = raw ? JSON.parse(raw) : [];
    const safeList = Array.isArray(list) ? list.slice(-19) : [];
    safeList.push(entry);
    window.localStorage.setItem(FEEDBACK_STORAGE_KEY, JSON.stringify(safeList));
    return true;
  } catch {
    return false;
  }
}

export function initFeedbackFlow({ getCurrentAssessmentContext }) {
  const feedbackBox = document.getElementById('feedback-box');
  const ratingButtons = /** @type {HTMLButtonElement[]} */ ([
    ...document.querySelectorAll('.feedback-rating-btn')
  ]);
  const consentCheckbox = /** @type {HTMLInputElement} */ (
    document.getElementById('feedback-consent-checkbox')
  );
  const includeContentCheckbox = /** @type {HTMLInputElement} */ (
    document.getElementById('feedback-include-content-checkbox')
  );
  const sendServerBtn = /** @type {HTMLButtonElement} */ (
    document.getElementById('feedback-send-server-btn')
  );
  const feedbackStatus = document.getElementById('feedback-status');

  let selectedRating = null;
  let serverSubmissionEnabled = true;

  function setStatus(message, variant = 'info') {
    if (!message) {
      feedbackStatus.textContent = '';
      feedbackStatus.hidden = true;
      return;
    }
    feedbackStatus.textContent = message;
    feedbackStatus.className = `notes-status ${variant}`;
    feedbackStatus.hidden = false;
  }

  function updateControls() {
    for (const btn of ratingButtons) {
      const isSelected = btn.dataset.rating === selectedRating;
      btn.setAttribute('aria-pressed', isSelected ? 'true' : 'false');
      btn.classList.toggle('selected', isSelected);
    }

    const consented = consentCheckbox.checked;
    includeContentCheckbox.disabled = !consented || !serverSubmissionEnabled;
    if (!consented) {
      includeContentCheckbox.checked = false;
    }

    sendServerBtn.hidden = !serverSubmissionEnabled || !consented;
    sendServerBtn.disabled = !selectedRating;
  }

  for (const btn of ratingButtons) {
    btn.addEventListener('click', () => {
      selectedRating = btn.dataset.rating;
      const ctx = getCurrentAssessmentContext();
      saveFeedbackLocally({
        rating: selectedRating,
        inputType: ctx.inputType,
        category: ctx.category,
        score: ctx.score,
        savedAt: new Date().toISOString()
      });
      updateControls();
      setStatus(
        `Feedback "${RATING_LABELS[selectedRating] || selectedRating}" saved locally in your browser only.`,
        'info'
      );
    });
  }

  consentCheckbox.addEventListener('change', () => {
    updateControls();
  });

  sendServerBtn.addEventListener('click', async () => {
    if (!selectedRating || !consentCheckbox.checked) {
      return;
    }

    const ctx = getCurrentAssessmentContext();
    const includeContent = includeContentCheckbox.checked === true;
    const payload = {
      rating: selectedRating,
      inputType: ctx.inputType,
      score: ctx.score,
      category: ctx.category,
      consentGiven: true,
      includeContent
    };

    if (includeContent && ctx.content) {
      payload.content = ctx.content;
    }

    sendServerBtn.disabled = true;
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 10_000);
    try {
      if (typeof navigator !== 'undefined' && navigator.onLine === false) {
        throw new Error('You appear to be offline. Reconnect to send feedback.');
      }
      const response = await fetch('/api/feedback', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal: controller.signal
      });
      const data = await response.json().catch(() => null);
      if (!response.ok) {
        throw new Error(data?.error || `Feedback submission failed (HTTP ${response.status}).`);
      }
      setStatus(data.message || 'Feedback submitted to server with your consent.', 'info');
    } catch (err) {
      if (err?.name === 'AbortError') {
        setStatus('Feedback request timed out. Saved locally in your browser.', 'warning');
      } else {
        setStatus(err?.message || 'Unable to submit feedback to server right now.', 'warning');
      }
    } finally {
      clearTimeout(timeoutId);
      updateControls();
    }
  });

  return {
    setServerEnabled(enabled) {
      serverSubmissionEnabled = Boolean(enabled);
      if (!serverSubmissionEnabled) {
        consentCheckbox.checked = false;
        consentCheckbox.disabled = true;
      }
      updateControls();
    },
    resetForNewAssessment() {
      selectedRating = null;
      consentCheckbox.checked = false;
      includeContentCheckbox.checked = false;
      setStatus('');
      updateControls();
      feedbackBox.hidden = false;
    },
    hide() {
      selectedRating = null;
      consentCheckbox.checked = false;
      includeContentCheckbox.checked = false;
      setStatus('');
      feedbackBox.hidden = true;
      updateControls();
    }
  };
}
