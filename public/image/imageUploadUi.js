const ALLOWED_UPLOAD_TYPES = new Set(['image/png', 'image/jpeg', 'image/webp']);
const DEFAULT_MAX_IMAGE_BYTES = 4 * 1024 * 1024;

function clearChildren(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

export function initImageUploadFlow({ onAssessReviewedText }) {
  const fileInput = /** @type {HTMLInputElement} */ (
    document.getElementById('screenshot-file-input')
  );
  const extractBtn = /** @type {HTMLButtonElement} */ (
    document.getElementById('extract-image-btn')
  );
  const clearImageBtn = /** @type {HTMLButtonElement} */ (
    document.getElementById('clear-image-btn')
  );
  const imageError = document.getElementById('image-error-banner');
  const ocrReviewBox = document.getElementById('ocr-review-box');
  const imageMetaSummary = document.getElementById('image-meta-summary');
  const ocrAccuracyNote = document.getElementById('ocr-accuracy-note');
  const ocrStatusNote = document.getElementById('ocr-status-note');
  const ocrSensitiveBanner = document.getElementById('ocr-sensitive-banner');
  const visualSignalsWrap = document.getElementById('image-visual-signals-wrap');
  const visualSignalsList = document.getElementById('image-visual-signals-list');
  const ocrReviewTextarea = /** @type {HTMLTextAreaElement} */ (
    document.getElementById('ocr-review-textarea')
  );
  const assessOcrBtn = /** @type {HTMLButtonElement} */ (document.getElementById('assess-ocr-btn'));

  let maxBytes = DEFAULT_MAX_IMAGE_BYTES;
  let currentVisualSignals = [];
  let isExtracting = false;

  function showImageError(msg) {
    imageError.textContent = msg;
    imageError.hidden = false;
  }

  function clearImageError() {
    imageError.textContent = '';
    imageError.hidden = true;
  }

  function renderVisualSignals(signals) {
    clearChildren(visualSignalsList);
    if (!Array.isArray(signals) || signals.length === 0) {
      visualSignalsWrap.hidden = true;
      return;
    }

    visualSignalsWrap.hidden = false;
    for (const sig of signals) {
      const li = document.createElement('li');
      li.className = 'visual-signal-item';

      const title = document.createElement('strong');
      title.textContent = sig.title;

      const badge = document.createElement('span');
      badge.className = `severity-tag ${sig.severity || 'medium'}`;
      badge.textContent = sig.severity || 'medium';

      const detail = document.createElement('p');
      detail.className = 'visual-signal-why';
      detail.textContent = sig.whyRisky;

      const top = document.createElement('div');
      top.className = 'finding-header';
      top.appendChild(title);
      top.appendChild(badge);

      li.appendChild(top);
      li.appendChild(detail);
      visualSignalsList.appendChild(li);
    }
  }

  function resetImageState() {
    fileInput.value = '';
    currentVisualSignals = [];
    ocrReviewTextarea.value = '';
    ocrReviewBox.hidden = true;
    clearImageError();
    ocrSensitiveBanner.hidden = true;
    visualSignalsWrap.hidden = true;
    clearChildren(visualSignalsList);
  }

  async function extractScreenshot() {
    if (isExtracting) return;
    clearImageError();

    const file = fileInput.files && fileInput.files[0];
    if (!file) {
      showImageError('Please select a PNG, JPG, or WEBP screenshot first.');
      return;
    }

    const normalizedMime = file.type === 'image/jpg' ? 'image/jpeg' : file.type;
    if (!ALLOWED_UPLOAD_TYPES.has(normalizedMime)) {
      showImageError('Unsupported file type. Only PNG, JPG, and WEBP screenshots are accepted.');
      return;
    }

    if (file.size > maxBytes) {
      showImageError(
        `Screenshot is too large (${(file.size / (1024 * 1024)).toFixed(2)} MB). Maximum allowed size is ${(maxBytes / (1024 * 1024)).toFixed(1)} MB.`
      );
      return;
    }

    isExtracting = true;
    extractBtn.disabled = true;
    extractBtn.textContent = 'Processing...';

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 15_000);

    try {
      if (typeof navigator !== 'undefined' && navigator.onLine === false) {
        throw new Error('You appear to be offline. Reconnect to process this screenshot.');
      }

      const formData = new FormData();
      formData.append('image', file, file.name);

      const response = await fetch('/api/image/extract', {
        method: 'POST',
        body: formData,
        signal: controller.signal
      });
      const data = await response.json().catch(() => null);
      if (!response.ok) {
        throw new Error(data?.error || `Screenshot processing failed (HTTP ${response.status}).`);
      }

      const info = data.imageInfo;
      const removedNote =
        Array.isArray(info.removedMetadataTypes) && info.removedMetadataTypes.length > 0
          ? `Removed metadata: ${info.removedMetadataTypes.join(', ')}`
          : 'No EXIF metadata retained';

      imageMetaSummary.textContent = `${info.format.toUpperCase()} (${info.width}×${info.height}) • EXIF/metadata stripped (${removedNote}) • Not stored`;
      ocrAccuracyNote.textContent = data.accuracyDisclaimer;
      ocrStatusNote.textContent = data.ocrNotice;
      ocrReviewTextarea.value = data.extractedText || '';
      currentVisualSignals = Array.isArray(data.visualSignals) ? data.visualSignals : [];

      if (data.sensitiveDataWarning) {
        ocrSensitiveBanner.textContent = data.sensitiveDataWarning;
        ocrSensitiveBanner.hidden = false;
      } else {
        ocrSensitiveBanner.textContent = '';
        ocrSensitiveBanner.hidden = true;
      }

      renderVisualSignals(currentVisualSignals);
      ocrReviewBox.hidden = false;
      ocrReviewTextarea.focus();
    } catch (err) {
      if (err?.name === 'AbortError') {
        showImageError('Screenshot processing timed out. Please try again.');
      } else {
        showImageError(err?.message || 'Unable to process screenshot right now.');
      }
    } finally {
      clearTimeout(timeoutId);
      isExtracting = false;
      extractBtn.disabled = false;
      extractBtn.textContent = 'Strip EXIF & extract text';
    }
  }

  fileInput.addEventListener('change', () => {
    clearImageError();
  });

  extractBtn.addEventListener('click', () => {
    extractScreenshot();
  });

  assessOcrBtn.addEventListener('click', () => {
    clearImageError();
    const reviewedText = ocrReviewTextarea.value.trim();
    if (!reviewedText) {
      showImageError('Review or enter visible text from the screenshot before assessing.');
      ocrReviewTextarea.focus();
      return;
    }
    onAssessReviewedText({
      reviewedText,
      visualSignals: currentVisualSignals
    });
  });

  clearImageBtn.addEventListener('click', () => {
    resetImageState();
  });

  return {
    setMaxImageBytes(bytes) {
      if (Number.isFinite(bytes) && bytes > 0) {
        maxBytes = bytes;
      }
    },
    reset: resetImageState
  };
}
