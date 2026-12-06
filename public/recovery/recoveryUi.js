import { COUNTRY_REPORTING_CONFIG } from './reportingConfig.js';
import {
  INTERACTION_OPTIONS,
  SAFETY_CHECKLIST_ITEMS,
  formatIncidentExport,
  generateRecoveryPlan,
  normalizeInteractionSelections,
  redactSensitiveNotes
} from './recoveryEngine.js';

const STORAGE_KEY = 'scamshield_recovery_state_v1';

function clearChildren(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function loadSavedState() {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) {
      return { selectedIds: [], checklist: {}, countryCode: 'global', notes: '' };
    }
    const parsed = JSON.parse(raw);
    const { redactedText } = redactSensitiveNotes(
      typeof parsed.notes === 'string' ? parsed.notes : ''
    );
    return {
      selectedIds: normalizeInteractionSelections(
        Array.isArray(parsed.selectedIds) ? parsed.selectedIds : []
      ),
      checklist: parsed.checklist && typeof parsed.checklist === 'object' ? parsed.checklist : {},
      countryCode: typeof parsed.countryCode === 'string' ? parsed.countryCode : 'global',
      notes: redactedText
    };
  } catch {
    return { selectedIds: [], checklist: {}, countryCode: 'global', notes: '' };
  }
}

function persistState(state) {
  try {
    const { redactedText, wasRedacted } = redactSensitiveNotes(state.notes);
    const safePayload = {
      selectedIds: state.selectedIds,
      checklist: state.checklist,
      countryCode: state.countryCode,
      notes: redactedText
    };
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(safePayload));
    return { saved: true, redactedText, wasRedacted };
  } catch {
    return { saved: false, redactedText: state.notes, wasRedacted: false };
  }
}

export function initRecoveryFlow() {
  const recoverySection = document.getElementById('recovery-section');
  const recoveryHeading = document.getElementById('recovery-heading');
  const closeRecoveryBtn = document.getElementById('close-recovery-btn');
  const interactionsContainer = document.getElementById('recovery-interactions');
  const priorityBadge = document.getElementById('recovery-priority-badge');
  const stepsList = document.getElementById('recovery-steps-list');
  const checklistContainer = document.getElementById('recovery-checklist');
  const checklistProgressText = document.getElementById('checklist-progress-text');
  const checklistProgressBar = document.getElementById('checklist-progress-bar');
  const countrySelect = /** @type {HTMLSelectElement} */ (
    document.getElementById('recovery-country-select')
  );
  const reportingBox = document.getElementById('recovery-reporting-box');
  const recoveryLiveRegion = document.getElementById('recovery-live-region');
  const notesInput = /** @type {HTMLTextAreaElement} */ (
    document.getElementById('incident-notes-input')
  );
  const saveNotesBtn = document.getElementById('save-notes-btn');
  const exportNotesBtn = document.getElementById('export-notes-btn');
  const clearNotesBtn = document.getElementById('clear-notes-btn');
  const notesStatus = document.getElementById('notes-status-banner');

  const state = loadSavedState();

  function setNotesStatus(message, variant = 'info') {
    if (!message) {
      notesStatus.textContent = '';
      notesStatus.hidden = true;
      return;
    }
    notesStatus.textContent = message;
    notesStatus.className = `notes-status ${variant}`;
    notesStatus.hidden = false;
  }

  function renderCountryOptions() {
    clearChildren(countrySelect);
    for (const country of COUNTRY_REPORTING_CONFIG) {
      const opt = document.createElement('option');
      opt.value = country.code;
      opt.textContent = country.label;
      if (country.code === state.countryCode) {
        opt.selected = true;
      }
      countrySelect.appendChild(opt);
    }
  }

  function renderReportingBox(reporting) {
    clearChildren(reportingBox);

    const agencyLine = document.createElement('p');
    agencyLine.className = 'reporting-agency';
    agencyLine.textContent = `Typical contacts: ${reporting.agencyHint}`;

    const guidanceLine = document.createElement('p');
    guidanceLine.className = 'reporting-guidance';
    guidanceLine.textContent = reporting.guidance;

    const reminderLine = document.createElement('p');
    reminderLine.className = 'reporting-reminder';
    reminderLine.textContent = reporting.verificationReminder;

    reportingBox.appendChild(agencyLine);
    reportingBox.appendChild(guidanceLine);
    reportingBox.appendChild(reminderLine);

    if (reporting.officialReportUrl) {
      const link = document.createElement('a');
      link.href = reporting.officialReportUrl;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      link.className = 'reporting-link';
      link.textContent = `Open configured official route (${reporting.label})`;
      reportingBox.appendChild(link);
    }
  }

  function renderInteractionCheckboxes() {
    clearChildren(interactionsContainer);

    for (const option of INTERACTION_OPTIONS) {
      const label = document.createElement('label');
      label.className = 'interaction-option';
      label.dataset.optionId = option.id;

      const checkbox = document.createElement('input');
      checkbox.type = 'checkbox';
      checkbox.value = option.id;
      checkbox.checked = state.selectedIds.includes(option.id);
      checkbox.addEventListener('change', () => {
        handleInteractionToggle(option.id, checkbox.checked);
      });

      const body = document.createElement('span');
      body.className = 'interaction-option-body';

      const topRow = document.createElement('span');
      topRow.className = 'interaction-option-top';

      const title = document.createElement('span');
      title.className = 'interaction-option-title';
      title.textContent = option.label;

      const sev = document.createElement('span');
      sev.className = `severity-tag ${option.severity}`;
      sev.textContent = option.severity;

      topRow.appendChild(title);
      topRow.appendChild(sev);

      const desc = document.createElement('span');
      desc.className = 'interaction-option-desc';
      desc.textContent = option.description;

      body.appendChild(topRow);
      body.appendChild(desc);

      label.appendChild(checkbox);
      label.appendChild(body);
      interactionsContainer.appendChild(label);
    }
  }

  function renderPlan() {
    const plan = generateRecoveryPlan(state.selectedIds, { countryCode: state.countryCode });

    if (!plan.highestSeverity) {
      priorityBadge.textContent = 'Select what happened above';
      priorityBadge.className = 'priority-badge neutral';
    } else {
      priorityBadge.textContent = `${plan.highestSeverity.toUpperCase()} priority`;
      priorityBadge.className = `priority-badge ${plan.highestSeverity}`;
    }

    clearChildren(stepsList);
    if (plan.steps.length === 0) {
      const emptyNote = document.createElement('p');
      emptyNote.className = 'recovery-empty-steps';
      emptyNote.textContent =
        'Choose one or more interactions above to see prioritized, step-by-step recovery guidance.';
      stepsList.appendChild(emptyNote);
      if (recoveryLiveRegion) {
        recoveryLiveRegion.textContent = '';
      }
    } else {
      const fragment = document.createDocumentFragment();
      for (const step of plan.steps) {
        const card = document.createElement('article');
        card.className = `recovery-step-card priority-${step.priority}`;
        card.dataset.stepId = step.id;
        card.dataset.priority = step.priority;

        const header = document.createElement('div');
        header.className = 'finding-header';

        const titleEl = document.createElement('h4');
        titleEl.className = 'finding-title';
        titleEl.textContent = step.title;

        const badge = document.createElement('span');
        badge.className = `severity-tag ${step.priority}`;
        badge.textContent = step.priority;

        header.appendChild(titleEl);
        header.appendChild(badge);

        const detailEl = document.createElement('p');
        detailEl.className = 'finding-why';
        detailEl.textContent = step.detail;

        card.appendChild(header);
        card.appendChild(detailEl);
        fragment.appendChild(card);
      }
      stepsList.appendChild(fragment);
      if (recoveryLiveRegion) {
        recoveryLiveRegion.textContent = `${plan.highestSeverity.toUpperCase()} priority recovery plan: ${plan.steps.length} urgent step${plan.steps.length === 1 ? '' : 's'}. First step: ${plan.steps[0].title}.`;
      }
    }

    renderReportingBox(plan.reporting);
  }

  function updateChecklistProgress() {
    const total = SAFETY_CHECKLIST_ITEMS.length;
    const completed = SAFETY_CHECKLIST_ITEMS.filter((item) =>
      Boolean(state.checklist[item.id])
    ).length;
    const pct = Math.round((completed / total) * 100);
    checklistProgressText.textContent = `${completed} of ${total} completed`;
    checklistProgressBar.style.width = `${pct}%`;
    checklistProgressBar.setAttribute('aria-valuenow', String(completed));
  }

  function renderChecklist() {
    clearChildren(checklistContainer);

    for (const item of SAFETY_CHECKLIST_ITEMS) {
      const row = document.createElement('label');
      row.className = 'checklist-item';

      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.value = item.id;
      cb.checked = Boolean(state.checklist[item.id]);
      cb.addEventListener('change', () => {
        state.checklist[item.id] = cb.checked;
        row.classList.toggle('checked', cb.checked);
        updateChecklistProgress();
        persistState(state);
      });

      row.classList.toggle('checked', cb.checked);

      const textWrap = document.createElement('span');
      textWrap.className = 'checklist-text';

      const title = document.createElement('span');
      title.className = 'checklist-label';
      title.textContent = item.label;

      const hint = document.createElement('span');
      hint.className = 'checklist-hint';
      hint.textContent = item.hint;

      textWrap.appendChild(title);
      textWrap.appendChild(hint);

      row.appendChild(cb);
      row.appendChild(textWrap);
      checklistContainer.appendChild(row);
    }

    updateChecklistProgress();
  }

  function handleInteractionToggle(optionId, isChecked) {
    if (optionId === 'viewed_only' && isChecked) {
      state.selectedIds = ['viewed_only'];
    } else if (isChecked) {
      state.selectedIds = normalizeInteractionSelections([...state.selectedIds, optionId]);
    } else {
      state.selectedIds = state.selectedIds.filter((id) => id !== optionId);
    }

    renderInteractionCheckboxes();
    renderPlan();
    persistState(state);
  }

  countrySelect.addEventListener('change', () => {
    state.countryCode = countrySelect.value || 'global';
    renderPlan();
    persistState(state);
  });

  saveNotesBtn.addEventListener('click', () => {
    state.notes = notesInput.value;
    const result = persistState(state);
    state.notes = result.redactedText;
    notesInput.value = result.redactedText;

    if (result.wasRedacted) {
      setNotesStatus(
        'Saved in browser local storage only. Sensitive credentials or card numbers were automatically redacted.',
        'warning'
      );
    } else {
      setNotesStatus(
        'Saved locally in your browser. Notes are never uploaded to any server.',
        'info'
      );
    }
  });

  exportNotesBtn.addEventListener('click', () => {
    state.notes = notesInput.value;
    const saveResult = persistState(state);
    state.notes = saveResult.redactedText;
    notesInput.value = saveResult.redactedText;

    const exported = formatIncidentExport({
      notes: state.notes,
      selectedIds: state.selectedIds,
      checklistState: state.checklist,
      countryCode: state.countryCode
    });

    const blob = new Blob([exported.content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const downloadLink = document.createElement('a');
    downloadLink.href = url;
    downloadLink.download = 'scamshield-incident-notes.txt';
    document.body.appendChild(downloadLink);
    downloadLink.click();
    document.body.removeChild(downloadLink);
    URL.revokeObjectURL(url);

    setNotesStatus(
      exported.wasRedacted
        ? 'Exported scamshield-incident-notes.txt locally with sensitive values redacted.'
        : 'Exported scamshield-incident-notes.txt locally.',
      exported.wasRedacted ? 'warning' : 'info'
    );
  });

  clearNotesBtn.addEventListener('click', () => {
    state.notes = '';
    notesInput.value = '';
    persistState(state);
    setNotesStatus('Local incident notes cleared from browser storage.', 'info');
  });

  closeRecoveryBtn.addEventListener('click', () => {
    recoverySection.hidden = true;
  });

  notesInput.value = state.notes;
  renderCountryOptions();
  renderInteractionCheckboxes();
  renderPlan();
  renderChecklist();

  return {
    open() {
      recoverySection.hidden = false;
      const prefersReducedMotion =
        typeof window.matchMedia === 'function' &&
        window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      recoverySection.scrollIntoView({
        behavior: prefersReducedMotion ? 'auto' : 'smooth',
        block: 'start'
      });
      recoveryHeading.focus();
    },
    hide() {
      recoverySection.hidden = true;
    }
  };
}
