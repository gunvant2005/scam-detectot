import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test.describe('ScamShield End-to-End Flow', () => {
  test('main paste -> assess -> guidance flow renders score ring, verdict distinction, and defanged non-clickable URLs', async ({
    page
  }) => {
    await page.goto('/');

    await expect(page.getByRole('heading', { name: 'ScamShield' })).toBeVisible();
    await expect(page.getByText(/Do not enter real passwords, OTPs, PINs, CVVs/i)).toBeVisible();

    const emailTab = page.getByRole('tab', { name: 'Email' });
    await emailTab.click();
    await expect(emailTab).toHaveAttribute('aria-selected', 'true');

    const input = page.getByLabel('Suspicious content to inspect');
    await input.fill(
      'Urgent action required: Your Chase account will be suspended within 24 hours. Enter your OTP and password at https://chase-verify-account.xyz/login or install AnyDesk.'
    );

    await page.getByRole('button', { name: 'Assess risk' }).click();

    const verdictBadge = page.locator('#verdict-badge');
    await expect(verdictBadge).toBeVisible();
    await expect(verdictBadge).toHaveText('High risk');
    await expect(page.locator('#verdict-icon')).toHaveText('!');
    await expect(page.locator('#verdict-subtitle')).toContainText(
      /Suspicious.*not confirmed proof/i
    );

    const scoreText = await page.locator('#score-number').textContent();
    expect(Number(scoreText)).toBeGreaterThanOrEqual(65);
    expect(Number(scoreText)).toBeLessThanOrEqual(100);

    await expect(page.locator('.disclaimer-box')).toContainText(/not confirmed proof/i);

    // Signal provenance tags & external reputation check status visible
    await expect(page.locator('#findings-list .source-tag').first()).toHaveText('Local rules');
    await expect(page.locator('#findings-list .confidence-tag').first()).toContainText(
      'confidence'
    );
    await expect(page.locator('#reputation-section')).toBeVisible();
    await expect(page.locator('#reputation-list')).toContainText('unavailable (disabled)');
    await expect(page.locator('#reputation-safety-note')).toContainText(
      /never guarantees a link is safe/i
    );

    const findingsCount = await page.locator('.finding-card').count();
    expect(findingsCount).toBeGreaterThanOrEqual(3);

    const recCount = await page.locator('#recommendations-list li').count();
    expect(recCount).toBeGreaterThanOrEqual(3);
    expect(recCount).toBeLessThanOrEqual(4);

    // Ensure extracted suspicious URL is defanged and NEVER rendered as an <a href> link
    const urlCode = page.locator('#extracted-urls-list .defanged-code').first();
    await expect(urlCode).toContainText('hxxps://');
    await expect(urlCode).toContainText('[.]');
    expect(await page.locator('#extracted-urls-list a').count()).toBe(0);
  });

  test('sample scenario selection and clear/new-check workflow reset state cleanly', async ({
    page
  }) => {
    await page.goto('/');

    // 1. Sample scenario selection populates input, selects tab, and renders results
    await page.getByRole('button', { name: /Raw-IP Login Link/i }).click();
    await expect(page.getByRole('tab', { name: 'Website/Link' })).toHaveAttribute(
      'aria-selected',
      'true'
    );
    await expect(page.getByLabel('Suspicious content to inspect')).toHaveValue(/198\.51\.100\.42/);
    await expect(page.locator('#verdict-badge')).toHaveText('High risk');
    await expect(page.locator('#extracted-urls-list')).toContainText('198[.]51[.]100[.]42');

    // 2. Clear resets textarea, character counter, results, and returns empty guidance state
    await page.getByRole('button', { name: 'Clear' }).click();
    await expect(page.getByLabel('Suspicious content to inspect')).toHaveValue('');
    await expect(page.locator('#char-counter')).toContainText('0 / 8,000');
    await expect(page.locator('#results-content')).toBeHidden();
    await expect(page.locator('#results-empty')).toBeVisible();

    // 3. Run a new check right after clearing
    await page.getByRole('button', { name: /Legitimate Bank Notice/i }).click();
    await expect(page.getByRole('tab', { name: 'Message' })).toHaveAttribute(
      'aria-selected',
      'true'
    );
    await expect(page.locator('#verdict-badge')).toHaveText('Low signals');
    const score = Number(await page.locator('#score-number').textContent());
    expect(score).toBeLessThan(30);
  });

  test('shows validation errors on empty submission and safely renders XSS payloads as plain text', async ({
    page
  }) => {
    await page.goto('/');

    await page.getByRole('button', { name: 'Assess risk' }).click();
    const errorAlert = page.locator('#input-error');
    await expect(errorAlert).toBeVisible();
    await expect(errorAlert).toContainText(/Please paste a suspicious/i);

    const input = page.getByLabel('Suspicious content to inspect');
    await input.fill(
      '<img src=x onerror="window.__scamshieldXss=1"> Verify OTP at http://198.51.100.5/login'
    );
    await page.getByRole('button', { name: 'Assess risk' }).click();

    await expect(page.locator('#verdict-badge')).toHaveText('High risk');
    const xssTriggered = await page.evaluate(() => Boolean(window.__scamshieldXss));
    expect(xssTriggered).toBe(false);
  });

  test('mobile layout smoke test works cleanly at 320px and 375px widths without horizontal overflow', async ({
    page
  }) => {
    for (const width of [320, 375]) {
      await page.setViewportSize({ width, height: 812 });
      await page.goto('/');

      await expect(page.getByRole('button', { name: 'Assess risk' })).toBeVisible();
      await page.getByRole('button', { name: /Bank Phishing SMS/i }).click();
      await expect(page.locator('#verdict-badge')).toHaveText('High risk');
      await expect(page.locator('#recommendations-list li').first()).toBeVisible();

      const hasHorizontalOverflow = await page.evaluate(
        () => document.documentElement.scrollWidth > window.innerWidth
      );
      expect(hasHorizontalOverflow, `Overflow detected at ${width}px`).toBe(false);
    }
  });

  test('post-interaction recovery journey: high-risk trigger, prioritization, checklist, country guidance, and redacted notes/export', async ({
    page
  }) => {
    await page.goto('/');

    // Low signals assessment should NOT show the "I clicked / replied / paid" recovery CTA
    await page.getByRole('button', { name: /Legitimate Bank Notice/i }).click();
    await expect(page.locator('#verdict-badge')).toHaveText('Low signals');
    await expect(page.locator('#recovery-cta-box')).toBeHidden();

    // High-risk assessment SHOULD show the visible recovery CTA button
    await page.getByRole('button', { name: /Bank Phishing SMS/i }).click();
    await expect(page.locator('#verdict-badge')).toHaveText('High risk');
    const recoveryCtaBtn = page.getByRole('button', { name: 'I clicked / replied / paid' });
    await expect(recoveryCtaBtn).toBeVisible();

    await recoveryCtaBtn.click();
    const recoverySection = page.locator('#recovery-section');
    await expect(recoverySection).toBeVisible();

    // Select medium + critical interactions and verify critical actions appear first
    await page.getByLabel(/Clicked a suspicious link/i).check();
    await page.getByLabel(/Sent money \/ crypto \/ gift-card code/i).check();
    await page.getByLabel(/Shared OTP, PIN, CVV, or recovery code/i).check();

    await expect(page.locator('#recovery-priority-badge')).toHaveText('CRITICAL priority');
    const firstStepPriority = await page
      .locator('#recovery-steps-list .recovery-step-card')
      .first()
      .getAttribute('data-priority');
    expect(firstStepPriority).toBe('critical');
    await expect(page.locator('#recovery-steps-list')).toContainText(/recovery fees/i);

    // Checklist progress updates
    await page.getByLabel(/Stop contact/i).check();
    await page.getByLabel(/Secure accounts/i).check();
    await expect(page.locator('#checklist-progress-text')).toHaveText('2 of 6 completed');

    // Country selector shows generic guidance without invented reporting links
    await page.locator('#recovery-country-select').selectOption('IN');
    await expect(page.locator('#recovery-reporting-box')).toContainText(
      /verify official reporting routes for your country/i
    );
    expect(await page.locator('#recovery-reporting-box a').count()).toBe(0);

    // Local notes automatically redact sensitive values before saving and exporting
    const notesInput = page.locator('#incident-notes-input');
    await notesInput.fill('Bank case #7712. Card 4532-1234-5678-9012 and OTP is 482910');
    await page.getByRole('button', { name: 'Save notes locally' }).click();

    await expect(notesInput).not.toHaveValue(/4532-1234-5678-9012/);
    await expect(notesInput).not.toHaveValue(/482910/);
    await expect(notesInput).toHaveValue(/\[REDACTED-CARD-OR-ACCOUNT\]/);
    await expect(notesInput).toHaveValue(/Bank case #7712/);

    const storedState = await page.evaluate(() =>
      window.localStorage.getItem('scamshield_recovery_state_v1')
    );
    expect(storedState).toBeTruthy();
    expect(storedState).not.toContain('4532-1234-5678-9012');
    expect(storedState).not.toContain('482910');

    // Verify text export triggers download cleanly
    const downloadPromise = page.waitForEvent('download');
    await page.getByRole('button', { name: 'Export notes (.txt)' }).click();
    const download = await downloadPromise;
    expect(download.suggestedFilename()).toBe('scamshield-incident-notes.txt');
  });

  test('recovery UI renders cleanly on mobile viewport without horizontal overflow', async ({
    page
  }) => {
    await page.setViewportSize({ width: 375, height: 812 });
    await page.goto('/');

    await page.getByRole('button', { name: /CEO Gift-Card Request/i }).click();
    await page.getByRole('button', { name: 'I clicked / replied / paid' }).click();
    await expect(page.locator('#recovery-section')).toBeVisible();
    await page.getByLabel(/Sent money \/ crypto \/ gift-card code/i).check();
    await expect(page.locator('#recovery-priority-badge')).toHaveText('CRITICAL priority');

    const hasHorizontalOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth > window.innerWidth
    );
    expect(hasHorizontalOverflow).toBe(false);
  });

  test('feedback workflow stores locally by default and requires explicit consent for server submission', async ({
    page
  }) => {
    await page.goto('/');
    await page.getByRole('button', { name: /Bank Phishing SMS/i }).click();
    await expect(page.locator('#feedback-box')).toBeVisible();

    const feedbackRequests = [];
    await page.route('**/api/feedback', async (route) => {
      feedbackRequests.push(route.request().postDataJSON());
      await route.continue();
    });

    // Clicking rating saves locally without making a network request
    await page.getByRole('button', { name: 'Helpful' }).click();
    await expect(page.locator('#feedback-status')).toContainText(/saved locally/i);
    expect(feedbackRequests.length).toBe(0);

    const localFeedback = await page.evaluate(() =>
      window.localStorage.getItem('scamshield_feedback_v1')
    );
    expect(localFeedback).toContain('helpful');

    // Opting in to server rating submission sends rating metadata WITHOUT original content
    await page.locator('#feedback-consent-checkbox').check();
    await page.getByRole('button', { name: 'Submit feedback to server' }).click();
    await expect(page.locator('#feedback-status')).toContainText(
      /without submitting original content/i
    );
    expect(feedbackRequests.length).toBe(1);
    expect(feedbackRequests[0].consentGiven).toBe(true);
    expect(feedbackRequests[0].includeContent).toBe(false);
    expect(feedbackRequests[0].content).toBeUndefined();
  });

  test('controlled beta disclaimer, high contrast, simple language, multilingual switch, and keyboard tabs work', async ({
    page
  }) => {
    await page.goto('/');

    // 1. Beta disclaimer clarifies assessment != proof, independent verification, and no confirmed-scam claims
    const betaBanner = page.locator('#beta-disclaimer-banner');
    await expect(betaBanner).toBeVisible();
    await expect(betaBanner).toContainText(/not proof of fraud/i);
    await expect(betaBanner).toContainText(/Verify independently/i);
    await expect(betaBanner).toContainText(/never publishes "confirmed scam" claims/i);

    // 2. High-contrast mode toggle
    const hcBtn = page.getByRole('button', { name: 'High contrast' });
    await hcBtn.click();
    await expect(hcBtn).toHaveAttribute('aria-pressed', 'true');
    await expect(page.locator('body')).toHaveClass(/high-contrast/);

    // 3. Simple-language mode toggle
    const simpleBtn = page.getByRole('button', { name: 'Simple language' });
    await simpleBtn.click();
    await expect(simpleBtn).toHaveAttribute('aria-pressed', 'true');
    await expect(page.locator('#assess-heading')).toHaveText('Check something suspicious');

    // 4. Multilingual switcher (Hindi and Spanish)
    const langSelect = page.locator('#language-select');
    await langSelect.selectOption('hi');
    await expect(page.locator('html')).toHaveAttribute('lang', 'hi');
    await expect(page.locator('#assess-heading')).toContainText('संदिग्ध सामग्री');

    await langSelect.selectOption('es');
    await expect(page.locator('html')).toHaveAttribute('lang', 'es');
    await expect(page.locator('#assess-heading')).toHaveText('Inspeccionar contenido sospechoso');

    // Switch back to English and disable simple mode for keyboard tab check
    await langSelect.selectOption('en');
    await simpleBtn.click();
    await expect(page.locator('html')).toHaveAttribute('lang', 'en');

    // 5. Keyboard-only navigation across tabs
    const msgTab = page.getByRole('tab', { name: 'Message' });
    await msgTab.focus();
    await page.keyboard.press('ArrowRight');
    await expect(page.getByRole('tab', { name: 'Email' })).toHaveAttribute('aria-selected', 'true');
  });

  test('screenshot upload flow warns before upload, blocks unsupported types, strips EXIF, and allows OCR review before assessment', async ({
    page
  }) => {
    await page.goto('/');

    await expect(page.locator('#image-privacy-warning')).toContainText(
      /redact passwords, OTPs, account numbers, payment QR details, and personal documents/i
    );

    // Reject unsupported file type cleanly
    await page.locator('#screenshot-file-input').setInputFiles({
      name: 'notes.txt',
      mimeType: 'text/plain',
      buffer: Buffer.from('not an image')
    });
    await page.getByRole('button', { name: /Strip EXIF & extract text/i }).click();
    await expect(page.locator('#image-error-banner')).toContainText(/Unsupported file type/i);

    // Upload valid minimal PNG containing tEXt metadata chunk
    const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    const ihdrData = Buffer.alloc(13);
    ihdrData.writeUInt32BE(120, 0);
    ihdrData.writeUInt32BE(80, 4);
    ihdrData[8] = 8;
    ihdrData[9] = 2;
    const makeChunk = (type, data) => {
      const len = Buffer.alloc(4);
      len.writeUInt32BE(data.length, 0);
      return Buffer.concat([len, Buffer.from(type, 'ascii'), data, Buffer.alloc(4)]);
    };
    const pngBuffer = Buffer.concat([
      sig,
      makeChunk('IHDR', ihdrData),
      makeChunk('tEXt', Buffer.from('Camera\0SecretDeviceMetadata', 'ascii')),
      makeChunk('IDAT', Buffer.from([0x78, 0x9c, 0x63, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01])),
      makeChunk('IEND', Buffer.alloc(0))
    ]);

    await page.locator('#screenshot-file-input').setInputFiles({
      name: 'scam-screenshot.png',
      mimeType: 'image/png',
      buffer: pngBuffer
    });
    await page.getByRole('button', { name: /Strip EXIF & extract text/i }).click();

    await expect(page.locator('#ocr-review-box')).toBeVisible();
    await expect(page.locator('#image-meta-summary')).toContainText(/EXIF\/metadata stripped/i);
    await expect(page.locator('#ocr-accuracy-note')).toContainText(
      /cannot verify the authenticity/i
    );

    // User reviews/corrects extracted text before final assessment
    await page
      .locator('#ocr-review-textarea')
      .fill(
        'Urgent Chase Alert: Scan this QR code to receive your refund or enter OTP at https://chase-verify-login.xyz/auth'
      );
    await page.getByRole('button', { name: /Use reviewed text & assess risk/i }).click();

    await expect(page.locator('#verdict-badge')).toHaveText('High risk');
    expect(Number(await page.locator('#score-number').textContent())).toBeGreaterThanOrEqual(65);
  });

  test('handles oversized input, network/API errors, AI fallback mode, and passes automated accessibility checks', async ({
    page
  }) => {
    await page.goto('/');

    // 1. Automated accessibility structure audit
    const a11yReport = await page.evaluate(() => {
      const hasMain = Boolean(document.querySelector('main#main-content'));
      const hasHeader = Boolean(document.querySelector('header'));
      const hasFooter = Boolean(document.querySelector('footer'));
      const h1Count = document.querySelectorAll('h1').length;

      // Check heading levels do not skip (e.g. h1 -> h3)
      const headings = [...document.querySelectorAll('h1, h2, h3, h4, h5, h6')].map((h) =>
        Number(h.tagName.slice(1))
      );
      let skippedHeading = false;
      for (let i = 1; i < headings.length; i += 1) {
        if (headings[i] - headings[i - 1] > 1) {
          skippedHeading = true;
        }
      }

      // Check every visible form control has an accessible label
      const controls = [...document.querySelectorAll('input, textarea, select')].filter(
        (el) => !el.closest('[hidden]')
      );
      const unlabeled = controls.filter((el) => {
        if (el.getAttribute('aria-label') || el.getAttribute('aria-labelledby')) return false;
        const id = el.id;
        return !(id && document.querySelector(`label[for="${id}"]`)) && !el.closest('label');
      });

      return {
        hasMain,
        hasHeader,
        hasFooter,
        h1Count,
        skippedHeading,
        unlabeledCount: unlabeled.length
      };
    });

    expect(a11yReport.hasMain).toBe(true);
    expect(a11yReport.hasHeader).toBe(true);
    expect(a11yReport.hasFooter).toBe(true);
    expect(a11yReport.h1Count).toBe(1);
    expect(a11yReport.skippedHeading).toBe(false);
    expect(a11yReport.unlabeledCount).toBe(0);

    // 2. Oversized client validation error (> 8,000 chars)
    await page.getByLabel('Suspicious content to inspect').fill('x'.repeat(8050));
    await page.getByRole('button', { name: 'Assess risk' }).click();
    await expect(page.locator('#input-error')).toContainText(/too long/i);

    // 3. Simulated network failure triggers user-friendly error state
    await page.route('**/api/assess', (route) => route.abort('failed'));
    await page.getByLabel('Suspicious content to inspect').fill('Test network failure');
    await page.getByRole('button', { name: 'Assess risk' }).click();
    await expect(page.locator('#input-error')).toContainText(/Network connection unavailable/i);
    await expect(page.locator('#results-loading')).toBeHidden();

    // 4. Simulated AI fallback state renders fallback badge cleanly
    await page.unroute('**/api/assess');
    await page.route('**/api/assess', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          score: 72,
          category: 'High risk',
          explanation: 'Local fallback evaluation detected phishing tactics.',
          disclaimer: 'Assessment, not proof.',
          signals: [
            {
              title: 'Urgency',
              whyRisky: 'Creates artificial time pressure.',
              severity: 'medium',
              source: 'local_rules',
              confidence: 'medium'
            }
          ],
          recommendations: [
            'Verify through official phone numbers.',
            'Never share OTPs.',
            'Do not open unknown links.'
          ],
          inspectedUrls: [],
          analysisMode: 'local_fallback',
          aiUsed: false,
          aiFallback: true
        })
      });
    });

    await page.getByRole('button', { name: 'Assess risk' }).click();
    await expect(page.locator('#analysis-mode-badge')).toHaveText('Local Rules (AI Fallback)');
    await expect(page.locator('#verdict-badge')).toHaveText('High risk');
  });

  test('passes automated WCAG 2.2 AA Axe checks, keyboard-only navigation, and screen-reader announcements', async ({
    page
  }) => {
    await page.goto('/');

    // 1. Automated Axe audit on initial state
    const initialAxe = await new AxeBuilder({ page })
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
      .analyze();
    expect(initialAxe.violations, JSON.stringify(initialAxe.violations, null, 2)).toEqual([]);

    // 2. Full keyboard-only workflow: navigate tabs with ArrowRight/End/Home, enter content, submit via Ctrl+Enter
    const tabMessage = page.getByRole('tab', { name: 'Message' });
    await tabMessage.focus();
    await page.keyboard.press('ArrowRight');
    await expect(page.getByRole('tab', { name: 'Email' })).toBeFocused();
    await expect(page.getByRole('tab', { name: 'Email' })).toHaveAttribute('aria-selected', 'true');

    await page.getByLabel('Suspicious content to inspect').focus();
    await page.keyboard.type(
      'URGENT: Pay 200 USD via Apple gift card on WhatsApp or share your OTP at http://198.51.100.42/login'
    );
    await page.keyboard.press('Control+Enter');

    await expect(page.locator('#verdict-badge')).toHaveText('High risk');
    await expect(page.locator('#verdict-icon')).toHaveText('!');

    // Screen-reader live summary announces score, risk level, findings, and recovery action
    const srSummary = await page.locator('#score-sr-summary').textContent();
    expect(srSummary).toMatch(/Risk score \d+ out of 100, risk level High risk/i);
    expect(srSummary).toMatch(/finding/i);
    expect(srSummary).toMatch(/Urgent recovery steps are available/i);

    // 3. Axe audit on High-risk results state
    const resultsAxe = await new AxeBuilder({ page })
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
      .analyze();
    expect(resultsAxe.violations, JSON.stringify(resultsAxe.violations, null, 2)).toEqual([]);

    // 4. Keyboard-activate Recovery Plan, toggle high-contrast mode, select critical option, verify live announcement & Axe audit
    await page.locator('#open-recovery-btn').focus();
    await page.keyboard.press('Enter');
    await expect(page.locator('#recovery-section')).toBeVisible();
    await expect(page.locator('#recovery-heading')).toBeFocused();

    const otpCheckbox = page.locator('#recovery-interactions input[value="shared_secret"]');
    await otpCheckbox.focus();
    await page.keyboard.press('Space');
    await expect(otpCheckbox).toBeChecked();

    const recoveryLive = await page.locator('#recovery-live-region').textContent();
    expect(recoveryLive).toMatch(/CRITICAL priority recovery plan/i);
    expect(recoveryLive).toMatch(/urgent step/i);

    await page.getByRole('button', { name: 'High contrast' }).click();
    await expect(page.locator('body')).toHaveClass(/high-contrast/);

    const recoveryHighContrastAxe = await new AxeBuilder({ page })
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
      .analyze();
    expect(
      recoveryHighContrastAxe.violations,
      JSON.stringify(recoveryHighContrastAxe.violations, null, 2)
    ).toEqual([]);
  });
});
