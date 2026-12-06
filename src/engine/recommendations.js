import { enforceSafeRecommendation } from '../utils/security.js';

/**
 * Produces 3-4 concise, non-clickable safety recommendations tailored to detected tactics.
 */
export function buildRecommendations({ category, detectedCategories, inputType, hasUntrustedUrl }) {
  const recommendations = [];

  if (detectedCategories.has('credential_request')) {
    recommendations.push(
      'Never enter or reply with passwords, OTPs, PINs, CVVs, or recovery codes. If you already shared one, change your password and contact your provider immediately.'
    );
  }

  if (detectedCategories.has('suspicious_payment')) {
    recommendations.push(
      'Do not send gift cards, cryptocurrency, wire transfers, or upfront clearance/processing fees—legitimate organizations never require irreversible payment to unlock prizes, accounts, or jobs.'
    );
  }

  if (detectedCategories.has('remote_access')) {
    recommendations.push(
      'Do not install remote-access software (such as AnyDesk, TeamViewer, or Quick Assist) or share your screen with unsolicited callers or support contacts.'
    );
  }

  if (detectedCategories.has('impersonation')) {
    recommendations.push(
      'Verify the request out of band using the official phone number on your card/statement, your company directory, or a website address you type manually.'
    );
  }

  if (detectedCategories.has('secrecy_offplatform')) {
    recommendations.push(
      'Pause if someone asks for secrecy, urges you to bypass approval rules, or pressures you to move the conversation to WhatsApp or Telegram.'
    );
  }

  if (hasUntrustedUrl || detectedCategories.has('suspicious_url') || inputType === 'url') {
    recommendations.push(
      'Do not click, open, or visit unknown or suspicious links—navigate only via trusted bookmarks or by typing the known official domain yourself.'
    );
  }

  if (detectedCategories.has('fake_rewards_offers')) {
    recommendations.push(
      'Treat unexpected prizes, refunds, and guaranteed high-pay offers with skepticism and confirm independently through official channels.'
    );
  }

  if (detectedCategories.has('urgency_threats')) {
    recommendations.push(
      'Ignore artificial deadlines or suspension threats and verify the claim by opening the organization’s official app or calling a number from your statement.'
    );
  }

  if (recommendations.length < 3) {
    if (category === 'Low signals') {
      recommendations.push(
        'Even when automated checks find low signals, treat unexpected requests cautiously and confirm important actions through an independent official channel.'
      );
      recommendations.push(
        'Never share passwords, OTPs, PINs, CVVs, or recovery codes over text, email, or phone.'
      );
      recommendations.push(
        'Avoid clicking unfamiliar links when unsure; open the organization’s official app or type its known domain directly.'
      );
    } else {
      recommendations.push(
        'Block or report the sender in your messaging or email app and avoid replying or engaging further.'
      );
      recommendations.push(
        'Never enter passwords, OTPs, PINs, CVVs, or account numbers into pages or chats from unsolicited messages.'
      );
    }
  }

  // Deduplicate, enforce safe non-click guardrails, and return 3 to 4 concise steps.
  const unique = [];
  for (const rec of recommendations) {
    const safeRec = enforceSafeRecommendation(rec);
    if (safeRec && !unique.includes(safeRec)) {
      unique.push(safeRec);
    }
    if (unique.length === 4) {
      break;
    }
  }

  return unique.slice(0, 4);
}
