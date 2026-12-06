/**
 * Multilingual and simple-language UI copy dictionary.
 * Starting languages: English (en), Hindi (hi), Spanish (es).
 */

export const SUPPORTED_LANGUAGES = [
  { code: 'en', label: 'English' },
  { code: 'hi', label: 'हिन्दी (Hindi)' },
  { code: 'es', label: 'Español (Spanish)' }
];

export const TRANSLATIONS = {
  en: {
    brandSubtitle: 'Calm, explainable digital scam & phishing risk assessment',
    betaBannerLabel: 'Controlled Beta Notice:',
    betaBannerText:
      'Assessments are not proof of fraud. Verify independently through trusted channels—ScamShield never publishes "confirmed scam" claims about people or domains without verified evidence.',
    assessHeading: 'Inspect suspicious content',
    cardDescription:
      'Select the type of content you received, paste it below, and review clear explanations before taking action.',
    tabMessage: 'Message',
    tabEmail: 'Email',
    tabUrl: 'Website/Link',
    tabOffer: 'Offer',
    tabSocial: 'Social Engineering',
    inputLabel: 'Suspicious content to inspect',
    privacyReminder:
      'Privacy & safety reminder: Do not enter real passwords, OTPs, PINs, CVVs, recovery codes, or full account numbers. Submitted text is treated as untrusted data and is not stored.',
    assessBtn: 'Assess risk',
    clearBtn: 'Clear',
    samplesHeading: 'Try a realistic scenario',
    resultsHeading: 'Risk assessment',
    emptyHeading: 'Ready when you are',
    disclaimerPrefix: 'Assessment, not proof:',
    verdictSubtitleHigh:
      'Suspicious — high-risk scam tactics detected (assessment only, not confirmed proof)',
    verdictSubtitleCaution:
      'Suspicious signals detected — not confirmed proof; verify independently',
    verdictSubtitleLow: 'Low suspicious signals — still verify unexpected requests independently',
    recoveryCtaTitle: 'Already interacted with this content?',
    recoveryCtaDesc:
      'Get prioritized step-by-step recovery guidance, a safety checklist, and local incident notes.',
    recoveryCtaBtn: 'I clicked / replied / paid',
    feedbackHeading: 'Was this assessment accurate?'
  },
  en_simple: {
    brandSubtitle: 'Simple check for suspicious messages, emails, and links',
    betaBannerLabel: 'Beta Safety Guide:',
    betaBannerText:
      'This tool looks for warning signs. It is not proof of fraud. Always check with your bank or a trusted person first. We never label anyone a confirmed scam.',
    assessHeading: 'Check something suspicious',
    cardDescription:
      'Pick what you received, paste it here, and click Check risk to see simple safety advice.',
    tabMessage: 'Message',
    tabEmail: 'Email',
    tabUrl: 'Website/Link',
    tabOffer: 'Offer',
    tabSocial: 'Social Engineering',
    inputLabel: 'Suspicious content to inspect',
    privacyReminder:
      'Safety rule: Never paste real passwords, PINs, OTP codes, CVVs, or card numbers here. We do not save what you paste.',
    assessBtn: 'Assess risk',
    clearBtn: 'Clear',
    samplesHeading: 'Try an example',
    resultsHeading: 'Check result',
    emptyHeading: 'Paste a message to start',
    disclaimerPrefix: 'Guide only, not proof:',
    verdictSubtitleHigh:
      'Strong warning signs found — stop and verify directly before doing anything',
    verdictSubtitleCaution:
      'Some warning signs found — check with an official source before trusting this',
    verdictSubtitleLow: 'Few warning signs found — still double-check unexpected requests',
    recoveryCtaTitle: 'Did you already click, reply, or pay?',
    recoveryCtaDesc: 'Open simple step-by-step help to protect your money and accounts.',
    recoveryCtaBtn: 'I clicked / replied / paid',
    feedbackHeading: 'Did this check help?'
  },
  hi: {
    brandSubtitle: 'संदिग्ध संदेश, ईमेल और लिंक की सुरक्षित जोखिम जांच',
    betaBannerLabel: 'नियंत्रित बीटा सूचना:',
    betaBannerText:
      'यह जांच धोखाधड़ी का अंतिम प्रमाण नहीं है। हमेशा आधिकारिक माध्यम से स्वतंत्र रूप से पुष्टि करें। ScamShield बिना सत्यापित सबूत के किसी व्यक्ति या डोमेन को प्रमाणित घोटाला घोषित नहीं करता।',
    assessHeading: 'संदिग्ध सामग्री की जांच करें',
    cardDescription: 'जो संदेश, ईमेल, ऑफ़र या लिंक मिला है उसे चुनें और नीचे पेस्ट करके सुरक्षित सलाह देखें।',
    tabMessage: 'संदेश (Message)',
    tabEmail: 'ईमेल (Email)',
    tabUrl: 'वेबसाइट/लिंक',
    tabOffer: 'ऑफ़र / इनाम',
    tabSocial: 'सोशल इंजीनियरिंग',
    inputLabel: 'जांचने के लिए संदिग्ध सामग्री',
    privacyReminder:
      'सुरक्षा नियम: असली पासवर्ड, OTP, PIN, CVV, रिकवरी कोड या कार्ड नंबर कभी न लिखें। यह सामग्री सेव नहीं की जाती।',
    assessBtn: 'जोखिम जांचें',
    clearBtn: 'साफ़ करें',
    samplesHeading: 'उदाहरण आज़माएं',
    resultsHeading: 'जोखिम परिणाम',
    emptyHeading: 'शुरू करने के लिए तैयार',
    disclaimerPrefix: 'केवल आकलन, प्रमाण नहीं:',
    verdictSubtitleHigh: 'संदिग्ध — उच्च जोखिम के संकेत मिले हैं (यह अंतिम प्रमाण नहीं है)',
    verdictSubtitleCaution: 'संदिग्ध संकेत मिले हैं — आगे बढ़ने से पहले आधिकारिक स्रोत से पुष्टि करें',
    verdictSubtitleLow: 'कम संदिग्ध संकेत — फिर भी अनजान अनुरोधों की पुष्टि अवश्य करें',
    recoveryCtaTitle: 'क्या आपने पहले ही क्लिक, उत्तर या भुगतान कर दिया है?',
    recoveryCtaDesc: 'चरण-दर-चरण सुरक्षा कदम, चेकलिस्ट और स्थानीय नोट्स देखें।',
    recoveryCtaBtn: 'मैंने क्लिक / जवाब / भुगतान किया',
    feedbackHeading: 'क्या यह आकलन सही था?'
  },
  es: {
    brandSubtitle: 'Evaluación clara y segura de estafas y phishing',
    betaBannerLabel: 'Aviso de Beta Controlada:',
    betaBannerText:
      'Las evaluaciones no son prueba de fraude. Verifique siempre de forma independiente por canales oficiales. ScamShield nunca publica acusaciones de estafa confirmada sin evidencia verificada.',
    assessHeading: 'Inspeccionar contenido sospechoso',
    cardDescription:
      'Seleccione el tipo de contenido recibido, péguelo abajo y revise las recomendaciones antes de actuar.',
    tabMessage: 'Mensaje',
    tabEmail: 'Correo',
    tabUrl: 'Sitio/Enlace',
    tabOffer: 'Oferta',
    tabSocial: 'Ingeniería Social',
    inputLabel: 'Contenido sospechoso para revisar',
    privacyReminder:
      'Aviso de privacidad: Nunca escriba contraseñas, códigos OTP, PIN, CVV ni números de tarjeta reales. El texto enviado no se almacena.',
    assessBtn: 'Evaluar riesgo',
    clearBtn: 'Limpiar',
    samplesHeading: 'Probar un escenario realista',
    resultsHeading: 'Resultado de evaluación',
    emptyHeading: 'Listo para analizar',
    disclaimerPrefix: 'Evaluación, no prueba:',
    verdictSubtitleHigh:
      'Sospechoso — se detectaron señales de alto riesgo (no es prueba confirmada)',
    verdictSubtitleCaution:
      'Señales sospechosas detectadas — verifique de forma independiente antes de actuar',
    verdictSubtitleLow: 'Pocos indicios sospechosos — confirme igualmente solicitudes inesperadas',
    recoveryCtaTitle: '¿Ya hizo clic, respondió o realizó un pago?',
    recoveryCtaDesc:
      'Obtenga pasos priorizados de recuperación, lista de seguridad y notas locales.',
    recoveryCtaBtn: 'Hice clic / respondí / pagué',
    feedbackHeading: '¿Fue precisa esta evaluación?'
  }
};

export function translate(key, { lang = 'en', simple = false } = {}) {
  const safeLang = TRANSLATIONS[lang] ? lang : 'en';
  if (simple && safeLang === 'en' && TRANSLATIONS.en_simple[key]) {
    return TRANSLATIONS.en_simple[key];
  }
  return TRANSLATIONS[safeLang][key] || TRANSLATIONS.en[key] || '';
}
