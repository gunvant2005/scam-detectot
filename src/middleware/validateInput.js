import { sanitizeControlChars } from '../utils/security.js';
import { sanitizeVisualSignals } from '../services/imageAnalyzer.js';

const INPUT_TYPE_ALIASES = new Map([
  ['message', 'message'],
  ['sms', 'message'],
  ['email', 'email'],
  ['url', 'url'],
  ['website', 'url'],
  ['website/link', 'url'],
  ['link', 'url'],
  ['offer', 'offer'],
  ['job', 'offer'],
  ['prize', 'offer'],
  ['social_engineering', 'social_engineering'],
  ['social-engineering', 'social_engineering'],
  ['social engineering', 'social_engineering']
]);

export class ValidationError extends Error {
  constructor(message, statusCode = 400, code = 'VALIDATION_ERROR') {
    super(message);
    this.name = 'ValidationError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

/**
 * Validates and normalizes the assessment payload without logging or storing user content.
 * @param {any} payload
 * @param {number} [maxInputLength=8000]
 * @returns {import('../contracts.js').AssessmentRequestBody}
 */
export function validateAssessmentPayload(payload, maxInputLength = 8000) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new ValidationError('Request body must be a JSON object.', 400, 'INVALID_BODY');
  }

  const rawType = payload.inputType === undefined ? 'message' : payload.inputType;
  if (typeof rawType !== 'string') {
    throw new ValidationError(
      'inputType must be a valid string category.',
      400,
      'INVALID_INPUT_TYPE'
    );
  }

  const normalizedType = INPUT_TYPE_ALIASES.get(rawType.trim().toLowerCase());
  if (!normalizedType) {
    throw new ValidationError(
      'Unsupported inputType. Choose Message, Email, Website/Link, Offer, or Social Engineering.',
      400,
      'INVALID_INPUT_TYPE'
    );
  }

  if (typeof payload.content !== 'string') {
    throw new ValidationError('content must be a text string.', 400, 'INVALID_CONTENT');
  }

  const cleaned = sanitizeControlChars(payload.content).trim();
  if (!cleaned) {
    throw new ValidationError(
      'Please paste a suspicious message, email, offer, or URL to assess.',
      400,
      'EMPTY_CONTENT'
    );
  }

  if (cleaned.length > maxInputLength) {
    throw new ValidationError(
      `Submitted content exceeds the maximum limit of ${maxInputLength.toLocaleString()} characters.`,
      413,
      'INPUT_TOO_LARGE'
    );
  }

  const visualSignals = sanitizeVisualSignals(payload.visualSignals);

  return {
    inputType: /** @type {import('../contracts.js').InputType} */ (normalizedType),
    content: cleaned,
    visualSignals
  };
}

const ALLOWED_FEEDBACK_RATINGS = new Set(['helpful', 'false_positive', 'false_negative']);
const ALLOWED_VERDICT_CATEGORIES = new Set(['Low signals', 'Caution', 'High risk']);

/**
 * Validates user feedback payloads, strictly requiring explicit opt-in consent
 * and discarding submitted scam content unless `includeContent === true`.
 * @param {any} payload
 * @param {number} [maxInputLength=8000]
 * @returns {import('../contracts.js').FeedbackRequestBody}
 */
export function validateFeedbackPayload(payload, maxInputLength = 8000) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new ValidationError('Feedback payload must be a JSON object.', 400, 'INVALID_BODY');
  }

  if (payload.consentGiven !== true) {
    throw new ValidationError(
      'Explicit consent is required before submitting feedback to the server.',
      400,
      'CONSENT_REQUIRED'
    );
  }

  const rating = typeof payload.rating === 'string' ? payload.rating.trim().toLowerCase() : '';
  if (!ALLOWED_FEEDBACK_RATINGS.has(rating)) {
    throw new ValidationError(
      'Invalid feedback rating. Choose helpful, false_positive, or false_negative.',
      400,
      'INVALID_RATING'
    );
  }

  const rawType =
    payload.inputType === undefined ? 'message' : String(payload.inputType).trim().toLowerCase();
  const normalizedType = INPUT_TYPE_ALIASES.get(rawType) || 'message';

  const score = Number(payload.score);
  const boundedScore = Number.isFinite(score) ? Math.max(0, Math.min(100, Math.round(score))) : 0;

  const category = ALLOWED_VERDICT_CATEGORIES.has(payload.category)
    ? payload.category
    : 'Low signals';
  const includeContent = payload.includeContent === true;

  let optionalContent = null;
  if (includeContent && typeof payload.content === 'string') {
    const cleaned = sanitizeControlChars(payload.content).trim();
    if (cleaned.length > maxInputLength) {
      throw new ValidationError(
        `Optional feedback content exceeds maximum length of ${maxInputLength.toLocaleString()} characters.`,
        413,
        'INPUT_TOO_LARGE'
      );
    }
    optionalContent = cleaned || null;
  }

  return {
    rating: /** @type {'helpful' | 'false_positive' | 'false_negative'} */ (rating),
    inputType: /** @type {import('../contracts.js').InputType} */ (normalizedType),
    score: boundedScore,
    category: /** @type {import('../contracts.js').VerdictCategory} */ (category),
    consentGiven: true,
    includeContent: Boolean(includeContent && optionalContent),
    contentIncluded: Boolean(includeContent && optionalContent),
    content: optionalContent
  };
}

/**
 * Safely reads a bounded raw request buffer with early Content-Length rejection.
 * @param {import('node:http').IncomingMessage} req
 * @param {number} maxBodyBytes
 * @returns {Promise<Buffer>}
 */
async function readRawBuffer(req, maxBodyBytes) {
  const contentLengthHeader = req.headers['content-length'];
  if (contentLengthHeader !== undefined) {
    const declaredBytes = Number.parseInt(String(contentLengthHeader), 10);
    if (Number.isFinite(declaredBytes) && declaredBytes > maxBodyBytes) {
      throw new ValidationError(
        `Request payload exceeds maximum size of ${maxBodyBytes} bytes.`,
        413,
        'PAYLOAD_TOO_LARGE'
      );
    }
  }

  const chunks = [];
  let totalBytes = 0;
  for await (const chunk of req) {
    totalBytes += chunk.length;
    if (totalBytes > maxBodyBytes) {
      throw new ValidationError(
        `Request payload exceeds maximum size of ${maxBodyBytes} bytes.`,
        413,
        'PAYLOAD_TOO_LARGE'
      );
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

/**
 * Safely reads a JSON request body with strict Content-Type and byte-size enforcement.
 * @param {import('node:http').IncomingMessage} req
 * @param {number} [maxBodyBytes=24576]
 * @returns {Promise<any>}
 */
export async function readJsonBody(req, maxBodyBytes = 24 * 1024) {
  const contentType = String(req.headers['content-type'] || '').toLowerCase();
  if (!contentType.includes('application/json')) {
    throw new ValidationError(
      'Content-Type must be application/json.',
      415,
      'UNSUPPORTED_MEDIA_TYPE'
    );
  }

  const rawBuffer = await readRawBuffer(req, maxBodyBytes);
  const rawText = rawBuffer.toString('utf8');
  if (!rawText.trim()) {
    throw new ValidationError('Request body cannot be empty.', 400, 'EMPTY_BODY');
  }

  try {
    return JSON.parse(rawText);
  } catch {
    throw new ValidationError('Malformed JSON in request body.', 400, 'MALFORMED_JSON');
  }
}

function extractMultipartImage(rawBuffer, boundary) {
  const delimiter = Buffer.from(`--${boundary}`);
  const headerBreak = Buffer.from('\r\n\r\n');
  let pos = rawBuffer.indexOf(delimiter);

  while (pos !== -1) {
    const partStart = pos + delimiter.length;
    if (rawBuffer.subarray(partStart, partStart + 2).equals(Buffer.from('--'))) {
      break;
    }

    const nextPos = rawBuffer.indexOf(delimiter, partStart);
    if (nextPos === -1) break;

    const partSlice = rawBuffer.subarray(partStart + 2, nextPos);
    const headerEnd = partSlice.indexOf(headerBreak);
    if (headerEnd !== -1) {
      const headersText = partSlice.subarray(0, headerEnd).toString('utf8');
      const isFilePart =
        /name="(?:image|file|screenshot)"/i.test(headersText) || /filename="/i.test(headersText);
      if (isFilePart) {
        const ctMatch = /content-type:\s*([^\r\n;]+)/i.exec(headersText);
        const declaredMimeType = ctMatch ? ctMatch[1].trim().toLowerCase() : '';
        let fileData = partSlice.subarray(headerEnd + 4);
        if (
          fileData.length >= 2 &&
          fileData.subarray(fileData.length - 2).equals(Buffer.from('\r\n'))
        ) {
          fileData = fileData.subarray(0, fileData.length - 2);
        }
        return { buffer: fileData, declaredMimeType };
      }
    }

    pos = nextPos;
  }

  throw new ValidationError(
    'No uploaded image field found in multipart payload.',
    400,
    'MISSING_IMAGE'
  );
}

/**
 * Reads an image upload request via either multipart/form-data or JSON base64 payload.
 * @param {import('node:http').IncomingMessage} req
 * @param {number} [maxRequestBytes=6291456]
 * @returns {Promise<{ buffer: Buffer, declaredMimeType: string }>}
 */
export async function readImageUploadPayload(req, maxRequestBytes = 6 * 1024 * 1024) {
  const contentType = String(req.headers['content-type'] || '');
  const lowerType = contentType.toLowerCase();

  if (lowerType.includes('multipart/form-data')) {
    const boundaryMatch = /boundary=(?:"([^"]+)"|([^;\s]+))/i.exec(contentType);
    if (!boundaryMatch) {
      throw new ValidationError('Missing multipart boundary header.', 400, 'INVALID_MULTIPART');
    }
    const boundary = boundaryMatch[1] || boundaryMatch[2];
    const rawBuffer = await readRawBuffer(req, maxRequestBytes);
    return extractMultipartImage(rawBuffer, boundary);
  }

  if (lowerType.includes('application/json')) {
    const rawBuffer = await readRawBuffer(req, maxRequestBytes);
    let parsed;
    try {
      parsed = JSON.parse(rawBuffer.toString('utf8'));
    } catch {
      throw new ValidationError('Malformed JSON in image upload request.', 400, 'MALFORMED_JSON');
    }
    if (!parsed || typeof parsed.dataBase64 !== 'string' || !parsed.dataBase64.trim()) {
      throw new ValidationError(
        'dataBase64 must be a non-empty base64 string.',
        400,
        'MISSING_IMAGE'
      );
    }
    const base64Clean = parsed.dataBase64.replace(/^data:[^;]+;base64,/i, '').replace(/\s+/g, '');
    if (!base64Clean || !/^[A-Za-z0-9+/]+={0,2}$/.test(base64Clean)) {
      throw new ValidationError(
        'dataBase64 must contain valid base64 image data.',
        400,
        'INVALID_IMAGE_ENCODING'
      );
    }
    const buffer = Buffer.from(base64Clean, 'base64');
    if (buffer.length === 0) {
      throw new ValidationError('Decoded image payload cannot be empty.', 400, 'MISSING_IMAGE');
    }
    return {
      buffer,
      declaredMimeType:
        typeof parsed.mimeType === 'string' ? parsed.mimeType.trim().toLowerCase() : ''
    };
  }

  throw new ValidationError(
    'Content-Type must be multipart/form-data or application/json.',
    415,
    'UNSUPPORTED_MEDIA_TYPE'
  );
}
