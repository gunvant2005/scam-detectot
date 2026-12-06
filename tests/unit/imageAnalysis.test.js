import test from 'node:test';
import assert from 'node:assert/strict';
import { ImageValidationError, validateAndStripImage } from '../../src/services/imageProcessor.js';
import { extractImageForReview, sanitizeVisualSignals } from '../../src/services/imageAnalyzer.js';
import { createAppServer } from '../../src/server.js';

function makePngChunk(type, dataBuf) {
  const typeBuf = Buffer.from(type, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(dataBuf.length, 0);
  const crcBuf = Buffer.alloc(4); // Structural CRC placeholder for parser tests
  return Buffer.concat([lenBuf, typeBuf, dataBuf, crcBuf]);
}

function buildTestPng({ width = 100, height = 80, includeMetadata = true } = {}) {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 2;

  const chunks = [sig, makePngChunk('IHDR', ihdr)];
  if (includeMetadata) {
    chunks.push(makePngChunk('eXIf', Buffer.from('SecretGPSLocation42.123,-71.123', 'ascii')));
    chunks.push(makePngChunk('tEXt', Buffer.from('Author\0PrivatePhoneOwner', 'ascii')));
  }
  chunks.push(
    makePngChunk('IDAT', Buffer.from([0x78, 0x9c, 0x63, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01]))
  );
  chunks.push(makePngChunk('IEND', Buffer.alloc(0)));
  return Buffer.concat(chunks);
}

function buildTestJpeg({ width = 320, height = 240, includeMetadata = true } = {}) {
  const parts = [Buffer.from([0xff, 0xd8])];

  if (includeMetadata) {
    const app1 = Buffer.from('Exif\0\0SecretCameraGPS', 'ascii');
    const app1Len = Buffer.alloc(2);
    app1Len.writeUInt16BE(app1.length + 2, 0);
    parts.push(Buffer.from([0xff, 0xe1]), app1Len, app1);

    const com = Buffer.from('PrivateCommentText', 'ascii');
    const comLen = Buffer.alloc(2);
    comLen.writeUInt16BE(com.length + 2, 0);
    parts.push(Buffer.from([0xff, 0xfe]), comLen, com);
  }

  const sof0 = Buffer.alloc(11);
  sof0.writeUInt16BE(11, 0);
  sof0[2] = 8;
  sof0.writeUInt16BE(height, 3);
  sof0.writeUInt16BE(width, 5);
  sof0[7] = 1;
  parts.push(Buffer.from([0xff, 0xc0]), sof0);

  const sos = Buffer.from([0x00, 0x06, 0x01, 0x01, 0x00, 0x00, 0x11, 0x22, 0xff, 0xd9]);
  parts.push(Buffer.from([0xff, 0xda]), sos);
  return Buffer.concat(parts);
}

function makeWebpChunk(fourCc, payload) {
  const hdr = Buffer.alloc(8);
  hdr.write(fourCc, 0, 'ascii');
  hdr.writeUInt32LE(payload.length, 4);
  const pad = payload.length % 2 === 1 ? Buffer.from([0x00]) : Buffer.alloc(0);
  return Buffer.concat([hdr, payload, pad]);
}

function buildTestWebp({ width = 400, height = 300 } = {}) {
  const vp8xPayload = Buffer.alloc(10);
  vp8xPayload[0] = 0x0c; // Set EXIF (0x08) and XMP (0x04) bits
  const wMinus1 = width - 1;
  const hMinus1 = height - 1;
  vp8xPayload[4] = wMinus1 & 0xff;
  vp8xPayload[5] = (wMinus1 >> 8) & 0xff;
  vp8xPayload[6] = (wMinus1 >> 16) & 0xff;
  vp8xPayload[7] = hMinus1 & 0xff;
  vp8xPayload[8] = (hMinus1 >> 8) & 0xff;
  vp8xPayload[9] = (hMinus1 >> 16) & 0xff;

  const body = Buffer.concat([
    makeWebpChunk('VP8X', vp8xPayload),
    makeWebpChunk(
      'VP8 ',
      Buffer.from([0x00, 0x00, 0x00, 0x9d, 0x01, 0x2a, 0x90, 0x01, 0x2c, 0x01])
    ),
    makeWebpChunk('EXIF', Buffer.from('SecretWebpExif', 'ascii')),
    makeWebpChunk('XMP ', Buffer.from('SecretWebpXmp', 'ascii'))
  ]);

  const riff = Buffer.alloc(12);
  riff.write('RIFF', 0, 'ascii');
  riff.writeUInt32LE(4 + body.length, 4);
  riff.write('WEBP', 8, 'ascii');
  return Buffer.concat([riff, body]);
}

test('rejects unsupported file types, spoofed extensions, and MIME mismatches', () => {
  assert.throws(
    () => validateAndStripImage(Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"></svg>')),
    (err) => err instanceof ImageValidationError && err.code === 'UNSUPPORTED_IMAGE_TYPE'
  );

  assert.throws(
    () => validateAndStripImage(Buffer.from('GIF89a\x01\x00\x01\x00')),
    (err) => err instanceof ImageValidationError && err.code === 'UNSUPPORTED_IMAGE_TYPE'
  );

  assert.throws(
    () => validateAndStripImage(Buffer.from('%PDF-1.7 fake image')),
    (err) => err instanceof ImageValidationError && err.code === 'UNSUPPORTED_IMAGE_TYPE'
  );

  const validPng = buildTestPng();
  assert.throws(
    () => validateAndStripImage(validPng, { declaredMimeType: 'image/jpeg' }),
    (err) => err instanceof ImageValidationError && err.code === 'MIME_MISMATCH'
  );
});

test('rejects oversized image byte payloads and oversized image dimensions', () => {
  const png = buildTestPng();
  assert.throws(
    () => validateAndStripImage(png, { maxBytes: 20 }),
    (err) =>
      err instanceof ImageValidationError &&
      err.code === 'IMAGE_TOO_LARGE' &&
      err.statusCode === 413
  );

  const hugeDimPng = buildTestPng({ width: 5000, height: 5000, includeMetadata: false });
  assert.throws(
    () => validateAndStripImage(hugeDimPng),
    (err) =>
      err instanceof ImageValidationError &&
      err.code === 'IMAGE_DIMENSIONS_TOO_LARGE' &&
      err.statusCode === 413
  );
});

test('strips EXIF, XMP, and text metadata from PNG, JPEG, and WEBP images', () => {
  const pngWithMeta = buildTestPng({ width: 120, height: 90, includeMetadata: true });
  const strippedPng = validateAndStripImage(pngWithMeta, { declaredMimeType: 'image/png' });
  assert.equal(strippedPng.width, 120);
  assert.equal(strippedPng.height, 90);
  assert.deepEqual(strippedPng.removedMetadataTypes, ['eXIf', 'tEXt']);
  assert.equal(strippedPng.strippedBuffer.includes('SecretGPSLocation'), false);
  assert.equal(strippedPng.strippedBuffer.includes('PrivatePhoneOwner'), false);

  const jpegWithMeta = buildTestJpeg({ width: 320, height: 240, includeMetadata: true });
  const strippedJpeg = validateAndStripImage(jpegWithMeta, { declaredMimeType: 'image/jpeg' });
  assert.equal(strippedJpeg.width, 320);
  assert.equal(strippedJpeg.height, 240);
  assert.deepEqual(strippedJpeg.removedMetadataTypes, ['APP1', 'COM']);
  assert.equal(strippedJpeg.strippedBuffer.includes('SecretCameraGPS'), false);
  assert.equal(strippedJpeg.strippedBuffer.includes('PrivateCommentText'), false);

  const webpWithMeta = buildTestWebp({ width: 400, height: 300 });
  const strippedWebp = validateAndStripImage(webpWithMeta, { declaredMimeType: 'image/webp' });
  assert.equal(strippedWebp.width, 400);
  assert.equal(strippedWebp.height, 300);
  assert.deepEqual(strippedWebp.removedMetadataTypes, ['EXIF', 'XMP']);
  assert.equal(strippedWebp.strippedBuffer.includes('SecretWebpExif'), false);
  assert.equal(strippedWebp.strippedBuffer.includes('SecretWebpXmp'), false);
});

test('sends OCR text into the existing risk engine via POST /api/assess and flags visual tactics', async () => {
  const pngWithMeta = buildTestPng({ width: 200, height: 150, includeMetadata: true });

  const server = createAppServer({
    ocrFn: async ({ buffer }) => {
      // Confirm EXIF metadata was stripped BEFORE OCR sees the buffer
      assert.equal(buffer.includes('SecretGPSLocation'), false);
      return {
        extractedText:
          'Chase Alert: Your account is suspended. Scan this QR code to receive your refund or enter OTP at https://chase-verify-login.xyz/auth',
        visualSignals: [
          {
            tactic: 'payment_qr_code',
            title: 'Payment QR code visible in screenshot',
            whyRisky: 'QR codes can route victims directly to unverified payment transfers.',
            severity: 'high'
          }
        ]
      };
    }
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    const form = new FormData();
    form.append('image', new Blob([pngWithMeta], { type: 'image/png' }), 'scam.png');

    const extractRes = await fetch(`${baseUrl}/api/image/extract`, {
      method: 'POST',
      body: form
    });
    assert.equal(extractRes.status, 200);
    const extracted = await extractRes.json();

    assert.equal(extracted.imageInfo.metadataStripped, true);
    assert.equal(extracted.imageInfo.retained, false);
    assert.equal(extracted.ocrStatus, 'completed');
    assert.match(extracted.accuracyDisclaimer, /cannot verify the authenticity/i);
    assert.equal(extracted.visualSignals.length, 1);

    // Now feed the reviewed OCR text + visual signals through the existing assessment endpoint
    const assessRes = await fetch(`${baseUrl}/api/assess`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        inputType: 'message',
        content: extracted.extractedText,
        visualSignals: extracted.visualSignals
      })
    });
    assert.equal(assessRes.status, 200);
    const assessed = await assessRes.json();
    assert.equal(assessed.category, 'High risk');
    assert.ok(assessed.score >= 65);
    assert.ok(assessed.signals.some((s) => s.source === 'local_rules'));
    assert.ok(assessed.signals.some((s) => s.source === 'vision_ai'));
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('triggers sensitive-data warning when OCR extracts OTP or card numbers', async () => {
  const png = buildTestPng({ includeMetadata: false });
  const result = await extractImageForReview({
    buffer: png,
    declaredMimeType: 'image/png',
    ocrFn: async () => ({
      extractedText: 'Here is my screenshot: OTP is 482910 and card 4532-1234-5678-9012',
      visualSignals: []
    })
  });

  assert.ok(result.sensitiveDataWarning, 'Expected sensitive data warning on extracted OCR text');
  assert.match(result.sensitiveDataWarning, /Never share passwords, OTPs, PINs/i);
});

test('falls back gracefully on Vision AI/OCR failure and rejects facial/identity claims', async () => {
  const png = buildTestPng({ includeMetadata: false });

  const timeoutResult = await extractImageForReview({
    buffer: png,
    declaredMimeType: 'image/png',
    config: { openAiApiKey: 'test-key', openAiModel: 'gpt-4o-mini', openAiTimeoutMs: 500 },
    fetchFn: async () => {
      const err = new Error('Timeout');
      err.name = 'AbortError';
      throw err;
    }
  });

  assert.equal(timeoutResult.ocrStatus, 'fallback');
  assert.equal(timeoutResult.extractedText, '');
  assert.deepEqual(timeoutResult.visualSignals, []);

  // Verify facial identification or verified-identity claims are strictly filtered out
  const filtered = sanitizeVisualSignals([
    {
      tactic: 'impersonation',
      title: 'Facial recognition match to John Doe',
      whyRisky: 'Face identified as CEO',
      severity: 'high'
    },
    {
      tactic: 'urgency_banner',
      title: 'Red countdown warning banner',
      whyRisky: 'Artificial time limit pressures quick action without verification.',
      severity: 'medium'
    }
  ]);

  assert.equal(filtered.length, 1);
  assert.equal(filtered[0].tactic, 'urgency_banner');
});
