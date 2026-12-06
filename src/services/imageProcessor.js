/**
 * Pure-Node binary image validator, dimension inspector, and metadata/EXIF stripper
 * supporting PNG, JPEG, and WEBP only. Never invokes external binaries or writes to disk.
 */

export const MAX_IMAGE_BYTES = 4 * 1024 * 1024; // 4 MB
export const MAX_IMAGE_WIDTH = 4096;
export const MAX_IMAGE_HEIGHT = 4096;
export const MAX_IMAGE_PIXELS = 16_000_000;

export const ALLOWED_IMAGE_MIME_TYPES = new Set(['image/png', 'image/jpeg', 'image/webp']);

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const SAFE_PNG_CHUNKS = new Set(['IHDR', 'PLTE', 'tRNS', 'sRGB', 'gAMA', 'cHRM', 'IDAT', 'IEND']);

export class ImageValidationError extends Error {
  constructor(message, statusCode = 400, code = 'INVALID_IMAGE') {
    super(message);
    this.name = 'ImageValidationError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

export function detectImageFormat(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 12) {
    return null;
  }

  if (buffer.subarray(0, 8).equals(PNG_SIGNATURE)) {
    return { format: 'png', mimeType: 'image/png' };
  }

  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return { format: 'jpeg', mimeType: 'image/jpeg' };
  }

  if (
    buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buffer.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return { format: 'webp', mimeType: 'image/webp' };
  }

  return null;
}

function validateDimensions(width, height) {
  if (!Number.isInteger(width) || !Number.isInteger(height) || width < 1 || height < 1) {
    throw new ImageValidationError(
      'Could not read valid image dimensions.',
      400,
      'INVALID_DIMENSIONS'
    );
  }
  if (width > MAX_IMAGE_WIDTH || height > MAX_IMAGE_HEIGHT || width * height > MAX_IMAGE_PIXELS) {
    throw new ImageValidationError(
      `Image dimensions (${width}x${height}) exceed maximum allowed bounds (${MAX_IMAGE_WIDTH}x${MAX_IMAGE_HEIGHT}).`,
      413,
      'IMAGE_DIMENSIONS_TOO_LARGE'
    );
  }
}

function processPng(buffer) {
  let offset = 8;
  let width = 0;
  let height = 0;
  let sawIhdr = false;
  let sawIend = false;
  const keptChunks = [PNG_SIGNATURE];
  const removedMetadataTypes = [];

  while (offset + 12 <= buffer.length) {
    const length = buffer.readUInt32BE(offset);
    const type = buffer.subarray(offset + 4, offset + 8).toString('ascii');
    const chunkTotal = 12 + length;
    if (length > buffer.length || offset + chunkTotal > buffer.length) {
      throw new ImageValidationError('Truncated or malformed PNG chunk.', 400, 'MALFORMED_PNG');
    }

    if (type === 'IHDR') {
      if (length < 13) {
        throw new ImageValidationError('Invalid PNG IHDR chunk.', 400, 'MALFORMED_PNG');
      }
      width = buffer.readUInt32BE(offset + 8);
      height = buffer.readUInt32BE(offset + 12);
      sawIhdr = true;
    }

    if (SAFE_PNG_CHUNKS.has(type)) {
      keptChunks.push(buffer.subarray(offset, offset + chunkTotal));
    } else {
      removedMetadataTypes.push(type);
    }

    offset += chunkTotal;
    if (type === 'IEND') {
      sawIend = true;
      break;
    }
  }

  if (!sawIhdr || !sawIend) {
    throw new ImageValidationError('Incomplete PNG image structure.', 400, 'MALFORMED_PNG');
  }

  validateDimensions(width, height);

  return {
    width,
    height,
    strippedBuffer: Buffer.concat(keptChunks),
    removedMetadataTypes: [...new Set(removedMetadataTypes)]
  };
}

function isJpegSofMarker(marker) {
  return (
    (marker >= 0xc0 && marker <= 0xc3) ||
    (marker >= 0xc5 && marker <= 0xc7) ||
    (marker >= 0xc9 && marker <= 0xcb) ||
    (marker >= 0xcd && marker <= 0xcf)
  );
}

function isJpegStandaloneMarker(marker) {
  return marker === 0x01 || (marker >= 0xd0 && marker <= 0xd9);
}

function processJpeg(buffer) {
  const keptSegments = [Buffer.from([0xff, 0xd8])];
  const removedMetadataTypes = [];
  let offset = 2;
  let width = 0;
  let height = 0;
  let foundSof = false;
  let foundSos = false;

  while (offset < buffer.length) {
    if (buffer[offset] !== 0xff) {
      throw new ImageValidationError('Malformed JPEG marker stream.', 400, 'MALFORMED_JPEG');
    }

    while (offset < buffer.length && buffer[offset] === 0xff) {
      offset += 1;
    }
    if (offset >= buffer.length) break;

    const marker = buffer[offset];
    offset += 1;

    if (marker === 0xd9) {
      keptSegments.push(Buffer.from([0xff, 0xd9]));
      break;
    }

    if (isJpegStandaloneMarker(marker)) {
      keptSegments.push(Buffer.from([0xff, marker]));
      continue;
    }

    if (offset + 2 > buffer.length) {
      throw new ImageValidationError('Truncated JPEG segment header.', 400, 'MALFORMED_JPEG');
    }

    const segmentLength = buffer.readUInt16BE(offset);
    if (segmentLength < 2 || offset + segmentLength > buffer.length) {
      throw new ImageValidationError('Invalid JPEG segment length.', 400, 'MALFORMED_JPEG');
    }

    const segmentPayloadEnd = offset + segmentLength;

    if (marker === 0xda) {
      // Start of Scan: copy SOS header and remaining entropy stream verbatim
      keptSegments.push(Buffer.from([0xff, 0xda]));
      keptSegments.push(buffer.subarray(offset));
      foundSos = true;
      break;
    }

    if (isJpegSofMarker(marker)) {
      if (segmentLength < 7) {
        throw new ImageValidationError('Invalid JPEG SOF frame header.', 400, 'MALFORMED_JPEG');
      }
      height = buffer.readUInt16BE(offset + 3);
      width = buffer.readUInt16BE(offset + 5);
      foundSof = true;
      keptSegments.push(Buffer.from([0xff, marker]));
      keptSegments.push(buffer.subarray(offset, segmentPayloadEnd));
    } else if (marker === 0xfe) {
      removedMetadataTypes.push('COM');
    } else if (marker >= 0xe1 && marker <= 0xef) {
      removedMetadataTypes.push(`APP${marker - 0xe0}`);
    } else {
      keptSegments.push(Buffer.from([0xff, marker]));
      keptSegments.push(buffer.subarray(offset, segmentPayloadEnd));
    }

    offset = segmentPayloadEnd;
  }

  if (!foundSof || !foundSos) {
    throw new ImageValidationError('Incomplete JPEG image frame data.', 400, 'MALFORMED_JPEG');
  }

  validateDimensions(width, height);

  return {
    width,
    height,
    strippedBuffer: Buffer.concat(keptSegments),
    removedMetadataTypes: [...new Set(removedMetadataTypes)]
  };
}

function readWebpDimensions(chunkType, data) {
  if (chunkType === 'VP8X' && data.length >= 10) {
    const width = 1 + (data[4] | (data[5] << 8) | (data[6] << 16));
    const height = 1 + (data[7] | (data[8] << 8) | (data[9] << 16));
    return { width, height };
  }
  if (chunkType === 'VP8 ' && data.length >= 10) {
    if (data[3] === 0x9d && data[4] === 0x01 && data[5] === 0x2a) {
      const width = data.readUInt16LE(6) & 0x3fff;
      const height = data.readUInt16LE(8) & 0x3fff;
      return { width, height };
    }
  }
  if (chunkType === 'VP8L' && data.length >= 5 && data[0] === 0x2f) {
    const bits = data.readUInt32LE(1);
    const width = (bits & 0x3fff) + 1;
    const height = ((bits >> 14) & 0x3fff) + 1;
    return { width, height };
  }
  return null;
}

function processWebp(buffer) {
  let offset = 12;
  let width = 0;
  let height = 0;
  const keptChunks = [];
  const removedMetadataTypes = [];

  while (offset + 8 <= buffer.length) {
    const fourCc = buffer.subarray(offset, offset + 4).toString('ascii');
    const chunkSize = buffer.readUInt32LE(offset + 4);
    const paddedSize = chunkSize + (chunkSize % 2);
    const payloadStart = offset + 8;
    const payloadEnd = payloadStart + chunkSize;

    if (payloadEnd > buffer.length) {
      throw new ImageValidationError('Truncated or malformed WEBP chunk.', 400, 'MALFORMED_WEBP');
    }

    const chunkSlice = Buffer.from(
      buffer.subarray(offset, Math.min(buffer.length, payloadStart + paddedSize))
    );

    if (!width && !height) {
      const dims = readWebpDimensions(fourCc, buffer.subarray(payloadStart, payloadEnd));
      if (dims) {
        width = dims.width;
        height = dims.height;
      }
    }

    if (fourCc === 'EXIF' || fourCc === 'XMP ') {
      removedMetadataTypes.push(fourCc.trim());
    } else {
      if (fourCc === 'VP8X' && chunkSlice.length >= 9) {
        // Clear EXIF (0x08) and XMP (0x04) metadata feature bits
        chunkSlice[8] = chunkSlice[8] & ~0x0c;
      }
      keptChunks.push(chunkSlice);
    }

    offset = payloadStart + paddedSize;
  }

  validateDimensions(width, height);

  const body = Buffer.concat(keptChunks);
  const riffHeader = Buffer.alloc(12);
  riffHeader.write('RIFF', 0, 'ascii');
  riffHeader.writeUInt32LE(4 + body.length, 4);
  riffHeader.write('WEBP', 8, 'ascii');

  return {
    width,
    height,
    strippedBuffer: Buffer.concat([riffHeader, body]),
    removedMetadataTypes: [...new Set(removedMetadataTypes)]
  };
}

/**
 * Validates file size, magic bytes, MIME consistency, dimensions, and strips EXIF/XMP/comment metadata.
 */
export function validateAndStripImage(
  buffer,
  { declaredMimeType = '', maxBytes = MAX_IMAGE_BYTES } = {}
) {
  if (!Buffer.isBuffer(buffer) || buffer.length === 0) {
    throw new ImageValidationError(
      'Please upload a non-empty PNG, JPG, or WEBP image.',
      400,
      'EMPTY_IMAGE'
    );
  }

  if (buffer.length > maxBytes) {
    throw new ImageValidationError(
      `Image exceeds the maximum file size limit of ${(maxBytes / (1024 * 1024)).toFixed(1)} MB.`,
      413,
      'IMAGE_TOO_LARGE'
    );
  }

  const detected = detectImageFormat(buffer);
  if (!detected) {
    throw new ImageValidationError(
      'Unsupported file format. Only PNG, JPG, and WEBP screenshots are accepted.',
      415,
      'UNSUPPORTED_IMAGE_TYPE'
    );
  }

  const normDeclared = String(declaredMimeType || '')
    .trim()
    .toLowerCase();
  if (normDeclared) {
    const normalizedDeclared = normDeclared === 'image/jpg' ? 'image/jpeg' : normDeclared;
    if (
      !ALLOWED_IMAGE_MIME_TYPES.has(normalizedDeclared) ||
      normalizedDeclared !== detected.mimeType
    ) {
      throw new ImageValidationError(
        'Uploaded file MIME type does not match a valid PNG, JPG, or WEBP signature.',
        415,
        'MIME_MISMATCH'
      );
    }
  }

  let processed;
  if (detected.format === 'png') {
    processed = processPng(buffer);
  } else if (detected.format === 'jpeg') {
    processed = processJpeg(buffer);
  } else {
    processed = processWebp(buffer);
  }

  return {
    format: detected.format,
    mimeType: detected.mimeType,
    width: processed.width,
    height: processed.height,
    originalBytes: buffer.length,
    strippedBytes: processed.strippedBuffer.length,
    metadataStripped: true,
    removedMetadataTypes: processed.removedMetadataTypes,
    strippedBuffer: processed.strippedBuffer
  };
}
