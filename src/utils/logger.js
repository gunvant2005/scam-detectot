/**
 * Structured JSON logger with strict key-level redaction so user-submitted content,
 * raw URLs, headers, and API keys are never written to operational logs.
 */

const BLOCKED_META_KEYS = new Set([
  'content',
  'rawurl',
  'url',
  'submittedurl',
  'notes',
  'password',
  'token',
  'apikey',
  'openaiapikey',
  'urlreputationapikey',
  'authorization',
  'cookie',
  'headers'
]);

function sanitizeMeta(meta) {
  if (!meta || typeof meta !== 'object' || Array.isArray(meta)) {
    return {};
  }

  const clean = {};
  for (const [key, value] of Object.entries(meta)) {
    if (BLOCKED_META_KEYS.has(key.toLowerCase())) {
      continue;
    }
    if (
      typeof value === 'string' ||
      typeof value === 'number' ||
      typeof value === 'boolean' ||
      value === null
    ) {
      clean[key] = typeof value === 'string' ? value.slice(0, 200) : value;
    }
  }
  return clean;
}

export function createLogger({
  silent = false,
  stream = process.stdout,
  errorStream = process.stderr
} = {}) {
  function emit(level, event, meta = {}) {
    if (silent) return;
    const record = {
      timestamp: new Date().toISOString(),
      level,
      event: String(event),
      ...sanitizeMeta(meta)
    };
    const line = `${JSON.stringify(record)}\n`;
    if (level === 'error' || level === 'warn') {
      errorStream.write(line);
    } else {
      stream.write(line);
    }
  }

  return {
    info(event, meta) {
      emit('info', event, meta);
    },
    warn(event, meta) {
      emit('warn', event, meta);
    },
    error(event, meta) {
      emit('error', event, meta);
    }
  };
}
