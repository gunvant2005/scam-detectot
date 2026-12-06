import net from 'node:net';

const INTERNAL_HOST_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.localdomain',
  '.home.arpa',
  '.lan',
  '.corp',
  '.intranet'
];

function parseIpv4ToUint32(ip) {
  const parts = ip.split('.').map((part) => Number.parseInt(part, 10));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

function isInIpv4Cidr(ipUint32, baseIp, prefixLen) {
  const base = parseIpv4ToUint32(baseIp);
  if (base === null) return false;
  const mask = prefixLen === 0 ? 0 : (0xffffffff << (32 - prefixLen)) >>> 0;
  return (ipUint32 & mask) === (base & mask);
}

/**
 * Checks whether an IPv4 or IPv6 literal belongs to loopback, private, link-local,
 * carrier-grade NAT, metadata, multicast, or documentation/reserved ranges.
 * @param {string} rawIp
 * @returns {boolean}
 */
export function isPrivateOrReservedIp(rawIp) {
  const cleaned = String(rawIp || '')
    .trim()
    .replace(/^\[|\]$/g, '')
    .split('%')[0]
    .toLowerCase();
  const ipVersion = net.isIP(cleaned);
  if (ipVersion === 0) {
    return false;
  }

  if (ipVersion === 4) {
    const num = parseIpv4ToUint32(cleaned);
    if (num === null) return true;
    const blockedRanges = [
      ['0.0.0.0', 8],
      ['10.0.0.0', 8],
      ['100.64.0.0', 10],
      ['127.0.0.0', 8],
      ['169.254.0.0', 16],
      ['172.16.0.0', 12],
      ['192.0.0.0', 24],
      ['192.0.2.0', 24],
      ['192.168.0.0', 16],
      ['198.18.0.0', 15],
      ['198.51.100.0', 24],
      ['203.0.113.0', 24],
      ['224.0.0.0', 4],
      ['240.0.0.0', 4]
    ];
    return blockedRanges.some(([cidrBase, prefix]) => isInIpv4Cidr(num, cidrBase, prefix));
  }

  if (cleaned === '::' || cleaned === '::1') {
    return true;
  }

  if (cleaned.startsWith('::ffff:')) {
    const mappedPart = cleaned.slice('::ffff:'.length);
    if (net.isIPv4(mappedPart)) {
      return isPrivateOrReservedIp(mappedPart);
    }
    const hexMatch = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(mappedPart);
    if (hexMatch) {
      const hi = Number.parseInt(hexMatch[1], 16);
      const lo = Number.parseInt(hexMatch[2], 16);
      const v4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
      return isPrivateOrReservedIp(v4);
    }
  }

  const firstHextet = Number.parseInt(cleaned.split(':')[0] || '0', 16);
  if (Number.isFinite(firstHextet)) {
    if ((firstHextet & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
    if ((firstHextet & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    if ((firstHextet & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  }

  return false;
}

/**
 * Checks whether a hostname refers to localhost or an internal/private suffix.
 * @param {string} hostname
 * @returns {boolean}
 */
export function isInternalHostname(hostname) {
  const normalized = String(hostname || '')
    .toLowerCase()
    .replace(/\.$/, '');
  if (!normalized || normalized === 'localhost' || !normalized.includes('.')) {
    return true;
  }
  return INTERNAL_HOST_SUFFIXES.some((suffix) => normalized.endsWith(suffix));
}

/**
 * Validates that a configured server-side provider endpoint uses HTTPS and does not
 * target private IP ranges, loopback, link-local metadata, or internal hostnames.
 * @param {string} endpointUrl
 * @returns {boolean}
 */
export function isSafeHttpsEndpoint(endpointUrl) {
  try {
    const parsed = new URL(endpointUrl);
    if (parsed.protocol !== 'https:') {
      return false;
    }
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (net.isIP(host) !== 0 && isPrivateOrReservedIp(host)) {
      return false;
    }
    if (isInternalHostname(host)) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}
