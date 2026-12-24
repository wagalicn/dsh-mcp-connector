/**
 * Fork: intranet / custom-CA network policy.
 *
 * The upstream plugin only allows plain HTTP to loopback, or to literal RFC1918 /
 * RFC4193 addresses after an explicit per-connection confirmation. That is too
 * narrow for corporate intranets which use internal DNS names and private TLS
 * CAs. This module adds an explicit, operator-managed allowlist:
 *
 *   - exact hostnames            mcp.corp.example
 *   - suffix wildcards           *.corp.example / .corp.example
 *   - private IPv4 CIDR          10.20.0.0/16
 *   - private IPv6 CIDR          fd12:3456::/32
 *   - literal private addresses  192.168.1.23 / fd00::5
 *
 * Hard floor that cannot be allowlisted: link-local / cloud metadata / unspecified
 * addresses (169.254.0.0/16, fe80::/10, 0.0.0.0/8, metadata hostnames).
 *
 * The policy is plugin-global, configured from the Cordis plugin config
 * (profile patch). It is reset on every apply() so reloading the plugin with a
 * changed config takes effect.
 */
import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { rootCertificates } from 'node:tls';

const BLOCKED_METADATA_HOSTS = new Set([
  '169.254.169.254',
  'metadata.google.internal',
  'fd00:ec2::254',
]);

const ALLOWED_V4_BLOCKS = [
  { net: ipv4ToBigInt('10.0.0.0'), prefix: 8 },
  { net: ipv4ToBigInt('172.16.0.0'), prefix: 12 },
  { net: ipv4ToBigInt('192.168.0.0'), prefix: 16 },
  { net: ipv4ToBigInt('127.0.0.0'), prefix: 8 },
  { net: ipv4ToBigInt('100.64.0.0'), prefix: 10 },
];

const ALLOWED_V6_BLOCKS = [
  { net: ipv6ToBigInt('fc00::') , prefix: 7 },
  { net: ipv6ToBigInt('::1'), prefix: 128 },
];

let state = {
  version: 1,
  entries: [],
  allowlist: [],
  caFiles: [],
  caPems: [],
  proxyUrl: '',
  errors: [],
};

function ipv4ToBigInt(text) {
  const octets = String(text).split('.').map(Number);
  if (octets.length !== 4 || !octets.every((o) => Number.isInteger(o) && o >= 0 && o <= 255)) return null;
  return (BigInt(octets[0]) << 24n) | (BigInt(octets[1]) << 16n) | (BigInt(octets[2]) << 8n) | BigInt(octets[3]);
}

function expandIpv6(address) {
  let text = String(address ?? '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!text.includes(':')) return null;
  const v4Tail = text.match(/^(.*:)(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (v4Tail) {
    const octets = v4Tail[2].split('.').map(Number);
    if (!octets.every((o) => Number.isInteger(o) && o >= 0 && o <= 255)) return null;
    text = `${v4Tail[1]}${((octets[0] << 8) | octets[1]).toString(16)}:${((octets[2] << 8) | octets[3]).toString(16)}`;
  }
  const halves = text.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const compressed = halves.length === 2;
  const missing = 8 - head.length - tail.length;
  if (compressed ? missing < 1 : missing !== 0) return null;
  const groups = [...head, ...(compressed ? Array(missing).fill('0') : []), ...tail];
  const hextets = groups.map((group) => (/^[0-9a-f]{1,4}$/.test(group) ? Number.parseInt(group, 16) : Number.NaN));
  if (!hextets.every((value) => Number.isFinite(value))) return null;
  let result = 0n;
  for (const hextet of hextets) result = (result << 16n) | BigInt(hextet);
  return result;
}

function ipv6ToBigInt(address) {
  return expandIpv6(address);
}

function parseAddress(address) {
  const bare = String(address ?? '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  const v4 = isIP(bare) === 4 || /^\d+\.\d+\.\d+\.\d+$/.test(bare);
  if (v4) {
    const value = ipv4ToBigInt(bare);
    return value === null ? null : { version: 4, value };
  }
  if (isIP(bare) === 6 || bare.includes(':')) {
    const value = ipv6ToBigInt(bare);
    return value === null ? null : { version: 6, value };
  }
  return null;
}

function normalizeHostname(hostname) {
  return String(hostname ?? '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
}

function isHostnameEntryValid(host) {
  if (!host) return false;
  if (BLOCKED_METADATA_HOSTS.has(host)) return false;
  if (host.endsWith('.localhost') || host === 'localhost') return true;
  return /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/.test(host);
}

function containedInPrivateBlock(version, network, prefix) {
  const bits = version === 4 ? 32 : 128;
  const blocks = version === 4 ? ALLOWED_V4_BLOCKS : ALLOWED_V6_BLOCKS;
  if (prefix < 0 || prefix > bits) return false;
  return blocks.some((block) => {
    if (prefix < block.prefix) return false;
    const shift = BigInt(bits - block.prefix);
    return (network >> shift) === (block.net >> shift);
  });
}

function parseCidr(text) {
  const slash = text.indexOf('/');
  if (slash < 0) return null;
  const host = normalizeHostname(text.slice(0, slash));
  const prefixText = text.slice(slash + 1);
  if (!/^\d+$/.test(prefixText)) return null;
  const version = isIP(host);
  if (version === 0) return null;
  const parsed = parseAddress(host);
  if (!parsed) return null;
  const bits = version === 4 ? 32 : 128;
  const prefix = Number(prefixText);
  if (prefix < 0 || prefix > bits) return null;
  const shift = BigInt(bits - prefix);
  const network = shift === 0n ? 0n : (parsed.value >> shift) << shift;
  if (!containedInPrivateBlock(version, network, prefix)) return null;
  return { kind: 'cidr', host, version, network, prefix };
}

/**
 * Parse one allowlist entry. Returns null when the entry is invalid.
 * @param {string} raw
 */
export function parseIntranetEntry(raw) {
  const text = String(raw ?? '').trim().toLowerCase();
  if (!text) return null;
  if (text.includes('/')) return parseCidr(text);

  const wildcard = text.startsWith('*.') || text.startsWith('.');
  if (wildcard) {
    const suffix = '.' + text.replace(/^(\.|\*\.)/, '');
    const bare = suffix.slice(1);
    if (!isHostnameEntryValid(bare) || bare.split('.').length < 2) return null;
    return { kind: 'suffix', suffix };
  }

  const bare = normalizeHostname(text);
  if (BLOCKED_METADATA_HOSTS.has(bare)) return null;
  const parsedAddress = parseAddress(bare);
  if (parsedAddress) {
    const bits = parsedAddress.version === 4 ? 32 : 128;
    if (!containedInPrivateBlock(parsedAddress.version, parsedAddress.value, bits)) return null;
    return { kind: 'cidr', host: bare, version: parsedAddress.version, network: parsedAddress.value, prefix: bits };
  }
  if (!isHostnameEntryValid(bare)) return null;
  return { kind: 'host', host: bare };
}

function entryMatchesHost(entry, host) {
  if (entry.kind === 'host') return host === entry.host;
  if (entry.kind === 'suffix') return host.endsWith(entry.suffix) && host.length > entry.suffix.length;
  if (entry.kind === 'cidr') return entryMatchesAddress(entry, host);
  return false;
}

function entryMatchesAddress(entry, address) {
  if (entry.kind !== 'cidr') return false;
  const parsed = parseAddress(address);
  if (!parsed || parsed.version !== entry.version) return false;
  const bits = parsed.version === 4 ? 32 : 128;
  const shift = BigInt(bits - entry.prefix);
  return (parsed.value >> shift) === (entry.network >> shift);
}

/** True when the hostname itself matches an allowlist entry. */
export function isIntranetHostAllowlisted(hostname) {
  const host = normalizeHostname(hostname);
  if (!host || BLOCKED_METADATA_HOSTS.has(host)) return false;
  return state.entries.some((entry) => entryMatchesHost(entry, host));
}

/** True when a resolved peer address matches an allowlist entry. */
export function isIntranetAddressAllowlisted(address) {
  return state.entries.some((entry) => entryMatchesAddress(entry, address));
}

/** True when an address is private/loopback/ULA-style (never metadata/link-local). */
export function isPrivateOrLoopbackAddress(address) {
  const parsed = parseAddress(address);
  if (!parsed) return false;
  const bits = parsed.version === 4 ? 32 : 128;
  if (!containedInPrivateBlock(parsed.version, parsed.value, bits)) return false;
  // containedInPrivateBlock already excludes link-local/metadata; double-check
  // explicit metadata just in case.
  const normalized = String(address).trim().toLowerCase();
  return !BLOCKED_METADATA_HOSTS.has(normalized);
}

/**
 * True when a URL is allowed by the intranet policy for plain HTTP and for
 * intranet private-address access. Only `http:`/`https:` URLs are considered.
 */
export function isIntranetUrlAllowed(rawUrl) {
  let url;
  try {
    url = rawUrl instanceof URL ? rawUrl : new URL(String(rawUrl));
  } catch {
    return false;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return false;
  const host = normalizeHostname(url.hostname);
  if (!host || BLOCKED_METADATA_HOSTS.has(host)) return false;
  return isIntranetHostAllowlisted(host);
}

/** True when `<scheme>://<host>` may use plain HTTP under the policy (loopback is separate). */
export function isPlainHttpAllowedByPolicy(rawUrl) {
  let url;
  try {
    url = rawUrl instanceof URL ? rawUrl : new URL(String(rawUrl));
  } catch {
    return false;
  }
  return url.protocol === 'http:' && isIntranetUrlAllowed(url);
}

/** Validate + install the global policy. Returns parse/file errors (non-throwing). */
export function configureIntranetPolicy({ allowlist = [], caFiles = [], proxyUrl = '' } = {}) {
  const errors = [];
  const entries = [];
  const normalized = [];
  for (const raw of Array.isArray(allowlist) ? allowlist : []) {
    const entry = parseIntranetEntry(raw);
    if (!entry) {
      errors.push(`invalid intranetAllowlist entry: ${String(raw)}`);
      continue;
    }
    entries.push(entry);
    normalized.push(String(raw));
  }
  const caPems = [];
  const validFiles = [];
  for (const file of Array.isArray(caFiles) ? caFiles : []) {
    const path = String(file ?? '').trim();
    if (!path) continue;
    try {
      const pem = readFileSync(path, 'utf8');
      if (!pem.includes('-----BEGIN CERTIFICATE-----')) {
        errors.push(`intranetCaCertFiles is not a PEM certificate: ${path}`);
        continue;
      }
      caPems.push(pem);
      validFiles.push(path);
    } catch (error) {
      errors.push(`cannot read intranet CA file ${path}: ${error?.message ?? error}`);
    }
  }
  let normalizedProxy = '';
  if (proxyUrl) {
    try {
      const url = new URL(String(proxyUrl));
      if (!['http:', 'https:'].includes(url.protocol)) throw new Error('proxyUrl must be http(s)');
      normalizedProxy = url.toString();
    } catch (error) {
      errors.push(`invalid proxyUrl: ${error?.message ?? error}`);
    }
  }
  state = {
    version: state.version + 1,
    entries,
    allowlist: normalized,
    caFiles: validFiles,
    caPems,
    proxyUrl: normalizedProxy,
    errors,
  };
  return { errors: [...errors], version: state.version };
}

/** True when an operator network policy is configured (allowlist, CA, or proxy). */
export function hasIntranetPolicy() {
  return state.entries.length > 0 || state.caPems.length > 0 || state.proxyUrl !== '';
}

export function getIntranetPolicy() {
  return {
    version: state.version,
    entries: state.entries,
    allowlist: state.allowlist,
    caFiles: state.caFiles,
    proxyUrl: state.proxyUrl,
    errors: state.errors,
  };
}

export function resetIntranetPolicy() {
  state = {
    version: state.version + 1,
    entries: [],
    allowlist: [],
    caFiles: [],
    caPems: [],
    proxyUrl: '',
    errors: [],
  };
}

/** TLS connect options for undici Agents; undefined when no custom CA is configured. */
export function tlsConnectOptions() {
  if (!state.caPems.length) return undefined;
  return { ca: [...rootCertificates, ...state.caPems] };
}
