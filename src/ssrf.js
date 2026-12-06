// SSRF guard for Cloudflare Workers (no node:dns).
//
// Design notes, informed by a scan of ssrf-guard-js, vercel-labs/guarded-fetch,
// davidwkeith/safe-fetch, and public write-ups on Worker-side SSRF: those libraries
// are mostly allowlist-oriented, or they skip DNS on Workers. This helper keeps a
// small purpose-built guard instead:
//   1. The WHATWG URL parser normalises decimal, octal, hex, and short IPv4 literals
//      plus IPv6 forms. We classify the *normalised* host, not the raw string.
//   2. Resolve both A and AAAA via DNS-over-HTTPS and fail closed if *any* answer is
//      non-public. This also covers rebinding-style names such as 127.0.0.1.nip.io
//      and AAAA-only private targets.
//   3. Every redirect hop is re-validated (scheme, port, credentials, name, DNS)
//      before it is fetched (`redirect: "manual"` in the companion fetcher).
//
// Residual risk (documented in the README): Workers cannot pin the resolved IP into
// the socket, so a TTL-0 rebind between the DoH lookup and fetch() is theoretically
// possible. Cloudflare's edge egress does not route to RFC1918 or loopback.

export class SsrfError extends Error {
  constructor(code, vi, en) {
    super(code);
    this.name = 'SsrfError';
    this.code = code;
    this.vi = vi;
    this.en = en;
  }
}

export class DnsError extends Error {
  constructor(kind) {
    super(`dns_${kind}`);
    this.name = 'DnsError';
    this.kind = kind; // 'nxdomain' | 'nodata' | 'error'
  }
}

export const ALLOWED_PORTS = new Set(['80', '443']);

const BLOCKED_NAME_SUFFIXES = [
  'localhost', 'local', 'localdomain', 'internal', 'intranet', 'lan', 'home', 'corp', 'private',
  'home.arpa', 'in-addr.arpa', 'ip6.arpa', 'onion',
];
const BLOCKED_EXACT_NAMES = new Set([
  'localhost', 'metadata.google.internal', 'metadata', 'instance-data', 'instance-data.ec2.internal',
  'metadata.azure.com', 'kubernetes.default.svc',
]);

const MSG_BLOCKED = ['Không truy cập được địa chỉ này.', 'This address cannot be requested.'];

export function blockedError(code) {
  return new SsrfError(code, MSG_BLOCKED[0], MSG_BLOCKED[1]);
}

// ---------- IPv4 ----------
export function parseIPv4(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return null;
  const o = m.slice(1).map(Number);
  if (o.some((n) => n > 255)) return null;
  return o;
}

export function isBlockedIPv4(o) {
  const [a, b, c] = o;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64/10
  if (a === 127) return true; // loopback
  if (a === 169 && b === 254) return true; // link-local + cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
  if (a === 192 && b === 0 && c === 0) return true; // IETF protocol assignments
  if (a === 192 && b === 0 && c === 2) return true; // TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true; // 6to4 relay (deprecated)
  if (a === 192 && b === 168) return true; // RFC1918
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast + reserved + broadcast
  return false;
}

// ---------- IPv6 ----------
// Returns an array of eight 16-bit groups, or null.
export function parseIPv6(input) {
  let s = input.toLowerCase();
  if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);
  const zone = s.indexOf('%');
  if (zone !== -1) s = s.slice(0, zone);
  if (!/^[0-9a-f:.]+$/.test(s) || !s.includes(':')) return null;
  // embedded IPv4 tail
  let tail = null;
  const lastColon = s.lastIndexOf(':');
  if (s.slice(lastColon + 1).includes('.')) {
    const v4 = parseIPv4(s.slice(lastColon + 1));
    if (!v4) return null;
    tail = [(v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]];
    s = s.slice(0, lastColon + 1) + '0:0';
  }
  const dbl = s.split('::');
  if (dbl.length > 2) return null;
  const toGroups = (p) => (p === '' ? [] : p.split(':'));
  const head = toGroups(dbl[0]);
  const rest = dbl.length === 2 ? toGroups(dbl[1]) : [];
  const all = [...head, ...rest];
  if (all.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  let groups;
  if (dbl.length === 2) {
    const missing = 8 - head.length - rest.length;
    if (missing < 1) return null;
    groups = [...head, ...Array(missing).fill('0'), ...rest];
  } else {
    if (head.length !== 8) return null;
    groups = head;
  }
  const nums = groups.map((g) => parseInt(g, 16));
  if (tail) {
    nums[6] = tail[0];
    nums[7] = tail[1];
  }
  return nums;
}

export function isBlockedIPv6(g) {
  const embeddedV4 = (hi, lo) => [hi >> 8, hi & 255, lo >> 8, lo & 255];
  const zeros5 = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0;
  if (zeros5 && g[5] === 0 && g[6] === 0 && (g[7] === 0 || g[7] === 1)) return true; // :: and ::1
  if (zeros5 && g[5] === 0xffff) return isBlockedIPv4(embeddedV4(g[6], g[7])); // ::ffff:a.b.c.d (mapped)
  if (zeros5 && g[5] === 0) return true; // ::/96 IPv4-compatible (deprecated)
  if (g[0] === 0x64 && g[1] === 0xff9b) return true; // NAT64 64:ff9b::/96 and 64:ff9b:1::/48
  // Default deny: only global unicast 2000::/3 is allowed, minus special-purpose carve-outs.
  if ((g[0] & 0xe000) !== 0x2000) return true; // fc00::/7 ULA, fe80::/10, fec0::/10, ff00::/8, 100::/64 ...
  if (g[0] === 0x2001 && g[1] < 0x0200) return true; // 2001::/23 (Teredo, ORCHID, IETF protocol)
  if (g[0] === 0x2001 && g[1] === 0x0db8) return true; // documentation
  if (g[0] === 0x2002) return true; // 6to4 (embeds arbitrary IPv4)
  if (g[0] === 0x3fff && (g[1] & 0xf000) === 0) return true; // 3fff::/20 documentation
  return false;
}

export function isBlockedIp(ip) {
  const v4 = parseIPv4(ip);
  if (v4) return isBlockedIPv4(v4);
  const v6 = parseIPv6(ip);
  if (v6) return isBlockedIPv6(v6);
  return true; // unparseable -> fail closed
}

// ---------- hostnames / URL ----------
export function normalizeHost(hostname) {
  let h = hostname.toLowerCase();
  if (h.startsWith('[') && h.endsWith(']')) h = h.slice(1, -1);
  return h.replace(/\.+$/, '');
}

export function isBlockedHostname(host) {
  if (BLOCKED_EXACT_NAMES.has(host)) return true;
  for (const suf of BLOCKED_NAME_SUFFIXES) {
    if (host === suf || host.endsWith('.' + suf)) return true;
  }
  return false;
}

/** Accepts user input; returns a URL object or throws SsrfError. */
export function parseUserUrl(input) {
  if (typeof input !== 'string' || input.trim() === '') {
    throw new SsrfError('empty', 'Thiếu URL.', 'The URL is missing.');
  }
  let raw = input.trim();
  if (raw.length > 2048) {
    throw new SsrfError('too_long', 'URL quá dài.', 'The URL is too long.');
  }
  // Reject anything that is not plain printable text (CR/LF/NUL tricks).
  if (/[\u0000-\u001f\u007f\s]/.test(raw)) {
    throw new SsrfError('invalid_url', 'URL không đúng định dạng.', 'The URL is not valid.');
  }
  const hasScheme = /^[a-z][a-z0-9+.\-]*:/i.test(raw);
  const looksHostPort = /^[a-z0-9.\-]+:\d+(\/|\?|#|$)/i.test(raw); // "localhost:8080", "example.com:443"
  if (hasScheme && !looksHostPort && !/^[a-z][a-z0-9+.\-]*:\/\//i.test(raw)) {
    // "javascript:...", "data:...", "mailto:..." etc.
    throw new SsrfError('scheme', 'Chỉ chấp nhận URL bắt đầu bằng http hoặc https.', 'Only URLs starting with http or https are allowed.');
  }
  if (!hasScheme || looksHostPort) raw = 'https://' + raw;
  // any "@" inside the authority (even an empty userinfo) is rejected outright
  const authority = raw.replace(/^[a-z][a-z0-9+.\-]*:\/\//i, '').split(/[\/?#\\]/)[0];
  if (authority.includes('@')) throw blockedError('credentials');
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new SsrfError('invalid_url', 'URL không đúng định dạng.', 'The URL is not valid.');
  }
  return validateUrlSync(url);
}

/** Pure (no network) checks. Returns the URL or throws. */
export function validateUrlSync(url) {
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new SsrfError('scheme', 'Chỉ chấp nhận URL bắt đầu bằng http hoặc https.', 'Only URLs starting with http or https are allowed.');
  }
  if (url.username !== '' || url.password !== '') throw blockedError('credentials');
  if (url.port !== '' && !ALLOWED_PORTS.has(url.port)) throw blockedError('port');
  const host = normalizeHost(url.hostname);
  if (host === '') throw new SsrfError('invalid_url', 'URL không đúng định dạng.', 'The URL is not valid.');
  if (parseIPv4(host) || host.includes(':')) {
    if (isBlockedIp(host)) throw blockedError('ip');
    return url;
  }
  if (isBlockedHostname(host)) throw blockedError('hostname');
  if (!host.includes('.')) throw blockedError('hostname'); // single-label names resolve via local search domains
  if (!/^[a-z0-9._\-\u00a1-\uffff]+$/.test(host)) throw blockedError('hostname');
  return url;
}

export function isIpLiteralHost(url) {
  const host = normalizeHost(url.hostname);
  return Boolean(parseIPv4(host) || host.includes(':'));
}

// ---------- DNS over HTTPS ----------
export const DEFAULT_DOH = 'https://cloudflare-dns.com/dns-query';

async function dohQuery(name, type, fetchImpl, timeoutMs, dohUrl) {
  let res;
  try {
    res = await fetchImpl(`${dohUrl}?name=${encodeURIComponent(name)}&type=${type}`, {
      headers: { accept: 'application/dns-json' },
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch {
    throw new DnsError('error');
  }
  if (!res.ok) throw new DnsError('error');
  let j;
  try {
    j = await res.json();
  } catch {
    throw new DnsError('error');
  }
  const wanted = type === 'A' ? 1 : 28;
  const ips = (j.Answer || []).filter((a) => a.type === wanted && typeof a.data === 'string').map((a) => a.data);
  return { status: j.Status, ips };
}

/** Resolve A + AAAA. Throws DnsError on NXDOMAIN / no records / lookup failure (fail closed). */
export async function resolveHost(host, { fetchImpl = fetch, timeoutMs = 4000, dohUrl = DEFAULT_DOH } = {}) {
  const [a, aaaa] = await Promise.all([
    dohQuery(host, 'A', fetchImpl, timeoutMs, dohUrl),
    dohQuery(host, 'AAAA', fetchImpl, timeoutMs, dohUrl),
  ]);
  if (a.status === 3 || aaaa.status === 3) throw new DnsError('nxdomain');
  if (a.status !== 0 || aaaa.status !== 0) throw new DnsError('error'); // SERVFAIL etc. -> fail closed
  const ips = [...a.ips, ...aaaa.ips];
  if (ips.length === 0) throw new DnsError('nodata');
  return ips;
}

/**
 * Full guard: sync checks + DNS. `cache` (Map) memoises per-request lookups.
 * Throws SsrfError (blocked) or DnsError (unresolvable). Returns the URL.
 */
export async function assertSafeUrl(url, { fetchImpl = fetch, cache = new Map(), resolver, dohUrl = DEFAULT_DOH } = {}) {
  validateUrlSync(url);
  if (isIpLiteralHost(url)) return url;
  const host = normalizeHost(url.hostname);
  let pending = cache.get(host);
  if (!pending) {
    pending = (resolver ? resolver(host) : resolveHost(host, { fetchImpl, dohUrl }));
    cache.set(host, pending);
  }
  const ips = await pending;
  for (const ip of ips) {
    if (isBlockedIp(ip)) throw blockedError('dns_private');
  }
  return url;
}
