// Guarded fetch: every hop (first URL + each redirect) passes assertSafeUrl before it is requested.
import { assertSafeUrl, SsrfError, DnsError } from './ssrf.js';

export const DEFAULT_USER_AGENT = 'safe-fetch-worker/1.0 (+https://github.com/SepxoLabs/safe-fetch-worker)';

// Headers that must never follow a redirect to a different host (or an
// https -> http downgrade). Compared case-insensitively.
export const SENSITIVE_HEADERS = new Set([
  'authorization',
  'cookie',
  'cookie2',
  'proxy-authorization',
  'x-api-key',
  'api-key',
  'x-auth-token',
  'x-access-token',
  'x-session-token',
]);

function normalizeHeaders(userAgent, headers) {
  const out = {
    'user-agent': userAgent,
    accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.5',
  };
  const entries = headers instanceof Headers
    ? [...headers.entries()]
    : Array.isArray(headers)
      ? headers
      : Object.entries(headers || {});
  for (const [name, value] of entries) {
    if (value !== undefined && value !== null) out[String(name).toLowerCase()] = value;
  }
  return out;
}

function stripSensitiveHeaders(headers) {
  const out = {};
  for (const [name, value] of Object.entries(headers)) {
    if (!SENSITIVE_HEADERS.has(name)) out[name] = value;
  }
  return out;
}

function sameHost(a, b) {
  return a.hostname.toLowerCase().replace(/\.+$/, '') === b.hostname.toLowerCase().replace(/\.+$/, '');
}

export class FetchFailure extends Error {
  // kind: 'timeout' | 'network' | 'dns_nxdomain' | 'dns_nodata' | 'dns_error' | 'redirect_limit' | 'blocked_redirect' | 'bad_redirect'
  constructor(kind, detail) {
    super(kind);
    this.name = 'FetchFailure';
    this.kind = kind;
    this.detail = detail;
  }
}

function classify(err) {
  if (err && (err.name === 'TimeoutError' || err.name === 'AbortError')) return 'timeout';
  return 'network';
}

/**
 * Follows up to maxRedirects redirects manually, re-validating each hop.
 * Returns { response, finalUrl, chain:[urls], ttfbMs } (response body is not consumed).
 * Throws SsrfError on a blocked first hop, FetchFailure otherwise.
 */
export async function guardedFetch(startUrl, opts = {}) {
  const {
    method = 'GET',
    timeoutMs = 10000,
    maxRedirects = 3,
    fetchImpl = fetch,
    dnsCache = new Map(),
    headers = {},
    signal: extSignal,
    noFollow = false,
    userAgent = DEFAULT_USER_AGENT,
  } = opts;
  let url = startUrl;
  let currentHeaders = normalizeHeaders(userAgent, headers);
  const chain = [url.href];
  for (let hop = 0; ; hop++) {
    try {
      await assertSafeUrl(url, { fetchImpl, cache: dnsCache });
    } catch (e) {
      if (e instanceof SsrfError) {
        if (hop === 0) throw e;
        throw new FetchFailure('blocked_redirect', e.code);
      }
      if (e instanceof DnsError) throw new FetchFailure(`dns_${e.kind}`, url.hostname);
      throw e;
    }
    const t0 = Date.now();
    let response;
    try {
      const signal = extSignal ? AbortSignal.any([extSignal, AbortSignal.timeout(timeoutMs)]) : AbortSignal.timeout(timeoutMs);
      response = await fetchImpl(url.href, {
        method,
        redirect: 'manual',
        signal,
        headers: currentHeaders,
      });
    } catch (e) {
      throw new FetchFailure(classify(e), String(e && e.message ? e.message : e).slice(0, 120));
    }
    const ttfbMs = Date.now() - t0;
    const loc = response.headers.get('location');
    if (!noFollow && response.status >= 300 && response.status < 400 && loc) {
      try { response.body && response.body.cancel(); } catch { /* ignore */ }
      if (hop >= maxRedirects) throw new FetchFailure('redirect_limit', String(maxRedirects));
      let next;
      try {
        next = new URL(loc, url);
      } catch {
        throw new FetchFailure('bad_redirect', 'location');
      }
      // Never forward credentials to a different host, or over a downgrade
      // from https to http. Once stripped they stay stripped for later hops.
      if (!sameHost(url, next) || (url.protocol === 'https:' && next.protocol === 'http:')) {
        currentHeaders = stripSensitiveHeaders(currentHeaders);
      }
      url = next;
      chain.push(url.href);
      continue;
    }
    return { response, finalUrl: url, chain, ttfbMs };
  }
}

/** Read at most maxBytes of body; returns { text, truncated, bytes }. */
export async function readCapped(response, maxBytes = 2 * 1024 * 1024, charsetHint) {
  if (!response.body) return { text: '', truncated: false, bytes: 0 };
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  let truncated = false;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (total + value.byteLength > maxBytes) {
        chunks.push(value.slice(0, maxBytes - total));
        total = maxBytes;
        truncated = true;
        try { await reader.cancel(); } catch { /* ignore */ }
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } catch {
    // body stream died (timeout etc.): analyse what we have
    truncated = true;
  }
  const buf = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { buf.set(c, off); off += c.byteLength; }
  let label = charsetHint || 'utf-8';
  if (!charsetHint) {
    const head = new TextDecoder('latin1').decode(buf.slice(0, 2048));
    const m = /<meta[^>]+charset\s*=\s*["']?\s*([a-z0-9_\-]+)/i.exec(head);
    if (m) label = m[1];
  }
  let text;
  try {
    text = new TextDecoder(label).decode(buf);
  } catch {
    text = new TextDecoder('utf-8').decode(buf);
  }
  return { text, truncated, bytes: total };
}
