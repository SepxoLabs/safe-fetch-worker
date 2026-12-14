export class SsrfError extends Error {
  name: 'SsrfError';
  code: string;
  vi: string;
  en: string;
  constructor(code: string, vi: string, en: string);
}

export class DnsError extends Error {
  name: 'DnsError';
  kind: 'nxdomain' | 'nodata' | 'error';
  constructor(kind: 'nxdomain' | 'nodata' | 'error');
}

export class FetchFailure extends Error {
  name: 'FetchFailure';
  kind:
    | 'timeout'
    | 'network'
    | 'dns_nxdomain'
    | 'dns_nodata'
    | 'dns_error'
    | 'redirect_limit'
    | 'blocked_redirect'
    | 'bad_redirect'
    | string;
  detail?: unknown;
  constructor(kind: string, detail?: unknown);
}

export const ALLOWED_PORTS: Set<string>;
export const DEFAULT_DOH: string;
export const DEFAULT_USER_AGENT: string;
export const SENSITIVE_HEADERS: Set<string>;

export function blockedError(code: string): SsrfError;
export function parseIPv4(s: string): number[] | null;
export function isBlockedIPv4(octets: number[]): boolean;
export function parseIPv6(input: string): number[] | null;
export function isBlockedIPv6(groups: number[]): boolean;
export function isBlockedIp(ip: string): boolean;
export function normalizeHost(hostname: string): string;
export function isBlockedHostname(host: string): boolean;
export function parseUserUrl(input: string): URL;
export function validateUrlSync(url: URL): URL;
export function isIpLiteralHost(url: URL): boolean;

export function resolveHost(
  host: string,
  options?: {
    fetchImpl?: typeof fetch;
    timeoutMs?: number;
    dohUrl?: string;
  },
): Promise<string[]>;

export function assertSafeUrl(
  url: URL,
  options?: {
    fetchImpl?: typeof fetch;
    cache?: Map<string, Promise<string[]>>;
    resolver?: (host: string) => Promise<string[]>;
    dohUrl?: string;
  },
): Promise<URL>;

export interface GuardedFetchOptions {
  method?: string;
  timeoutMs?: number;
  maxRedirects?: number;
  fetchImpl?: typeof fetch;
  dnsCache?: Map<string, Promise<string[]>>;
  headers?: Record<string, string> | Headers | [string, string][];
  signal?: AbortSignal;
  noFollow?: boolean;
  userAgent?: string;
}

export interface GuardedFetchResult {
  response: Response;
  finalUrl: URL;
  chain: string[];
  ttfbMs: number;
}

export function guardedFetch(startUrl: URL, opts?: GuardedFetchOptions): Promise<GuardedFetchResult>;

export function readCapped(
  response: Response,
  maxBytes?: number,
  charsetHint?: string,
): Promise<{ text: string; truncated: boolean; bytes: number }>;
