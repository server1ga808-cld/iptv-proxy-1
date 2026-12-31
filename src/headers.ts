import { base64UrlDecode } from './utils';

// ─────────────────────────────────────────────────────────────────────────
// Header policy
// ─────────────────────────────────────────────────────────────────────────
//
// Client (frontend) can send a base64url-encoded JSON object via the `h`
// query param. This module:
//   1. Decodes it
//   2. Filters to an allowlist (prevent arbitrary header injection)
//   3. Sanitizes values (strip CR/LF/NUL to block header injection attacks)
//   4. Produces a `Headers` object for the upstream fetch
//
// Response path: builds a safe set of response headers, strips a blocklist
// (content-encoding, content-length, security headers, set-cookie...), and
// adds permissive CORS so the frontend can read everything.
// ─────────────────────────────────────────────────────────────────────────

/** Exact header names (lowercase) that the client may inject. */
const ALLOWED_EXACT = new Set<string>([
  'referer',
  'origin',
  'user-agent',
  'cookie',
  'authorization',
  'accept',
  'accept-language',
]);

/** Any header whose name starts with one of these prefixes is allowed. */
const ALLOWED_PREFIXES = ['x-'];

/** Response headers that must be stripped (from upstream → to client). */
const STRIP_RESPONSE = new Set<string>([
  'content-encoding',      // fetch decompresses automatically
  'content-length',        // body may be transformed by rewrite
  'x-frame-options',       // iframe-embedding friendly
  'content-security-policy',
  'content-security-policy-report-only',
  'strict-transport-security',
  'transfer-encoding',
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'upgrade',
  'set-cookie',            // never forward upstream cookies
]);

/** Response headers we always forward verbatim if present. */
const PASSTHROUGH_RESPONSE = [
  'content-type',
  'content-range',
  'accept-ranges',
  'content-disposition',
  'last-modified',
  'etag',
  'cache-control',
  'expires',
  'date',
];

/** Default User-Agent (modern desktop Chrome) used when caller doesn't send one. */
const DEFAULT_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) ' +
  'AppleWebKit/537.36 (KHTML, like Gecko) ' +
  'Chrome/131.0.0.0 Safari/537.36';

const MAX_HEADER_VALUE_LEN = 4096;
const MAX_HEADER_COUNT = 20;

// ─────────────────────────────────────────────────────────────────────────
// Sanitization
// ─────────────────────────────────────────────────────────────────────────

/**
 * Strip CR, LF and NUL — those are the only characters that can smuggle a
 * second header into an HTTP request/response. Also cap length.
 */
export function sanitizeHeaderValue(value: string): string {
  return String(value)
    .replace(/[\r\n\0]/g, '')
    .slice(0, MAX_HEADER_VALUE_LEN);
}

function isAllowedHeaderName(name: string): boolean {
  const lower = name.toLowerCase().trim();
  if (ALLOWED_EXACT.has(lower)) return true;
  for (const p of ALLOWED_PREFIXES) {
    if (lower.startsWith(p)) return true;
  }
  return false;
}

// ─────────────────────────────────────────────────────────────────────────
// Parse the `h` query parameter
// ─────────────────────────────────────────────────────────────────────────

/**
 * Decode the base64url-encoded JSON header object from the query string.
 * Only allowlisted headers survive; unknown ones are silently dropped.
 * Never throws — returns `{}` on malformed input.
 */
export function parseHeaderParam(hParam: string | null): Record<string, string> {
  if (!hParam) return {};

  let parsed: unknown;
  try {
    const decoded = base64UrlDecode(hParam);
    parsed = JSON.parse(decoded);
  } catch {
    return {};
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};

  const result: Record<string, string> = {};
  let count = 0;

  for (const [rawName, rawVal] of Object.entries(parsed as Record<string, unknown>)) {
    if (count >= MAX_HEADER_COUNT) break;
    if (typeof rawName !== 'string' || typeof rawVal !== 'string') continue;
    if (!isAllowedHeaderName(rawName)) continue;

    const lower = rawName.toLowerCase().trim();
    result[lower] = sanitizeHeaderValue(rawVal);
    count++;
  }

  return result;
}

// ─────────────────────────────────────────────────────────────────────────
// Build upstream request headers
// ─────────────────────────────────────────────────────────────────────────

/**
 * Given the parsed client headers and the target URL, produce the Headers
 * object to send upstream.
 *
 * Defaults applied when missing:
 *   - User-Agent  : desktop Chrome UA
 *   - Accept      : * / *
 *   - Accept-Language : en-US,en;q=0.9
 *   - Referer     : derived origin of upstream + "/"
 *   - Origin      : derived origin of upstream
 *
 * Any `x-*` headers from the client are also forwarded (e.g. x-forwarded-for
 * won't be forwarded — those are only matched by prefix, but caller should
 * keep them meaningful; safe default is fine for IPTV proxies).
 */
export function buildUpstreamHeaders(
  parsed: Record<string, string>,
  upstreamUrl: string
): Headers {
  const out = new Headers();

  // Baseline defaults
  out.set('User-Agent', parsed['user-agent'] || DEFAULT_UA);
  out.set('Accept', parsed['accept'] || '*/*');
  out.set('Accept-Language', parsed['accept-language'] || 'en-US,en;q=0.9');

  // Derive origin from target URL for sensible Referer/Origin defaults
  let derivedOrigin = '';
  try {
    const u = new URL(upstreamUrl);
    derivedOrigin = `${u.protocol}//${u.host}`;
  } catch {
    derivedOrigin = '';
  }

  // Referer: explicit > derived > none
  const referer = parsed['referer'] || (derivedOrigin ? derivedOrigin + '/' : '');
  if (referer) out.set('Referer', referer);

  // Origin: explicit > derived > none
  const origin = parsed['origin'] || derivedOrigin;
  if (origin) out.set('Origin', origin);

  // Auth / cookie
  if (parsed['cookie']) out.set('Cookie', parsed['cookie']);
  if (parsed['authorization']) out.set('Authorization', parsed['authorization']);

  // Extra x-* headers
  for (const [k, v] of Object.entries(parsed)) {
    if (ALLOWED_EXACT.has(k)) continue; // handled above
    if (k.startsWith('x-')) out.set(k, v);
  }

  return out;
}

// ─────────────────────────────────────────────────────────────────────────
// Build client-facing response headers
// ─────────────────────────────────────────────────────────────────────────

/**
 * Take the upstream response headers, drop unsafe ones, and return the header
 * set that will be sent to the frontend. Always appends permissive CORS.
 *
 * NOTE: `Content-Type` is copied from upstream verbatim. If the proxy detects
 * that an m3u8 manifest is mislabeled (e.g. sent as `text/plain`), the caller
 * (proxy.ts) can override `content-type` on the returned Headers object after
 * calling this function.
 */
export function buildResponseHeaders(upstream: Headers): Headers {
  const out = new Headers();

  // 1) Passthrough of well-known safe headers
  for (const name of PASSTHROUGH_RESPONSE) {
    const v = upstream.get(name);
    if (v) out.set(name, v);
  }

  // 2) Other upstream headers not in strip / passthrough / access-control
  upstream.forEach((value, name) => {
    const lower = name.toLowerCase();
    if (STRIP_RESPONSE.has(lower)) return;
    if (PASSTHROUGH_RESPONSE.includes(lower)) return; // already copied
    if (lower.startsWith('access-control-')) return;  // CORS handled below
    out.set(name, value);
  });

  // 3) Always-on CORS — the frontend lives on a different origin
  out.set('Access-Control-Allow-Origin', '*');
  out.set('Access-Control-Allow-Methods', 'GET, HEAD, OPTIONS');
  out.set('Access-Control-Allow-Headers', '*');
  out.set(
    'Access-Control-Expose-Headers',
    'content-length, content-range, accept-ranges, content-type, content-disposition'
  );

  return out;
}

// ─────────────────────────────────────────────────────────────────────────
// CORS preflight response (OPTIONS)
// ─────────────────────────────────────────────────────────────────────────

export function buildPreflightResponse(): Response {
  return new Response(null, {
    status: 204,
    headers: {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, HEAD, OPTIONS',
      'Access-Control-Allow-Headers': '*',
      'Access-Control-Max-Age': '86400',
    },
  });
}

// ─────────────────────────────────────────────────────────────────────────
// Misc helpers
// ─────────────────────────────────────────────────────────────────────────

/** Return the derived origin (scheme + host) of a URL, or "" on parse error. */
export function originOf(url: string): string {
  try {
    const u = new URL(url);
    return `${u.protocol}//${u.host}`;
  } catch {
    return '';
  }
}

/** True when the upstream response is (very likely) an HLS manifest. */
export function looksLikeM3U8(url: string, contentType: string | null): boolean {
  const u = url.toLowerCase().split('?')[0];
  if (u.endsWith('.m3u8') || u.endsWith('.m3u')) return true;
  if (!contentType) return false;
  const ct = contentType.toLowerCase();
  return (
    ct.includes('mpegurl') ||
    ct.includes('x-mpegurl') ||
    ct.includes('vnd.apple.mpegurl')
  );
}

/** True when the upstream response is (very likely) an MPEG-DASH manifest. */
export function looksLikeMPD(url: string, contentType: string | null): boolean {
  const u = url.toLowerCase().split('?')[0];
  if (u.endsWith('.mpd')) return true;
  if (!contentType) return false;
  return contentType.toLowerCase().includes('dash+xml');
}
