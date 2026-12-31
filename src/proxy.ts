import {
  base64UrlDecode,
  base64UrlEncode,
  fetchWithTimeout,
  resolveUrl,
  readTextCapped,
  log,
} from './utils';
import {
  parseHeaderParam,
  buildUpstreamHeaders,
  buildResponseHeaders,
  looksLikeM3U8,
  looksLikeMPD,
} from './headers';
import { isUrlAllowed } from './allowlist';
import {
  rewriteManifest,
  detectManifestKind,
  hasClearKeyDataUri,
  countHlsSegments,
} from './m3u8-rewrite';

// ─────────────────────────────────────────────────────────────────────────
// Env
// ─────────────────────────────────────────────────────────────────────────

export interface Env {
  UPSTREAM_TIMEOUT_MS?: string;
  MAX_REDIRECTS?: string;
  CACHE_TTL_MANIFEST?: string;
  CACHE_TTL_SEGMENT?: string;
  MAX_MANIFEST_SIZE?: string;
  STRICT_ALLOWLIST?: string;
}

const DEFAULT_TIMEOUT_MS = 15000;
const DEFAULT_MAX_REDIRECTS = 5;
const DEFAULT_TTL_MANIFEST = 30;
const DEFAULT_TTL_SEGMENT = 3600;
const DEFAULT_MAX_MANIFEST_SIZE = 2 * 1024 * 1024;  // 2 MB
const MAX_U_PARAM_LEN = 8192;
const SNIFF_BYTES = 1024;

// ─────────────────────────────────────────────────────────────────────────
// Entry point
// ─────────────────────────────────────────────────────────────────────────

export async function handleProxy(
  request: Request,
  env: Env,
  ctx: ExecutionContext
): Promise<Response> {
  // Only GET / HEAD are proxied. OPTIONS is handled in index.ts.
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    return errorResponse(405, 'Method not allowed');
  }

  const reqUrl = new URL(request.url);
  const uParam = reqUrl.searchParams.get('u');
  const hParam = reqUrl.searchParams.get('h') || '';

  // ── Parse + validate `u` ──
  if (!uParam) return errorResponse(400, 'Missing "u" parameter');
  if (uParam.length > MAX_U_PARAM_LEN) return errorResponse(414, 'URL too long');

  let targetUrl: string;
  try {
    targetUrl = base64UrlDecode(uParam);
  } catch {
    return errorResponse(400, 'Invalid "u" parameter');
  }

  if (!/^https?:\/\//i.test(targetUrl)) {
    return errorResponse(400, 'Only http(s) URLs allowed');
  }

  // ── Allowlist check ──
  const strictAllowlist = env.STRICT_ALLOWLIST === 'true';
  if (!(await isUrlAllowed(targetUrl, { strict: strictAllowlist }))) {
    return errorResponse(403, 'Host not allowed');
  }

  // ── Edge cache lookup (segments only; skipped for Range / hParam / HEAD) ──
  const cached = await tryCacheLookup(targetUrl, request, hParam);
  if (cached) return cached;

  // ── Build upstream headers ──
  const clientHeaders = parseHeaderParam(hParam);
  const upstreamHeaders = buildUpstreamHeaders(clientHeaders, targetUrl);

  const rangeHeader = request.headers.get('Range');
  if (rangeHeader) upstreamHeaders.set('Range', rangeHeader);

  // ── Fetch upstream (redirects followed manually with per-hop allowlist) ──
  const timeoutMs = parseEnvInt(env.UPSTREAM_TIMEOUT_MS, DEFAULT_TIMEOUT_MS);
  const maxRedirects = parseEnvInt(env.MAX_REDIRECTS, DEFAULT_MAX_REDIRECTS);

  let fetchResult: Response;
  try {
    fetchResult = await fetchWithRedirects(targetUrl, upstreamHeaders, request.method, {
      timeoutMs,
      maxRedirects,
      strictAllowlist,
    });
  } catch (err) {
    log('proxy.fetch_error', { err: String(err), url: targetUrl.slice(0, 200) });
    return errorResponse(502, 'Upstream fetch failed');
  }

  const finalUrl = fetchResult.url || targetUrl;
  const contentType = fetchResult.headers.get('content-type');

  // ── HEAD ──
  if (request.method === 'HEAD') {
    return new Response(null, {
      status: fetchResult.status,
      statusText: fetchResult.statusText,
      headers: buildResponseHeaders(fetchResult.headers),
    });
  }

  // ── Range requests: stream through (no manifest rewrite, no cache) ──
  if (rangeHeader) {
    return streamResponse(fetchResult, fetchResult.body, request, env, ctx, targetUrl, false);
  }

  // ── Fast-path manifest hint from URL + Content-Type ──
  const likelyHls = looksLikeM3U8(finalUrl, contentType);
  const likelyDash = looksLikeMPD(finalUrl, contentType);

  if (likelyHls || likelyDash) {
    return processManifest(
      fetchResult,
      finalUrl,
      likelyHls ? 'hls' : 'dash',
      hParam,
      env,
      reqUrl
    );
  }

  // ── Ambiguous — sniff first bytes to decide manifest vs binary ──
  return sniffAndProcess(
    fetchResult,
    request,
    env,
    ctx,
    targetUrl,
    finalUrl,
    hParam,
    reqUrl
  );
}

// ─────────────────────────────────────────────────────────────────────────
// Manifest processing (URL-hinted path)
// ─────────────────────────────────────────────────────────────────────────

async function processManifest(
  fetchResult: Response,
  finalUrl: string,
  kind: 'hls' | 'dash',
  hParam: string,
  env: Env,
  reqUrl: URL
): Promise<Response> {
  const maxSize = parseEnvInt(env.MAX_MANIFEST_SIZE, DEFAULT_MAX_MANIFEST_SIZE);
  const ttl = parseEnvInt(env.CACHE_TTL_MANIFEST, DEFAULT_TTL_MANIFEST);

  let body: string;
  try {
    body = await readTextCapped(fetchResult, maxSize);
  } catch (err) {
    const msg = String(err);
    log('proxy.manifest_read_error', { err: msg });
    if (msg.toLowerCase().includes('too large')) {
      return errorResponse(413, 'Manifest too large');
    }
    return errorResponse(502, 'Manifest read failed');
  }

  // Re-verify kind from actual body (URL may have lied)
  const detectedKind =
    detectManifestKind(body, fetchResult.headers.get('content-type'), finalUrl) || kind;

  const proxyBase = `${reqUrl.origin}${reqUrl.pathname}`;
  const rewritten = rewriteManifest(body, detectedKind, {
    baseUrl: finalUrl,
    headersParam: hParam,
    proxyBase,
  });

  const responseHeaders = buildResponseHeaders(fetchResult.headers);
  responseHeaders.set(
    'Content-Type',
    detectedKind === 'hls'
      ? 'application/vnd.apple.mpegurl'
      : 'application/dash+xml'
  );
  responseHeaders.set('Cache-Control', `public, max-age=${ttl}`);

  log('proxy.manifest', {
    kind: detectedKind,
    size: body.length,
    hlsSegments: detectedKind === 'hls' ? countHlsSegments(body) : undefined,
    hasClearKey: hasClearKeyDataUri(body),
  });

  return new Response(rewritten, {
    status: fetchResult.status,
    statusText: fetchResult.statusText,
    headers: responseHeaders,
  });
}

// ─────────────────────────────────────────────────────────────────────────
// Sniff-first-bytes path
// ─────────────────────────────────────────────────────────────────────────

async function sniffAndProcess(
  fetchResult: Response,
  request: Request,
  env: Env,
  ctx: ExecutionContext,
  targetUrl: string,
  finalUrl: string,
  hParam: string,
  reqUrl: URL
): Promise<Response> {
  if (!fetchResult.body) {
    return new Response(null, {
      status: fetchResult.status,
      headers: buildResponseHeaders(fetchResult.headers),
    });
  }

  const reader = fetchResult.body.getReader();
  let firstChunk: Uint8Array;
  try {
    const first = await reader.read();
    if (first.done || !first.value) {
      try {
        await reader.cancel();
      } catch {}
      return new Response(null, {
        status: fetchResult.status,
        headers: buildResponseHeaders(fetchResult.headers),
      });
    }
    firstChunk = first.value;
  } catch {
    return errorResponse(502, 'Upstream stream read failed');
  }

  const sniffSlice = firstChunk.slice(0, Math.min(firstChunk.length, SNIFF_BYTES));
  const sniffText = new TextDecoder().decode(sniffSlice);

  const isHlsBody = sniffText.startsWith('#EXTM3U');
  const isDashBody = /^\s*(<\?xml|<MPD[\s>])/i.test(sniffText);

  if (isHlsBody || isDashBody) {
    const maxSize = parseEnvInt(env.MAX_MANIFEST_SIZE, DEFAULT_MAX_MANIFEST_SIZE);
    const decoder = new TextDecoder();
    let fullText = decoder.decode(firstChunk, { stream: true });

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          fullText += decoder.decode(value, { stream: true });
          if (fullText.length > maxSize) {
            try {
              await reader.cancel();
            } catch {}
            return errorResponse(413, 'Manifest too large');
          }
        }
      }
      fullText += decoder.decode();
    } catch {
      return errorResponse(502, 'Manifest read failed');
    }

    const kind: 'hls' | 'dash' = isHlsBody ? 'hls' : 'dash';
    const proxyBase = `${reqUrl.origin}${reqUrl.pathname}`;
    const rewritten = rewriteManifest(fullText, kind, {
      baseUrl: finalUrl,
      headersParam: hParam,
      proxyBase,
    });

    const ttl = parseEnvInt(env.CACHE_TTL_MANIFEST, DEFAULT_TTL_MANIFEST);
    const responseHeaders = buildResponseHeaders(fetchResult.headers);
    responseHeaders.set(
      'Content-Type',
      kind === 'hls'
        ? 'application/vnd.apple.mpegurl'
        : 'application/dash+xml'
    );
    responseHeaders.set('Cache-Control', `public, max-age=${ttl}`);

    log('proxy.manifest_sniffed', {
      kind,
      size: fullText.length,
      hasClearKey: hasClearKeyDataUri(fullText),
    });

    return new Response(rewritten, {
      status: fetchResult.status,
      statusText: fetchResult.statusText,
      headers: responseHeaders,
    });
  }

  // Not a manifest — re-prepend first chunk and stream through
  const prepended = buildPrependedStream(firstChunk, reader);
  return streamResponse(
    fetchResult,
    prepended,
    request,
    env,
    ctx,
    targetUrl,
    !hParam
  );
}

function buildPrependedStream(
  firstChunk: Uint8Array,
  reader: ReadableStreamDefaultReader<Uint8Array>
): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(firstChunk);
    },
    async pull(controller) {
      try {
        const { done, value } = await reader.read();
        if (done) {
          controller.close();
        } else if (value) {
          controller.enqueue(value);
        }
      } catch (err) {
        controller.error(err);
      }
    },
    cancel(reason) {
      return reader.cancel(reason);
    },
  });
}

// ─────────────────────────────────────────────────────────────────────────
// Segment / binary streaming + edge cache
// ─────────────────────────────────────────────────────────────────────────

async function streamResponse(
  fetchResult: Response,
  body: ReadableStream<Uint8Array> | null,
  request: Request,
  env: Env,
  ctx: ExecutionContext,
  targetUrl: string,
  cacheable: boolean
): Promise<Response> {
  const ttl = parseEnvInt(env.CACHE_TTL_SEGMENT, DEFAULT_TTL_SEGMENT);
  const headers = buildResponseHeaders(fetchResult.headers);

  const actuallyCache =
    cacheable &&
    fetchResult.ok &&
    request.method === 'GET' &&
    !request.headers.get('Range') &&
    !!body;

  if (actuallyCache) {
    headers.set('Cache-Control', `public, max-age=${ttl}`);
  } else {
    headers.set('Cache-Control', 'no-store');
  }

  const response = new Response(body, {
    status: fetchResult.status,
    statusText: fetchResult.statusText,
    headers,
  });

  if (actuallyCache) {
    try {
      const cache = caches.default;
      const cacheKey = new Request(makeCacheKey(targetUrl));
      ctx.waitUntil(
        cache.put(cacheKey, response.clone()).catch(err => {
          log('proxy.cache_put_failed', { err: String(err) });
        })
      );
    } catch {
      // caches.default unavailable — skip silently
    }
  }

  return response;
}

// ─────────────────────────────────────────────────────────────────────────
// Cache lookup
// ─────────────────────────────────────────────────────────────────────────

async function tryCacheLookup(
  targetUrl: string,
  request: Request,
  hParam: string
): Promise<Response | null> {
  if (request.method !== 'GET') return null;
  if (request.headers.get('Range')) return null;
  if (hParam) return null;

  try {
    const cache = caches.default;
    const hit = await cache.match(new Request(makeCacheKey(targetUrl)));
    if (hit) {
      log('proxy.cache_hit', { url: targetUrl.slice(0, 100) });
      return hit;
    }
  } catch (err) {
    log('proxy.cache_match_failed', { err: String(err) });
  }
  return null;
}

function makeCacheKey(targetUrl: string): string {
  // Use a synthetic origin so the cache key is always a valid URL.
  return `https://cache.iptv-proxy/${base64UrlEncode(targetUrl)}`;
}

// ─────────────────────────────────────────────────────────────────────────
// Redirect-following fetch
// ─────────────────────────────────────────────────────────────────────────

async function fetchWithRedirects(
  initialUrl: string,
  initialHeaders: Headers,
  method: string,
  opts: { timeoutMs: number; maxRedirects: number; strictAllowlist: boolean }
): Promise<Response> {
  let currentUrl = initialUrl;
  let currentHeaders = new Headers(initialHeaders);
  let currentOrigin = safeOrigin(currentUrl);

  for (let hop = 0; hop <= opts.maxRedirects; hop++) {
    const resp = await fetchWithTimeout(currentUrl, {
      method,
      headers: currentHeaders,
      redirect: 'manual',
      timeoutMs: opts.timeoutMs,
    });

    if (resp.status >= 300 && resp.status < 400) {
      const loc = resp.headers.get('Location');
      if (!loc) return resp;

      const nextUrl = resolveUrl(loc, currentUrl);
      const nextOrigin = safeOrigin(nextUrl);

      if (!(await isUrlAllowed(nextUrl, { strict: opts.strictAllowlist }))) {
        log('proxy.redirect_blocked', {
          from: currentUrl.slice(0, 100),
          to: nextUrl.slice(0, 100),
        });
        throw new Error('Redirect target not allowed');
      }

      // Strip credentials when crossing origins
      if (nextOrigin !== currentOrigin) {
        const next = new Headers(currentHeaders);
        next.delete('Cookie');
        next.delete('Authorization');
        try {
          const u = new URL(nextUrl);
          next.set('Origin', u.origin);
          next.set('Referer', u.origin + '/');
        } catch {}
        currentHeaders = next;
        currentOrigin = nextOrigin;
      }

      currentUrl = nextUrl;
      continue;
    }

    return resp;
  }

  throw new Error('Too many redirects');
}

// ─────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────

function errorResponse(status: number, message: string): Response {
  return new Response(JSON.stringify({ error: message }), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
      'Cache-Control': 'no-store',
    },
  });
}

function parseEnvInt(val: string | undefined, fallback: number): number {
  if (!val) return fallback;
  const n = parseInt(val, 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

function safeOrigin(url: string): string {
  try {
    return new URL(url).origin;
  } catch {
    return '';
  }
}
