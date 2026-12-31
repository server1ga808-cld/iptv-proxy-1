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
import { connect } from 'cloudflare:sockets';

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
const MAX_HEADER_BYTES = 65536;

// ─────────────────────────────────────────────────────────────────────────
// Entry point
// ─────────────────────────────────────────────────────────────────────────

export async function handleProxy(
  request: Request,
  env: Env,
  ctx: ExecutionContext
): Promise<Response> {
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    return errorResponse(405, 'Method not allowed');
  }

  const reqUrl = new URL(request.url);
  const uParam = reqUrl.searchParams.get('u');
  const hParam = reqUrl.searchParams.get('h') || '';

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

  const strictAllowlist = env.STRICT_ALLOWLIST === 'true';
  if (!(await isUrlAllowed(targetUrl, { strict: strictAllowlist }))) {
    return errorResponse(403, 'Host not allowed');
  }

  const cached = await tryCacheLookup(targetUrl, request, hParam);
  if (cached) return cached;

  const clientHeaders = parseHeaderParam(hParam);
  const upstreamHeaders = buildUpstreamHeaders(clientHeaders, targetUrl);

  const rangeHeader = request.headers.get('Range');
  if (rangeHeader) upstreamHeaders.set('Range', rangeHeader);

  const timeoutMs = parseEnvInt(env.UPSTREAM_TIMEOUT_MS, DEFAULT_TIMEOUT_MS);
  const maxRedirects = parseEnvInt(env.MAX_REDIRECTS, DEFAULT_MAX_REDIRECTS);

  let fetchResult: Response;
  let finalUrl: string;
  try {
    const result = await fetchWithRedirects(targetUrl, upstreamHeaders, request.method, {
      timeoutMs,
      maxRedirects,
      strictAllowlist,
    });
    fetchResult = result.response;
    finalUrl = result.finalUrl;
  } catch (err) {
    log('proxy.fetch_error', { err: String(err), url: targetUrl.slice(0, 200) });
    return errorResponse(502, 'Upstream fetch failed');
  }

  const contentType = fetchResult.headers.get('content-type');

  if (request.method === 'HEAD') {
    return new Response(null, {
      status: fetchResult.status,
      statusText: fetchResult.statusText,
      headers: buildResponseHeaders(fetchResult.headers),
    });
  }

  if (rangeHeader) {
    return streamResponse(fetchResult, fetchResult.body, request, env, ctx, targetUrl, false);
  }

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
      try { await reader.cancel(); } catch {}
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
            try { await reader.cancel(); } catch {}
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
  return `https://cache.iptv-proxy/${base64UrlEncode(targetUrl)}`;
}

// ─────────────────────────────────────────────────────────────────────────
// Redirect-following fetch
//
// Uses cloudflare:sockets for non-standard ports (fetch() ignores them).
// ─────────────────────────────────────────────────────────────────────────

interface RedirectFetchResult {
  response: Response;
  finalUrl: string;
}

async function fetchWithRedirects(
  initialUrl: string,
  initialHeaders: Headers,
  method: string,
  opts: { timeoutMs: number; maxRedirects: number; strictAllowlist: boolean }
): Promise<RedirectFetchResult> {
  let currentUrl = initialUrl;
  let currentHeaders = new Headers(initialHeaders);
  let currentOrigin = safeOrigin(currentUrl);

  for (let hop = 0; hop <= opts.maxRedirects; hop++) {
    const parsedUrl = new URL(currentUrl);
    const needsSocket = shouldUseSocket(parsedUrl);

    let resp: Response;
    if (needsSocket) {
      log('proxy.socket_fetch', {
        host: parsedUrl.hostname,
        port: parsedUrl.port,
        protocol: parsedUrl.protocol.replace(':', ''),
      });
      resp = await fetchViaSocket(currentUrl, currentHeaders, method, opts.timeoutMs);
    } else {
      resp = await fetchWithTimeout(currentUrl, {
        method,
        headers: currentHeaders,
        redirect: 'manual',
        timeoutMs: opts.timeoutMs,
      });
    }

    if (resp.status >= 300 && resp.status < 400) {
      const loc = resp.headers.get('Location');
      if (!loc) return { response: resp, finalUrl: currentUrl };

      const nextUrl = resolveUrl(loc, currentUrl);
      const nextOrigin = safeOrigin(nextUrl);

      if (!(await isUrlAllowed(nextUrl, { strict: opts.strictAllowlist }))) {
        log('proxy.redirect_blocked', {
          from: currentUrl.slice(0, 100),
          to: nextUrl.slice(0, 100),
        });
        throw new Error('Redirect target not allowed');
      }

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

    return { response: resp, finalUrl: currentUrl };
  }

  throw new Error('Too many redirects');
}

function shouldUseSocket(url: URL): boolean {
  const port = url.port;
  if (!port) return false;
  if (port === '80' || port === '443') return false;
  return true;
}

// ─────────────────────────────────────────────────────────────────────────
// Socket-based fetch (cloudflare:sockets)
//
// Cloudflare Workers' fetch() ignores non-standard ports. We bypass that by
// opening a raw TCP socket and speaking HTTP/1.1 manually.
//
// ⚠️ CRITICAL: allowHalfOpen MUST be true. With the default (false), closing
// the writable stream tears down the whole socket, so we never get to read
// the response — which shows up as "Empty response from upstream".
//
// Also: we do NOT close the writable stream after sending the request. HTTP
// servers respond as soon as the request headers are complete; sending a FIN
// is unnecessary and some IPTV relays treat it as an abort. We keep the
// connection open, read the response, then close the socket explicitly.
// ─────────────────────────────────────────────────────────────────────────

async function fetchViaSocket(
  url: string,
  headers: Headers,
  method: string,
  timeoutMs: number
): Promise<Response> {
  const parsed = new URL(url);
  const isHttps = parsed.protocol === 'https:';
  const port = parsed.port ? parseInt(parsed.port, 10) : (isHttps ? 443 : 80);
  const hostname = parsed.hostname;
  const path = parsed.pathname + parsed.search;
  const hostHeader = parsed.port ? `${hostname}:${parsed.port}` : hostname;

  // Build raw HTTP request
  let rawRequest = `${method} ${path} HTTP/1.1\r\n`;
  rawRequest += `Host: ${hostHeader}\r\n`;
  rawRequest += `Connection: close\r\n`;
  rawRequest += `Accept-Encoding: identity\r\n`;

  headers.forEach((value, name) => {
    const lower = name.toLowerCase();
    if (lower === 'host' || lower === 'connection' || lower === 'accept-encoding') return;
    if (!value) return;
    rawRequest += `${name}: ${value}\r\n`;
  });
  rawRequest += '\r\n';

  // Connect — allowHalfOpen: true keeps the readable side open when the
  // writable side is closed/released.
  const socket = connect(
    { hostname, port },
    { secureTransport: isHttps ? 'on' : 'off', allowHalfOpen: true }
  );

  let timedOut = false;
  const timeoutHandle = setTimeout(() => {
    timedOut = true;
    try { socket.close().catch(() => {}); } catch {}
  }, timeoutMs);

  try {
    await socket.opened;
    if (timedOut) throw new Error('Socket connection timeout');

    // Send request — keep the writable side OPEN (no writer.close()).
    // Releasing the lock lets us close the socket later without it being
    // stuck locked.
    const writer = socket.writable.getWriter();
    await writer.write(new TextEncoder().encode(rawRequest));
    writer.releaseLock();

    // Read response headers
    const reader = socket.readable.getReader();
    const headerResult = await readHttpHeaders(reader, MAX_HEADER_BYTES);
    if (!headerResult) throw new Error('Empty response from upstream');

    // Headers received — clear timeout (body streams without timeout)
    clearTimeout(timeoutHandle);

    const parsedResp = parseResponseHeaders(headerResult.headerText);
    const noBody =
      method === 'HEAD' ||
      parsedResp.status === 204 ||
      parsedResp.status === 304;

    if (noBody) {
      try { await reader.cancel(); } catch {}
      try { await socket.close().catch(() => {}); } catch {}
      return new Response(null, {
        status: parsedResp.status,
        statusText: parsedResp.statusText,
        headers: parsedResp.headers,
      });
    }

    const transferEncoding = (parsedResp.headers.get('transfer-encoding') || '').toLowerCase();
    const isChunked = transferEncoding.includes('chunked');

    // Parse Content-Length for robust body termination
    const clHeader = parsedResp.headers.get('content-length');
    let contentLength = -1;
    if (clHeader !== null) {
      const n = parseInt(clHeader, 10);
      if (Number.isFinite(n) && n >= 0) contentLength = n;
    }

    const bodyStream = isChunked
      ? createChunkedBodyStream(headerResult.remainingBody, reader, socket)
      : createDirectBodyStream(headerResult.remainingBody, reader, socket, contentLength);

    return new Response(bodyStream, {
      status: parsedResp.status,
      statusText: parsedResp.statusText,
      headers: parsedResp.headers,
    });
  } catch (err) {
    clearTimeout(timeoutHandle);
    try { await socket.close().catch(() => {}); } catch {}
    throw err;
  }
}

interface HeaderReadResult {
  headerText: string;
  remainingBody: Uint8Array;
}

async function readHttpHeaders(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  maxHeaderBytes: number
): Promise<HeaderReadResult | null> {
  let buffer = new Uint8Array(0);

  while (true) {
    const { done, value } = await reader.read();
    if (done) {
      if (buffer.length === 0) return null;
      throw new Error('Incomplete response headers');
    }
    if (value) {
      const merged = new Uint8Array(buffer.length + value.length);
      merged.set(buffer);
      merged.set(value, buffer.length);
      buffer = merged;
    }

    const idx = findHeaderEnd(buffer);
    if (idx >= 0) {
      const headerBytes = buffer.slice(0, idx);
      const bodyBytes = buffer.slice(idx + 4);
      const headerText = new TextDecoder().decode(headerBytes);
      return { headerText, remainingBody: bodyBytes };
    }

    if (buffer.length > maxHeaderBytes) {
      throw new Error('Response headers too large');
    }
  }
}

function findHeaderEnd(buf: Uint8Array): number {
  for (let i = 0; i < buf.length - 3; i++) {
    if (buf[i] === 0x0D && buf[i + 1] === 0x0A && buf[i + 2] === 0x0D && buf[i + 3] === 0x0A) {
      return i;
    }
  }
  return -1;
}

function findCRLF(buf: Uint8Array): number {
  for (let i = 0; i < buf.length - 1; i++) {
    if (buf[i] === 0x0D && buf[i + 1] === 0x0A) return i;
  }
  return -1;
}

interface ParsedHeaders {
  status: number;
  statusText: string;
  headers: Headers;
}

function parseResponseHeaders(headerText: string): ParsedHeaders {
  const lines = headerText.split('\r\n');
  if (lines.length === 0) throw new Error('Empty response');

  const statusLine = lines[0];
  const match = statusLine.match(/^HTTP\/\d+\.\d+\s+(\d+)\s*(.*)$/);
  if (!match) throw new Error(`Invalid status line: ${statusLine.slice(0, 100)}`);

  const status = parseInt(match[1], 10);
  const statusText = match[2] || '';

  const headers = new Headers();
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    if (!line) continue;
    const colonIdx = line.indexOf(':');
    if (colonIdx < 0) continue;
    const name = line.slice(0, colonIdx).trim();
    const value = line.slice(colonIdx + 1).trim();
    if (!name) continue;
    try {
      headers.append(name, value);
    } catch {
      // ignore invalid header
    }
  }

  return { status, statusText, headers };
}

function createDirectBodyStream(
  initialBody: Uint8Array,
  reader: ReadableStreamDefaultReader<Uint8Array>,
  socket: Socket,
  contentLength: number
): ReadableStream<Uint8Array> {
  let remaining = contentLength;  // -1 = unknown (rely on EOF)
  let first = true;
  let finished = false;

  function finish(controller: ReadableStreamDefaultController<Uint8Array>) {
    if (finished) return;
    finished = true;
    controller.close();
    try { socket.close().catch(() => {}); } catch {}
  }

  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (finished) return;

      if (first) {
        first = false;
        if (initialBody.length > 0) {
          if (remaining >= 0) {
            const take = Math.min(remaining, initialBody.length);
            const chunk = initialBody.slice(0, take);
            remaining -= take;
            controller.enqueue(chunk);
            if (remaining === 0) finish(controller);
            return;
          } else {
            controller.enqueue(initialBody);
            return;
          }
        }
        if (remaining === 0) {
          finish(controller);
          return;
        }
      }

      try {
        const { done, value } = await reader.read();
        if (done) {
          finish(controller);
          return;
        }
        if (value) {
          if (remaining >= 0) {
            if (value.length >= remaining) {
              controller.enqueue(value.slice(0, remaining));
              remaining = 0;
              finish(controller);
            } else {
              remaining -= value.length;
              controller.enqueue(value);
            }
          } else {
            controller.enqueue(value);
          }
        }
      } catch (err) {
        finished = true;
        controller.error(err);
        try { socket.close().catch(() => {}); } catch {}
      }
    },
    cancel() {
      finished = true;
      try { reader.cancel().catch(() => {}); } catch {}
      try { socket.close().catch(() => {}); } catch {}
    },
  });
}

function createChunkedBodyStream(
  initialBody: Uint8Array,
  reader: ReadableStreamDefaultReader<Uint8Array>,
  socket: Socket
): ReadableStream<Uint8Array> {
  let buffer = initialBody;
  let state: 'size' | 'data' | 'crlf' | 'trailer' | 'done' = 'size';
  let remainingChunkBytes = 0;
  let readerDone = false;

  function processBuffer(pending: Uint8Array[]): void {
    while (true) {
      if (state === 'size') {
        const idx = findCRLF(buffer);
        if (idx < 0) return;
        const sizeLine = new TextDecoder().decode(buffer.slice(0, idx));
        buffer = buffer.slice(idx + 2);

        const sizeStr = sizeLine.split(';')[0].trim();
        const size = parseInt(sizeStr, 16);
        if (isNaN(size)) {
          state = 'done';
          return;
        }
        if (size === 0) {
          state = 'trailer';
        } else {
          remainingChunkBytes = size;
          state = 'data';
        }
      } else if (state === 'data') {
        if (buffer.length === 0) return;
        const toTake = Math.min(remainingChunkBytes, buffer.length);
        pending.push(buffer.slice(0, toTake));
        buffer = buffer.slice(toTake);
        remainingChunkBytes -= toTake;
        if (remainingChunkBytes === 0) {
          state = 'crlf';
        }
      } else if (state === 'crlf') {
        if (buffer.length < 2) return;
        if (buffer[0] !== 0x0D || buffer[1] !== 0x0A) {
          state = 'done';
          return;
        }
        buffer = buffer.slice(2);
        state = 'size';
      } else if (state === 'trailer') {
        const idx = findCRLF(buffer);
        if (idx < 0) return;
        const line = new TextDecoder().decode(buffer.slice(0, idx));
        buffer = buffer.slice(idx + 2);
        if (line === '') {
          state = 'done';
          return;
        }
      } else {
        return;
      }
    }
  }

  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      const pending: Uint8Array[] = [];
      processBuffer(pending);

      while (pending.length > 0) {
        controller.enqueue(pending.shift()!);
      }

      if (state === 'done') {
        controller.close();
        try { await socket.close().catch(() => {}); } catch {}
        return;
      }

      if (readerDone) {
        controller.close();
        try { await socket.close().catch(() => {}); } catch {}
        return;
      }

      try {
        const { done, value } = await reader.read();
        if (done) {
          readerDone = true;
          processBuffer(pending);
          while (pending.length > 0) {
            controller.enqueue(pending.shift()!);
          }
          controller.close();
          try { await socket.close().catch(() => {}); } catch {}
          return;
        }
        if (value) {
          const merged = new Uint8Array(buffer.length + value.length);
          merged.set(buffer);
          merged.set(value, buffer.length);
          buffer = merged;

          processBuffer(pending);
          while (pending.length > 0) {
            controller.enqueue(pending.shift()!);
          }
          if (state === 'done') {
            controller.close();
            try { await socket.close().catch(() => {}); } catch {}
          }
        }
      } catch (err) {
        controller.error(err);
        try { await socket.close().catch(() => {}); } catch {}
      }
    },
    cancel() {
      try { reader.cancel().catch(() => {}); } catch {}
      try { socket.close().catch(() => {}); } catch {}
    },
  });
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
