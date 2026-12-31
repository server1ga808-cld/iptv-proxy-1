import { base64UrlEncode, resolveUrl } from './utils';

// ─────────────────────────────────────────────────────────────────────────
// Manifest rewriter — turns every URL inside an HLS (M3U8) or DASH (MPD)
// manifest into a proxied URL, so that sub-resources (variants, segments,
// keys, init maps, alt audio) also flow through our worker.
//
// Why this is required:
//   - The manifest itself is small; but once the browser parses it, it will
//     fetch every referenced segment/key/variant URL directly from the
//     upstream host → CORS + header injection would NOT apply, and playback
//     breaks.
//   - So every URI inside the manifest must be rewritten to point at our
//     proxy with the same headers param carried forward.
// ─────────────────────────────────────────────────────────────────────────

export type ManifestKind = 'hls' | 'dash';

export interface RewriteOptions {
  /** Absolute URL of the fetched manifest — used to resolve relative URIs. */
  baseUrl: string;
  /** base64url-encoded headers JSON to propagate (may be ''). */
  headersParam: string;
  /** Proxy endpoint, e.g. 'https://iptv-proxy.example.workers.dev/proxy'. */
  proxyBase: string;
}

// ─────────────────────────────────────────────────────────────────────────
// Manifest sniffing
// ─────────────────────────────────────────────────────────────────────────

export function detectManifestKind(
  body: string,
  contentType: string | null,
  url: string
): ManifestKind | null {
  const head = body.slice(0, 1024).trimStart();
  if (head.startsWith('#EXTM3U')) return 'hls';
  if (head.startsWith('<?xml') || /<MPD[\s>]/i.test(head)) return 'dash';

  const ct = (contentType || '').toLowerCase();
  if (ct.includes('mpegurl') || ct.includes('vnd.apple.mpegurl')) return 'hls';
  if (ct.includes('dash+xml')) return 'dash';

  const path = url.toLowerCase().split('?')[0];
  if (path.endsWith('.m3u8') || path.endsWith('.m3u')) return 'hls';
  if (path.endsWith('.mpd')) return 'dash';

  return null;
}

// ─────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────

/**
 * Returns true if the URI should be rewritten to go through the proxy.
 * Data URIs, blob URIs and file URIs are left untouched — they're either
 * embedded payloads (ClearKey data URIs!) or already-local resources.
 */
function shouldRewriteUri(uri: string): boolean {
  const t = (uri || '').trim();
  if (!t) return false;
  if (t.startsWith('data:')) return false;
  if (t.startsWith('blob:')) return false;
  if (t.startsWith('file:')) return false;
  return true;
}

/** Build a proxied URL for an absolute upstream URL. */
function buildProxiedUrl(absoluteUpstream: string, opts: RewriteOptions): string {
  const u = base64UrlEncode(absoluteUpstream);
  const h = opts.headersParam ? `&h=${opts.headersParam}` : '';
  return `${opts.proxyBase}?u=${u}${h}`;
}

/** Resolve a (possibly relative) URI against baseUrl, then proxy it. */
function proxyUri(uri: string, opts: RewriteOptions): string {
  const resolved = resolveUrl(uri.trim(), opts.baseUrl);
  return buildProxiedUrl(resolved, opts);
}

/**
 * Rewrite `URI="..."` attribute values inside a single HLS tag line.
 * Matches `URI="..."` regardless of position in the attribute list.
 * Preserves the surrounding quote characters.
 */
function rewriteUriAttribute(line: string, opts: RewriteOptions): string {
  return line.replace(/(\bURI=")([^"]*)(")/g, (m, p1, uri, p3) => {
    if (!shouldRewriteUri(uri)) return m;
    return p1 + proxyUri(uri, opts) + p3;
  });
}

// ─────────────────────────────────────────────────────────────────────────
// HLS (M3U8) rewrite
// ─────────────────────────────────────────────────────────────────────────
//
// HLS is line-oriented. Two kinds of lines matter:
//
//   1. Tag lines starting with `#`   → may contain URI="..." attributes
//        - #EXT-X-KEY, #EXT-X-MAP, #EXT-X-MEDIA, #EXT-X-SESSION-KEY,
//          #EXT-X-I-FRAME-STREAM-INF, #EXT-X-PART, #EXT-X-PRELOAD-HINT,
//          #EXT-X-RENDITION-REPORT
//   2. Non-comment, non-empty lines   → segment / variant URL
//        - The line immediately after #EXT-X-STREAM-INF (variant)
//        - Every segment line in a media playlist
//
// Blank lines and comment lines (no URI attr) are preserved verbatim.
//
// Line endings: we normalize to `\n`. HLS parsers handle both fine.

export function rewriteHLS(body: string, opts: RewriteOptions): string {
  const lines = body.split(/\r?\n/);
  const out: string[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();

    if (!trimmed) {
      out.push(line);
      continue;
    }

    if (trimmed.startsWith('#')) {
      out.push(rewriteUriAttribute(line, opts));
      continue;
    }

    // Segment / variant URI line — always proxy
    out.push(proxyUri(trimmed, opts));
  }

  return out.join('\n');
}

// ─────────────────────────────────────────────────────────────────────────
// DASH (MPD) rewrite
// ─────────────────────────────────────────────────────────────────────────
//
// MPD is XML. Full XML parsing in Workers is heavy and unnecessary — we use
// targeted regex substitutions for the known URL-bearing elements/attributes:
//
//   Elements with text content:
//     <BaseURL>…</BaseURL>
//     <Location>…</Location>
//
//   Attributes that can contain absolute URLs:
//     media="…"        (SegmentTemplate, SegmentList)
//     initialization="…"
//     sourceURL="…"
//     mediaURL="…"
//     <SegmentURL media="…"/>
//
// Template values containing `$` (e.g. `$Number$`, `$RepresentationID$`)
// are NOT rewritten — the player substitutes those at runtime and the
// resulting URL can't be predicted. For absolute-URL templates the rewrite
// works because we can put the full URL through the proxy; but if a
// SegmentTemplate uses a relative template, it will resolve against the
// (untouched) BaseURL and bypass the proxy. This is a documented DASH
// limitation — most free IPTV DASH streams don't use relative templates, so
// in practice this is fine.

export function rewriteDASH(body: string, opts: RewriteOptions): string {
  let result = body;

  // 1. <BaseURL>…</BaseURL> — text content
  result = result.replace(
    /(<BaseURL[^>]*>)([^<]*)(<\/BaseURL>)/gi,
    (m, p1, url, p3) => {
      const t = url.trim();
      if (!shouldRewriteUri(t)) return m;
      return p1 + proxyUri(t, opts) + p3;
    }
  );

  // 2. <Location>…</Location>
  result = result.replace(
    /(<Location[^>]*>)([^<]*)(<\/Location>)/gi,
    (m, p1, url, p3) => {
      const t = url.trim();
      if (!shouldRewriteUri(t)) return m;
      return p1 + proxyUri(t, opts) + p3;
    }
  );

  // 3. Absolute URLs in SegmentTemplate/SegmentList/SegmentURL attributes.
  //    Skip templates (contain `$`) and relative paths (resolved via BaseURL).
  const attrRegex = /(\b(?:media|initialization|sourceURL|mediaURL)=")([^"]*)(")/gi;
  result = result.replace(attrRegex, (m, p1, url, p3) => {
    const t = url.trim();
    if (!shouldRewriteUri(t)) return m;
    if (t.includes('$')) return m;          // template — skip
    if (!/^https?:\/\//i.test(t)) return m; // relative — resolve via BaseURL
    return p1 + buildProxiedUrl(t, opts) + p3;
  });

  return result;
}

// ─────────────────────────────────────────────────────────────────────────
// Public entry point
// ─────────────────────────────────────────────────────────────────────────

export function rewriteManifest(
  body: string,
  kind: ManifestKind,
  opts: RewriteOptions
): string {
  if (kind === 'hls') return rewriteHLS(body, opts);
  if (kind === 'dash') return rewriteDASH(body, opts);
  return body;
}

// ─────────────────────────────────────────────────────────────────────────
// Optional diagnostics — used by proxy.ts for logging only
// ─────────────────────────────────────────────────────────────────────────

/**
 * Cheap detection of a ClearKey data-URI key inside an HLS or DASH manifest.
 * Useful for logging ("manifest has ClearKey data — will be auto-decrypted
 * by the frontend") but not required for proxying.
 */
export function hasClearKeyDataUri(body: string): boolean {
  if (body.includes('data:text/plain')) return true;
  if (body.includes('clearkey')) return true;
  return false;
}

/** Count of segment-like lines in an HLS manifest (diagnostics only). */
export function countHlsSegments(body: string): number {
  let count = 0;
  const lines = body.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trim();
    if (!t || t.startsWith('#')) continue;
    count++;
  }
  return count;
}
