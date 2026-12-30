// ─────────────────────────────────────────────────────────────────────────
// Base64URL helpers — Cloudflare Workers have btoa/atob but no Buffer.
// We use standard helpers built on atob/btoa for portability.
// ─────────────────────────────────────────────────────────────────────────

export function base64UrlDecode(input: string): string {
  // Restore standard base64 from base64url
  let s = input.replace(/-/g, '+').replace(/_/g, '/');
  // Pad with '=' to multiple of 4
  const pad = s.length % 4;
  if (pad === 2) s += '==';
  else if (pad === 3) s += '=';
  else if (pad === 1) throw new Error('Invalid base64url length');

  // atob returns binary string; decode UTF-8 safely
  const binary = atob(s);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

export function base64UrlEncode(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// ─────────────────────────────────────────────────────────────────────────
// Fetch with timeout — Workers don't have built-in timeout on fetch
// ─────────────────────────────────────────────────────────────────────────

export interface FetchOptions extends RequestInit {
  timeoutMs?: number;
}

export async function fetchWithTimeout(url: string, opts: FetchOptions = {}): Promise<Response> {
  const { timeoutMs = 15000, ...rest } = opts;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  // Merge any external signal with ours (if caller passed one)
  const externalSignal = rest.signal;
  if (externalSignal) {
    if (externalSignal.aborted) controller.abort();
    else externalSignal.addEventListener('abort', () => controller.abort(), { once: true });
  }

  try {
    return await fetch(url, { ...rest, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

// ─────────────────────────────────────────────────────────────────────────
// URL resolution — resolve relative URL against a base (for M3U8 rewrite)
// ─────────────────────────────────────────────────────────────────────────

export function resolveUrl(relative: string, base: string): string {
  try {
    return new URL(relative, base).toString();
  } catch {
    // If base itself is invalid, return relative as-is
    return relative;
  }
}

// ─────────────────────────────────────────────────────────────────────────
// Retry helper — exponential backoff for transient errors
// ─────────────────────────────────────────────────────────────────────────

export async function retry<T>(
  fn: () => Promise<T>,
  opts: { attempts?: number; baseDelayMs?: number } = {}
): Promise<T> {
  const attempts = opts.attempts ?? 3;
  const baseDelay = opts.baseDelayMs ?? 300;

  let lastErr: unknown;
  for (let i = 0; i < attempts; i++) {
    try {
      return await fn();
    } catch (err) {
      lastErr = err;
      if (i === attempts - 1) break;
      const delay = baseDelay * Math.pow(2, i);
      await new Promise(r => setTimeout(r, delay));
    }
  }
  throw lastErr;
}

// ─────────────────────────────────────────────────────────────────────────
// Byte/string helpers for response streaming
// ─────────────────────────────────────────────────────────────────────────

export async function readTextCapped(resp: Response, maxBytes: number): Promise<string> {
  const reader = resp.body?.getReader();
  if (!reader) {
    // Fallback if body unavailable
    const text = await resp.text();
    if (text.length > maxBytes) throw new Error('Response too large');
    return text;
  }

  const chunks: Uint8Array[] = [];
  let total = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > maxBytes) {
        try { await reader.cancel(); } catch {}
        throw new Error('Response too large');
      }
      chunks.push(value);
    }
  }

  // Concatenate chunks
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}

// ─────────────────────────────────────────────────────────────────────────
// Logging helper — minimal structured logs
// ─────────────────────────────────────────────────────────────────────────

export function log(event: string, data: Record<string, unknown> = {}): void {
  try {
    console.log(JSON.stringify({ ts: Date.now(), event, ...data }));
  } catch {
    console.log(event);
  }
}
