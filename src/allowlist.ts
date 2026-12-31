import { fetchWithTimeout, log } from './utils';

// ─────────────────────────────────────────────────────────────────────────
// Hybrid allowlist strategy
// ─────────────────────────────────────────────────────────────────────────
//
//  1. Build a Set<string> of allowed hostnames from iptv-org's
//     streams.json (all unique hosts of all channels).
//  2. Cache the Set in two layers:
//        - in-memory (per-isolate, 24h TTL)   → instant fast path
//        - Cloudflare edge cache (24h TTL)    → survives cold starts
//  3. On lookup (isUrlAllowed / isHostAllowed):
//        - Always block non-http(s) protocols and private/local IPs.
//        - In PERMISSIVE mode (default): any public host is allowed.
//        - In STRICT mode: host must be present in the allowlist.
//
// Default is PERMISSIVE so that playback works out of the box even if some
// host isn't in iptv-org's list. Operators can flip `strict: true` (e.g.
// via `env.STRICT_ALLOWLIST === 'true'`) after verifying their playlists.
// ─────────────────────────────────────────────────────────────────────────

const IPTV_STREAMS_URL = 'https://iptv-org.github.io/api/streams.json';
const CACHE_KEY_URL = 'https://iptv-proxy.internal/hosts-v1.json';
const LIST_TTL_MS = 24 * 60 * 60 * 1000;   // 24h
const FETCH_TIMEOUT_MS = 15000;

// Per-isolate memory cache
let memCache: { hosts: Set<string>; builtAt: number } | null = null;
let memInFlight: Promise<Set<string>> | null = null;

// Small extra blocklist for known-bad hostnames (extend as needed)
const STATIC_BLOCKED = new Set<string>([
  // e.g. 'malicious.example',  — add here if you discover abuse hosts
]);

// ─────────────────────────────────────────────────────────────────────────
// Hostname normalization & private IP detection
// ─────────────────────────────────────────────────────────────────────────

export function normalizeHostname(hostname: string): string {
  return String(hostname || '')
    .toLowerCase()
    .trim()
    .replace(/^\[|\]$/g, '')   // strip IPv6 brackets if present
    .replace(/\.+$/, '');      // strip trailing dots (FQDN)
}

function parseIPv4(hostname: string): [number, number, number, number] | null {
  const parts = hostname.split('.');
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = parseInt(p, 10);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return nums as [number, number, number, number];
}

/**
 * Returns true if `hostname` is a loopback / private / link-local / metadata
 * address (or anything else that shouldn't be reachable through a public
 * proxy — prevents SSRF).
 */
export function isPrivateHost(hostname: string): boolean {
  const h = normalizeHostname(hostname);
  if (!h) return true; // invalid → block

  if (h === 'localhost' || h === 'localhost.localdomain') return true;
  if (STATIC_BLOCKED.has(h)) return true;

  // ── IPv4 ──
  const ipv4 = parseIPv4(h);
  if (ipv4) {
    const [a, b] = ipv4;
    if (a === 0) return true;                              // 0.0.0.0/8
    if (a === 10) return true;                             // 10.0.0.0/8  (RFC1918)
    if (a === 127) return true;                            // loopback
    if (a === 169 && b === 254) return true;               // link-local + AWS metadata
    if (a === 172 && b >= 16 && b <= 31) return true;      // 172.16-31.0.0/12
    if (a === 192 && b === 168) return true;               // 192.168.0.0/16
    if (a === 100 && b >= 64 && b <= 127) return true;     // CGNAT 100.64.0.0/10
    if (a >= 224) return true;                             // multicast + reserved
    return false;
  }

  // ── IPv6 (prefix-based checks; full CIDR parsing is overkill here) ──
  if (h.includes(':')) {
    if (h === '::1') return true;                          // loopback
    if (h === '::') return true;                           // unspecified
    if (h.startsWith('fe80:')) return true;                // link-local
    if (h.startsWith('fc') || h.startsWith('fd')) return true; // ULA (fc00::/7)
    // IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1)
    const v4mapped = h.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (v4mapped) return isPrivateHost(v4mapped[1]);
  }

  return false;
}

// ─────────────────────────────────────────────────────────────────────────
// Allowlist build & cache
// ─────────────────────────────────────────────────────────────────────────

async function buildAllowlistFromIptvOrg(): Promise<Set<string>> {
  const resp = await fetchWithTimeout(IPTV_STREAMS_URL, {
    timeoutMs: FETCH_TIMEOUT_MS,
    headers: { 'Accept': 'application/json' },
  });
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);

  const data = await resp.json() as Array<{ url?: string }>;
  if (!Array.isArray(data)) throw new Error('Invalid streams.json format');

  const hosts = new Set<string>();
  for (const entry of data) {
    if (!entry || typeof entry.url !== 'string') continue;
    try {
      const u = new URL(entry.url);
      const h = normalizeHostname(u.hostname);
      if (h && !isPrivateHost(h)) hosts.add(h);
    } catch {
      // skip malformed URLs
    }
  }
  return hosts;
}

/**
 * Returns the (cached) Set of allowlisted hostnames. Falls back to stale
 * memory cache if the upstream fetch fails; throws only if we have never
 * successfully built the list.
 */
export async function getAllowlist(): Promise<Set<string>> {
  const now = Date.now();

  // 1) In-memory fast path
  if (memCache && (now - memCache.builtAt) < LIST_TTL_MS) {
    return memCache.hosts;
  }

  // 2) Cloudflare edge cache (survives cold starts)
  try {
    const cache = caches.default;
    const cached = await cache.match(CACHE_KEY_URL);
    if (cached) {
      const arr = await cached.json() as string[];
      if (Array.isArray(arr) && arr.length > 0) {
        const hosts = new Set<string>(arr);
        memCache = { hosts, builtAt: now };
        log('allowlist.cache_hit', { size: hosts.size });
        return hosts;
      }
    }
  } catch (err) {
    log('allowlist.cache_read_failed', { error: String(err) });
  }

  // 3) Deduplicate concurrent builds
  if (memInFlight) return memInFlight;

  memInFlight = (async () => {
    try {
      const hosts = await buildAllowlistFromIptvOrg();
      memCache = { hosts, builtAt: Date.now() };
      log('allowlist.built', { size: hosts.size });

      // Best-effort: store in edge cache for future cold starts
      try {
        const cache = caches.default;
        const arr = Array.from(hosts);
        const cacheResp = new Response(JSON.stringify(arr), {
          headers: {
            'Content-Type': 'application/json',
            'Cache-Control': `public, max-age=${Math.floor(LIST_TTL_MS / 1000)}`,
          },
        });
        await cache.put(CACHE_KEY_URL, cacheResp);
      } catch (err) {
        log('allowlist.cache_write_failed', { error: String(err) });
      }

      return hosts;
    } catch (err) {
      log('allowlist.fetch_failed', { error: String(err) });
      // Stale fallback if we ever built the list before
      if (memCache) return memCache.hosts;
      throw new Error('Allowlist unavailable');
    } finally {
      memInFlight = null;
    }
  })();

  return memInFlight;
}

// ─────────────────────────────────────────────────────────────────────────
// Public API
// ─────────────────────────────────────────────────────────────────────────

export interface AllowlistOptions {
  /** When true, hosts not in the allowlist are blocked. Default: false (permissive). */
  strict?: boolean;
}

/**
 * Checks whether a URL can be proxied.
 *
 * Always enforces:
 *   - http(s) scheme only
 *   - public hostname (private/loopback/metadata IPs are blocked)
 *
 * Additionally, when `opts.strict` is true:
 *   - hostname must appear in the iptv-org-derived allowlist
 */
export async function isUrlAllowed(
  url: string,
  opts: AllowlistOptions = {}
): Promise<boolean> {
  try {
    const u = new URL(url);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;

    const h = normalizeHostname(u.hostname);
    if (!h) return false;
    if (isPrivateHost(h)) {
      log('allowlist.private_blocked', { host: h });
      return false;
    }

    if (!opts.strict) {
      // Permissive mode — any public host is allowed
      return true;
    }

    const allowlist = await getAllowlist();
    if (allowlist.has(h)) return true;

    log('allowlist.miss', { host: h, url: url.slice(0, 200) });
    return false;
  } catch {
    return false;
  }
}

/** Convenience wrapper if the caller already has a hostname (not a full URL). */
export async function isHostAllowed(
  hostname: string,
  opts: AllowlistOptions = {}
): Promise<boolean> {
  const h = normalizeHostname(hostname);
  if (!h) return false;
  if (isPrivateHost(h)) return false;
  if (!opts.strict) return true;

  const allowlist = await getAllowlist();
  return allowlist.has(h);
}

// ─────────────────────────────────────────────────────────────────────────
// Diagnostics (used by /health endpoint)
// ─────────────────────────────────────────────────────────────────────────

export function getAllowlistStats(): {
  cached: boolean;
  size: number;
  ageMs: number;
} {
  if (!memCache) return { cached: false, size: 0, ageMs: 0 };
  return {
    cached: true,
    size: memCache.hosts.size,
    ageMs: Date.now() - memCache.builtAt,
  };
}

/** Test-only helper — clears the in-memory cache. */
export function _clearAllowlistCache(): void {
  memCache = null;
  memInFlight = null;
}
