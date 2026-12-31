import { handleProxy, Env } from './proxy';
import { buildPreflightResponse } from './headers';
import { getAllowlistStats } from './allowlist';

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';

    // ── CORS preflight ──
    if (request.method === 'OPTIONS') {
      return buildPreflightResponse();
    }

    // ── /proxy — main streaming endpoint ──
    if (path === '/proxy') {
      try {
        return await handleProxy(request, env, ctx);
      } catch (err) {
        // Never leak stack traces to the client
        console.error('Unhandled proxy error:', String(err));
        return new Response(
          JSON.stringify({ error: 'Internal error' }),
          {
            status: 500,
            headers: {
              'Content-Type': 'application/json',
              'Access-Control-Allow-Origin': '*',
              'Cache-Control': 'no-store',
            },
          }
        );
      }
    }

    // ── /health — diagnostics ──
    if (path === '/health') {
      const allowlist = getAllowlistStats();
      return new Response(
        JSON.stringify({
          ok: true,
          service: 'iptv-proxy',
          version: '1.0.0',
          allowlist,
          time: new Date().toISOString(),
        }, null, 2),
        {
          status: 200,
          headers: {
            'Content-Type': 'application/json',
            'Access-Control-Allow-Origin': '*',
            'Cache-Control': 'no-store',
          },
        }
      );
    }

    // ── Root — brief info ──
    if (path === '/') {
      return new Response(
        JSON.stringify({
          service: 'iptv-proxy',
          usage: {
            proxy: 'GET /proxy?u=<base64url(url)>&h=<base64url(json)>',
            health: 'GET /health',
          },
        }, null, 2),
        {
          status: 200,
          headers: {
            'Content-Type': 'application/json',
            'Access-Control-Allow-Origin': '*',
            'Cache-Control': 'public, max-age=3600',
          },
        }
      );
    }

    // ── Unknown path ──
    return new Response(
      JSON.stringify({ error: 'Not found' }),
      {
        status: 404,
        headers: {
          'Content-Type': 'application/json',
          'Access-Control-Allow-Origin': '*',
        },
      }
    );
  },
};

export type { Env };
