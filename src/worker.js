import { CALLBACK_JS } from './callback-script.js';

// ---------------------------------------------------------------------------
// Pure helpers (exported for tests)
// ---------------------------------------------------------------------------

const CROCKFORD_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const NORMALIZED_CODE_RE = new RegExp('^[' + CROCKFORD_ALPHABET + ']{20}$');
const CODE_HASH_RE = /^[0-9a-f]{64}$/;

// strip dashes/whitespace, uppercase, Crockford phonetic substitutions
export function normalizeCode(code) {
  return String(code)
    .replace(/[-\s]/g, '')
    .toUpperCase()
    .replace(/[IL]/g, '1')
    .replace(/O/g, '0');
}

export function isValidCodeFormat(normalized) {
  return NORMALIZED_CODE_RE.test(normalized);
}

export async function sha256Hex(s) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function buildAuthorizeURL(env, normalizedCode) {
  const query = new URLSearchParams({
    client_id: String(env.CLIENT_ID),
    response_type: 'token',
    state: normalizedCode,
  });
  return 'https://anilist.co/api/v2/oauth/authorize?' + query.toString();
}

// ---------------------------------------------------------------------------
// Body/validation helpers
// ---------------------------------------------------------------------------

function base64urlToBytes(s) {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

const TEXT_HEADERS = {
  'Content-Type': 'text/plain; charset=utf-8',
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
};

function textResponse(body, status = 200, extra = {}) {
  return new Response(body, { status, headers: { ...TEXT_HEADERS, ...extra } });
}

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

function emptyResponse(status) {
  return new Response(null, { status, headers: { 'Cache-Control': 'no-store' } });
}

const STRICT_CSP =
  "default-src 'self'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'";
// The hop page carries an inline bootstrap script, so it additionally allows
// 'unsafe-inline' scripts. Its only job is to write sessionStorage and
// navigate away.
const HOP_CSP =
  "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'";

function htmlResponse(body, csp, status = 200) {
  return new Response(body, {
    status,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': csp,
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'Cache-Control': 'no-store',
    },
  });
}

// ---------------------------------------------------------------------------
// Store / poll handlers
// ---------------------------------------------------------------------------

function badRequest() {
  return textResponse('Bad request', 400);
}

// Validates and stores {code_hash, envelope}. First write wins: if the key
// already exists the stored envelope is left untouched and 204 is still
// returned so a racing client cannot tell it lost.
export async function handleStore(env, data) {
  if (data === null || typeof data !== 'object') return badRequest();
  const { code_hash: codeHash, envelope } = data;
  if (typeof codeHash !== 'string' || !CODE_HASH_RE.test(codeHash)) return badRequest();
  if (envelope === null || typeof envelope !== 'object') return badRequest();
  if (envelope.v !== 1) return badRequest();
  if (typeof envelope.n !== 'string' || typeof envelope.c !== 'string') return badRequest();
  let nBytes;
  try {
    nBytes = base64urlToBytes(envelope.n);
  } catch {
    return badRequest();
  }
  if (nBytes.length !== 12) return badRequest();
  let cBytes;
  try {
    cBytes = base64urlToBytes(envelope.c);
  } catch {
    return badRequest();
  }
  // 16-byte GCM tag + at least 1 byte of ciphertext
  if (cBytes.length < 17) return badRequest();

  const existing = await env.ENVELOPES.get(codeHash);
  if (existing !== null) return emptyResponse(204);
  await env.ENVELOPES.put(codeHash, JSON.stringify(envelope), { expirationTtl: 900 });
  return emptyResponse(204);
}

// Delete-on-read poll. Never reports "expired": the KV TTL (900s) expires the
// key and the plugin treats any unknown status as pending, so a stale read
// just looks like the flow has not completed yet.
export async function handlePoll(env, codeHash) {
  if (typeof codeHash !== 'string' || !CODE_HASH_RE.test(codeHash)) return badRequest();
  const raw = await env.ENVELOPES.get(codeHash);
  if (raw === null) return jsonResponse({ status: 'pending' });
  await env.ENVELOPES.delete(codeHash);
  let envelope;
  try {
    envelope = JSON.parse(raw);
  } catch {
    return jsonResponse({ status: 'pending' });
  }
  return jsonResponse({ status: 'authorized', envelope });
}

// ---------------------------------------------------------------------------
// Static pages
// ---------------------------------------------------------------------------

const HOME_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Silo AniList Sync — connect</title>
<style>
  :root { color-scheme: light dark; }
  body { font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; line-height: 1.5; max-width: 34rem; margin: 3rem auto; padding: 0 1rem; }
  h1 { font-size: 1.4rem; }
  p { color: #666; }
  @media (prefers-color-scheme: dark) { p { color: #999; } }
  label { display: block; font-weight: 600; margin: 1rem 0 0.4rem; }
  input { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 1.25rem; letter-spacing: 0.12em; text-transform: uppercase; width: 100%; box-sizing: border-box; padding: 0.5rem 0.6rem; border: 1px solid #888; border-radius: 6px; }
  button { margin-top: 1rem; font-size: 1rem; padding: 0.55rem 1.1rem; border: 0; border-radius: 6px; background: #1877f2; color: #fff; cursor: pointer; }
  button:hover { background: #145fc0; }
</style>
</head>
<body>
<h1>Silo AniList Sync — connect</h1>
<p>Enter the code shown in Silo, then approve access on AniList.</p>
<form action="/connect" method="get">
  <label for="code">Activation code</label>
  <input id="code" name="code" autocomplete="off" spellcheck="false" autofocus required>
  <button type="submit">Continue to AniList</button>
</form>
</body>
</html>`;

const CALLBACK_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Silo AniList Sync — connect</title>
<style>
  :root { color-scheme: light dark; }
  body { font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; line-height: 1.5; max-width: 34rem; margin: 3rem auto; padding: 0 1rem; }
  h1 { font-size: 1.4rem; }
  p { color: #666; }
  @media (prefers-color-scheme: dark) { p { color: #999; } }
</style>
</head>
<body>
<h1>Silo AniList Sync — connect</h1>
<p id="status">Connecting…</p>
<script src="/callback.js" defer></script>
</body>
</html>`;

function escapeHtml(s) {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// Hop page: stashes the normalized code in sessionStorage (so the callback
// page can recover it without relying on the fragment) and forwards to
// AniList. A plain link doubles as a no-JS fallback.
function hopPageHtml(normalizedCode, authorizeUrl) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Silo AniList Sync — continue</title>
</head>
<body>
<script>sessionStorage.setItem('silobridge_code', ${JSON.stringify(normalizedCode)});location.replace(${JSON.stringify(authorizeUrl)});</script>
<p>Redirecting you to AniList… <a href="${escapeHtml(authorizeUrl)}">Continue if you are not redirected</a>.</p>
</body>
</html>`;
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const { pathname } = url;
    const method = request.method;

    if (method === 'GET' && pathname === '/') {
      return htmlResponse(HOME_HTML, STRICT_CSP);
    }

    if (method === 'GET' && pathname === '/connect') {
      const normalized = normalizeCode(url.searchParams.get('code') || '');
      if (!isValidCodeFormat(normalized)) {
        return textResponse(
          'That code does not look right. Go back and check the code shown in Silo.',
          400
        );
      }
      const authorizeUrl = buildAuthorizeURL(env, normalized);
      return htmlResponse(hopPageHtml(normalized, authorizeUrl), HOP_CSP);
    }

    if (method === 'GET' && pathname === '/callback') {
      return htmlResponse(CALLBACK_HTML, STRICT_CSP);
    }

    if (method === 'GET' && pathname === '/callback.js') {
      return new Response(CALLBACK_JS, {
        headers: {
          'Content-Type': 'text/javascript; charset=utf-8',
          'Cache-Control': 'public, max-age=3600',
          'X-Content-Type-Options': 'nosniff',
        },
      });
    }

    if (method === 'POST' && pathname === '/api/store') {
      let data;
      try {
        data = await request.json();
      } catch {
        return badRequest();
      }
      return handleStore(env, data);
    }

    if (method === 'GET' && pathname.startsWith('/api/poll/')) {
      return handlePoll(env, pathname.slice('/api/poll/'.length));
    }

    return textResponse('Not found', 404);
  },
};