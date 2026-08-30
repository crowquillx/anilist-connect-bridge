import { describe, expect, it } from 'vitest';
import Worker, {
  normalizeCode,
  isValidCodeFormat,
  sha256Hex,
  handleStore,
  handlePoll,
  buildAuthorizeURL,
} from '../src/worker.js';
import { CALLBACK_JS } from '../src/callback-script.js';

// --- Interop vector from the design doc / spec -----------------------------

const VECTOR_CODE = 'W8TWT-C3Q0S-DVJYW-PYCEW';
const VECTOR_NORMALIZED = 'W8TWTC3Q0SDVJYWPYCEW';
const VECTOR_TOKEN =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NSIsImV4cCI6MTc4ODA1NzE2N30.dGhpcy1pcy1hLXNhbXBsZS1zaWduYXR1cmU';
const VECTOR_ENVELOPE_JSON =
  '{"v":1,"n":"AAAAAAAAAAAAAAAA","c":"BOHbo74BarLuVOI6PXcnpkOj2gM0qXTRP19KDfqJqDLI-A7m5VHNKWntRY2H1toAY8TkABQ1WMfLMCDTVKstG_uVKoN0fUrmP8UYNc1fb2eK7xof5pw0sig66O_MgHHjeJ79PtsXAps67aiE8r4sieEMm1tqfNnY4YDTDDR-lcB3vmed"}';
const VECTOR_HASH = '6352452f0e8c9bbe62b2b9d6d032c687b61f71f8c81568bc292f38239c1b7e75';

// "AAAAAAAAAAAAAAAA" decodes to 12 zero bytes; the vector ciphertext decodes
// to well over 17 bytes, so both pass server-side validation.
const VALID_N = 'AAAAAAAAAAAAAAAA';
const VALID_C =
  'BOHbo74BarLuVOI6PXcnpkOj2gM0qXTRP19KDfqJqDLI-A7m5VHNKWntRY2H1toAY8TkABQ1WMfLMCDTVKstG_uVKoN0fUrmP8UYNc1fb2eK7xof5pw0sig66O_MgHHjeJ79PtsXAps67aiE8r4sieEMm1tqfNnY4YDTDDR-lcB3vmed';

// --- In-memory KV -----------------------------------------------------------

function makeKV() {
  const map = new Map();
  return {
    async get(key) {
      return map.has(key) ? map.get(key) : null;
    },
    async put(key, value, opts = {}) {
      map.set(key, value);
      void opts.expirationTtl; // recorded shape only; TTL expiry is not simulated
    },
    async delete(key) {
      return map.delete(key);
    },
    _map: map,
  };
}

function makeEnv(overrides = {}) {
  return {
    ENVELOPES: makeKV(),
    CLIENT_ID: '12345',
    ...overrides,
  };
}

async function fetchWorker(path, init, env = makeEnv()) {
  return Worker.fetch(new Request('https://anilist.crowquill.dev' + path, init), env);
}

// --- normalizeCode / isValidCodeFormat --------------------------------------

describe('normalizeCode', () => {
  it('normalizes the vector code', () => {
    expect(normalizeCode(VECTOR_CODE)).toBe(VECTOR_NORMALIZED);
  });

  it('uppercases lowercase input', () => {
    expect(normalizeCode('w8twt-c3q0s-dvjyw-pycew')).toBe(VECTOR_NORMALIZED);
  });

  it('maps i/l to 1 and o to 0 (Crockford)', () => {
    expect(normalizeCode('il-o')).toBe('110');
    expect(normalizeCode('I-L-O')).toBe('110');
    // i -> 1, l -> 1, and the existing 0 is untouched
    expect(normalizeCode('w8twt-c3il0s-dvjyw-pycew')).toBe('W8TWTC3110SDVJYWPYCEW');
  });
});

describe('isValidCodeFormat', () => {
  it('accepts exactly 20 Crockford characters', () => {
    expect(isValidCodeFormat(VECTOR_NORMALIZED)).toBe(true);
  });

  it('rejects wrong lengths', () => {
    expect(isValidCodeFormat('')).toBe(false);
    expect(isValidCodeFormat(VECTOR_NORMALIZED.slice(0, 19))).toBe(false);
    expect(isValidCodeFormat(VECTOR_NORMALIZED + 'A')).toBe(false);
  });

  it('rejects forbidden characters (U is not in Crockford alphabet)', () => {
    expect(isValidCodeFormat('UUUUUUUUUUUUUUUUUUUU')).toBe(false);
    // 20 chars but the last one is a U
    expect(isValidCodeFormat('W8TWTC3Q0SDVJYWPYCEU')).toBe(false);
  });

  it('rejects any remaining separator or non-alphabet character', () => {
    expect(isValidCodeFormat(VECTOR_CODE)).toBe(false); // dashes are not valid in normalized input
    expect(isValidCodeFormat('W8TWTC3Q0SDVJYWPYCE!')).toBe(false);
  });
});

// --- buildAuthorizeURL ------------------------------------------------------

describe('buildAuthorizeURL', () => {
  it('builds the exact authorize URL with client id and normalized state', () => {
    expect(buildAuthorizeURL(makeEnv(), VECTOR_NORMALIZED)).toBe(
      'https://anilist.co/api/v2/oauth/authorize?client_id=12345&response_type=token&state=' +
        VECTOR_NORMALIZED
    );
  });

  it('percent-encodes parameter values', () => {
    expect(buildAuthorizeURL({ CLIENT_ID: 'a&b =?x' }, 'ABC')).toBe(
      'https://anilist.co/api/v2/oauth/authorize?client_id=a%26b+%3D%3Fx&response_type=token&state=ABC'
    );
  });
});

// --- GET /connect -----------------------------------------------------------

describe('GET /connect', () => {
  it('renders a hop page with the authorize URL, sessionStorage write and fallback link', async () => {
    const res = await fetchWorker('/connect?code=' + encodeURIComponent(VECTOR_CODE));
    expect(res.status).toBe(200);
    const body = await res.text();
    expect(body).toContain('https://anilist.co/api/v2/oauth/authorize?client_id=12345');
    expect(body).toContain('state=' + VECTOR_NORMALIZED);
    expect(body).toContain('sessionStorage.setItem(\'silobridge_code\', "' + VECTOR_NORMALIZED + '")');
    expect(body).toContain('location.replace(');
    expect(body).toContain('Continue if you are not redirected');
    expect(res.headers.get('content-security-policy')).toContain("script-src 'self' 'unsafe-inline'");
  });

  it('rejects an invalid code with 400 and the exact plain-text message', async () => {
    const res = await fetchWorker('/connect?code=not-a-code');
    expect(res.status).toBe(400);
    expect(res.headers.get('content-type')).toContain('text/plain');
    expect(await res.text()).toBe(
      'That code does not look right. Go back and check the code shown in Silo.'
    );
  });
});

// --- POST /api/store --------------------------------------------------------

function storeBody(codeHash, envelope) {
  return JSON.stringify({ code_hash: codeHash, envelope });
}

async function postStore(body, env) {
  return fetchWorker('/api/store', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body,
  }, env);
}

describe('POST /api/store', () => {
  it('stores a valid envelope as JSON and returns 204', async () => {
    const env = makeEnv();
    const envelope = { v: 1, n: VALID_N, c: VALID_C };
    const res = await postStore(storeBody(VECTOR_HASH, envelope), env);
    expect(res.status).toBe(204);
    expect(env.ENVELOPES._map.get(VECTOR_HASH)).toBe(JSON.stringify(envelope));
  });

  it('rejects a malformed code hash', async () => {
    const env = makeEnv();
    const envelope = { v: 1, n: VALID_N, c: VALID_C };
    expect((await postStore(storeBody('zzz', envelope), env)).status).toBe(400);
    expect((await postStore(storeBody('A'.repeat(64), envelope), env)).status).toBe(400);
    expect((await postStore(storeBody('f'.repeat(63), envelope), env)).status).toBe(400);
  });

  it('rejects invalid envelope shapes', async () => {
    const cases = [
      JSON.stringify({ code_hash: VECTOR_HASH, envelope: 'not-an-object' }),
      JSON.stringify({ code_hash: VECTOR_HASH, envelope: null }),
      JSON.stringify({ code_hash: VECTOR_HASH, envelope: { v: 2, n: VALID_N, c: VALID_C } }),
      JSON.stringify({ code_hash: VECTOR_HASH, envelope: { n: VALID_N, c: VALID_C } }),
      JSON.stringify({ code_hash: VECTOR_HASH, envelope: { v: 1, n: 123, c: VALID_C } }),
      JSON.stringify({ code_hash: VECTOR_HASH, envelope: { v: 1, n: VALID_N, c: 456 } }),
      JSON.stringify({ code_hash: VECTOR_HASH, envelope: { v: 1, n: 'QUJD', c: VALID_C } }), // 3-byte n
      JSON.stringify({ code_hash: VECTOR_HASH, envelope: { v: 1, n: VALID_N, c: 'QUJD' } }), // 3-byte c
      JSON.stringify({ code_hash: VECTOR_HASH, envelope: { v: 1, n: '!!!not-base64url!!!', c: VALID_C } }),
    ];
    for (const body of cases) {
      expect((await postStore(body, makeEnv())).status).toBe(400);
    }
  });

  it('rejects malformed JSON bodies', async () => {
    const res = await postStore('{oops', makeEnv());
    expect(res.status).toBe(400);
  });

  it('is first-write-wins: the second store does not overwrite the first', async () => {
    const env = makeEnv();
    const first = { v: 1, n: VALID_N, c: VALID_C };
    const second = { v: 1, n: 'BBBBBBBBBBBBBBBB', c: VALID_C };
    expect((await postStore(storeBody(VECTOR_HASH, first), env)).status).toBe(204);
    expect((await postStore(storeBody(VECTOR_HASH, second), env)).status).toBe(204);
    expect(env.ENVELOPES._map.get(VECTOR_HASH)).toBe(JSON.stringify(first));
  });
});

// --- GET /api/poll ----------------------------------------------------------

describe('GET /api/poll', () => {
  it('returns pending on a miss', async () => {
    const env = makeEnv();
    const res = await fetchWorker('/api/poll/' + VECTOR_HASH, {}, env);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ status: 'pending' });
  });

  it('returns authorized once with the envelope, then deletes the key', async () => {
    const env = makeEnv();
    const envelope = { v: 1, n: VALID_N, c: VALID_C };
    await env.ENVELOPES.put(VECTOR_HASH, JSON.stringify(envelope), { expirationTtl: 900 });

    const first = await fetchWorker('/api/poll/' + VECTOR_HASH, {}, env);
    expect(first.status).toBe(200);
    expect(await first.json()).toEqual({ status: 'authorized', envelope });
    expect(env.ENVELOPES._map.has(VECTOR_HASH)).toBe(false);

    const second = await fetchWorker('/api/poll/' + VECTOR_HASH, {}, env);
    expect(await second.json()).toEqual({ status: 'pending' });
  });

  it('rejects a bad hash format with 400', async () => {
    const res = await fetchWorker('/api/poll/nope', {}, makeEnv());
    expect(res.status).toBe(400);
  });
});

// --- Home / 404 / callback.js ----------------------------------------------

describe('other routes', () => {
  it('serves the home page with a code form', async () => {
    const res = await fetchWorker('/', {}, makeEnv());
    expect(res.status).toBe(200);
    const body = await res.text();
    expect(body).toContain('Silo AniList Sync — connect');
    expect(body).toContain('Enter the code shown in Silo, then approve access on AniList.');
    expect(body).toContain('name="code"');
    expect(res.headers.get('content-security-policy')).toContain("script-src 'self'");
    expect(res.headers.get('referrer-policy')).toBe('no-referrer');
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
  });

  it('serves the callback shell and the JS asset', async () => {
    const shell = await fetchWorker('/callback', {}, makeEnv());
    expect(shell.status).toBe(200);
    const shellBody = await shell.text();
    expect(shellBody).toContain('<p id="status">');
    expect(shellBody).toContain('src="/callback.js"');
    expect(shell.headers.get('content-security-policy')).toContain("script-src 'self'");

    const js = await fetchWorker('/callback.js', {}, makeEnv());
    expect(js.status).toBe(200);
    expect(js.headers.get('content-type')).toContain('text/javascript');
    expect(await js.text()).toBe(CALLBACK_JS);
  });

  it('404s unknown paths', async () => {
    const res = await fetchWorker('/favicon.ico', {}, makeEnv());
    expect(res.status).toBe(404);
  });
});

// --- INTEROP: the exact shipped browser bytes must reproduce the vector -----

describe('interop vector (shipped CALLBACK_JS)', () => {
  it('reproduces the exact envelope, key and hash', async () => {
    // Eval the exact bytes the Worker serves, in this Node process.
    const bridgeTest = new Function(
      'globalThis',
      CALLBACK_JS + '; return globalThis.__bridgeTest;'
    )(globalThis);
    expect(bridgeTest).toBeTruthy();

    // - normalized form
    expect(bridgeTest.normalizeCode(VECTOR_CODE)).toBe(VECTOR_NORMALIZED);

    // - sha256 of the normalized code
    expect(await bridgeTest.sha256Hex(VECTOR_NORMALIZED)).toBe(VECTOR_HASH);

    // - HKDF + AES-GCM envelope with an all-zero nonce
    const envelope = await bridgeTest.encryptToken(
      VECTOR_NORMALIZED,
      VECTOR_TOKEN,
      globalThis.crypto,
      new Uint8Array(12)
    );
    expect(JSON.stringify(envelope)).toBe(VECTOR_ENVELOPE_JSON);
  });
});

// --- handleStore / handlePoll exercised directly (unit-level) ---------------

describe('handleStore / handlePoll (direct)', () => {
  it('handles store then poll end to end', async () => {
    const env = makeEnv();
    const envelope = { v: 1, n: VALID_N, c: VALID_C };
    expect((await handleStore(env, { code_hash: VECTOR_HASH, envelope })).status).toBe(204);
    const polled = await handlePoll(env, VECTOR_HASH);
    expect(polled.status).toBe(200);
    expect(await polled.json()).toEqual({ status: 'authorized', envelope });
    expect((await handlePoll(env, VECTOR_HASH)).status).toBe(200);
  });

  it('sha256Hex matches the documented code hash', async () => {
    expect(await sha256Hex(VECTOR_NORMALIZED)).toBe(VECTOR_HASH);
  });
});