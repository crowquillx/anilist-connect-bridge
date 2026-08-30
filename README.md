# anilist-connect-bridge

A zero-knowledge OAuth bridge that adapts AniList's implicit grant to a
device-activation flow for Silo Server's AniList Sync plugin. Silo shows a
20-character Crockford code; the user opens this bridge, types the code,
approves the AniList authorization prompt, and the browser encrypts the token
that lands in the URL fragment to a key derived from the code. The bridge
stores only that ciphertext and returns to the plugin on request. See
[`device-bridge-design.md`](../silo-anilist-sync/docs/device-bridge-design.md)
for the full design.

## Trust model

The bridge is zero-knowledge by construction:

- It stores one **SHA-256 hash** of the activation code and one
  **AES-256-GCM envelope** (ciphertext + tag, keyed by an HKDF-SHA256 key
  derived from the code) per activation.
- Entries expire after **15 minutes** (KV TTL) and are **deleted on first
  read** (delete-on-read).
- The bridge **never sees a plaintext token**: the token exists only in the
  browser's URL fragment (never a path or query), and only the ciphertext is
  POSTed to the bridge.
- The bridge **holds no secrets** — the AniList client ID is public by design.

The activation code (100 bits, `crypto/rand` generated, shown only in the
connecting user's authenticated Silo UI) is the only secret in the system;
whoever holds it during the 15-minute window can retrieve the token. The
plugin re-derives the key from the code it generated and decrypts on poll.

## User flow

1. Select **Connect** on the AniList provider in Silo — Silo shows a code.
2. Open the bridge activation page and enter the code.
3. Approve the AniList authorization prompt (the application is named
   "Silo AniList Sync (connect)").
4. Return to Silo — the connection completes automatically, account name and
   avatar included. The user never sees a JWT.

## Routes

| Route | Method | Behavior |
| --- | --- | --- |
| `/` | GET | Home page: code input and a "Continue to AniList" form. |
| `/connect?code=…` | GET | Validates/normalizes the code, stores it in `sessionStorage`, forwards to the AniList authorize URL (`state` carries the normalized code). Malformed codes get a 400. |
| `/callback` | GET | Shell page that loads `/callback.js`. |
| `/callback.js` | GET | Browser script: reads `#access_token` and `#state` (or `sessionStorage`), derives the key via HKDF-SHA256, encrypts with AES-256-GCM (AAD `v1`), POSTs only the envelope, scrubs the fragment, shows the "return to Silo" status. |
| `/api/store` | POST | Body `{code_hash, envelope}` → validates, stores with a 900 s TTL, **first write wins** (an existing key is never overwritten). Returns 204; 400 on any invalid input. |
| `/api/poll/{code_hash}` | GET | `{"status":"pending"}` on a miss, `{"status":"authorized","envelope":…}` on a hit — the entry is **deleted on read**. A second poll returns `pending` again. The bridge never returns `"expired"` (KV TTL handles expiry); the plugin treats unknown statuses as pending. |

Everything else returns 404. API responses are `no-store`; HTML responses set
a self-only CSP, `nosniff`, and `no-referrer`.

## Deploy

Prereqs: `wrangler` (via `npx`), a Cloudflare account, and the custom domain
`anilist.crowquill.dev` as a zone in that same account.

1. `npx wrangler login`
2. Create the KV namespace and put its id into `wrangler.toml`:

   ```
   npx wrangler kv namespace create ENVELOPES
   ```

   Copy the returned `id` into the `id = "REPLACE_WITH_KV_NAMESPACE_ID"` field
   under `[[kv_namespaces]]`.
3. Create the "Silo AniList Sync (connect)" application on
   <https://anilist.co/settings/developer> with redirect URL
   `https://anilist.crowquill.dev/callback`, then set its numeric client ID in
   `[vars]`:

   ```
   CLIENT_ID = "<numeric client id>"
   ```
4. `npx wrangler deploy`

To verify a deployment: open `/`, enter a code, and confirm `/connect` forwards
to AniList; run `npm test` locally to re-check the crypto interop vector.

## Security notes

- **HTTPS only.** Workers serve HTTPS by default and the custom domain is
  HTTPS-only; the token never travels over plaintext and never appears in a
  URL path or query (fragment only, scrubbed after use).
- **Rate limits.** Recommended Cloudflare WAF rules: `/api/store`
  5 requests/min/IP, `/api/poll` 30 requests/min/IP (the plugin polls every
  5 s, so 30/min leaves headroom).
- **Public client ID.** The AniList client ID is embedded in the bridge by
  design; it is not a secret and leaks nothing.
- **Key derivation.** The AES-256 key is derived in the browser from the
  activation code shown only in the connecting user's Silo UI. The bridge
  cannot recover a token from a stored envelope without the code, and the
  code is not stored anywhere on the bridge (only its SHA-256 hash).
- **Compromise posture.** A full bridge compromise yields no tokens — at
  worst a denial of service for *new* connections. Existing connections talk
  to AniList directly.

## Development

```
npm install
npm test        # vitest run — includes the crypto interop vector
node --check src/worker.js
node --check src/callback-script.js
```

The interop test evaluates the exact `CALLBACK_JS` bytes shipped by the
Worker and asserts the produced envelope matches the design vector byte for
byte — if base64url or HKDF details drift, the suite fails loudly.

## License

MIT — see [LICENSE](LICENSE).