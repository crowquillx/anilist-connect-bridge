// The complete browser-side script for /callback.js, shipped verbatim as a
// string so the Worker can serve it and tests can eval the exact bytes.
// Self-contained: no imports. The crypto core (encryptToken, sha256Hex,
// normalizeCode) is exported for tests via globalThis.__bridgeTest when there
// is no window. Never edit this template to contain a backtick or ${.

export const CALLBACK_JS = String.raw`(function () {
  'use strict';

  var TE = new TextEncoder();

  function normalizeCode(code) {
    return String(code)
      .replace(/[-\s]/g, '')
      .toUpperCase()
      .replace(/[IL]/g, '1')
      .replace(/O/g, '0');
  }

  function base64urlEncode(bytes) {
    var bin = '';
    for (var i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin)
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/g, '');
  }

  function sha256Hex(s) {
    return globalThis.crypto.subtle
      .digest('SHA-256', TE.encode(s))
      .then(function (buf) {
        var bytes = new Uint8Array(buf);
        var hex = '';
        for (var i = 0; i < bytes.length; i++) {
          hex += bytes[i].toString(16).padStart(2, '0');
        }
        return hex;
      });
  }

  function deriveKey(normalizedCode, cryptoObj) {
    return cryptoObj.subtle
      .importKey('raw', TE.encode(normalizedCode), 'HKDF', false, ['deriveBits'])
      .then(function (baseKey) {
        return cryptoObj.subtle.deriveBits(
          {
            name: 'HKDF',
            hash: 'SHA-256',
            salt: TE.encode('silo-anilist-sync-bridge-v1'),
            info: TE.encode('anilist-access-token')
          },
          baseKey,
          256
        );
      })
      .then(function (bits) {
        return cryptoObj.subtle.importKey(
          'raw',
          bits,
          { name: 'AES-GCM' },
          false,
          ['encrypt']
        );
      });
  }

  // Returns a Promise of the envelope object {v, n, c}.
  function encryptToken(normalizedCode, token, cryptoObj, nonce) {
    return deriveKey(normalizedCode, cryptoObj)
      .then(function (key) {
        return cryptoObj.subtle.encrypt(
          {
            name: 'AES-GCM',
            iv: nonce,
            additionalData: TE.encode('v1')
          },
          key,
          TE.encode(token)
        );
      })
      .then(function (ciphertext) {
        return {
          v: 1,
          n: base64urlEncode(nonce),
          c: base64urlEncode(new Uint8Array(ciphertext))
        };
      });
  }

  function parseHashParams() {
    var params = {};
    var hash = globalThis.location.hash;
    if (!hash || hash.length < 2) {
      return params;
    }
    var pairs = hash.slice(1).split('&');
    for (var i = 0; i < pairs.length; i++) {
      var pair = pairs[i];
      if (!pair) {
        continue;
      }
      var eq = pair.indexOf('=');
      var key = eq === -1 ? pair : pair.slice(0, eq);
      var value = eq === -1 ? '' : pair.slice(eq + 1);
      params[decodeURIComponent(key)] = decodeURIComponent(value);
    }
    return params;
  }

  function readSessionCode() {
    try {
      return globalThis.sessionStorage.getItem('silobridge_code');
    } catch (e) {
      return null;
    }
  }

  function setStatus(statusEl, text) {
    if (statusEl) {
      statusEl.textContent = text;
    }
  }

  function run() {
    var statusEl = globalThis.document.getElementById('status');
    var params = parseHashParams();
    var token = params.access_token;
    var code = params.state || readSessionCode();

    if (!token || !code) {
      setStatus(statusEl, 'Missing authorization \u2014 start again from Silo.');
      return;
    }

    var normalized = normalizeCode(code);
    var nonce = globalThis.crypto.getRandomValues(new Uint8Array(12));

    Promise.all([encryptToken(normalized, token, globalThis.crypto, nonce), sha256Hex(normalized)])
      .then(function (results) {
        return fetch('/api/store', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ code_hash: results[1], envelope: results[0] })
        });
      })
      .then(function (response) {
        if (response.status === 204) {
          if (globalThis.history && globalThis.history.replaceState) {
            globalThis.history.replaceState(null, '', globalThis.location.pathname + globalThis.location.search);
          }
          setStatus(statusEl, 'Connected. Return to Silo and select I\u2019ve entered it.');
        } else {
          setStatus(statusEl, 'Could not store the authorization \u2014 start again from Silo.');
        }
      })
      .catch(function () {
        setStatus(statusEl, 'Could not store the authorization \u2014 start again from Silo.');
      });
  }

  if (typeof globalThis.window !== 'undefined' && typeof globalThis.document !== 'undefined') {
    try {
      run();
    } catch (e) {
      setStatus(globalThis.document.getElementById('status'), 'Could not store the authorization \u2014 start again from Silo.');
    }
  }

  if (typeof globalThis.window === 'undefined') {
    globalThis.__bridgeTest = {
      encryptToken: encryptToken,
      sha256Hex: sha256Hex,
      normalizeCode: normalizeCode
    };
  }
})();`;