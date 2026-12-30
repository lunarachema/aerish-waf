'use strict';
// ---------------------------------------------------------------------------
// The public keys that sign-in tokens (JWT) are checked with, as a provider publishes them:
// { "keys": [...] } or a single key (RFC 7517). The Console judges them like jwks.go of the
// engine: there a key that cannot be used is only reported, here it can still be corrected.
//
//   readKeys(text)  -> { keys: [jwk], left: [number of a key that is not for signatures] }
//                      or { problem: sentence, params }
//   fits(jwk, name) may the key be used with this algorithm?
//   address(text)   -> null, or { problem: sentence } for an address of keys
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const { isObject } = require('./check');
const { forbidden } = require('./origin-check');

const ALGORITHMS = ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'EdDSA'];
const DEFAULT_ALGORITHMS = ['RS256', 'ES256', 'EdDSA'];
const MOST_KEYS = 100;
const CURVES = { 'P-256': 'ES256', 'P-384': 'ES384', 'P-521': 'ES512' };

const named = (alg) => (alg === 'Ed25519' ? 'EdDSA' : alg); // its new name, RFC 9864
function isFor(key, alg) {
  if (key.kty === 'RSA') return /^[RP]S/.test(alg);
  return key.kty === 'EC' ? CURVES[key.crv] === alg : alg === 'EdDSA';
}
const fits = (key, alg) => isFor(key, named(alg)) && (!key.alg || named(key.alg) === named(alg));

const TEXTS = ['kty', 'kid', 'use', 'alg', 'crv', 'n', 'e', 'x', 'y', 'd', 'k'];
const readable = (k) => isObject(k) && TEXTS.every((name) => k[name] == null || typeof k[name] === 'string') && (k.key_ops == null || Array.isArray(k.key_ops));
// Some providers write "+", "/" or "=", which belong to another kind of base64.
const plain = (v) => String(v || '').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
function usable(k) {
  const parts = { RSA: ['n', 'e'], EC: ['x', 'y'], OKP: ['x'] }[k.kty];
  if (!parts || (k.kty === 'EC' && !CURVES[k.crv]) || (k.kty === 'OKP' && k.crv !== 'Ed25519')) return false;
  const jwk = { kty: k.kty, crv: k.crv };
  for (const p of parts) { jwk[p] = plain(k[p]); if (!/^[A-Za-z0-9_-]+$/.test(jwk[p]) || jwk[p].length % 4 === 1) return false; }
  if (k.alg && (!ALGORITHMS.includes(named(k.alg)) || !isFor(k, named(k.alg)))) return false;
  try {
    const { modulusLength: bits, publicExponent: e } = crypto.createPublicKey({ key: jwk, format: 'jwk' }).asymmetricKeyDetails;
    return k.kty !== 'RSA' || (bits >= 2048 && bits <= 8192 && e >= 3n && e % 2n === 1n && e < 2n ** 31n && Buffer.from(jwk.n, 'base64url').at(-1) % 2 === 1);
  } catch (_) { return false; }
}

function readKeys(text) {
  let v;
  try { v = JSON.parse(text); } catch (_) { v = null; }
  if (!isObject(v) || (v.keys !== undefined && !Array.isArray(v.keys))) return { problem: 'This is not the text with the keys. Copy it completely, from the first to the last bracket.' };
  const all = v.keys || [v];
  if (all.length > MOST_KEYS) return { problem: 'These are more than {max} keys. Keep only those that sign your tokens.', params: { max: MOST_KEYS } };
  const keys = []; const left = [];
  for (const [i, k] of all.entries()) {
    const params = { n: i + 1 };
    if (!readable(k)) return { problem: 'Key {n} cannot be used. Possible are RSA with 2048 to 8192 bits, EC with P-256, P-384 or P-521, and Ed25519.', params };
    if (k.kty === 'oct') return { problem: 'Key {n} is a shared secret (HS256 and the like). That is not possible here: whoever can check such tokens could also make them. Let your application sign with RS256 or ES256.', params };
    if (k.d) return { problem: 'Key {n} contains its private part. Only the one who signs tokens may have it. Paste the public key.', params };
    // Providers publish keys for encryption in the same list.
    if ((k.use && k.use !== 'sig') || (k.key_ops && k.key_ops.length && !k.key_ops.includes('verify'))) { left.push(i + 1); continue; }
    if (!usable(k)) return { problem: 'Key {n} cannot be used. Possible are RSA with 2048 to 8192 bits, EC with P-256, P-384 or P-521, and Ed25519.', params };
    keys.push(k);
  }
  return keys.length ? { keys, left } : { problem: 'There is no key for signatures in this text.' };
}

function address(text) {
  let u;
  try { u = new URL(text); } catch (_) { u = null; }
  // Go reads addresses more strictly than the browser: a % needs two hexadecimal signs behind it.
  if (!u || !/^https?:\/\/[^\s\\/?#]/i.test(text) || /%(?![0-9a-f]{2})/i.test(text) || Buffer.byteLength(text) > 2048) return { problem: 'Enter a complete address such as https://login.example.com/.well-known/jwks.json.' };
  if (u.username || u.password) return { problem: 'Leave the user name and password out of the address. The keys are public.' };
  const host = u.hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (forbidden(host) || host === 'localhost' || host.endsWith('.localhost')) return { problem: 'The WAF does not fetch keys from its own machine or from the settings service of a cloud. Enter the address under which the server can be reached in your network.' };
  return null;
}

module.exports = { ALGORITHMS, DEFAULT_ALGORITHMS, address, fits, readKeys };
