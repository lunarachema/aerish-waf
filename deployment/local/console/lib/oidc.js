'use strict';
// ---------------------------------------------------------------------------
// OpenID Connect sign-in: authorization code flow with PKCE.
//   begin()   -> { ok, url, state, nonce, verifier } or { ok: false, problem }
//   finish()  -> { ok, id, name, role, mapped } or { ok: false, problem, outside? }
//                outside: a real person, but not of the e-mail domains that may sign in
// The caller keeps state, nonce and verifier in a signed cookie of that one browser.
// `problem` is for the log and the audit trail, never for the page.
//
// The id token is believed only when its signature fits a key the issuer publishes, and
// issuer, audience, expiry and nonce are right. Only signatures with a public key are
// accepted: "none" and HMAC would let anybody make a token.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const http = require('http');
const https = require('https');
const { URL } = require('url');
const { lookup, refusal } = require('./cloud-addresses');
const { getSso, roleFrom } = require('./sso-config');

const TIMEOUT = Math.max(1000, parseInt(process.env.SSO_OIDC_TIMEOUT_MS, 10) || 6000);
const SKEW = 60; // seconds two clocks may differ
const CACHE_MS = 60 * 60 * 1000;
const MAX_ANSWER = 1024 * 1024;
const problem = (text) => ({ ok: false, problem: String(text).replace(/[^\x20-\x7e]/g, ' ').slice(0, 200) });
const random = (bytes) => crypto.randomBytes(bytes).toString('base64url');
const trim = (issuer) => String(issuer || '').replace(/\/+$/, '');

// Resolves with the parsed JSON object, rejects with a short reason.
function call(address, { method = 'GET', headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(address);
    const host = u.host;
    if (refusal(u.hostname)) { reject(refusal(u.hostname)); return; }
    const req = (u.protocol === 'http:' ? http : https).request(u, { method, lookup, headers: { Accept: 'application/json', ...headers } }, (res) => {
      const chunks = []; let size = 0;
      res.on('data', (c) => { size += c.length; if (size > MAX_ANSWER) req.destroy(new Error('answer too large')); else chunks.push(c); });
      res.on('end', () => {
        let v = null; try { v = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch (_) { /* reported below */ }
        if (res.statusCode === 200 && v && typeof v === 'object') return resolve(v);
        return reject(new Error(host + ' answered ' + res.statusCode + (v && typeof v.error === 'string' ? ' ' + v.error : '')));
      });
    });
    // For the whole exchange: a server that sends one byte at a time must not hold us.
    const timer = setTimeout(() => req.destroy(new Error('no answer in time')), TIMEOUT);
    req.on('close', () => clearTimeout(timer));
    req.on('error', (e) => reject(new Error(host + ': ' + (e.code || e.message))));
    req.end(body);
  });
}
const cache = new Map();
async function cached(address, fresh) {
  const hit = cache.get(address);
  if (hit && !fresh && Date.now() - hit.at < CACHE_MS) return hit.value;
  const value = await call(address);
  cache.clear(); cache.set(address, { at: Date.now(), value });
  return value;
}
let documents = { issuer: '', at: 0, value: null };
async function discover(issuer) {
  if (documents.issuer === issuer && Date.now() - documents.at < CACHE_MS) return documents.value;
  const d = await call(trim(issuer) + '/.well-known/openid-configuration');
  if (trim(d.issuer) !== trim(issuer)) throw new Error('the service calls itself ' + d.issuer);
  for (const k of ['authorization_endpoint', 'token_endpoint', 'jwks_uri']) if (!/^https?:\/\//.test(String(d[k]))) throw new Error('the service does not name its ' + k);
  documents = { issuer, at: Date.now(), value: d };
  return d;
}

const settings = () => getSso().oidc;
const enabled = () => { try { const c = settings(); return !!(c.enabled && c.issuer && c.client_id && c.redirect_uri); } catch (_) { return false; } };

async function begin() {
  try {
    const c = settings(); const d = await discover(c.issuer);
    const state = random(24); const nonce = random(24); const verifier = random(48);
    const url = new URL(d.authorization_endpoint);
    const query = {
      response_type: 'code', client_id: c.client_id, redirect_uri: c.redirect_uri, scope: c.scopes || 'openid', state, nonce,
      code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256',
    };
    for (const [k, v] of Object.entries(query)) url.searchParams.set(k, v);
    return { ok: true, url: url.href, state, nonce, verifier };
  } catch (e) { return problem(e.message); }
}

const ALGORITHMS = { RS256: 'RSA', RS384: 'RSA', RS512: 'RSA', ES256: 'P-256', ES384: 'P-384' };
function keyFor(keys, header) {
  const kind = ALGORITHMS[header.alg];
  const fit = keys.filter((k) => k && (k.kty === 'RSA' ? kind === 'RSA' : k.kty === 'EC' && k.crv === kind) && (!k.use || k.use === 'sig') && (!k.alg || k.alg === header.alg));
  if (header.kid) return fit.find((k) => k.kid === header.kid) || null;
  return fit.length === 1 ? fit[0] : null;
}
// Returns the claims or throws the reason.
async function checkToken(token, { client_id: client, issuer }, jwks, nonce) {
  const [head, body, sig, more] = String(token || '').split('.');
  if (!sig || more !== undefined) throw new Error('no id token');
  const header = JSON.parse(Buffer.from(head, 'base64url')); const claims = JSON.parse(Buffer.from(body, 'base64url'));
  if (!Object.prototype.hasOwnProperty.call(ALGORITHMS, header.alg)) throw new Error('signature type ' + header.alg + ' is not accepted');
  // A key that is not known yet: the service may have changed keys, so look once more.
  const jwk = keyFor((await cached(jwks)).keys || [], header) || keyFor((await cached(jwks, true)).keys || [], header);
  if (!jwk) throw new Error('the signing key is not published');
  const key = { key: crypto.createPublicKey({ key: jwk, format: 'jwk' }), dsaEncoding: 'ieee-p1363' };
  if (!crypto.verify('sha' + header.alg.slice(2), Buffer.from(head + '.' + body), key, Buffer.from(sig, 'base64url'))) throw new Error('the signature is wrong');
  const now = Date.now() / 1000; const audience = [].concat(claims.aud || []);
  if (trim(claims.iss) !== trim(issuer)) throw new Error('the token is from another issuer');
  if (!audience.includes(client) || (audience.length > 1 && claims.azp !== client) || (claims.azp && claims.azp !== client)) throw new Error('the token is for another application');
  if (!(claims.exp > now - SKEW)) throw new Error('the token has expired');
  if (claims.nbf > now + SKEW || claims.iat > now + SKEW) throw new Error('the token is from the future; check the clocks');
  if (!nonce || claims.nonce !== nonce) throw new Error('the token belongs to another sign-in');
  if (!claims.sub) throw new Error('the token names nobody');
  return claims;
}

async function finish({ code, error, nonce, verifier }) {
  if (error || !code) return problem('the service answered ' + (error || 'without a code'));
  try {
    const c = settings(); const d = await discover(c.issuer);
    const form = new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: c.redirect_uri, client_id: c.client_id, code_verifier: verifier });
    const headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
    if (c.client_secret) headers.Authorization = 'Basic ' + Buffer.from(encodeURIComponent(c.client_id) + ':' + encodeURIComponent(c.client_secret)).toString('base64');
    const answer = await call(d.token_endpoint, { method: 'POST', headers, body: form.toString() });
    const claims = await checkToken(answer.id_token, c, d.jwks_uri, nonce);
    // An address that nobody verified can be any text the person typed.
    const verified = claims.email_verified === true || claims.email_verified === 'true'; const domain = String(claims.email || '').toLowerCase().split('@').pop();
    if (c.allowed_domains.length && !(verified && c.allowed_domains.includes(domain))) return { ...problem(verified ? 'the e-mail domain is not allowed' : 'the service did not confirm the e-mail address'), outside: true };
    return { ok: true, id: trim(claims.iss) + ' ' + claims.sub, name: claims.preferred_username || claims.email || claims.sub, ...roleFrom(c.role_claim ? claims[c.role_claim] : null, c) };
  } catch (e) { return problem(e.message); }
}

module.exports = { begin, enabled, finish };
