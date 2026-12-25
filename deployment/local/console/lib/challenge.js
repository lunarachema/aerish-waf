'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { hmac } = require('./auth');
const { clientIp } = require('./client-address');
const { b64url, b64urlDecode, parseCookies, readBody, sendJson } = require('./http');
const {
  CLG_COOKIE, CLG_TTL_MS, DP_HP_PREFIXES, DP_HP_SUFFIXES, DP_TOKEN_TTL_MS, POW_DIFFICULTY,
  POW_TTL_MS, PUBLIC_DIR,
} = require('./config');

// ---------------------------------------------------------------------------
// Browser Challenge (SafeLine-parity) - data-plane endpoints under /__aerish/
// ---------------------------------------------------------------------------
// The WAF (nginx `auth_request`) calls /__aerish/verify on every request to a
// challenge-enabled site. No valid clearance cookie => 401 => nginx serves the
// interstitial (/__aerish/challenge) which runs a browser proof-of-work, then
// POSTs to /__aerish/challenge/solve to earn a short-lived, HMAC-signed,
// IP-bound clearance cookie. These endpoints are PUBLIC by design (auth-exempt)
// and domain-separated from session tokens via distinct HMAC prefixes.

// Real client IP as seen by the WAF (passed as X-Aerish-CIP = $remote_addr, which
// is the true client IP thanks to PROXY protocol). Falls back to clientIp().
function challengeClientIp(req) {
  const h = req.headers && req.headers['x-aerish-cip'];
  const ip = String(h || '').trim();
  return ip || clientIp(req);
}
// Clearance cookie token = base64url(payload).hmac('clg:'+payload). IP-bound + exp.
function makeClearance(ip) {
  const payload = b64url(JSON.stringify({ ip: ip || '', exp: Date.now() + CLG_TTL_MS }));
  return payload + '.' + hmac('clg:' + payload);
}
function verifyClearance(token, ip) {
  if (!token || typeof token !== 'string' || token.indexOf('.') === -1) return false;
  const [payload, sig] = token.split('.');
  if (!payload || !sig) return false;
  const expected = hmac('clg:' + payload);
  const a = Buffer.from(sig), b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;
  let obj; try { obj = JSON.parse(b64urlDecode(payload).toString('utf8')); } catch (_) { return false; }
  if (!obj || typeof obj.exp !== 'number' || Date.now() > obj.exp) return false;
  if (obj.ip && ip && obj.ip !== ip) return false; // stolen-cookie replay across IPs
  return true;
}
// A PoW ticket is a signed { seed, difficulty, ip, exp } the client must solve by
// finding a nonce s.t. sha256(seed+':'+nonce) has `difficulty` leading zero hex.
function makePowTicket(ip) {
  const seed = crypto.randomBytes(16).toString('hex');
  const payload = b64url(JSON.stringify({ s: seed, d: POW_DIFFICULTY, ip: ip || '', exp: Date.now() + POW_TTL_MS }));
  return { seed, difficulty: POW_DIFFICULTY, token: payload + '.' + hmac('pow:' + payload) };
}
function verifyPowSolution(token, nonce, ip) {
  if (!token || typeof token !== 'string' || token.indexOf('.') === -1) return false;
  const [payload, sig] = token.split('.');
  if (!payload || !sig) return false;
  const expected = hmac('pow:' + payload);
  const a = Buffer.from(sig), b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;
  let obj; try { obj = JSON.parse(b64urlDecode(payload).toString('utf8')); } catch (_) { return false; }
  if (!obj || typeof obj.exp !== 'number' || Date.now() > obj.exp) return false;
  if (obj.ip && ip && obj.ip !== ip) return false;
  const digest = crypto.createHash('sha256').update(obj.s + ':' + String(nonce)).digest('hex');
  return digest.startsWith('0'.repeat(obj.d));
}

// ---------------------------------------------------------------------------
// Dynamic-protection challenge token (hardened deterrence, NOT encryption)
// ---------------------------------------------------------------------------
// The dynamic-protection layer (cdp.js, injected into protected HTML) now carries
// a signed, expiring, single-use token instead of relying only on a proof-of-JS
// cookie + a client-random honeypot name. The token binds:
//   n  - a random nonce (anti-replay: consumed once, then rejected)
//   hp - the honeypot field name we issued for THIS page (rotated per token so a
//        bot cannot hardcode a static field name; server verifies it stayed empty)
//   ip - the issuing client IP (best-effort stolen-token binding)
//   exp - short TTL (DP_TOKEN_TTL_MS)
// It is HMAC-signed with the app secret (domain-separated by the 'dp:' prefix, so
// it can never be confused with a session / clearance / PoW token). HONEST SCOPE:
// this is hardened deterrence + anti-replay, not SafeLine-grade frontend crypto.

// Anti-replay store: bounded in-memory Map of consumed nonces -> expiry. Single
// console node, so an in-memory store is correct here (no shared state needed);
// if this ever scales to multiple console replicas, back it with Redis. Bounded
// by DP_NONCE_MAX + a periodic TTL sweep so it can never grow unbounded.
const DP_NONCE_MAX = 50000;
const dpConsumedNonces = new Map(); // nonce -> expiry epoch ms
function dpNonceSeen(nonce) {
  const e = dpConsumedNonces.get(nonce);
  if (e === undefined) return false;
  if (Date.now() > e) { dpConsumedNonces.delete(nonce); return false; }
  return true;
}
function dpNonceConsume(nonce, exp) {
  // Hard cap: if we somehow blow past the bound, drop the oldest-inserted entry
  // (Map preserves insertion order) so memory stays bounded under a flood.
  if (dpConsumedNonces.size >= DP_NONCE_MAX) {
    const first = dpConsumedNonces.keys().next().value;
    if (first !== undefined) dpConsumedNonces.delete(first);
  }
  dpConsumedNonces.set(nonce, exp);
}
// Periodic sweep of expired nonces (mirrors the loginFails prune pattern).
setInterval(() => {
  const now = Date.now();
  for (const [n, e] of dpConsumedNonces) { if (now > e) dpConsumedNonces.delete(n); }
}, 60 * 1000).unref?.();

// Rotating honeypot field name, e.g. "account_confirm_7f3a". The random tail
// keeps it unique per token even when prefix/suffix collide.
function randHoneypotName() {
  const p = DP_HP_PREFIXES[crypto.randomInt(DP_HP_PREFIXES.length)];
  const s = DP_HP_SUFFIXES[crypto.randomInt(DP_HP_SUFFIXES.length)];
  return p + s + '_' + crypto.randomBytes(3).toString('hex');
}
// Issue a signed dynamic-protection token bound to { nonce, honeypot, ip, exp }.
function makeDpToken(ip) {
  const nonce = crypto.randomBytes(16).toString('hex');
  const hp = randHoneypotName();
  const payload = b64url(JSON.stringify({ n: nonce, hp, ip: ip || '', exp: Date.now() + DP_TOKEN_TTL_MS }));
  return { token: payload + '.' + hmac('dp:' + payload), honeypot: hp };
}
// Verify + CONSUME a dynamic-protection token. Returns { ok, honeypot } so the
// caller can check the honeypot field it names stayed empty. Rejects on: bad
// signature, expiry, IP mismatch, or a replayed nonce (single-use). On the first
// successful verify the nonce is recorded so a second submit with the same token
// is rejected. Fail-closed for THIS check, but the caller must fail-OPEN on any
// internal/parse error so a signing bug never locks out a real visitor.
function verifyDpToken(token, ip) {
  if (!token || typeof token !== 'string' || token.indexOf('.') === -1) return { ok: false, reason: 'malformed' };
  const [payload, sig] = token.split('.');
  if (!payload || !sig) return { ok: false, reason: 'malformed' };
  const expected = hmac('dp:' + payload);
  const a = Buffer.from(sig), b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return { ok: false, reason: 'bad-signature' };
  let obj; try { obj = JSON.parse(b64urlDecode(payload).toString('utf8')); } catch (_) { return { ok: false, reason: 'malformed' }; }
  if (!obj || typeof obj.exp !== 'number' || Date.now() > obj.exp) return { ok: false, reason: 'expired' };
  if (obj.ip && ip && obj.ip !== ip) return { ok: false, reason: 'ip-mismatch' };
  if (!obj.n || dpNonceSeen(obj.n)) return { ok: false, reason: 'replayed' };
  dpNonceConsume(obj.n, obj.exp); // single-use: burn it now
  return { ok: true, honeypot: obj.hp || '' };
}

// Cached template of the static cdp.js (read once; per-request rendering only
// string-substitutes into it, so we never re-hit disk on the hot path).
let _cdpTemplate = null;
function cdpTemplate() {
  if (_cdpTemplate == null) {
    try { _cdpTemplate = fs.readFileSync(path.join(PUBLIC_DIR, 'js', 'aerish-cdp.js'), 'utf8'); }
    catch (_) { _cdpTemplate = null; }
  }
  return _cdpTemplate;
}
// Render a per-request dynamic-protection script: inject the signed token + the
// rotated honeypot name, and apply LIGHT obfuscation (rotate the config global's
// name + wrap in a per-request closure keyed by a random seed). This is deterrence
// against trivial static analysis / hardcoded field-name bots - it is explicitly
// NOT real encryption and is not claimed to be unbreakable. The template itself
// reads its config from a well-known accessor we define per request, so a
// double-injection or a stale cached copy still degrades to the passive baseline.
function renderCdpScript(ip) {
  const tpl = cdpTemplate();
  if (tpl == null) return null;
  const t = makeDpToken(ip);
  // Per-request random identifiers so the wrapper isn't byte-identical each load.
  const g = '__ae' + crypto.randomBytes(4).toString('hex');   // rotating config global
  const k = crypto.randomBytes(4).toString('hex');            // rotating obfuscation key (deterrence only)
  const cfg = JSON.stringify({ t: t.token, hp: t.honeypot, k, v: 2 });
  // The config is exposed via a per-request global name; cdp.js resolves it by
  // scanning window for the freshest __ae* key, so the template stays generic.
  return [
    '/* Aerish dynamic protection - per-request wrapper (deterrence, not encryption). */',
    '(function(){try{window[' + JSON.stringify(g) + ']=' + cfg + ';}catch(e){}})();',
    tpl,
  ].join('\n');
}

// Runs in the visitor's browser (its text is put in the page), so it uses nothing from
// outside. The input is ASCII.
function sha256Hex(text) {
  var k = [], h = [], n = 2, i, t;
  function part(x) { return ((x - Math.floor(x)) * 4294967296) | 0; }
  for (; k.length < 64; n += 1) {
    for (i = 2; i * i <= n && n % i; i += 1);
    if (n === 2 || i * i > n) { if (h.length < 8) h.push(part(Math.pow(n, 1 / 2))); k.push(part(Math.pow(n, 1 / 3))); }
  }
  var words = [], bytes = text.length;
  for (i = 0; i < bytes; i += 1) words[i >> 2] |= text.charCodeAt(i) << (24 - (i % 4) * 8);
  words[bytes >> 2] |= 128 << (24 - (bytes % 4) * 8);
  var total = (((bytes + 8) >> 6) + 1) * 16;
  words[total - 1] = bytes * 8;
  function turn(x, b) { return (x >>> b) | (x << (32 - b)); }
  for (var from = 0; from < total; from += 16) {
    var w = [], v = h.slice();
    for (t = 0; t < 64; t += 1) {
      w[t] = t < 16 ? words[from + t] | 0 : (w[t - 16] + (turn(w[t - 15], 7) ^ turn(w[t - 15], 18) ^ (w[t - 15] >>> 3)) + w[t - 7] + (turn(w[t - 2], 17) ^ turn(w[t - 2], 19) ^ (w[t - 2] >>> 10))) | 0;
      var a = (v[7] + (turn(v[4], 6) ^ turn(v[4], 11) ^ turn(v[4], 25)) + ((v[4] & v[5]) ^ (~v[4] & v[6])) + k[t] + w[t]) | 0;
      var b = ((turn(v[0], 2) ^ turn(v[0], 13) ^ turn(v[0], 22)) + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]))) | 0;
      v = [(a + b) | 0, v[0], v[1], v[2], (v[3] + a) | 0, v[4], v[5], v[6]];
    }
    for (i = 0; i < 8; i += 1) h[i] = (h[i] + v[i]) | 0;
  }
  return h.map(function (x) { return ('0000000' + (x >>> 0).toString(16)).slice(-8); }).join('');
}

// The interstitial page. Self-contained (no external assets); brand-consistent
// with the block page. The hash is computed in plain JavaScript: crypto.subtle does
// not exist on a site without HTTPS, where every visitor would be stuck. POSTs the
// solution, then reloads the ORIGINAL url (the page is served in place of it, so
// a plain reload re-runs auth_request, now with the clearance cookie present).
function challengePageHtml(ticket) {
  const cfg = JSON.stringify({ token: ticket.token, seed: ticket.seed, difficulty: ticket.difficulty });
  return [
    '<!doctype html>',
    '<html lang="en"><head><meta charset="utf-8" />',
    '<meta name="viewport" content="width=device-width, initial-scale=1" />',
    '<meta name="robots" content="noindex" />',
    '<title>Aerish WAF - Checking your browser…</title>',
    '<style>',
    'html,body{height:100%;margin:0}',
    "body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;",
    'background:#0a0f16;color:#edf3fb;display:flex;align-items:center;justify-content:center;padding:24px}',
    '.card{max-width:520px;width:100%;background:#111827;border:1px solid #253247;border-radius:16px;',
    'padding:40px 36px;box-shadow:0 18px 44px rgba(0,0,0,.35);text-align:center}',
    '.logo{font-size:44px;line-height:1;margin-bottom:8px}',
    '.brand{font-size:14px;letter-spacing:.14em;text-transform:uppercase;color:#9aa7ba;margin-bottom:22px}',
    '.brand b{color:#edf3fb}',
    'h1{font-size:22px;margin:0 0 12px}',
    'p{color:#9aa7ba;font-size:14px;line-height:1.6;margin:0 0 22px}',
    '.spin{width:34px;height:34px;border:3px solid #253247;border-top-color:#4f8cff;border-radius:50%;',
    'margin:0 auto 20px;animation:s 0.9s linear infinite}',
    '@keyframes s{to{transform:rotate(360deg)}}',
    '.ref{font-size:12px;color:#64748b;border-top:1px solid #253247;padding-top:16px}',
    '.err{color:#ff6572;font-size:13px;margin-top:10px;min-height:1em}',
    '</style></head><body>',
    '<div class="card">',
    '<div class="logo">&#128737;&#65039;</div>',
    '<div class="brand"><b>Aerish</b> WAF</div>',
    '<div class="spin" id="spin"></div>',
    '<h1>Checking your browser…</h1>',
    '<p>This automatic check confirms you are human before you continue. It only takes a moment.</p>',
    '<div class="err" id="err"></div>',
    '<div class="ref">Protected by Aerish WAF</div>',
    '</div>',
    '<script>',
    '(function(){',
    '  var C=' + cfg + ';',
    '  var err=document.getElementById("err");',
    '  function fail(m){try{document.getElementById("spin").style.display="none";err.textContent=m;}catch(e){}}',
    '  ' + sha256Hex.toString(),
    '  function wait(){return new Promise(function(ok){setTimeout(ok,0);});}',
    '  async function solve(){',
    '    var target="0".repeat(C.difficulty), nonce=0, h;',
    '    for(;;){h=sha256Hex(C.seed+":"+nonce);if(h.slice(0,C.difficulty)===target)break;nonce++;if(nonce%2000===0)await wait();if(nonce>5000000){fail("Security check timed out. Please refresh.");return;}}',
    '    var r=await fetch("/__aerish/challenge/solve",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({token:C.token,nonce:nonce}),credentials:"same-origin"});',
    '    if(r.ok){location.reload();}else{fail("Verification failed. Please refresh to try again.");}',
    '  }',
    '  solve().catch(function(){fail("Security check error. Please refresh.");});',
    '})();',
    '</script>',
    '</body></html>',
  ].join('\n') + '\n';
}

// Dispatch the public /__aerish/* data-plane endpoints. Returns true if handled.
// MUST run BEFORE the console's auth gate (these are visitor-facing, not admin).
async function handleAerishEndpoints(req, res, pathname, method) {
  if (pathname === '/__aerish/cdp.js' && method === 'GET') {
    // Per-request rendered script: carries a fresh signed, single-use token +
    // rotated honeypot name + light obfuscation. Because each response embeds a
    // unique single-use token it MUST NOT be cached. Fail-open: if rendering fails
    // for any reason, fall back to the passive static file (never 5xx a visitor).
    let body = null;
    try { body = renderCdpScript(challengeClientIp(req)); } catch (_) { body = null; }
    if (body != null) {
      const buf = Buffer.from(body, 'utf8');
      res.writeHead(200, {
        'Content-Type': 'application/javascript; charset=utf-8',
        'Content-Length': buf.length,
        'Cache-Control': 'no-store',
      });
      res.end(buf);
      return true;
    }
    // Fallback: serve the static (passive) script directly.
    const file = path.join(PUBLIC_DIR, 'js', 'aerish-cdp.js');
    return fs.readFile(file, (err, data) => {
      if (err) { res.writeHead(404); return res.end('not found'); }
      res.writeHead(200, {
        'Content-Type': 'application/javascript; charset=utf-8',
        'Content-Length': data.length,
        'Cache-Control': 'no-store',
      });
      res.end(data);
    }), true;
  }
  if (pathname === '/__aerish/cdp/report' && method === 'POST') {
    // Best-effort telemetry sink. Read + drop (MVP): never block, never error.
    try { await readBody(req); } catch (_) {}
    res.writeHead(204); res.end(); return true;
  }
  if (pathname === '/__aerish/cdp/verify' && method === 'POST') {
    // Form-submit trap check: cdp.js POSTs the signed token it was issued plus the
    // value of the honeypot field that token named. We verify (signature + expiry +
    // IP + single-use nonce) and confirm the honeypot stayed empty. This is advisory
    // telemetry today (the response is not a hard gate); it hardens detection and
    // proves the client held a genuine, unexpired, non-replayed token. Fail-open:
    // any internal/parse error resolves to a benign 204 so real users are never
    // blocked by a signing/parsing bug.
    let body = {};
    try { body = JSON.parse((await readBody(req)) || '{}'); } catch (_) { res.writeHead(204); res.end(); return true; }
    try {
      const ip = challengeClientIp(req);
      const v = verifyDpToken(body.t, ip);
      // hpFilled: the honeypot field this token named came back non-empty => a bot
      // that blindly filled every field. tripped: token invalid/expired/replayed.
      const hpFilled = v.ok && body.hp != null && String(body.hp).length > 0;
      const tripped = !v.ok || hpFilled;
      // Advisory today: the response is a signal (ok=false => likely automated),
      // not a hard block. Downstream scoring / alerting can consume it later; we
      // keep this endpoint dependency-free (like /cdp/report) so it never errors.
      return sendJson(res, 200, { ok: !tripped }), true;
    } catch (_) {
      res.writeHead(204); res.end(); return true; // fail-open
    }
  }
  if (pathname === '/__aerish/verify' && method === 'GET') {
    // auth_request target. 2xx = allow, 401 = challenge.
    const ip = challengeClientIp(req);
    const c = parseCookies(req);
    if (verifyClearance(c[CLG_COOKIE], ip)) { res.writeHead(204); res.end(); return true; }
    res.writeHead(401); res.end(); return true;
  }
  if (pathname === '/__aerish/challenge' && method === 'GET') {
    const ip = challengeClientIp(req);
    const html = challengePageHtml(makePowTicket(ip));
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      // Served as the interstitial for a blocked request; keep it uncacheable.
      'X-Aerish-Challenge': '1',
    });
    res.end(html); return true;
  }
  if (pathname === '/__aerish/challenge/solve' && method === 'POST') {
    const ip = challengeClientIp(req);
    let body = {};
    try { body = JSON.parse((await readBody(req)) || '{}'); } catch (_) { return sendJson(res, 400, { ok: false }), true; }
    if (!verifyPowSolution(body.token, body.nonce, ip)) return sendJson(res, 403, { ok: false, error: 'bad solution' }), true;
    const secure = String((req.headers && req.headers['x-forwarded-proto']) || '').toLowerCase() === 'https';
    const cookie = CLG_COOKIE + '=' + makeClearance(ip) +
      '; Path=/; Max-Age=' + Math.floor(CLG_TTL_MS / 1000) + '; HttpOnly; SameSite=Lax' + (secure ? '; Secure' : '');
    res.writeHead(200, { 'Content-Type': 'application/json', 'Set-Cookie': cookie, 'Cache-Control': 'no-store' });
    res.end(JSON.stringify({ ok: true })); return true;
  }
  return false;
}

module.exports = {
  sha256Hex, // for the test
  handleAerishEndpoints,
};
