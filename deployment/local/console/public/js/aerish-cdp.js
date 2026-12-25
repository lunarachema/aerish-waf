/*
 * aerish-cdp.js - Aerish WAF "Dynamic Protection" (client-side).
 *
 * WHAT IT IS
 *   A tiny, self-contained browser script that proves a real browser executed
 *   JS, and passively looks for cheap signs of automation (headless Chrome,
 *   Selenium/ChromeDriver, PhantomJS, Nightmare, etc.). It is the MVP analog of
 *   SafeLine's "dynamic protection" / anti-bot layer.
 *
 * HOW IT GETS HERE
 *   The WAF (nginx) injects it into protected HTML responses via `sub_filter`,
 *   inserting `<script src="/__aerish/cdp.js" defer></script>` right before the
 *   closing </head>. The host page never asks for it and never depends on it.
 *
 * WHAT IT DOES
 *   1. Sets a proof-of-JS cookie (`__aerish_js`). Bots that never run JS can
 *      never set it, so the WAF can require/score it upstream.
 *   2. Runs a handful of passive, client-observable automation heuristics and
 *      ships the score to a first-party beacon (`/__aerish/cdp/report`).
 *   3. Drops an invisible honeypot field into forms. The field NAME is issued by
 *      the server per page (rotated), carried in a signed token; on submit we echo
 *      the token + honeypot value to `/__aerish/cdp/verify` for a signed, single-
 *      use, expiring check (anti-replay + rotating-honeypot). Falls back to a
 *      client-random honeypot name when no server token was injected.
 *
 * HOW THE TOKEN GETS HERE
 *   When dynamic protection is enabled the console serves this script per-request
 *   (not as a static file) with a tiny wrapper that sets `window.__ae<rand> =
 *   { t: <signed token>, hp: <honeypot name>, ... }`. We locate the freshest such
 *   global at runtime. If none is present (cached copy / static fallback) we
 *   degrade gracefully to the passive baseline. This is LIGHT obfuscation +
 *   hardened deterrence, NOT SafeLine-grade frontend encryption - do not treat the
 *   token or the wrapper as unbreakable.
 *
 * HONEST SCOPE
 *   This is DEFENSE-IN-DEPTH, not a hard gate. Every signal here is spoofable by
 *   a determined attacker, and the score is advisory - the server decides what to
 *   do with it. It is a deliberate subset of SafeLine's full frontend-encryption
 *   dynamic protection; the token/obfuscation here is deterrence, not real crypto.
 *
 * PRIME DIRECTIVE
 *   It must NEVER break the host page. Everything runs in try/catch and fails
 *   silently. It must never throw, never block rendering, and never interfere
 *   with the page's own JavaScript or real form submissions.
 */
(function () {
  'use strict';

  // Idempotent: if a previous copy already ran, do nothing. Guarding early also
  // means a double-injection (e.g. sub_filter on a cached fragment) is harmless.
  try {
    if (window.__aerishCDP) return;
  } catch (_) {
    // If we can't even read `window`, there is nothing useful we can do.
    return;
  }

  var VERSION = '2';
  var COOKIE_NAME = '__aerish_js';
  var COOKIE_MAX_AGE = 1800; // seconds (30 min) - short-lived proof, re-issued per page.
  var BEACON_URL = '/__aerish/cdp/report';
  var VERIFY_URL = '/__aerish/cdp/verify';
  // Classification threshold: at/above this the client considers the visitor
  // "likely automated". Kept conservative so honest browsers never trip it.
  var SCORE_THRESHOLD = 3;

  // --- server-issued dynamic-protection config (signed token + honeypot name) --
  //
  // When dynamic protection is enabled, the console renders this script per-request
  // with a wrapper that sets window.__ae<rand> = { t, hp, k, v }. We pick the
  // freshest such global. If none exists (static/cached fallback) DP === null and
  // we degrade to the passive baseline (client-random honeypot, no verify POST).
  // Fully guarded: any failure here leaves DP null and never breaks the page.
  var DP = null;
  try {
    var keys = Object.getOwnPropertyNames(window);
    for (var di = keys.length - 1; di >= 0; di--) {
      var kk = keys[di];
      if (kk.indexOf('__ae') === 0 && kk.length > 4) {
        var cand = window[kk];
        if (cand && typeof cand === 'object' && typeof cand.t === 'string' && cand.hp) {
          DP = cand;
          break;
        }
      }
    }
  } catch (_) {
    DP = null;
  }

  // --- helpers -------------------------------------------------------------

  // Short random base36 token, e.g. "k3f9a1zq". Uses crypto when available and
  // falls back to Math.random - this is a liveness proof, not a secret.
  function randToken() {
    try {
      var buf = new Uint32Array(2);
      if (window.crypto && window.crypto.getRandomValues) {
        window.crypto.getRandomValues(buf);
        return (buf[0].toString(36) + buf[1].toString(36)).slice(0, 12);
      }
    } catch (_) {
      // fall through to Math.random
    }
    return (Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2)).slice(0, 12);
  }

  // --- passive automation heuristics ---------------------------------------
  //
  // Each check is isolated in its own try/catch and pushes a small integer weight
  // onto `score` plus a human-readable tag onto `reasons`. A single failing check
  // must never stop the others from running. Weights are intentionally small so
  // no single weak signal can flip the classification on its own.

  var score = 0;
  var reasons = [];

  function flag(points, reason) {
    score += points;
    reasons.push(reason);
  }

  // 1. The honest, standards-blessed signal: navigator.webdriver.
  try {
    if (navigator.webdriver === true) flag(3, 'navigator.webdriver');
  } catch (_) {}

  // navigator.__proto__.webdriver - some drivers define it on the prototype.
  try {
    var proto = Object.getPrototypeOf(navigator);
    if (proto && proto.webdriver === true) flag(2, 'proto.webdriver');
  } catch (_) {}

  // 2. User-agent cues. Be conservative: only strings that are almost never seen
  //    on a genuine end-user browser. (Electron/JSDOM appear in legit apps, so we
  //    weight them low and only when they look out of place.)
  try {
    var ua = String(navigator.userAgent || '');
    if (/HeadlessChrome/i.test(ua)) flag(4, 'ua:HeadlessChrome');
    if (/PhantomJS/i.test(ua)) flag(4, 'ua:PhantomJS');
    if (/\bjsdom\b/i.test(ua)) flag(3, 'ua:jsdom');
    if (/Electron/i.test(ua)) flag(1, 'ua:Electron'); // weak: real Electron apps exist.
    if (ua === '') flag(2, 'ua:empty');
  } catch (_) {}

  // 3. Known automation globals. Presence of any of these is a strong tell.
  try {
    if (window._phantom) flag(4, 'global:_phantom');
    if (window.callPhantom) flag(4, 'global:callPhantom');
    if (window.__nightmare) flag(4, 'global:__nightmare');
    if (window.domAutomation || window.domAutomationController) flag(4, 'global:domAutomation');
    if (window.__selenium_unwrapped || window.__webdriver_evaluate || window.__driver_evaluate) {
      flag(4, 'global:selenium');
    }
  } catch (_) {}

  // ChromeDriver injects $cdc_... keys onto document (and sometimes window).
  try {
    var scanForCdc = function (obj) {
      var keys = Object.getOwnPropertyNames(obj);
      for (var i = 0; i < keys.length; i++) {
        if (keys[i].indexOf('$cdc_') === 0 || keys[i].indexOf('cdc_') === 0) return true;
      }
      return false;
    };
    if (scanForCdc(document) || scanForCdc(window)) flag(4, 'cdc:chromedriver');
  } catch (_) {}

  // 4. Missing / implausible browser surface. Individually weak, so weighted low.
  try {
    if (!navigator.languages || navigator.languages.length === 0) flag(2, 'no-languages');
  } catch (_) {}

  try {
    // plugins.length === 0 is normal on mobile, so only flag it on a desktop UA.
    var uaMobile = /Mobi|Android|iPhone|iPad|iPod/i.test(navigator.userAgent || '');
    if (!uaMobile && navigator.plugins && navigator.plugins.length === 0) flag(1, 'no-plugins-desktop');
  } catch (_) {}

  try {
    // window.chrome should exist on a Chrome/Chromium UA. Very weak - many real
    // setups strip it - so it only nudges the score.
    var isChromeUA = /Chrome\//.test(navigator.userAgent || '') && !/Edg\/|OPR\//.test(navigator.userAgent || '');
    if (isChromeUA && !window.chrome) flag(1, 'no-window-chrome');
  } catch (_) {}

  // 5. Zero-dimension screen / viewport - classic headless default.
  try {
    if (window.outerWidth === 0 || window.outerHeight === 0) flag(2, 'zero-outer-size');
    if (screen && (screen.width === 0 || screen.height === 0)) flag(2, 'zero-screen-size');
  } catch (_) {}

  // 6. Permissions API inconsistency (OPTIONAL, async, fully guarded). Headless
  //    Chrome historically reported Notification.permission === 'denied' while the
  //    Permissions API said 'prompt'. This resolves after the initial score/beacon,
  //    so it only annotates window.__aerishCDP for later inspection - it does not
  //    (and cannot) retro-actively change the beacon we already sent.
  try {
    if (navigator.permissions && navigator.permissions.query && typeof Notification !== 'undefined') {
      navigator.permissions.query({ name: 'notifications' }).then(function (status) {
        try {
          if (Notification.permission === 'denied' && status && status.state === 'prompt') {
            if (window.__aerishCDP) {
              window.__aerishCDP.reasons.push('permissions-mismatch');
            }
          }
        } catch (_) {}
      }).catch(function () {});
    }
  } catch (_) {}

  var automated = score >= SCORE_THRESHOLD;

  // --- proof-of-JS cookie ---------------------------------------------------
  //
  // A bot that never executes JS can never produce this cookie. We keep it short
  // and short-lived; the WAF/server side decides how much to trust it.
  var token = randToken();
  try {
    var secure = '';
    if (location.protocol === 'https:') secure = '; Secure';
    document.cookie =
      COOKIE_NAME + '=' + token +
      '; path=/; max-age=' + COOKIE_MAX_AGE +
      '; SameSite=Lax' + secure;
  } catch (_) {}

  // --- publish result on window --------------------------------------------
  try {
    window.__aerishCDP = {
      version: VERSION,
      score: score,
      reasons: reasons,
      dp: !!DP, // whether a server-issued signed token was present this load
      ts: Date.now(),
    };
  } catch (_) {}

  // --- best-effort beacon ---------------------------------------------------
  //
  // Non-blocking, fire-and-forget. sendBeacon is ideal (survives page unload);
  // we fall back to keepalive fetch. Either way, we never throw and never wait.
  function sendBeacon(extra) {
    try {
      var payload = {
        v: VERSION,
        score: score,
        automated: automated,
        reasons: reasons,
        ua: navigator.userAgent,
        path: location.pathname,
      };
      if (extra) {
        for (var k in extra) {
          if (Object.prototype.hasOwnProperty.call(extra, k)) payload[k] = extra[k];
        }
      }
      var body = JSON.stringify(payload);
      if (navigator.sendBeacon) {
        // Blob keeps the Content-Type as application/json for the server.
        var blob = new Blob([body], { type: 'application/json' });
        navigator.sendBeacon(BEACON_URL, blob);
        return;
      }
      if (window.fetch) {
        fetch(BEACON_URL, {
          method: 'POST',
          keepalive: true,
          headers: { 'Content-Type': 'application/json' },
          body: body,
        }).catch(function () {});
      }
    } catch (_) {
      // Reporting is best-effort; swallow everything.
    }
  }

  sendBeacon();

  // --- rotating invisible honeypot ------------------------------------------
  //
  // After the DOM is ready, drop a visually-hidden input into each existing form.
  // Real users never see or fill it; naive bots that blindly fill every field
  // will. When the server injected a signed token (DP), the honeypot field NAME
  // is the server-issued (rotated) name so a bot can't hardcode a static one; on
  // submit we echo the token + honeypot value to /cdp/verify for a signed, single-
  // use, expiring server-side check (anti-replay). Without DP we fall back to a
  // client-random name and the passive report beacon. We NEVER preventDefault or
  // block the submit - a failure here is a no-op and the real form submits normally.
  function verify(honeypotValue, path) {
    try {
      if (!DP || !DP.t) return;
      var body = JSON.stringify({ t: DP.t, hp: honeypotValue || '', path: path || location.pathname });
      // Fire-and-forget; the verify result is advisory, so we don't await it.
      if (window.fetch) {
        fetch(VERIFY_URL, {
          method: 'POST',
          keepalive: true,
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: body,
        }).catch(function () {});
      } else if (navigator.sendBeacon) {
        navigator.sendBeacon(VERIFY_URL, new Blob([body], { type: 'application/json' }));
      }
    } catch (_) {}
  }

  function installHoneypots() {
    try {
      var forms = document.getElementsByTagName('form');
      for (var i = 0; i < forms.length; i++) {
        (function (form) {
          try {
            // Prefer the server-issued rotated name; else a client-random one.
            var name = (DP && DP.hp) ? String(DP.hp) : ('aerish_hp_' + randToken());
            var input = document.createElement('input');
            input.type = 'text';
            input.name = name;
            input.value = '';
            input.tabIndex = -1;
            input.setAttribute('autocomplete', 'off');
            input.setAttribute('aria-hidden', 'true');
            // Offscreen rather than display:none - some bots skip hidden fields.
            input.style.cssText =
              'position:absolute!important;left:-9999px!important;top:-9999px!important;' +
              'width:1px!important;height:1px!important;opacity:0!important;' +
              'pointer-events:none!important;';
            form.appendChild(input);

            form.addEventListener('submit', function () {
              try {
                var tripped = !!(input.value && input.value.length > 0);
                if (tripped) sendBeacon({ automated: true, honeypot: name });
                // Signed single-use verify: proves the client held a genuine,
                // unexpired, non-replayed token; server also re-checks the honeypot.
                verify(input.value || '', location.pathname);
              } catch (_) {}
              // Deliberately no preventDefault - the real form must submit normally.
            }, true);
          } catch (_) {}
        })(forms[i]);
      }
    } catch (_) {}
  }

  try {
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', installHoneypots, { once: true });
    } else {
      installHoneypots();
    }
  } catch (_) {
    // If we can't schedule it, skip the honeypot entirely - it's optional.
  }
})();
