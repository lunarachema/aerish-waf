'use strict';
// Finds secrets in stored settings. Used where data leaves the installation without
// encryption: a backup without a passphrase and the support bundle.
//
// A field is secret because of its NAME (smtp.pass, client_secret, bot_token...), so a
// setting added later is covered as long as it is named like one. `also` adds names that
// are only secret in one store (a webhook address is a password in disguise).
const SECRET_NAME = /(^|_)(pass|passwd|password|passphrase|secret|token|hash|salt|credential|credentials|bearer|api_?key|(private|signing|hmac|shared|client|access|control|secret)_key|key_pem|recovery_codes)$/;
const PRIVATE_KEY = /-----BEGIN [A-Z ]*PRIVATE KEY-----/;
const LOGIN_IN_URL = /(\b[a-z][a-z0-9+.-]*:\/\/)[^/\s@"']+@/gi; // https://user:password@host

const snake = (name) => String(name).replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/-/g, '_').toLowerCase();
const empty = (v) => v === '' || v === null || v === undefined || typeof v === 'boolean' || typeof v === 'number' ||
  (typeof v === 'object' && !Object.keys(v).length);

// redact(value, { also }) -> { value: copy without secrets, removed: ['channels.smtp.pass'], secrets: [string] }
function redact(value, { also = [] } = {}) {
  const extra = new Set(also);
  const removed = []; const secrets = [];
  const collect = (v) => { if (typeof v === 'string') { if (v) secrets.push(v); } else if (v && typeof v === 'object') Object.values(v).forEach(collect); };
  const walk = (v, path, name) => {
    if (name !== null && !empty(v) && (SECRET_NAME.test(snake(name)) || extra.has(name))) {
      removed.push(path); collect(v);
      if (typeof v === 'string') return '';
      return Array.isArray(v) ? [] : {};
    }
    if (typeof v === 'string') {
      if (PRIVATE_KEY.test(v)) { removed.push(path); secrets.push(v); return ''; }
      return v.replace(LOGIN_IN_URL, (whole, scheme) => { removed.push(path); secrets.push(whole.slice(scheme.length, -1)); return scheme; });
    }
    if (Array.isArray(v)) return v.map((x, i) => walk(x, path + '[' + i + ']', null));
    if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x, path ? path + '.' + k : k, k)]));
    return v;
  };
  return { value: walk(value, '', null), removed, secrets };
}

module.exports = { redact };
