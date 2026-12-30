'use strict';
// ---------------------------------------------------------------------------
// Keys in addresses: "https://login.test/check?key=...". The service of an external sign-in and
// the keys of signed tokens are often asked that way, so what stands behind the question mark is
// a secret: it is not shown to viewers, and not in a backup without a passphrase or in the
// support file. What the engine fills in itself (?rd=$scheme://$host$request_uri) is none.
// ---------------------------------------------------------------------------
const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const VARIABLE = /\$(?:\{\w+\}|\w+)/g;
const filledIn = (v) => v.includes('$') && /^(https?)?(:|\/|%3a|%2f)*$/i.test(v.replace(VARIABLE, ''));

// `name` is the setting the address belongs to; only the sign-in has variables.
function withoutKeys(name, address, word) {
  return address.replace(/([?&])([^&#]+)/g, (whole, sign, part) => {
    const n = part.indexOf('=') + 1; const value = part.slice(n);
    return !value || (name !== 'jwks_url' && filledIn(value)) ? whole : sign + part.slice(0, n) + word;
  });
}

// fn(name, address, path) gives what takes the place of an address.
function walk(v, fn, path, name, above) {
  if (typeof v === 'string') return name === 'jwks_url' || (above === 'external' && (name === 'url' || name === 'signin')) ? fn(name, v, path) : v;
  if (Array.isArray(v)) return v.map((x, i) => walk(x, fn, path + '[' + i + ']', '', name));
  if (!isObject(v)) return v;
  // One side of a difference is called "before" or "after"; `path` or `field` says what it is.
  const parts = 'before' in v || 'after' in v ? String(v.path || v.field || '').split('.') : null;
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, parts ? walk(x, fn, path, parts.at(-1), parts.at(-2) || '') : walk(x, fn, path ? path + '.' + k : k, k, name)]));
}
// Only the two settings with such addresses: the description of an API can be large.
function inSite(site, fn) {
  if (!isObject(site)) return site;
  const jwt = (site.api_security || {}).jwt; const out = { ...site };
  if (Array.isArray(site.routes)) out.routes = walk(site.routes, fn, 'routes', '', '');
  if (isObject(jwt)) out.api_security = { ...site.api_security, jwt: walk(jwt, fn, 'api_security.jwt', 'jwt', '') };
  return out;
}

const REMOVED = '[removed]';
const hide = (name, address) => withoutKeys(name, address, REMOVED);
// For people who may look and not change.
const hiddenInSite = (site) => inSite(site, hide);
const hidden = (v) => walk(v, hide, '', '', ''); // differences and other pieces of a site

// For a readable backup: { value, removed: [path] }.
function emptiedAddresses(site) {
  const removed = [];
  const value = inSite(site, (name, address, path) => { const r = withoutKeys(name, address, ''); if (r !== address) removed.push(path); return r; });
  return removed.length ? { value, removed } : { value: site, removed };
}
// The way back: the same address of this server still has its key. without: the ones that have none.
function refilledAddresses(site, here) {
  const known = new Map(); const without = [];
  inSite(here, (name, address) => { known.set(name + ' ' + withoutKeys(name, address, ''), address); return address; });
  const value = inSite(site, (name, address) => {
    if (!/[?&]([^=&#]*=)?(?=[&#]|$)/.test(address)) return address;
    const found = known.get(name + ' ' + address); if (found) return found;
    without.push(address.slice(0, 200)); return address;
  });
  return { value, without };
}

module.exports = { emptiedAddresses, hidden, hiddenInSite, refilledAddresses };
