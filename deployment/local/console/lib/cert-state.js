'use strict';
// ---------------------------------------------------------------------------
// What the Console remembers about certificates (certificates.json, Console only):
//
//   sites[domain]    the running or last request, see lib/acme.js
//   paused[ca]       no requests to this certificate authority before that time
//
// Facts about a certificate itself are always read from its files.
// ---------------------------------------------------------------------------
const fs = require('fs');
const path = require('path');
const { STORE } = require('./config');
const { jsonStore } = require('./json-store');

const FILE = path.join(path.dirname(STORE), 'certificates.json');
const store = jsonStore(FILE, {}, { secret: true, check: (v) => !!v && typeof v === 'object' && !Array.isArray(v) });
const shape = (v) => { for (const k of ['sites', 'paused']) if (!v[k]) v[k] = {}; return v; };

// Read for every site on every list, so the parsed file is kept while it is unchanged.
let cache = { sig: null, value: null };
function readState() {
  let sig = 'none';
  try { const s = fs.statSync(FILE); sig = s.ino + ':' + s.mtimeMs + ':' + s.size; } catch (_) { /* first start */ }
  if (cache.sig !== sig) cache = { sig, value: shape(store.read()) };
  return cache.value;
}
const updateState = (fn) => store.update((v) => { fn(shape(v)); });
const siteState = (domain) => readState().sites[domain] || {};
const setSiteState = (domain, patch) => updateState((v) => { v.sites[domain] = { ...v.sites[domain], ...patch }; });

module.exports = { readState, setSiteState, siteState, updateState };
