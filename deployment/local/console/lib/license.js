'use strict';
// ---------------------------------------------------------------------------
// The licence of this installation. Checked offline: a signed text, no phone call home.
//
//   AERISH-LICENSE-1.<payload>.<signature>     Ed25519 over "AERISH-LICENSE-1.<payload>"
//   payload (base64url JSON): { id, customer, edition, sites, valid_until, features, issued_at }
//     sites: 0 = no limit;  valid_until: "YYYY-MM-DD", the last valid day
//
// The licence never stops traffic, protection, sign-in, export or removal of anything.
// Expired, missing or exceeded means: a notice, and after 30 days no new sites.
// Without a public key (AERISH_LICENSE_PUBKEY, or license.pub in the image) licensing is
// off and nothing about it is shown. tools/license/ creates keys and licences.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { STORE } = require('./config');
const { fail } = require('./fail');
const { jsonStore } = require('./json-store');
const { loadStore } = require('./store');

const DAY = 24 * 60 * 60 * 1000;
const GRACE_DAYS = 30;
const PREFIX = 'AERISH-LICENSE-1';
const store = jsonStore(path.join(path.dirname(STORE), 'license.json'), {}, { secret: true, check: (v) => !!v && typeof v === 'object' && !Array.isArray(v) });

// PEM, or the 32 bytes of the key in base64.
function parsePublicKey(text) {
  const s = String(text || '').trim();
  if (!s) return null;
  if (s.includes('BEGIN')) return crypto.createPublicKey(s);
  const raw = Buffer.from(s, 'base64');
  if (raw.length !== 32) throw new Error('not an Ed25519 public key');
  return crypto.createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), raw]), format: 'der', type: 'spki' });
}
let publicKey = null;
try {
  let text = process.env.AERISH_LICENSE_PUBKEY || '';
  if (!text) { try { text = fs.readFileSync(path.join(__dirname, '..', 'license.pub'), 'utf8'); } catch (_) { /* licensing is off */ } }
  publicKey = parsePublicKey(text);
} catch (e) { console.error('[aerish-console] the licence key of this installation cannot be read, so licensing is off: ' + e.message); }

const enabled = () => !!publicKey;

// The checked payload, or an error with a sentence for the person who pasted it.
function parseLicense(text) {
  const bad = (sentence, code) => { throw fail(400, sentence, null, { field: 'key', code }); };
  const s = String(text || '').replace(/\s+/g, '');
  const [prefix, payload, signature, more] = s.split('.');
  if (prefix !== PREFIX || !payload || !signature || more !== undefined || s.length > 8000) bad('This is not an Aerish licence. It starts with AERISH-LICENSE-1.', 'not_a_license');
  if (!crypto.verify(null, Buffer.from(prefix + '.' + payload), publicKey, Buffer.from(signature, 'base64url'))) bad('This licence was changed or is meant for another product. Copy the whole text again.', 'bad_signature');
  let v; try { v = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')); } catch (_) { v = null; }
  if (!v || typeof v.customer !== 'string' || !Number.isInteger(v.sites) || v.sites < 0 || !/^\d{4}-\d{2}-\d{2}$/.test(v.valid_until || '')) bad('This licence is incomplete. Ask your supplier for a new one.', 'incomplete');
  return { id: String(v.id || ''), customer: v.customer, edition: String(v.edition || ''), sites: v.sites, valid_until: v.valid_until, features: Array.isArray(v.features) ? v.features.map(String) : [], issued_at: v.issued_at || null };
}

// { enabled, state, license, sites_used, days_left, grace_until, clock_back, blocks_new_sites }
//   state   none | valid | expiring | expired | exceeded | invalid
function licenseStatus(now = Date.now(), used = loadStore().length) {
  if (!enabled()) return { enabled: false };
  const saved = store.read();
  // A clock that was set back does not make a licence valid again; the notice says so.
  const seen = Date.parse(saved.last_seen || '') || 0;
  const clockBack = now < seen - DAY;
  const time = Math.max(now, seen);
  let license = null; let state = 'none';
  if (saved.key) { try { license = parseLicense(saved.key); state = 'valid'; } catch (_) { state = 'invalid'; } }
  let since = Date.parse(saved.first_seen || '') || time; let days = null;
  if (license) {
    const end = Date.parse(license.valid_until + 'T23:59:59Z');
    days = Math.floor((end - time) / DAY);
    if (time > end) { state = 'expired'; since = end; } else if (license.sites && used > license.sites) { state = 'exceeded'; since = Date.parse(saved.over_since || '') || time; } else if (days <= 30) state = 'expiring';
  }
  const problem = !['valid', 'expiring'].includes(state);
  const until = problem ? since + GRACE_DAYS * DAY : null;
  return {
    enabled: true, key_set: !!saved.key, state, license, sites_used: used, days_left: days, clock_back: clockBack,
    grace_until: until ? new Date(until).toISOString() : null, blocks_new_sites: problem && time > until,
  };
}

// Called with the number of sites there are now, before one more is added.
function checkNewSite(count) {
  if (!enabled()) return;
  const s = licenseStatus(Date.now(), count + 1);
  if (!s.blocks_new_sites) return;
  if (s.state === 'exceeded') throw fail(403, 'Your licence covers {n} sites. Existing sites stay protected. To add another one, extend the licence.', { n: s.license.sites }, { code: 'license' });
  throw fail(403, 'There is no valid licence, so no new sites can be added. Existing sites stay protected.', null, { code: 'license' });
}

const install = (text) => {
  const license = parseLicense(text);
  return store.update((v) => { v.key = String(text).replace(/\s+/g, ''); v.installed_at = new Date().toISOString(); }).then(() => license);
};
const remove = () => store.update((v) => { delete v.key; delete v.installed_at; });

// Daily: remember when this installation and an exceeded limit were first seen.
async function note(now = Date.now()) {
  if (!enabled()) return;
  await store.update((v) => {
    if (!v.first_seen) v.first_seen = new Date(now).toISOString();
    if (!(Date.parse(v.last_seen || '') > now)) v.last_seen = new Date(now).toISOString();
    let limit = 0; try { limit = v.key ? parseLicense(v.key).sites : 0; } catch (_) { /* shown as invalid */ }
    if (limit && loadStore().length > limit) v.over_since = v.over_since || new Date(now).toISOString(); else delete v.over_since;
  });
}

module.exports = { checkNewSite, enabled, install, licenseStatus, note, parseLicense, parsePublicKey, remove };
