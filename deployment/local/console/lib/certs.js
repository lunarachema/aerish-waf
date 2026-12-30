'use strict';
// ---------------------------------------------------------------------------
// Certificates as the rest of the Console sees them.
//
//   certInfo(site)          what this site (object or domain) shows its visitors
//   listCertificates()      every folder in the store, and sites that have none
//   readPair, selfSignedPair, readPkcs12     lib/cert-pem.js
//   hasCert, replaceCert, certPaths          lib/cert-files.js
//   afterSitesChanged(before, after)         starts requests in the background
//
// Everything is read from the files, and parsed again only when they change. No process
// is started and nothing is written here.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { CERTS_DIR } = require('./config');
const files = require('./cert-files');
const pem = require('./cert-pem');
const { loadStore } = require('./store');

const { certPaths, folderOf, hasCert, replaceCert, servingPaths, wildcardOf } = files;

// ---- One folder -----------------------------------------------------------
const cache = new Map(); // folder path -> { sig, value }
function signature(p) {
  return [p.cert, p.key, p.source].map((f) => { try { const s = fs.statSync(f); return s.ino + ':' + s.mtimeMs + ':' + s.size; } catch (e) { return e.code; } }).join('|');
}
function parseFolder(p) {
  const out = { exists: fs.existsSync(p.cert) || fs.existsSync(p.key), error: null, chain: null, note: {}, updated_at: null };
  if (!out.exists) return out;
  try {
    const chain = pem.parsePem(fs.readFileSync(p.cert, 'utf8'));
    if (!chain.length) throw new Error('no certificate');
    out.chain = pem.describe(chain); out.updated_at = fs.statSync(p.cert).mtime.toISOString();
    out.key_type = chain[0].publicKey.asymmetricKeyType;
    let key; try { key = crypto.createPrivateKey(fs.readFileSync(p.key)); } catch (_) { out.error = 'The private key is missing or cannot be read. Install this certificate again.'; }
    if (key && !chain[0].checkPrivateKey(key)) out.error = 'The private key does not belong to the certificate. Install this certificate again.';
  } catch (_) { out.error = 'The certificate file is missing or damaged. Install this certificate again.'; }
  try { const n = JSON.parse(fs.readFileSync(p.source, 'utf8')); if (out.chain && n.fingerprint === out.chain.fingerprint_sha256) out.note = n; } catch (_) { /* installed by hand or by an older version */ }
  return out;
}
function readFolder(p) {
  const sig = signature(p); const hit = cache.get(p.dir);
  if (hit && hit.sig === sig) return hit.value;
  if (cache.size > 5000) cache.clear();
  const value = parseFolder(p);
  cache.set(p.dir, { sig, value });
  return value;
}

// Where a certificate came from. Older versions kept no note, so their certificates are
// recognised by issuer; one uploaded for a "custom" site is the owner's, whoever issued it.
function sourceOf(folder, site) {
  const { chain, note } = folder;
  if (!chain) return 'none';
  if (note.source) return note.source;
  const uploaded = !!site && (site.tls === 'custom' || /custom/i.test(site.cert_issuer || ''));
  if (chain.self_signed) return uploaded && /custom/i.test(site.cert_issuer || '') ? 'custom' : 'self_signed';
  return chain.lets_encrypt && !uploaded ? 'acme' : 'custom';
}

const daysUntil = (iso) => Math.floor((Date.parse(iso) - Date.now()) / pem.DAY);
function facts(p, site) {
  const f = readFolder(p); const c = f.chain;
  if (!f.exists) return { source: 'none', issuer: null, names: [], not_after: null, days_left: null, trusted: false, status: 'missing', error: null };
  if (!c) return { source: 'none', issuer: null, names: [], not_after: null, days_left: null, trusted: false, status: 'unreadable', error: f.error };
  const days = daysUntil(c.not_after); const source = sourceOf(f, site);
  let status = 'active';
  if (days <= 30) status = 'expiring';
  if (days < 0) status = 'expired';
  if (f.error) status = 'unreadable';
  return {
    source, issuer: source === 'self_signed' ? 'Self-signed' : c.issuer, names: c.names, not_after: c.not_after, days_left: days,
    trusted: c.trusted_chain && days >= 0 && !f.error, status, error: f.error,
    subject: c.subject, issuer_dn: c.issuer_dn, serial: c.serial, fingerprint_sha256: c.fingerprint_sha256, valid_from: c.valid_from,
    key_type: f.key_type, self_signed: c.self_signed, staging: c.staging, lets_encrypt: c.lets_encrypt, chain_incomplete: c.chain_incomplete,
    directory: f.note.directory || null, updated_at: f.updated_at, uploaded_here: f.note.source === 'custom',
  };
}

// ---- One site -------------------------------------------------------------
const findSite = (domain) => loadStore().find((s) => s.domain === domain) || null;
// The certificate object of the API contract, with details for the certificate page.
function certInfo(siteOrDomain) {
  const site = typeof siteOrDomain === 'string' ? findSite(siteOrDomain) || { domain: siteOrDomain } : siteOrDomain;
  const p = servingPaths(site.domain);
  const info = facts(p, site);
  const folder = path.basename(p.dir);
  const aliases = site.aliases || [];
  // An alias may also be answered by a wildcard certificate one level above it.
  const covered = (name) => pem.covers(info.names, name) || (!name.startsWith('*.') && pem.covers(facts(servingPaths(name)).names, name));
  Object.assign(info, {
    covers_domain: pem.covers(info.names, site.domain), folder, shared: folder.startsWith('_.'),
    uncovered_names: info.source === 'none' ? [] : aliases.filter((a) => !covered(a)),
  });
  const r = require('./acme').renewalOf(site, info); // acme.js needs certInfo too
  info.renewal = r;
  // The short form of the API contract: only while automatic certificates play a part.
  info.acme = ['waiting_dns', 'requesting', 'ok', 'failed'].includes(r.state) ? { state: r.state, error: r.last_error, hint: r.hint, next_attempt: r.next_attempt } : null;
  return info;
}

// ---- Everything -----------------------------------------------------------
const TYPES = { acme: "Let's Encrypt", self_signed: 'Self-signed', custom: 'Custom / CA', none: 'Unknown' };
function folders() {
  try { return fs.readdirSync(CERTS_DIR, { withFileTypes: true }).filter((d) => d.isDirectory() && /^[a-z0-9_-]/i.test(d.name)).map((d) => d.name); } catch (_) { return []; }
}
// Never contains key material. Sorted: what needs attention first.
function listCertificates() {
  const open = new Set(files.accessProblems().map((x) => x.folder));
  const entries = new Map();
  for (const name of folders()) {
    let p; try { p = certPaths(name); } catch (_) { continue; }
    if (readFolder(p).exists) entries.set(name, { p, sites: [] });
  }
  for (const s of loadStore()) {
    if (s.tls === 'off') continue;
    const p = servingPaths(s.domain); const name = path.basename(p.dir);
    if (!entries.has(name)) entries.set(name, { p, sites: [] });
    entries.get(name).sites.push(s);
  }
  return [...entries].map(([folder, { p, sites }]) => {
    const own = sites.find((s) => s.domain === folder) || sites[0];
    const info = own ? certInfo(own) : { ...facts(p), folder, shared: folder.startsWith('_.'), uncovered_names: [], renewal: require('./acme').renewalOf(null) };
    const key = fs.existsSync(p.key);
    return {
      domain: folder.replace(/^_\./, '*.'), ...info, type: TYPES[info.source], used_by: sites.map((s) => ({ id: s.id, domain: s.domain })), in_use: sites.length > 0,
      key_present: key, key_readable_by_all: open.has(folder),
      // Names from before; used by the page and the backup.
      sans: info.names.map((n) => 'DNS:' + n), expires_at: info.not_after, days_remaining: info.days_left, installed: info.status !== 'missing', cert_path: p.cert,
    };
  }).sort((a, b) => (a.days_left === null ? -1e9 : a.days_left) - (b.days_left === null ? -1e9 : b.days_left) || a.domain.localeCompare(b.domain));
}

// Certificates in the store that can complete the chain of an uploaded one: the same
// provider usually signed another site here.
function knownIssuers() {
  const out = new Map();
  for (const name of folders()) {
    try { for (const c of pem.parsePem(fs.readFileSync(path.join(CERTS_DIR, name, 'fullchain.pem'), 'utf8')).slice(1)) out.set(c.fingerprint256, c); } catch (_) { /* reported by the inventory */ }
  }
  return [...out.values()];
}
const readPair = (certPem, keyPem, opts = {}) => pem.readPair(certPem, keyPem, { ...opts, known: knownIssuers() });

// The stored pair of exactly this name, to move it with a site that gets another domain.
// Not checked again: what is in use may move, even shortly before it expires.
function storedPair(name) {
  const p = certPaths(name); const f = readFolder(p);
  if (!f.chain || f.error) return null;
  return { certPem: fs.readFileSync(p.cert, 'utf8'), keyPem: fs.readFileSync(p.key, 'utf8'), fingerprint: f.chain.fingerprint_sha256, names: f.chain.names, source: f.note.source || 'custom', directory: f.note.directory || null };
}

// Called by changeSites() after sites are saved. An ordinary save changes no certificate.
function afterSitesChanged(before, after) {
  const names = (s) => s.domain + ' ' + s.tls + ' ' + (s.aliases || []).join(' ');
  const old = new Map(before.map((s) => [s.id, names(s)]));
  if (after.some((s) => old.get(s.id) !== names(s)) || after.length < before.length) require('./acme').wake();
}

module.exports = {
  afterSitesChanged, certInfo, certPaths, folderOf, hasCert, listCertificates, readPair, readPkcs12: pem.readPkcs12, replaceCert,
  selfSignedPair: pem.selfSignedPair, servingPaths, storedPair, wildcardOf,
};
