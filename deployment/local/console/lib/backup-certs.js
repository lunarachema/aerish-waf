'use strict';
// Certificates in a backup: which folders belong to our sites, and whether the pair in
// the backup or the one already on the server should be used.
const crypto = require('crypto');
const { folderOf, wildcardOf } = require('./cert-files');
const { readPair, storedPair } = require('./certs');
const { DOMAIN } = require('./site-fields');

const usable = (s) => s && s.tls !== 'off' && DOMAIN.test(s.domain || '');
// A site is served by its own folder, or by the wildcard folder one level up.
const foldersOf = (sites) => new Set(sites.filter(usable).flatMap((s) => [s.domain, wildcardOf(s.domain)]).filter(Boolean).map(folderOf));

function stored(name) { try { return name ? storedPair(name) : null; } catch (_) { return null; } }

// [{ folder, cert_pem, key_pem, source, directory }] for every site that uses HTTPS. The
// certificate folder may be shared with other programs, so other folders are left alone.
function readCertificates(sites) {
  return [...foldersOf(sites)].sort().flatMap((folder) => {
    const p = stored(folder);
    return p ? [{ folder, cert_pem: p.certPem, key_pem: p.keyPem, source: p.source, directory: p.directory }] : [];
  });
}

// A certificate visitors trust is never replaced by a self-signed one, a newer one never by an older one.
function better(candidate, current) {
  if (!current) return true;
  const [a, b] = [candidate, current].map((p) => new crypto.X509Certificate(p.certPem));
  const selfSigned = (x) => x.subject === x.issuer;
  if (selfSigned(a) !== selfSigned(b)) return selfSigned(b);
  return Date.parse(a.validTo) > Date.parse(b.validTo);
}

// list: from the backup. Returns { pairs: Map(folder -> pair to install), kept: [folder], broken: [folder] }.
// broken: damaged, or expired in the meantime.
function chooseCertificates(list, sites) {
  const wanted = foldersOf(sites);
  const out = { pairs: new Map(), kept: [], broken: [] };
  for (const c of Array.isArray(list) ? list : []) {
    if (!c || !wanted.has(c.folder)) continue;
    let pair;
    try { pair = readPair(c.cert_pem, c.key_pem); } catch (_) { out.broken.push(c.folder); continue; }
    pair.source = ['acme', 'custom', 'self_signed'].includes(c.source) ? c.source : 'custom';
    pair.directory = typeof c.directory === 'string' ? c.directory : null;
    if (better(pair, stored(c.folder))) out.pairs.set(c.folder, pair); else out.kept.push(c.folder);
  }
  return out;
}

module.exports = { chooseCertificates, readCertificates, stored, wildcardOf };
