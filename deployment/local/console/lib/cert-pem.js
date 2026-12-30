'use strict';
// ---------------------------------------------------------------------------
// Reading and checking certificates. Nothing here touches the certificate store.
//
//   readPair(certPem, keyPem, opts)   a certificate with its key, checked, chain in order
//   readPkcs12(buffer, passphrase)    the same two texts out of a .pfx/.p12 file
//   selfSignedPair(domain)            a fresh certificate browsers do not trust
//   describe(certs)                   facts about a chain, for the inventory
// ---------------------------------------------------------------------------
const { execFile } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const tls = require('tls');
const { HttpError } = require('./http');
const { MAX_CHAIN, pemBlocks } = require('./pem');
const { run } = require('./run');

const DAY = 86400000;

const parsePem = (text) => pemBlocks(text).map((pem) => new crypto.X509Certificate(pem));
const field = (dn, key) => { const m = String(dn || '').match(new RegExp('(?:^|\\n)' + key + '=([^\\n]+)')); return m ? m[1] : ''; };

// DNS names a certificate is valid for. Browsers ignore the common name; it only counts
// when an old internal certificate has no name list at all.
function certNames(x509) {
  const names = String(x509.subjectAltName || '').split(/,\s*/).filter((n) => n.startsWith('DNS:')).map((n) => n.slice(4).toLowerCase());
  const cn = field(x509.subject, 'CN').toLowerCase();
  return x509.subjectAltName || !cn ? names : [cn];
}
// "*.a.test" is good for exactly one label: shop.a.test, not a.test or x.shop.a.test.
function covers(names, host) {
  const want = String(host).toLowerCase();
  return names.some((n) => n === want || (n.startsWith('*.') && want.indexOf('.') > 0 && want.slice(want.indexOf('.')) === n.slice(1)));
}

const issued = (issuer, cert) => cert.checkIssued(issuer) && cert.verify(issuer.publicKey);
const selfIssued = (x) => x.subject === x.issuer && x.verify(x.publicKey);

// Root certificates browsers trust, plus the file in NODE_EXTRA_CA_CERTS: the place for
// an organisation's own CA.
let roots = null;
function trustedRoots() {
  if (roots) return roots;
  roots = new Map();
  let extra = '';
  try { extra = fs.readFileSync(process.env.NODE_EXTRA_CA_CERTS, 'utf8'); } catch (_) { /* not set */ }
  for (const pem of tls.rootCertificates.concat(pemBlocks(extra))) {
    try { const x = new crypto.X509Certificate(pem); roots.set(x.subject, (roots.get(x.subject) || []).concat(x)); } catch (_) { /* unusual root */ }
  }
  return roots;
}
const rootOf = (cert) => (trustedRoots().get(cert.issuer) || []).find((r) => issued(r, cert));

// Order the issuers of a certificate, nearest first. pool = every candidate, in any order.
// A root is left out: clients have it already, or do not trust it anyway.
function orderChain(leaf, pool) {
  const chain = [leaf];
  while (chain.length < 10) {
    const last = chain[chain.length - 1];
    if (selfIssued(last) || rootOf(last)) break;
    const next = pool.find((c) => !chain.some((x) => x.fingerprint256 === c.fingerprint256) && issued(c, last));
    if (!next || selfIssued(next)) break;
    chain.push(next);
  }
  return chain;
}

const isStaging = (x) => /\(STAGING\)|Fake LE/i.test(x.issuer);
const isLetsEncrypt = (x) => /(^|\n)O=(\(STAGING\) )?Let's Encrypt(\n|$)/i.test(x.issuer);

// Facts about a chain (leaf first).
function describe(chain) {
  const leaf = chain[0]; const last = chain[chain.length - 1];
  const self = selfIssued(leaf);
  const linked = chain.every((c, i) => i === 0 || issued(c, chain[i - 1]));
  return {
    subject: leaf.subject.replace(/\n/g, ', '), issuer: field(leaf.issuer, 'O') || field(leaf.issuer, 'CN') || 'unknown', issuer_dn: leaf.issuer.replace(/\n/g, ', '),
    names: certNames(leaf), serial: leaf.serialNumber, fingerprint_sha256: leaf.fingerprint256,
    valid_from: new Date(leaf.validFrom).toISOString(), not_after: new Date(leaf.validTo).toISOString(),
    self_signed: self, staging: isStaging(leaf), lets_encrypt: isLetsEncrypt(leaf),
    trusted_chain: linked && !self && chain.every((c) => new Date(c.validTo) > new Date()) && !!rootOf(last),
    // A private CA may sign directly with its root, so this is a hint, not an error.
    chain_incomplete: !self && (!linked || (chain.length === 1 && !rootOf(last))),
  };
}

function bad(name, code, message, extra) { throw new HttpError(400, message, { field: name, code, ...extra }); }

function readKey(keyPem, passphrase) {
  const text = String(keyPem || '');
  if (!/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(text)) bad('key_pem', 'key_not_pem', 'This is not a private key in PEM format. It starts with -----BEGIN PRIVATE KEY-----.');
  let key;
  try { key = crypto.createPrivateKey({ key: text, format: 'pem', passphrase: passphrase || undefined }); } catch (_) {
    if (/ENCRYPTED/.test(text)) {
      if (passphrase) bad('key_passphrase', 'wrong_passphrase', 'The passphrase does not open this private key.');
      bad('key_pem', 'key_encrypted', 'The private key is protected with a passphrase. Enter the passphrase, or remove it from the key first.');
    }
    bad('key_pem', 'key_damaged', 'This private key cannot be read. Copy the whole text, including the first and the last line.');
  }
  // What browsers and the WAF engine can use.
  const d = key.asymmetricKeyDetails || {};
  const usable = key.asymmetricKeyType === 'ed25519' || (key.asymmetricKeyType === 'rsa' && d.modulusLength >= 2048)
    || (key.asymmetricKeyType === 'ec' && ['prime256v1', 'secp384r1', 'secp521r1'].includes(d.namedCurve));
  if (!usable) bad('key_pem', 'key_unsupported', 'This type of key is not supported. Use RSA with at least 2048 bits, or ECDSA P-256 or P-384.');
  return key;
}

// opts: domain, aliases (names it must cover / should cover), chainPem, passphrase,
//       known (certificates that may complete the chain).
// Returns the pair to install, normalised: the server certificate first, then its issuers.
// Throws HttpError 400 with the field at fault.
function readPair(certPem, keyPem, opts = {}) {
  let certs; const text = String(certPem || '') + '\n' + String(opts.chainPem || '');
  if (pemBlocks(text, MAX_CHAIN).length > MAX_CHAIN) bad('cert_pem', 'too_many_certs', 'This text holds more than 100 certificates. Paste only the certificate of the site and those of its issuers.');
  try { certs = parsePem(text); } catch (_) { bad('cert_pem', 'cert_damaged', 'This certificate cannot be read. Copy the whole text, including the first and the last line.'); }
  if (!certs.length) bad('cert_pem', 'cert_not_pem', 'This is not a certificate in PEM format. It starts with -----BEGIN CERTIFICATE-----.');
  const key = readKey(keyPem, opts.passphrase);
  const leaf = certs.find((c) => c.checkPrivateKey(key));
  if (!leaf) bad('key_pem', 'key_mismatch', 'The private key does not belong to this certificate.');
  const chain = orderChain(leaf, certs.concat(opts.known || []));
  const facts = describe(chain);
  if (new Date(facts.not_after) <= new Date()) bad('cert_pem', 'expired', 'This certificate has already expired. Ask your certificate provider for a new one.', { not_after: facts.not_after });
  if (new Date(facts.valid_from) > new Date(Date.now() + DAY)) bad('cert_pem', 'not_yet_valid', 'This certificate is not valid yet. Install it after its start date.', { valid_from: facts.valid_from });
  if (opts.domain && !covers(facts.names, opts.domain)) bad('cert_pem', 'wrong_name', 'This certificate is for other names, not for this site.', { names: facts.names });

  const warnings = [];
  if (facts.chain_incomplete) warnings.push({ code: 'chain_incomplete', message: 'The certificate of the issuer is missing. Add the chain or bundle file from your certificate provider, otherwise some visitors see a warning.' });
  const uncovered = (opts.aliases || []).filter((a) => !covers(facts.names, a));
  if (uncovered.length) warnings.push({ code: 'names_not_covered', message: 'Some other names of this site are not in the certificate. Visitors of those names see a warning.', names: uncovered });
  if (!leaf.subjectAltName) warnings.push({ code: 'no_name_list', message: 'This certificate has no list of names. Current browsers refuse it.' });
  if (key.asymmetricKeyType === 'ed25519') warnings.push({ code: 'key_ed25519', message: 'Most browsers do not support Ed25519 certificates yet. Use RSA or ECDSA for a public site.' });
  return {
    certPem: chain.map((c) => c.toString().trim() + '\n').join(''), keyPem: key.export({ type: 'pkcs8', format: 'pem' }),
    subject: facts.subject, issuer: facts.issuer, names: facts.names, not_after: facts.not_after, fingerprint: facts.fingerprint_sha256,
    trusted: facts.trusted_chain, warnings, source: 'custom', directory: null,
  };
}

// openssl with input and output through pipes: a key never touches the disk here, and a
// passphrase never shows up in the process list.
function openssl(args, input, env) {
  return new Promise((resolve) => {
    const child = execFile('openssl', args, { timeout: 15000, env: { PATH: process.env.PATH, ...env } }, (err, stdout) => resolve(err ? null : String(stdout)));
    child.stdin.on('error', () => {}); // openssl may stop reading early
    child.stdin.end(input);
  });
}
async function readPkcs12(data, passphrase) {
  const args = ['pkcs12', '-nodes', '-passin', 'env:AERISH_P12_PASS'];
  const env = { AERISH_P12_PASS: String(passphrase || '') };
  // Files exported by older Windows versions need the legacy algorithms.
  const text = (await openssl(args, data, env)) || (await openssl(args.concat('-legacy'), data, env));
  if (!text) bad('pfx_base64', 'pfx_unreadable', 'This PFX file cannot be opened. Check the file and its password.');
  const key = text.match(/-----BEGIN ([A-Z ]*PRIVATE KEY)-----[\s\S]+?-----END \1-----/);
  if (!key) bad('pfx_base64', 'pfx_no_key', 'This PFX file contains no private key. Export it again, with the private key.');
  return { certPem: pemBlocks(text).join('\n'), keyPem: key[0] };
}

const SELF_SIGNED_ORG = 'Aerish WAF temporary certificate';
async function selfSignedPair(domain) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-cert-')); // mode 0700
  try {
    const cert = path.join(dir, 'c.pem'); const key = path.join(dir, 'k.pem');
    const r = await run('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert, '-days', '365',
      '-subj', '/O=' + SELF_SIGNED_ORG + '/CN=' + domain.slice(0, 64), '-addext', 'subjectAltName=DNS:' + domain]);
    if (r.code !== 0) throw new Error('the self-signed certificate could not be created: ' + (r.stderr || 'openssl failed').trim().slice(0, 200));
    return { ...readPair(fs.readFileSync(cert, 'utf8'), fs.readFileSync(key, 'utf8')), source: 'self_signed' };
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}

module.exports = { DAY, SELF_SIGNED_ORG, certNames, covers, describe, parsePem, readPair, readPkcs12, selfSignedPair };
