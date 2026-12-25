'use strict';
// Folders and generated files that must exist before the engine reads them. nginx refuses
// to start when a file it includes is missing.
const fs = require('fs');
const path = require('path');
const { writeBanFile } = require('./bans');
const { ACME_DIR, CERTS_DIR, MODSEC_DIR, SITES_DIR, STORE } = require('./config');
const { writeGeoBlocklist, writeVpnBlocklist } = require('./feeds');
const { buildConf, confPath, writeBlockPages, writeExclusions } = require('./nginx-conf');
const { ensureDlpFile } = require('./nginx-dlp');
const { loadStore } = require('./store');
const { writeFeedFile } = require('./threat-feeds');

// One step that fails must not keep the others from being done.
function attempt(what, fn) { try { fn(); return null; } catch (e) { return what + ': ' + e.message; } }

// { sites, written, failures: [text] }
function prepareFiles() {
  const failures = [];
  const step = (what, fn) => { const f = attempt(what, fn); if (f) failures.push(f); return !f; };
  for (const d of [SITES_DIR, CERTS_DIR, MODSEC_DIR, path.dirname(STORE), path.join(ACME_DIR, '.well-known', 'acme-challenge')]) step('folder ' + d, () => fs.mkdirSync(d, { recursive: true }));
  let sites = []; step('sites', () => { sites = loadStore(); });
  const written = sites.filter((s) => step(String(s.domain), () => fs.writeFileSync(confPath(s.domain), buildConf(s)))).length;
  step('exclusions', () => writeExclusions(sites)); step('personal data rules', ensureDlpFile);
  step('VPN list', () => writeVpnBlocklist(sites)); step('country list', () => writeGeoBlocklist(sites));
  step('attackers', writeFeedFile); step('bans', writeBanFile); step('block pages', writeBlockPages);
  return { sites: sites.length, written, failures };
}

module.exports = { prepareFiles };
