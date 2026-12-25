'use strict';
// Checks in the background whether the names of the sites lead to this WAF, and stores the
// answer with the site. New names at once, all names every six hours.
const { changeSites } = require('../change-sites');
const { dnsFacts, verifyDns } = require('../dns-check');
const { loadStore } = require('../store');
const { HOUR, every, later } = require('./util');

// Check the given sites (default: all) and store what was found. Never throws.
async function checkSites(ids) {
  try {
    const sites = loadStore().filter((s) => !ids || ids.includes(s.id));
    const found = new Map();
    for (let i = 0; i < sites.length; i += 10) {
      await Promise.all(sites.slice(i, i + 10).map(async (s) => found.set(s.id, { domain: s.domain, facts: dnsFacts(await verifyDns(s.domain)) })));
    }
    // The time of the check alone is not worth a new sites.json for every site.
    const differs = (s, f) => !s.dns_checked_at || s.dns_status !== f.dns_status || String(s.dns_detected) !== String(f.dns_detected) || JSON.stringify(s.dns_proxy || null) !== JSON.stringify(f.dns_proxy);
    await changeSites((list) => {
      const mine = list.filter((s) => found.has(s.id) && found.get(s.id).domain === s.domain);
      if (!ids && !mine.some((s) => differs(s, found.get(s.id).facts))) return;
      for (const s of mine) Object.assign(s, found.get(s.id).facts);
    }, { quiet: true });
  } catch (e) { console.warn('[aerish-console] the DNS check failed: ' + e.message); }
}

function start() {
  later(() => checkSites(), 15000);
  every(() => checkSites(), 6 * HOUR);
}

module.exports = { checkSites, start };
