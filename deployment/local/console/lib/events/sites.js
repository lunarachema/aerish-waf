'use strict';
// Which site does a host name belong to? Same order as the engine: a site's own domain,
// then exact aliases, then wildcard aliases (one label).
const { fail } = require('../fail');
const { loadStore } = require('../store');

let cached = { at: 0, value: null };
function siteIndex() {
  if (cached.value && Date.now() - cached.at < 2000) return cached.value;
  const sites = loadStore();
  const exact = new Map(); const wild = new Map();
  for (const s of sites) for (const a of Array.isArray(s.aliases) ? s.aliases : []) {
    const name = String(a).toLowerCase();
    if (name.startsWith('*.')) wild.set(name.slice(2), wild.get(name.slice(2)) || s); else exact.set(name, exact.get(name) || s);
  }
  for (const s of sites) exact.set(String(s.domain).toLowerCase(), s);
  const siteOf = (host) => exact.get(host) || wild.get(host.slice(host.indexOf('.') + 1)) || null;
  cached = { at: Date.now(), value: { sites, siteOf, byId: new Map(sites.map((s) => [s.id, s])) } };
  return cached.value;
}
// The name events of this host are grouped under.
const groupName = (host) => { const s = siteIndex().siteOf(host); return s ? s.domain : host; };

// A site id, its domain or an alias -> { name, site }. Events of deleted sites stay
// findable by their host name.
function findSite(value) {
  const v = String(value).trim().toLowerCase();
  const { byId, siteOf } = siteIndex();
  const site = byId.get(String(value).trim()) || siteOf(v);
  if (!site && !/^[a-z0-9.-]{1,253}$/.test(v)) throw fail(400, 'Choose a site from the list.', null, { field: 'site' });
  return { site, name: site ? site.domain : v };
}

module.exports = { findSite, groupName, siteIndex };
