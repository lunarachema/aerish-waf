'use strict';
// ---------------------------------------------------------------------------
// Public lists of known attackers (FireHOL level 1, Spamhaus DROP, and AbuseIPDB with a
// key of your own). They are always fetched; whether the engine refuses these addresses
// is a setting (enforce_feeds).
//
//   threat-intel-cache.json      { fetched_at, count, cidrs, sources: { "<name>": { fetched_at, error, cidrs } } }
//   threat-intel-blocklist.conf  what the engine reads
//
// Each list keeps its last good copy, so one that is away for a while loses nothing.
// lib/fetch-list.js leaves out private networks and very large ranges.
// ---------------------------------------------------------------------------
const path = require('path');
const { MODSEC_DIR, STORE } = require('./config');
const { fetchText, parseList } = require('./fetch-list');
const { writeGeoMap } = require('./geo-map');
const { readJson, writeJson } = require('./json-store');

const CACHE = process.env.THREAT_INTEL_CACHE || path.join(path.dirname(STORE), 'threat-intel-cache.json');
const FILE = process.env.THREAT_INTEL_FILE || path.join(MODSEC_DIR, 'threat-intel-blocklist.conf');
const number = (name, fallback, min, max = Infinity) => Math.min(max, Math.max(min, Number(process.env[name]) || fallback));
const MAX_ENTRIES = number('THREAT_INTEL_MAX_ENTRIES', 200000, 1000);
const TIMEOUT = number('THREAT_INTEL_FETCH_TIMEOUT_MS', 30000, 1000);
const DEFAULT_FEEDS = 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset,https://www.spamhaus.org/drop/drop.txt,https://www.spamhaus.org/drop/edrop.txt';
const KEY = String(process.env.ABUSEIPDB_KEY || '').trim();

const nameOf = (url) => { try { const u = new URL(url); return u.host + '/' + u.pathname.split('/').pop(); } catch (_) { return String(url).slice(0, 60); } };
const FEEDS = String(process.env.THREAT_INTEL_FEEDS || DEFAULT_FEEDS).split(',').map((s) => s.trim()).filter(Boolean).map((url) => ({ name: nameOf(url), url, headers: {} }));
if (KEY) FEEDS.push({ name: 'AbuseIPDB', url: 'https://api.abuseipdb.com/api/v2/blacklist?plaintext=true&confidenceMinimum=' + number('ABUSEIPDB_CONFIDENCE', 90, 25, 100), headers: { Key: KEY, Accept: 'text/plain' } });

const EMPTY = { fetched_at: null, count: 0, cidrs: [], sources: {} };
function cache() {
  try { const v = readJson(CACHE, EMPTY, { check: (x) => !!x && Array.isArray(x.cidrs) }); return { ...EMPTY, ...v, sources: v.sources || {} }; } catch (_) { return EMPTY; }
}
const writeFeedFile = () => writeGeoMap(FILE, 'aerish_threat', cache().cidrs, 'known attackers from public lists');

async function fetchOne(feed, before) {
  try {
    const cidrs = parseList(await fetchText(feed.url, { timeout: TIMEOUT, headers: feed.headers }));
    // A list that had entries and is suddenly empty is more likely broken than good news.
    if (!cidrs.length && before && before.cidrs.length) throw new Error('the list is empty');
    return { fetched_at: new Date().toISOString(), error: null, cidrs };
  } catch (e) { return { fetched_at: before ? before.fetched_at : null, error: e.message, cidrs: before ? before.cidrs : [] }; }
}
let running = null;
function refreshFeeds() {
  running = running || (async () => {
    const old = cache();
    const results = await Promise.all(FEEDS.map(async (f) => [f.name, await fetchOne(f, old.sources[f.name])]));
    const all = [...new Set(results.flatMap(([, r]) => r.cidrs))].slice(0, MAX_ENTRIES);
    const good = results.map(([, r]) => r.fetched_at).filter(Boolean).sort();
    // A cache from before lists were kept one by one stays until something newer arrives.
    const next = all.length ? { fetched_at: good[good.length - 1], count: all.length, cidrs: all } : old;
    writeJson(CACHE, { ...next, sources: Object.fromEntries(results) });
    writeFeedFile();
    return threatState();
  })().finally(() => { running = null; });
  return running;
}
// { count, fetched_at, error, sources: [{ name, count, fetched_at, error }] }
function threatState() {
  const c = cache();
  const sources = FEEDS.map(({ name }) => { const s = c.sources[name]; return { name, count: s ? s.cidrs.length : 0, fetched_at: s ? s.fetched_at : null, error: s ? s.error : null }; });
  const failed = sources.filter((s) => s.error);
  return { count: c.cidrs.length, fetched_at: c.fetched_at || null, error: failed.length ? failed.map((s) => s.name + ': ' + s.error).join('; ') : null, sources };
}

module.exports = { refreshFeeds, threatState, writeFeedFile };
