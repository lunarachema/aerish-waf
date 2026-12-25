'use strict';

/*
 * Console-side GeoIP helper (zero-dep). Same dataset the dashboard bundles, see data/ATTRIBUTION.txt
 * (@ip-location-db "user-country" IPv4, delta-encoded + gzipped; IPv6 is in geo6.js):
 *   each line = "<startDelta>,<length>,<CC>"  (start = prevEnd+1 + startDelta)
 *
 * Used to GENERATE an nginx `geo $var { ranges; ... }` map for the countries a
 * site's geo policy references - the WAF then resolves each client IP to a
 * country at request time. Decoded lazily on first use, cached in memory.
 */

const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const { countryOf6, isPrivate6, unmapped } = require('./geo6');

const DATA_FILE = process.env.GEO_DATA_FILE || path.join(__dirname, 'data', 'ip-country-ipv4.csv.gz');

let ranges = null;    // [[start, end, country]] as whole numbers, sorted, without overlaps
let ccSet = null;     // Set of known country codes
let loadError = null;

function decode(text) {
  const out = []; let next = 0;
  for (const line of text.split('\n')) {
    const [gap, length, cc] = line.split(','); // a gap below 0 = starts inside the range before
    if (!cc) continue;
    const start = next + Number(gap); const end = start + Number(length);
    out.push([start, end, cc]);
    next = end + 1;
  }
  return out;
}

// The registries list some networks inside others: the smaller one counts there. Returns
// ranges that follow one another, which every reader of the list can use.
function withoutOverlaps(list) {
  const out = []; const open = []; let at = 0;
  const add = (from, to, cc) => {
    const last = out[out.length - 1];
    if (from > to) return;
    if (last && last[2] === cc && last[1] + 1 === from) last[1] = to; else out.push([from, to, cc]);
  };
  const closeUntil = (n) => {
    while (open.length && open[open.length - 1][1] < n) { const r = open.pop(); add(at, r[1], r[2]); at = Math.max(at, r[1] + 1); }
  };
  for (const r of [...list].sort((a, b) => a[0] - b[0] || b[1] - a[1])) {
    closeUntil(r[0]);
    if (open.length) add(at, r[0] - 1, open[open.length - 1][2]);
    at = r[0];
    open.push(r);
  }
  closeUntil(Infinity);
  return out;
}

function load() {
  if (ranges || loadError) return;
  try {
    ranges = withoutOverlaps(decode(zlib.gunzipSync(fs.readFileSync(DATA_FILE)).toString('utf8')));
    ccSet = new Set(ranges.map((r) => r[2]));
  } catch (err) { loadError = err; }
}

// The same list in the compact form of the file ("gap,length,CC"), for the WAF engine.
function compactList() {
  load();
  if (loadError) throw loadError;
  let next = 0;
  return ranges.map(([start, end, cc]) => { const line = (start - next) + ',' + (end - start) + ',' + cc; next = end + 1; return line; }).join('\n') + '\n';
}

function intToIp(n) {
  return ((n >>> 24) & 255) + '.' + ((n >>> 16) & 255) + '.' + ((n >>> 8) & 255) + '.' + (n & 255);
}

// nginx `geo` range lines ("a.b.c.d-e.f.g.h CC;") for ranges whose CC is in `set`
// (a Set of UPPER-CASE alpha-2 codes). Returns { lines, matched, total, error }.
function rangeLinesForCountries(set) {
  load();
  if (loadError || !ranges) return { lines: [], matched: 0, total: 0, error: loadError ? String(loadError.message || loadError) : 'no data' };
  const lines = [];
  for (const [start, end, cc] of ranges) if (set.has(cc)) lines.push(intToIp(start) + '-' + intToIp(end) + ' ' + cc + ';');
  return { lines, matched: lines.length, total: ranges.length, error: null };
}

// Set of country codes present in the dataset (for validating operator input).
function knownCountries() {
  load();
  return ccSet ? new Set(ccSet) : new Set();
}

function stats() {
  load();
  return { loaded: !!ranges, ranges: ranges ? ranges.length : 0, error: loadError ? String(loadError.message || loadError) : null };
}

// A list may have entries for these; they say nothing about a visitor.
const PRIVATE = /^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/;
const isPrivate = (ip) => PRIVATE.test(unmapped(ip)) || isPrivate6(ip);
// Country of one address ("ID"), or "" when unknown (private, in no list, no data).
function countryOf(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(unmapped(ip));
  if (!m) return countryOf6(ip);
  load();
  if (!ranges || isPrivate(m[0])) return '';
  const n = ((+m[1] * 256 + +m[2]) * 256 + +m[3]) * 256 + +m[4];
  let lo = 0; let hi = ranges.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (n < ranges[mid][0]) hi = mid - 1; else if (n > ranges[mid][1]) lo = mid + 1; else return ranges[mid][2];
  }
  return '';
}

module.exports = { compactList, countryOf, intToIp, isPrivate, rangeLinesForCountries, knownCountries, stats };
