'use strict';

/*
 * Zero-dependency address -> ISO country resolver. IPv6 is in geo6.js.
 *
 * Dataset: @ip-location-db "user-country" IPv4 (see data/ATTRIBUTION.txt),
 * bundled at ./data/ip-country-ipv4.csv.gz in a delta-encoded, gzipped form:
 *   each line = "<startDelta>,<length>,<CC>"  (start = prevEnd+1 + startDelta)
 * Decoded once at startup into two parallel typed arrays (start, end) plus a
 * country array, then queried with binary search. ~309k ranges, ~518 KB on
 * disk, decoded lazily on first use.
 *
 * Only stdlib is used (fs + zlib), so this stays build-free and offline.
 */

const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const { countryOf6, unmapped } = require('./geo6');

const DATA_FILE = path.join(__dirname, 'data', 'ip-country-ipv4.csv.gz');

let starts = null; // Float64Array of range starts (uint32 values fit in float64)
let ends = null;   // Float64Array of range ends
let countries = null; // Array<string> of 2-letter codes
let loadError = null;

function load() {
  if (starts || loadError) return;
  try {
    const raw = zlib.gunzipSync(fs.readFileSync(DATA_FILE)).toString('utf8');
    const lines = raw.split('\n');
    const n = lines.length;
    const s = new Float64Array(n);
    const e = new Float64Array(n);
    const cc = new Array(n);
    let count = 0;
    let prevEnd = -1;
    for (let i = 0; i < n; i++) {
      const line = lines[i];
      if (!line) continue;
      const c1 = line.indexOf(',');
      const c2 = line.indexOf(',', c1 + 1);
      if (c1 < 0 || c2 < 0) continue;
      const startDelta = Number(line.slice(0, c1));
      const len = Number(line.slice(c1 + 1, c2));
      const start = prevEnd + 1 + startDelta;
      const end = start + len;
      prevEnd = end;
      s[count] = start;
      e[count] = end;
      cc[count] = line.slice(c2 + 1);
      count++;
    }
    starts = s.subarray(0, count);
    ends = e.subarray(0, count);
    countries = cc.slice(0, count);
  } catch (err) {
    loadError = err;
  }
}

// Convert a dotted IPv4 string to its unsigned 32-bit integer value.
function ipv4ToInt(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (let i = 0; i < 4; i++) {
    const o = Number(parts[i]);
    if (!Number.isInteger(o) || o < 0 || o > 255) return null;
    n = n * 256 + o;
  }
  return n;
}

// RFC1918 private, loopback, link-local, CGNAT, and RFC5737 test-nets.
function isPrivateOrReserved(ip) {
  const n = ipv4ToInt(ip);
  if (n === null) return true; // no IPv4 address
  const a = (n >>> 24) & 255;
  const b = (n >>> 16) & 255;
  if (a === 10) return true;                          // 10.0.0.0/8
  if (a === 127) return true;                         // 127.0.0.0/8 loopback
  if (a === 172 && b >= 16 && b <= 31) return true;   // 172.16.0.0/12
  if (a === 192 && b === 168) return true;            // 192.168.0.0/16
  if (a === 169 && b === 254) return true;            // 169.254.0.0/16 link-local
  if (a === 100 && b >= 64 && b <= 127) return true;  // 100.64.0.0/10 CGNAT
  if (a === 0) return true;                           // 0.0.0.0/8
  // RFC5737 documentation / TEST-NET ranges
  if (a === 192 && b === 0 && ((n >>> 8) & 255) === 2) return true; // 192.0.2.0/24
  if (a === 198 && b === 51 && ((n >>> 8) & 255) === 100) return true; // 198.51.100.0/24
  if (a === 203 && b === 0 && ((n >>> 8) & 255) === 113) return true; // 203.0.113.0/24
  if (a >= 224) return true;                          // multicast/reserved 224+
  return false;
}

// Resolve an address to an ISO-3166 alpha-2 code, or '' if unknown/private.
function countryForIp(address) {
  const ip = unmapped(address);
  if (ip.includes(':')) return countryOf6(ip);
  if (!ip) return '';
  if (isPrivateOrReserved(ip)) return '';
  load();
  if (loadError || !starts) return '';
  const n = ipv4ToInt(ip);
  if (n === null) return '';
  let lo = 0;
  let hi = starts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (n < starts[mid]) hi = mid - 1;
    else if (n > ends[mid]) lo = mid + 1;
    else return countries[mid] || '';
  }
  return '';
}

function stats() {
  load();
  return {
    loaded: !!starts,
    ranges: starts ? starts.length : 0,
    error: loadError ? String(loadError.message || loadError) : null,
  };
}

module.exports = { countryForIp, isPrivateOrReserved, ipv4ToInt, stats };
