'use strict';
// Country of an IPv6 address. The same file is in the Console and in the traffic service, which
// are built from separate folders; a test keeps the two copies equal.
//
// data/ip-country-ipv6.csv.gz has one range per line, in order and without overlaps:
// "<gap to the end of the range before>,<length - 1>,<CC>". It is read on first use into
// four plain arrays (10 MB); one object per range would need ten times as much.
const fs = require('fs');
const net = require('net');
const path = require('path');
const zlib = require('zlib');

const DATA_FILE = path.join(__dirname, 'data', 'ip-country-ipv6.csv.gz');
const LOW = (1n << 64n) - 1n;

let table = null; let failed = null;

function decode(text) {
  const lines = text.split('\n').filter(Boolean); const n = lines.length;
  const t = { n, codes: [], country: new Uint16Array(n), startHigh: new BigUint64Array(n), startLow: new BigUint64Array(n), endHigh: new BigUint64Array(n), endLow: new BigUint64Array(n) };
  const numbers = new Map(); let next = 0n;
  lines.forEach((line, i) => {
    const m = /^(\d+),(\d+),([A-Z]{2})$/.exec(line);
    if (!m) throw new Error('damaged line ' + (i + 1));
    const start = next + BigInt(m[1]); const end = start + BigInt(m[2]); next = end + 1n;
    if (!numbers.has(m[3])) { numbers.set(m[3], t.codes.length); t.codes.push(m[3]); }
    t.country[i] = numbers.get(m[3]);
    t.startHigh[i] = start >> 64n; t.startLow[i] = start & LOW; t.endHigh[i] = end >> 64n; t.endLow[i] = end & LOW;
  });
  return t;
}

function load() {
  if (table || failed) return table;
  try { table = decode(zlib.gunzipSync(fs.readFileSync(DATA_FILE)).toString('latin1')); } catch (err) { failed = err; console.error('[aerish] country list for IPv6 cannot be used: ' + err.message); }
  return table;
}

// The eight groups of a valid address as [high, low].
function numberOf(ip) {
  const v4 = /^(.*:)(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(ip);
  const text = v4 ? v4[1] + (v4[2] * 256 + +v4[3]).toString(16) + ':' + (v4[4] * 256 + +v4[5]).toString(16) : ip;
  const [left, right] = text.split('::').map((x) => (x ? x.split(':') : []));
  const groups = right ? [...left, ...Array(8 - left.length - right.length).fill('0'), ...right] : left;
  const part = (list) => BigInt('0x' + list.map((g) => g.padStart(4, '0')).join(''));
  return [part(groups.slice(0, 4)), part(groups.slice(4))];
}

// "ID", or "" when unknown. Private addresses are in no list, see isPrivate6.
function countryOf6(ip) {
  const text = String(ip || '').split('%')[0];
  if (!net.isIPv6(text) || isPrivate6(text) || !load()) return '';
  const [high, low] = numberOf(text); const t = table;
  let from = 0; let to = t.n - 1;
  while (from <= to) {
    const i = (from + to) >> 1;
    if (high < t.startHigh[i] || (high === t.startHigh[i] && low < t.startLow[i])) to = i - 1;
    else if (high > t.endHigh[i] || (high === t.endHigh[i] && low > t.endLow[i])) from = i + 1;
    else return t.codes[t.country[i]];
  }
  return '';
}

// The same addresses for which the engine has no country.
const LOCAL = new net.BlockList();
for (const [base, bits] of [['::', 128], ['::1', 128], ['fc00::', 7], ['fe80::', 10], ['ff00::', 8]]) LOCAL.addSubnet(base, bits, 'ipv6');
const isPrivate6 = (ip) => { const text = String(ip || '').split('%')[0]; return net.isIPv6(text) && LOCAL.check(text, 'ipv6'); };

// "8.8.8.8" for "::ffff:8.8.8.8" and "::ffff:808:808", else the address as it is.
function unmapped(ip) {
  const text = String(ip || '').split('%')[0];
  if (!net.isIPv6(text)) return text;
  const [high, low] = numberOf(text);
  if (high !== 0n || low >> 32n !== 0xffffn) return text;
  const n = Number(low & 0xffffffffn);
  return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

const stats6 = () => { load(); return { loaded: !!table, ranges: table ? table.n : 0, error: failed ? failed.message : null }; };
module.exports = { countryOf6, isPrivate6, stats6, unmapped };
