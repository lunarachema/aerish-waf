'use strict';
// The country lists that come with the Console, placed where the engine looks for them
// (<data>/geo/). Without them country rules would let everybody in. They are written without
// overlapping ranges, because earlier engines refuse a list that has them.
//
// A file that somebody else put there stays, if it is newer than ours. Which files are ours is
// written down in geo/placed.json, because dates do not tell: an earlier list can have been
// placed after the new one was made. Lists of Consoles that wrote nothing down are known by
// their content.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const geoip = require('../geoip');
const { STORE } = require('./config');

const FROM = path.join(__dirname, '..', 'data');
const FOLDER = path.join(path.dirname(STORE), 'geo');
const LISTS = [
  { name: 'ip-country-ipv4.csv.gz', text: () => geoip.compactList() },
  { name: 'ip-country-ipv6.csv.gz', text: () => zlib.gunzipSync(fs.readFileSync(path.join(FROM, 'ip-country-ipv6.csv.gz'))) }, // has no overlaps
];
// SHA-256 of the text of the list "geo-whois-asn-country", as it was shipped and as it was placed.
const EARLIER = new Set(['05f0d8960beec9815b19104246c9c3b582797f3a648a09dafc31cad69c800a62', '2e62588ce67d9ed138dfedfb7bdd788bed8fb84b25c016b92d429198d0152a17']);

const sha = (content) => crypto.createHash('sha256').update(content).digest('hex');
const read = (file) => { try { return fs.readFileSync(file); } catch (_) { return null; } };
function fromEarlierConsole(content) { try { return EARLIER.has(sha(zlib.gunzipSync(content))); } catch (_) { return false; } } // no gzip file: the operator's

const NOTE = path.join(FOLDER, 'placed.json'); // name -> { source, placed }: hashes of our file and of what was written
function notes() { try { const n = JSON.parse(fs.readFileSync(NOTE, 'utf8')); return n && typeof n === 'object' ? n : {}; } catch (_) { return {}; } }
function write(file, content) { const tmp = file + '.' + process.pid + '.tmp'; fs.writeFileSync(tmp, content, { mode: 0o644 }); fs.renameSync(tmp, file); }

function place({ name, text }) {
  const target = path.join(FOLDER, name); const source = path.join(FROM, name);
  const shipped = fs.readFileSync(source); const there = read(target); const all = notes(); const note = all[name] || {};
  if (there && there.length) {
    const ours = sha(there) === note.placed;
    if (ours && note.source === sha(shipped)) return false;
    if (!ours && !there.equals(shipped) && !fromEarlierConsole(there) && fs.statSync(target).mtimeMs >= fs.statSync(source).mtimeMs) return false;
  }
  fs.mkdirSync(FOLDER, { recursive: true, mode: 0o755 });
  const content = zlib.gzipSync(text());
  write(target, content);
  write(NOTE, JSON.stringify({ ...all, [name]: { source: sha(shipped), placed: sha(content) } }));
  return true;
}
function placeCountryData() { return LISTS.map(place).some(Boolean); }

module.exports = { placeCountryData };
