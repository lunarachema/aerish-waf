#!/usr/bin/env node
'use strict';
// Turns a country list of https://github.com/sapics/ip-location-db ("*-num.csv": first address,
// last address, country, as whole numbers) into the compact file that Aerish ships:
//   node tools/country-list/pack.js user-country-ipv6-num.csv ip-country-ipv6.csv.gz
// A line is "<gap to the end of the range before>,<length - 1>,<CC>".
// The list must be in order and without overlaps; anything else is an error, not a guess.
const fs = require('node:fs');
const zlib = require('node:zlib');

const [source, target] = process.argv.slice(2);
if (!target) { console.error('usage: pack.js LIST-num.csv OUTPUT.csv.gz'); process.exit(2); }
const out = []; let next = 0n; let last = null;
const flush = () => { if (last) { out.push(`${last.start - next},${last.end - last.start},${last.cc}`); next = last.end + 1n; } };
fs.readFileSync(source, 'utf8').split('\n').forEach((line, i) => {
  if (!line.trim()) return;
  const m = /^(\d+),(\d+),([A-Z]{2})\r?$/.exec(line);
  if (!m) throw new Error(`line ${i + 1} is not "first,last,CC": ${line}`);
  const [start, end, cc] = [BigInt(m[1]), BigInt(m[2]), m[3]];
  if (end < start || (last && start <= last.end)) throw new Error(`line ${i + 1} is not in order`);
  if (last && last.cc === cc && last.end + 1n === start) { last.end = end; return; }
  flush(); last = { start, end, cc };
});
flush();
fs.writeFileSync(target, zlib.gzipSync(out.join('\n') + '\n', { level: 9 }));
console.log(`${out.length} ranges, ${fs.statSync(target).size} bytes`);
