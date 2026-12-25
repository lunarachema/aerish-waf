'use strict';
// One product version for the whole Console. The release job writes VERSION into the
// image; a checkout without it says "dev".
const fs = require('fs');
const path = require('path');

function readVersion() {
  for (const f of [path.join(__dirname, '..', 'VERSION'), path.join(__dirname, '..', '..', '..', '..', 'VERSION')]) {
    try { const v = fs.readFileSync(f, 'utf8').trim(); if (/^[\w.+-]{1,40}$/.test(v)) return v; } catch (_) { /* try the next place */ }
  }
  return 'dev';
}
module.exports = { VERSION: process.env.AERISH_VERSION || readVersion() };
