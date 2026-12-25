'use strict';
// ---------------------------------------------------------------------------
// Bans an administrator sets for some time, for every site. (Bans after repeated attacks
// are made by the engines themselves, see engineBans() in engine-client.js.)
//
//   auto-bans.json          { bans: { "<ip or range>": { ip, reason, created, expires, by } } }
//                           times in milliseconds; expires null = without end (old entries)
//   auto-ban-blocklist.conf what the engine reads
// ---------------------------------------------------------------------------
const fs = require('fs');
const path = require('path');
const { MODSEC_DIR, STORE } = require('./config');
const { writeGeoMap } = require('./geo-map');
const { jsonStore } = require('./json-store');
const { normalizeIpOrCidr } = require('./net');

const BAN_STORE = process.env.AUTO_BAN_STORE || path.join(path.dirname(STORE), 'auto-bans.json');
const BAN_FILE = process.env.AUTO_BAN_FILE || path.join(MODSEC_DIR, 'auto-ban-blocklist.conf');
const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const store = jsonStore(BAN_STORE, { bans: {} }, { check: (v) => isObject(v) && isObject(v.bans) });

// Older Consoles stored single addresses as /32 and /128.
const plain = (ip) => normalizeIpOrCidr(ip).replace(/^([\d.]+)\/32$|^([\da-f:.]+)\/128$/i, '$1$2');
const active = (b, now = Date.now()) => isObject(b) && !!normalizeIpOrCidr(b.ip) && (b.expires === null || b.expires === undefined || b.expires > now);
const read = () => Object.values(store.read().bans).filter((b) => active(b));

// [{ ip, reason, since, until (null = without end), by }], newest first.
function listBans() {
  return read().sort((a, b) => (b.created || 0) - (a.created || 0)).map((b) => ({
    ip: plain(b.ip), reason: String(b.reason || ''), since: b.created ? new Date(b.created).toISOString() : null, until: b.expires ? new Date(b.expires).toISOString() : null, by: b.by || null,
  }));
}
const writeFile = () => writeGeoMap(BAN_FILE, 'aerish_auto_ban', read().map((b) => b.ip), 'addresses banned for some time');

// fn(bans) changes the map; the engine's file follows.
async function change(fn) {
  await store.update((v) => {
    const kept = new Map(Object.values(v.bans).filter((b) => active(b)).map((b) => [plain(b.ip), { ...b, ip: plain(b.ip) }]));
    fn(kept);
    v.bans = Object.fromEntries(kept);
  });
  writeFile();
}
const addBan = (ip, { reason = '', until, by }) => change((bans) => bans.set(plain(ip), { ip: plain(ip), reason, created: Date.now(), expires: until, by }));
async function removeBan(ip) {
  let found = false;
  await change((bans) => { found = bans.delete(plain(ip)); });
  return found;
}
// Take out what has ended. Resolves with true when the engine's file changed.
async function pruneBans() {
  const all = Object.values(store.read().bans);
  if (all.every((b) => active(b)) && fs.existsSync(BAN_FILE)) return false;
  await change(() => {});
  return true;
}

module.exports = { BAN_STORE, addBan, listBans, plain, pruneBans, removeBan, writeBanFile: writeFile };
