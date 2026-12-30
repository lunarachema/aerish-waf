'use strict';
// ---------------------------------------------------------------------------
// In Kubernetes every gateway pod has its own security log, which is gone with the pod.
// This job copies the new lines of all of them into SECURITY_LOG_DIR, where the rest of the
// Console reads them as always (GATEWAY_LOGS=true):
//
//   engine:  blocked-2026-12-24.2.jsonl         here:  blocked-2026-12-24.<pod>.2.jsonl
//
// The copy grows by whole lines only. Its own size is the position to go on from, so
// nothing has to be remembered and nothing is copied twice.
// ---------------------------------------------------------------------------
const fs = require('fs');
const path = require('path');
const { engineLogs, engineLogPart } = require('../engine-client');
const { envNumber, every, later } = require('./util');
const { STORE } = require('../config');
const { readJson, writeJson } = require('../json-store');

const DIR = String(process.env.SECURITY_LOG_DIR || '').trim();
const ENABLED = process.env.GATEWAY_LOGS === 'true' && !!DIR;
const NAME = /^([a-z]+-(\d{4}-\d{2}-\d{2}))((?:\.\d{1,5})?)\.jsonl$/;
const DAY = 24 * 60 * 60 * 1000;
const DROPPED = path.join(path.dirname(STORE), 'gateway-logs-dropped.json'); // copies removed for space: { name: day }, not fetched again
const OF_THE_ENGINE_HERE = /^[a-z]+-\d{4}-\d{2}-\d{2}\.\d+\.jsonl$/; // it cleans up after itself
let dropped = null;
const removed = () => { if (!dropped) dropped = readJson(DROPPED, {}); return dropped; };
const oldestDay = (now = Date.now()) => new Date(now - envNumber('SECURITY_LOG_RETENTION_DAYS', 90, 1) * DAY).toISOString().slice(0, 10);
const PARTS_AT_ONCE = 16; // of one file in one round, so that no pod waits for another

function localName(name, node) {
  const m = NAME.exec(name);
  const pod = String(node || '').replace(/[^A-Za-z0-9_-]/g, '-').slice(0, 80);
  return m && /[A-Za-z]/.test(pod) ? m[1] + '.' + pod + m[3] + '.jsonl' : null;
}
const sizeOf = (file) => { try { return fs.statSync(file).size; } catch (_) { return 0; } };

async function copyFile(address, name, size, target) {
  for (let i = 0; i < PARTS_AT_ONCE; i += 1) {
    const from = sizeOf(target);
    if (from >= size) return;
    const part = await engineLogPart(address, name, from);
    const end = part.lastIndexOf(10) + 1;
    if (!end) return; // the line is still being written
    fs.appendFileSync(target, part.subarray(0, end), { mode: 0o640 });
  }
}

async function copyAll() {
  const seen = new Set();
  await Promise.all((await engineLogs()).map(async ({ address, node, files }) => {
    if (seen.has(node)) return; // one pod with two addresses
    seen.add(node);
    for (const f of files) {
      const own = localName(f.name, node);
      if (!own || NAME.exec(f.name)[2] < oldestDay() || removed()[own]) continue;
      try { await copyFile(address, f.name, f.size, path.join(DIR, own)); } catch (_) { return; } // the pod is going away
    }
  }));
}

// The engine cleans up its own folder; the copies are cleaned up here, with the same limits
// and the same choice: the kind that uses most space gives up its oldest files. The numbers
// about the traffic of many sites thus never push out the record of real blocks.
function cleanUp(now = Date.now()) {
  const max = envNumber('SECURITY_LOG_TOTAL_MB', 2048, 1) * 1024 * 1024;
  const oldest = oldestDay(now); const today = new Date(now).toISOString().slice(0, 10);
  const files = []; const used = {}; let total = 0; let changed = false;
  for (const name of fs.readdirSync(DIR)) {
    const m = /^([a-z]+)-(\d{4}-\d{2}-\d{2})\..+\.jsonl$/.exec(name);
    if (!m || OF_THE_ENGINE_HERE.test(name)) continue;
    const file = path.join(DIR, name);
    if (m[2] < oldest) { fs.rmSync(file, { force: true }); continue; }
    const size = sizeOf(file); total += size; used[m[1]] = (used[m[1]] || 0) + size;
    if (m[2] < today) files.push({ name, file, kind: m[1], day: m[2], size });
  }
  files.sort((x, y) => (x.day < y.day ? -1 : 1));
  while (total > max && files.length) {
    const most = files.reduce((k, f) => (used[f.kind] > used[k] ? f.kind : k), files[0].kind);
    const [f] = files.splice(files.findIndex((x) => x.kind === most), 1);
    fs.rmSync(f.file, { force: true });
    total -= f.size; used[f.kind] -= f.size; removed()[f.name] = f.day; changed = true;
  }
  for (const [name, day] of Object.entries(removed())) if (day < oldest) { delete dropped[name]; changed = true; }
  if (changed) writeJson(DROPPED, dropped);
}

function start() {
  if (!ENABLED) return;
  fs.mkdirSync(DIR, { recursive: true, mode: 0o750 });
  let busy = false; let problem = '';
  const guarded = (fn) => async () => {
    let now = '';
    try { await fn(); } catch (e) { now = e.message; }
    if (now && now !== problem) console.error('[aerish-console] events of the gateway pods: ' + now);
    problem = now;
  };
  const copy = guarded(copyAll);
  const tick = async () => { if (busy) return; busy = true; try { await copy(); } finally { busy = false; } };
  later(tick, 100);
  every(tick, envNumber('GATEWAY_LOGS_MS', 2000, 50));
  every(guarded(async () => cleanUp()), 60 * 60 * 1000);
}

module.exports = { cleanUp, copyAll, localName, start };
