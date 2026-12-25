'use strict';
// Requests and renews certificates (lib/acme.js). Warnings before one expires are sent by
// lib/jobs/alerts.js. `node server.js --renew-due` asks the running Console for a run now.
const fs = require('fs');
const path = require('path');
const acme = require('../acme');
const { secureAll } = require('../cert-files');
const { readState, updateState } = require('../cert-state');
const { STORE } = require('../config');
const { loadStore } = require('../store');
const { envNumber, every, later, log } = require('./util');

const REQUEST = path.join(path.dirname(STORE), 'renew-now');

async function scan() {
  let r = { done: [], failed: [] };
  try { r = await acme.runDue(); } catch (e) { console.error('[certificates] ' + e.message); }
  await updateState((v) => { v.last_scan = { at: new Date().toISOString(), ...r }; });
}

function start() {
  secureAll(loadStore().filter((s) => s.tls !== 'off').map((s) => s.domain));
  acme.enable();
  if (acme.ONLY.size) log('certificates: renewed are names requested here and those in CERT_RENEW_DOMAINS: ' + [...acme.ONLY].sort().join(', '));
  let busy = false;
  const tick = async () => { if (busy) return; busy = true; try { await scan(); } catch (e) { console.error('[certificates] ' + e.message); } finally { busy = false; } };
  later(tick, envNumber('CERT_SCAN_DELAY_MS', 20000, 100));
  every(tick, envNumber('CERT_SCAN_INTERVAL_MS', 5 * 60 * 1000, 500));
  every(() => { if (!busy && fs.existsSync(REQUEST)) { fs.rmSync(REQUEST, { force: true }); tick(); } }, 1000);
}

// The command. It leaves a request for the running Console and waits for its answer, so
// two processes never write the same files. Resolves with the exit code.
async function renewDueCommand() {
  const asked = Date.now();
  fs.writeFileSync(REQUEST, '', { mode: 0o600 });
  for (;;) {
    await new Promise((r) => { setTimeout(r, 500); });
    const waiting = fs.existsSync(REQUEST); const last = readState().last_scan;
    if (!waiting && last && Date.parse(last.at) > asked) {
      console.log('renewed: ' + (last.done.join(', ') || 'none') + '; failed: ' + (last.failed.join(', ') || 'none'));
      return last.failed.length ? 1 : 0;
    }
    const waited = Date.now() - asked;
    if (waited > 30 * 60 * 1000 || (waiting && waited > 5 * 60 * 1000)) { fs.rmSync(REQUEST, { force: true }); console.error('The Console did not answer. Is it running?'); return 2; }
  }
}

module.exports = { renewDueCommand, start };
