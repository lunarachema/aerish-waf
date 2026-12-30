'use strict';
// One copy of the configuration per day (lib/backups.js), the same copy to the storage
// outside this server (lib/backup-target.js), and the daily look at the licence. Checked
// every hour, so a server that was off at night still gets its copy.
const backups = require('../backups');
const target = require('../backup-target');
const license = require('../license');
const { HOUR, envNumber, every, later, log } = require('./util');

async function daily() {
  const newest = backups.list().find((c) => c.kind === 'daily');
  const today = new Date().toISOString().slice(0, 10);
  if (newest && newest.created_at.slice(0, 10) === today) return;
  const copy = await backups.create('daily');
  log('daily copy of the configuration made: ' + copy.id);
}

function start() {
  const tick = async () => {
    try { await license.note(); } catch (e) { console.error('[aerish-console] licence: ' + e.message); }
    try { await daily(); } catch (e) { console.error('[aerish-console] the daily copy of the configuration failed: ' + e.message); }
    try { const sent = await target.sendDaily(); if (sent) log('the copy was sent to the storage outside this server: ' + sent.key); } catch (e) { console.error('[aerish-console] the copy could not be sent to the storage outside this server: ' + e.message); }
  };
  later(tick, envNumber('BACKUP_DELAY_MS', 60 * 1000, 10));
  every(tick, HOUR);
}

module.exports = { start };
