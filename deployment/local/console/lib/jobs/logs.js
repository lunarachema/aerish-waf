'use strict';
// Keeps the daily summaries of the event log up to date (lib/events/summary.js), so that
// totals over a month are ready when somebody opens a page.
const { refreshAll } = require('../events/summary');
const { envNumber, every, later } = require('./util');

function start() {
  let busy = false;
  const tick = async () => {
    if (busy) return;
    busy = true;
    try { await refreshAll(); } catch (e) { console.error('[aerish-console] event summaries: ' + e.message); } finally { busy = false; }
  };
  later(tick, envNumber('LOG_SUMMARY_DELAY_MS', 5000, 10));
  every(tick, 60 * 1000);
}

module.exports = { start };
