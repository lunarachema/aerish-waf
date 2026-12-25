'use strict';
// Where events come from: the engine's log files, else ClickHouse, else nowhere.
//   { source, reason, state }    source: the module, or null with a reason
//   reason: not_configured | folder_missing | folder_unreadable | database_unreachable
const clickhouse = require('./clickhouse');
const log = require('./log-source');

let cached = { at: 0, value: null };
async function find() {
  const files = log.state();
  if (files.ok && (!files.empty || !clickhouse.configured())) return { source: log, reason: null, state: files };
  if (clickhouse.configured()) {
    const state = await clickhouse.state();
    if (state.ok) return { source: clickhouse, reason: null, state };
    if (!files.ok) return { source: null, reason: state.reason, state };
  }
  return files.ok ? { source: log, reason: null, state: files } : { source: null, reason: files.reason, state: files };
}
function pick() {
  if (!cached.value || Date.now() - cached.at > 5000) cached = { at: Date.now(), value: find() };
  return cached.value;
}
module.exports = { pick };
