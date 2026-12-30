'use strict';
// Alerts that cannot fire on this installation, with the reason, so that nobody waits for
// one that never comes: { "<event>": sentence }.
const { WAF_ENGINE } = require('../config');
const clickhouse = require('../events/clickhouse');
const { listLogs } = require('../events/files');
const { licenseStatus } = require('../license');
const { getSettings } = require('../settings');

const NO_EVENTS = 'The Console cannot count attacks, because it does not see the events of the WAF. Set SECURITY_LOG_DIR or CLICKHOUSE_URL.';
const NEEDS_CORAZA = 'Only the Coraza engine reports this.';

// Where the traffic alerts count: 'log', 'clickhouse' or ''.
const trafficSource = () => (listLogs().ok ? 'log' : clickhouse.configured() ? 'clickhouse' : '');

function unavailable() {
  const out = {};
  if (!trafficSource()) Object.assign(out, { attack_spike: NO_EVENTS, block_threshold: NO_EVENTS });
  if (WAF_ENGINE !== 'coraza') Object.assign(out, { engine_outdated: NEEDS_CORAZA, engine_rejected: NEEDS_CORAZA, origin_down: NEEDS_CORAZA });
  if (!licenseStatus().enabled) out.license_expiring = 'This installation does not use a licence key.';
  if (!getSettings().approval.required) out.change_pending = out.approval_off = out.admin_given = 'Changes do not need a second person here. You can switch that on in the settings.';
  return out;
}
module.exports = { trafficSource, unavailable };
