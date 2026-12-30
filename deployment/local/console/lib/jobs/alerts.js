'use strict';
// ---------------------------------------------------------------------------
// Everything that can raise an alert is looked at here; lib/alerts/center.js decides what
// is sent. Watchers may report the same problem at every look.
//
// Times can be changed for tests: ALERT_ENGINE_MS, ALERT_TRAFFIC_MS, ALERT_CARE_MS,
// ALERT_SEND_MS.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const accounts = require('../accounts');
const { trafficSource } = require('../alerts/availability');
const { checkCertificates } = require('../alerts/cert-watch');
const center = require('../alerts/center');
const { loadAlertConfig } = require('../alerts/config');
const { createHealthWatcher } = require('../alerts/engine-watch');
const { createLoginWatcher } = require('../alerts/login-watch');
const { createCounter, createTrafficWatcher } = require('../alerts/traffic-watch');
const approval = require('../approval');
const { onTargetResult } = require('../backup-target');
const backups = require('../backups');
const { listCertificates } = require('../certs');
const { STORE, WAF_ENGINE } = require('../config');
const { engineStatus } = require('../engine-client');
const clickhouse = require('../events/clickhouse');
const { siteIndex } = require('../events/sites');
const { licenseStatus } = require('../license');
const { createTail } = require('../log-tail');
const { onFailedSignIn } = require('../login-limits');
const { disk } = require('../system');
const waf = require('../waf');
const { envNumber, every, later } = require('./util');

const EXPECTED = Math.max(0, parseInt(process.env.WAF_REPLICAS, 10) || 0); // 0: as many as were seen at once
const LOG_DIR = process.env.SECURITY_LOG_DIR || '';
const BACKLOG = 64 * 1024 * 1024; // bytes; older events no longer matter for "in the last minute"

// ---- Engines and the servers behind them ---------------------------------------------
const health = createHealthWatcher(center);
async function lookAtEngines() {
  if (WAF_ENGINE !== 'coraza') {
    const { ids, error } = await waf.lookForReplicas();
    return health.check({ engines: ids.map((address) => ({ address, ok: true, status: null })), expected: EXPECTED, error });
  }
  let sha256 = '';
  try { sha256 = crypto.createHash('sha256').update(fs.readFileSync(STORE)).digest('hex'); } catch (_) { /* no site yet */ }
  return health.check({ engines: await engineStatus({ maxAge: 0 }), expected: EXPECTED, sha256 });
}

// ---- Attacks and blocked requests -----------------------------------------------------
const siteName = (host) => { const s = siteIndex().siteOf(String(host || '')); return s ? s.domain : ''; };
const traffic = createTrafficWatcher({ ...center, siteName, config: loadAlertConfig });
let counter = createCounter(); let tail = null;

async function readLog(now) {
  if (!tail || tail.pending() > BACKLOG) { const t = createTail({ dir: LOG_DIR }); t.toEnd(); tail = t; return; }
  const end = Date.now() + 5000;
  while (Date.now() < end) {
    const r = await tail.read();
    if (!r.bytes) return;
    for (const e of r.entries) counter.add(e, now);
    tail.position = r.next;
  }
}
async function lookAtTraffic() {
  const cfg = loadAlertConfig(); const source = trafficSource();
  if (!source || !cfg.enabled || !(cfg.events.attack_spike || cfg.events.block_threshold)) { tail = null; counter = createCounter(); return; }
  const now = Date.now();
  if (source === 'log') { await readLog(now); traffic.check(counter.lastMinute(now), now); } else traffic.check(await clickhouse.lastMinute(), now);
}

// ---- Disk, certificates, licence -------------------------------------------------------
const size = (bytes) => (bytes >= 1024 ** 3 ? (bytes / 1024 ** 3).toFixed(1) + ' GB' : Math.round(bytes / 1024 ** 2) + ' MB');
async function lookAtDisks(limit) {
  const seen = new Set();
  for (const folder of [path.dirname(STORE), LOG_DIR].filter(Boolean)) {
    let device; try { device = fs.statSync(folder).dev; } catch (_) { continue; }
    if (seen.has(device)) continue; // both folders on one disk are one problem
    seen.add(device);
    const d = await disk(folder); if (!d) continue;
    if (d.used_percent >= limit) center.notify('disk_full', { folder, percent: d.used_percent, free: size(d.free) });
    // Two percent of distance, so that a disk at the limit does not send message after message.
    else if (d.used_percent < limit - 2) center.solved('disk_full', { folder });
  }
}
function lookAtLicense() {
  const l = licenseStatus();
  if (!l.enabled || !l.license || l.days_left > 30) { center.solved('license_expiring'); return; }
  center.notify('license_expiring', { days_remaining: l.days_left, expires_at: l.license.valid_until, customer: l.license.customer });
}
async function lookAround() {
  const { cert_expiry_days, disk_percent } = loadAlertConfig().thresholds;
  checkCertificates(listCertificates(), cert_expiry_days, center);
  lookAtLicense();
  await lookAtDisks(disk_percent);
}

// Never two at once, and a failure is only logged.
function guarded(what, fn) {
  let busy = false;
  return async () => {
    if (busy) return;
    busy = true;
    try { await fn(); } catch (e) { console.error('[aerish-alert] ' + what + ': ' + e.message); } finally { busy = false; }
  };
}
const WEAKER = {
  mode: 'Attacks are no longer stopped', bypass: 'Part of the site is no longer inspected', exception: 'A rule is no longer applied everywhere', delete: 'A site is deleted',
  name: 'A name of a site is no longer served', attacks: 'Fewer attacks are recognised', access: 'Visitors who were refused can get in', limits: 'A limit is higher or gone', data: 'Data and connections are protected less',
};
function listen() {
  onFailedSignIn(createLoginWatcher({ notify: center.notify, limit: () => loadAlertConfig().thresholds.failed_logins, isUser: (n) => !!accounts.getUser(n) }));
  backups.onBackupResult(({ ok, error }) => { if (ok) center.solved('backup_failed'); else center.notify('backup_failed', { error }); });
  onTargetResult(({ ok, error }) => { if (ok) center.solved('backup_failed', { away: true }); else center.notify('backup_failed', { away: true, error }); });
  approval.onChangeRequest((event, c) => {
    if (event !== 'waiting') return;
    const kinds = [...new Set(c.reasons.map((r) => r.kind))];
    center.notify('change_pending', { id: c.id, change: kinds.length === 1 ? WEAKER[kinds[0]] : 'Several settings', site: c.domains.join(', '), requested_by: c.requested_by });
  });
  approval.onSwitchedOff(({ by, at }) => center.notify('approval_off', { by, at }));
  approval.onAdministratorGiven((p) => center.notify('admin_given', p));
}
function start() {
  listen();
  every(guarded('engines', lookAtEngines), envNumber('ALERT_ENGINE_MS', 30000, 50));
  every(guarded('traffic', lookAtTraffic), envNumber('ALERT_TRAFFIC_MS', 10000, 50));
  const care = envNumber('ALERT_CARE_MS', 5 * 60 * 1000, 50); const look = guarded('certificates, licence and disk', lookAround);
  later(look, Math.min(care, 15000)); every(look, care);
  every(guarded('sending', () => center.tick()), envNumber('ALERT_SEND_MS', 5000, 50));
}

module.exports = { start };
