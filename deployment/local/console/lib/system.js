'use strict';
// ---------------------------------------------------------------------------
// The page System: versions, engines, storage, data that has to stay fresh, and a list of
// checks { id, state: ok|warn|fail|off, detail, key, params }. `detail` is the English
// sentence, key + params its translatable form.
// ---------------------------------------------------------------------------
const fs = require('fs');
const os = require('os');
const path = require('path');
const { ACME_DIRECTORY, ACME_DIRECTORY_STAGING, ACME_ENABLED, AERISH_CLI, STORE, WAF_ENGINE } = require('./config');
const acme = require('./acme');
const acmeDns = require('./acme-dns');
const target = require('./backup-target');
const backups = require('./backups');
const { NO_ADDRESS, configured, expected } = require('./dns-check');
const { listLogs } = require('./events/files');
const { ZONE } = require('./events/time');
const { pick } = require('./events/source');
const { engineStatus } = require('./engine-client');
const { engineOverride, engineWarnings } = require('./engine-warnings');
const { fill } = require('./i18n');
const { feedState } = require('./feeds');
const { licenseStatus } = require('./license');
const { engine } = require('./overview');
const { threatState } = require('./threat-feeds');
const { VERSION } = require('./version');

const DATA = path.dirname(STORE);
const DAY = 24 * 60 * 60 * 1000;
const ageDays = (iso) => (iso ? Math.floor((Date.now() - Date.parse(iso)) / DAY) : null);
const OLD_FEED_DAYS = 7;
const FULL = 90; // percent

// Size of a folder in bytes; stops after 20 000 files so that it never takes long.
async function sizeOf(dir, budget = { files: 20000 }) {
  let total = 0; let entries;
  try { entries = await fs.promises.readdir(dir, { withFileTypes: true }); } catch (_) { return null; }
  for (const e of entries) {
    if (budget.files-- <= 0) break;
    const f = path.join(dir, e.name);
    if (e.isDirectory()) total += await sizeOf(f, budget) || 0;
    else if (e.isFile()) total += await fs.promises.stat(f).then((s) => s.size, () => 0);
  }
  return total;
}
async function disk(dir) {
  try { const s = await fs.promises.statfs(dir); return { free: s.bavail * s.bsize, total: s.blocks * s.bsize, used_percent: Math.round(100 * (1 - s.bavail / s.blocks)) }; } catch (_) { return null; }
}
async function storage() {
  const [used, volume] = await Promise.all([sizeOf(DATA), disk(DATA)]);
  const files = listLogs(); const dir = process.env.SECURITY_LOG_DIR;
  return {
    data: { used, ...volume },
    logs: files.ok ? { used: files.files.reduce((n, f) => n + f.size, 0), files: files.files.length, oldest_day: files.files.length ? files.files[0].day : null, ...(await disk(dir)) } : null,
  };
}

function feeds() {
  const cache = feedState();
  const one = (id, v) => ({ id, count: v.count || 0, fetched_at: v.fetched_at || null, age_days: ageDays(v.fetched_at), error: v.error || null });
  return [one('threat', threatState()), one('tor', cache.tor), one('datacenter', cache.datacenter)];
}
function geo() {
  try { const s = fs.statSync(path.join(DATA, 'geo', 'ip-country-ipv4.csv.gz')); return { available: s.size > 0, updated_at: s.mtime.toISOString() }; } catch (_) { return { available: false, updated_at: null }; }
}

const check = (id, state, key, params = {}) => ({ id, state, detail: fill(key, params), key, params });

function engineChecks(e, engines) {
  const out = [];
  if (e.state === 'down') out.push(check('engine', 'fail', 'No WAF engine answers. Visitors may not reach your sites. Check that the program for the WAF is running.'));
  else if (e.replicas < e.expected) out.push(check('engine', 'warn', 'WAF engines answering: {n} of {expected}.', { n: e.replicas, expected: e.expected }));
  else out.push(check('engine', 'ok', 'WAF engines answering: {n}.', { n: e.replicas }));
  if (e.state !== 'down') {
    const refused = [...e.view.errors.keys()];
    if (refused.length) out.push(check('settings', 'fail', 'The WAF refused the settings of: {sites}. Open the site to see the reason.', { sites: refused.slice(0, 5).join(', ') }));
    else if (e.view.state === 'behind') out.push(check('settings', 'warn', 'The WAF has not loaded the latest settings yet. This normally takes a few seconds.'));
    else if (e.in_sync === null) out.push(check('settings', 'warn', 'This WAF engine cannot say which settings it uses. Update it to the version of the Console.'));
    else out.push(check('settings', 'ok', 'The WAF uses the latest settings.'));
  }
  const forced = engineOverride(engines);
  if (forced) out.push(check('engine_override', forced.mode === 'off' || forced.mode === 'monitor' ? 'fail' : 'warn', forced.text.key, forced.text.params));
  const said = engineWarnings(engines);
  if (said.list.length) out.push(check('settings_warnings', 'warn', 'Settings that do not work as they were written: {n}. They are listed below.', { n: said.total }));
  const p = said.patches;
  if (p && p.error) out.push(check('virtual_patches', 'warn', 'The file with the virtual patches has a mistake: {error}', { error: p.error }));
  else if (p && p.differ) out.push(check('virtual_patches', 'warn', 'The WAF servers use different virtual patches. After a change of the file this passes within minutes.'));
  else if (p) out.push(p.rules.length ? check('virtual_patches', 'ok', 'Virtual patches against known holes in use: {n}.', { n: p.rules.length }) : check('virtual_patches', 'off', 'No virtual patches are in use.'));
  const lost = engines.filter((r) => r.status && r.status.security_log && (r.status.security_log.last_error || r.status.security_log.dropped > 0));
  if (lost.length) out.push(check('log_writing', 'fail', 'The WAF could not write some events. Check the free space and the permissions of the log folder. {error}', { error: String(lost[0].status.security_log.last_error || '').slice(0, 200) }));
  const db = engines.find((r) => r.status && r.status.clickhouse && r.status.clickhouse.enabled);
  if (db) {
    const s = db.status.clickhouse;
    out.push(s.last_error ? check('event_database', 'warn', 'The WAF cannot send events to the event database: {error}', { error: String(s.last_error).slice(0, 200) }) : check('event_database', 'ok', 'Events reach the event database.'));
  }
  return out;
}

async function logCheck(e) {
  const { source, reason, state } = await pick();
  if (!source) {
    return check('events', 'fail', { not_configured: 'The Console cannot see the log of the WAF. Set SECURITY_LOG_DIR to the log folder.', folder_missing: 'The log folder of the WAF does not exist yet. It appears as soon as the WAF runs.', folder_unreadable: 'The Console may not read the log folder of the WAF. Check the permissions of the folder.', database_unreachable: 'The event database does not answer. Check the ClickHouse service.' }[reason]);
  }
  if (state.last_event_at) return check('events', 'ok', 'Events are recorded. The last one arrived at {time}.', { time: state.last_event_at });
  // Nothing recorded can mean a quiet day or a log that never arrives; do not call it healthy.
  return check('events', e.state === 'down' ? 'fail' : 'warn', 'No event was recorded so far. If your sites have visitors, check that the WAF writes its log to the folder that the Console reads.');
}

function feedChecks(list, geoData) {
  const out = [];
  const old = list.filter((f) => f.error || f.age_days === null || f.age_days > OLD_FEED_DAYS);
  if (old.length) out.push(check('feeds', 'warn', 'Some address lists are missing or older than a week: {lists}. Check that this server can reach the internet.', { lists: old.map((f) => f.id).join(', ') }));
  else out.push(check('feeds', 'ok', 'All address lists are up to date.'));
  out.push(geoData.available ? check('countries', 'ok', 'Country data is in place.') : check('countries', 'fail', 'Country data is missing, so country rules do not work. Restart the Console.'));
  return out;
}

function certificateCheck() {
  if (!ACME_ENABLED) return check('certificates', 'off', AERISH_CLI ? acme.REASONS.acme_off : 'Automatic certificates are switched off. Set ACME_ENABLED=true to use them.');
  const problem = acme.toolProblem();
  if (problem === 'no_client') return check('certificates', 'fail', 'Automatic certificates are switched on, but the program for them is missing in this Console. Update the Console.');
  if (problem) return check('certificates', 'fail', AERISH_CLI ? acme.REASONS.no_email : 'Automatic certificates need an e-mail address. Set ACME_EMAIL.');
  if (ACME_DIRECTORY === ACME_DIRECTORY_STAGING) return check('certificates', 'warn', 'Automatic certificates come from the test server and are not trusted by browsers. Change ACME_DIRECTORY for real ones.');
  const dns = acmeDns.publicSettings();
  if (dns.error || dns.missing.length) return check('certificates', 'warn', 'Automatic certificates are switched on, but the values of the DNS provider are missing. Enter them on the page Certificates.');
  if (dns.provider) return check('certificates', 'ok', 'Automatic certificates are switched on, over the DNS of {provider}.', { provider: dns.name });
  return check('certificates', 'ok', 'Automatic certificates are switched on.');
}

function careChecks(store) {
  const b = backups.result(); const out = [];
  if (b.last_error) out.push(check('backup', 'fail', 'The last automatic backup failed: {error}', { error: b.last_error }));
  else if (!b.last_ok_at) out.push(check('backup', 'warn', 'There is no automatic backup yet. The first one is made within a day.'));
  else if (ageDays(b.last_ok_at) > 2) out.push(check('backup', 'warn', 'The last automatic backup is {days} days old.', { days: ageDays(b.last_ok_at) }));
  else out.push(check('backup', 'ok', 'Automatic backups work.'));
  const away = target.result();
  if (away.last_error && (away.enabled || !away.set_up)) out.push(check('backup_target', 'fail', 'The last copy did not reach the storage outside this server: {error}', { error: away.last_error }));
  else if (away.enabled && !away.last_ok_at) out.push(check('backup_target', 'warn', 'No copy was sent to the storage outside this server yet. The first one goes within the hour.'));
  else if (away.enabled && ageDays(away.last_ok_at) > 2) out.push(check('backup_target', 'warn', 'The last copy outside this server is {days} days old.', { days: ageDays(away.last_ok_at) }));
  else if (away.cleanup_error) out.push(check('backup_target', 'warn', 'Copies reach the storage outside this server, but old ones cannot be removed there: {error}', { error: away.cleanup_error }));
  else if (away.enabled) out.push(check('backup_target', 'ok', 'Copies reach the storage outside this server.'));
  const fullest = Math.max(store.data.used_percent || 0, (store.logs && store.logs.used_percent) || 0);
  out.push(fullest >= FULL ? check('disk', fullest >= 97 ? 'fail' : 'warn', 'The disk is {percent}% full. Free some space soon, or events and settings can no longer be saved.', { percent: fullest }) : check('disk', 'ok', 'There is enough free space ({percent}% used).', { percent: fullest }));
  out.push(configured ? check('public_address', 'ok', 'The public address of this WAF is {address}.', { address: expected[0] }) : check('public_address', 'warn', NO_ADDRESS));
  const l = licenseStatus();
  if (l.enabled) out.push(['valid', 'expiring'].includes(l.state) ? check('license', l.state === 'valid' ? 'ok' : 'warn', 'The licence is valid for {days} more days.', { days: l.days_left }) : check('license', 'fail', 'There is no valid licence for this number of sites. Open the page License.'));
  return out;
}

async function system() {
  const [e, store, engines] = await Promise.all([engine(), storage(), WAF_ENGINE === 'coraza' ? engineStatus({ maxAge: 5000 }) : []]);
  const list = feeds(); const geoData = geo();
  const checks = [...(WAF_ENGINE === 'coraza' ? engineChecks(e, engines) : [check('engine', e.state === 'down' ? 'fail' : 'ok', e.state === 'down' ? 'No WAF engine answers. Visitors may not reach your sites. Check that the program for the WAF is running.' : 'WAF engines answering: {n}.', { n: e.replicas })]),
    await logCheck(e), ...feedChecks(list, geoData), certificateCheck(), ...careChecks(store)];
  const known = engines.map((r) => r.status).filter(Boolean);
  return {
    versions: { console: VERSION, engine: e.version, rules: known[0] ? known[0].crs_version || null : null, node: process.version, system: os.type() + ' ' + os.release() + ' ' + os.arch() },
    engine: { type: WAF_ENGINE, state: e.state, replicas: e.replicas, expected: e.expected, in_sync: e.in_sync },
    replicas: engines.map((r) => ({ address: r.address, ok: r.ok, error: r.error, node: r.status ? r.status.node : null, version: r.status ? r.status.version : null, started_at: r.status ? r.status.started_at : null, loaded_at: r.status && r.status.config ? r.status.config.loaded_at : null, sites: r.status && r.status.config ? r.status.config.sites : null })),
    warnings: engineWarnings(engines), storage: store, log_retention_days: parseInt(process.env.SECURITY_LOG_RETENTION_DAYS || '30', 10) || 30, feeds: list, geo: geoData,
    acme: { enabled: ACME_ENABLED, directory: ACME_DIRECTORY, staging: ACME_DIRECTORY === ACME_DIRECTORY_STAGING }, time_zone: ZONE, time: new Date().toISOString(), uptime_seconds: Math.round(process.uptime()), checks,
  };
}

module.exports = { disk, system };
