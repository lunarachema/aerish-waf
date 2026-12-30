'use strict';
// ---------------------------------------------------------------------------
// Start-up: safety checks, generated files, and the background jobs (lib/jobs/).
// Every job is best effort, logs its own failures and never keeps the process alive.
// ---------------------------------------------------------------------------
const accounts = require('./accounts');
const approval = require('./approval');
const passwords = require('./passwords');
const {
  ALLOW_DEFAULT_SECRET, CONSOLE_PASSWORD, CONSOLE_SECRET, CONSOLE_USER, DEFAULT_CONSOLE_PASSWORD, DEFAULT_CONSOLE_SECRET,
} = require('./config');
const { wrongValues } = require('./env-check');
const { log } = require('./jobs/util');
const { placeCountryData } = require('./geo-data');
const { prepareFiles } = require('./startup-files');
const { applyResets } = require('./server-reset');

const JOBS = {
  'rule-ids': require('./jobs/rule-ids'), feeds: require('./jobs/feeds'), certificates: require('./jobs/certificates'),
  dns: require('./jobs/dns'), backup: require('./jobs/backup'),
  forwarding: require('./jobs/forwarding'), alerts: require('./jobs/alerts'), logs: require('./jobs/logs'),
  'gateway-logs': require('./jobs/gateway-logs'),
};

// A signing key or password that is printed in our example files is known to everybody:
// with the key anyone can make an administrator session without signing in.
const PLACEHOLDER = /change[ _-]?me|openssl|^(secret|password|admin|aerish)$/i;
function checkSecrets() {
  const wrong = [];
  if (CONSOLE_SECRET === DEFAULT_CONSOLE_SECRET || PLACEHOLDER.test(CONSOLE_SECRET)) wrong.push('CONSOLE_SECRET still has its example value.');
  else if (CONSOLE_SECRET.length < 32) wrong.push('CONSOLE_SECRET is shorter than 32 characters.');
  if (CONSOLE_PASSWORD && (CONSOLE_PASSWORD === DEFAULT_CONSOLE_PASSWORD || PLACEHOLDER.test(CONSOLE_PASSWORD))) wrong.push('CONSOLE_PASSWORD still has its example value.');
  if (!wrong.length) return;
  const help = ' Create a key with: openssl rand -hex 32. Without CONSOLE_PASSWORD the Console prints a one-time password.';
  if (ALLOW_DEFAULT_SECRET) { console.warn('[aerish-console] WARNING: ' + wrong.join(' ') + ' This is for a demo on your own computer only.' + help); return; }
  console.error('[aerish-console] Not started: ' + wrong.join(' ') + help);
  process.exit(1);
}

// Without CONSOLE_PASSWORD the first administrator gets a random password, printed once.
// The person has to choose another one at the first sign-in.
function firstPassword() {
  const u = accounts.getUser(CONSOLE_USER);
  if (CONSOLE_PASSWORD || u.pass_hash || u.source) return;
  const password = passwords.randomPassword();
  const hash = passwords.hashPasswordSync(password);
  accounts.updateUser(CONSOLE_USER, (r) => { Object.assign(r, hash, { must_change: true }); });
  console.log('[aerish-console] First sign-in: user "' + CONSOLE_USER + '", one-time password ' + password + ' (shown only now)');
}

function prepare() {
  checkSecrets();
  for (const w of wrongValues()) console.warn('[aerish-console] WARNING: ' + w);
  const files = prepareFiles();
  log('files for the WAF written for ' + files.written + '/' + files.sites + ' sites' + (files.failures.length ? ', failed: ' + files.failures.join('; ') : ''));
  applyResets();
  try { if (placeCountryData()) log('country data placed in the data folder'); } catch (e) { console.warn('[aerish-console] WARNING: country data not placed, country rules may not work: ' + e.message); }
  firstPassword();
  approval.recover().catch((e) => console.warn('[aerish-console] waiting changes could not be checked: ' + e.message));
}

function startJobs() {
  for (const [name, job] of Object.entries(JOBS)) {
    try { job.start(); } catch (e) { console.error('[aerish-console] job "' + name + '" did not start: ' + e.message); }
  }
}

module.exports = { prepare, startJobs };
