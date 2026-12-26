'use strict';
// ---------------------------------------------------------------------------
// Automatic certificates (Let's Encrypt or another ACME authority), by running `lego`.
//
//   renewalOf(site, info)   what happens with this certificate, for the pages:
//                           { auto, state, reason, last_error, hint, last_attempt, next_attempt, directory }
//     state   ok | waiting_dns | requesting | failed | manual | self_signed | unavailable | off
//   request(domain, opts)   on demand; checks what can be checked at once, then works in
//                           the background
//   runDue()                everything that is due now, one after the other
//
// RULES
// - The first certificate is requested by itself only with ACME_ENABLED=true. One this
//   Console obtained is renewed always, at the authority that issued it.
// - A certificate browsers trust is never replaced by one they do not trust, by one that
//   ends earlier, or by one without the name of the site. Uploaded ones are never touched.
// - Nothing is requested while the name leads elsewhere: that can only fail.
// - After a failure the pause grows from one hour to one day. Let's Encrypt allows five
//   failures per name and hour, and locks out clients that keep asking.
// - CERT_RENEW_DOMAINS protects certificates of other environments in a shared folder. It
//   does not stop the renewal of certificates this Console requested itself.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const fs = require('fs');
const net = require('net');
const path = require('path');
const { auditLog } = require('./audit');
const certs = require('./certs');
const { covers, selfSignedPair } = require('./cert-pem');
const { readState, setSiteState, siteState, updateState } = require('./cert-state');
const { changeSites } = require('./change-sites');
const {
  ACME_DIR, ACME_DIRECTORY, ACME_DIRECTORY_PRODUCTION, ACME_DIRECTORY_STAGING, ACME_EMAIL, ACME_ENABLED, LEGO_BIN, LEGO_DATA,
} = require('./config');
const { configured: addressKnown, expected, verifyDns } = require('./dns-check');
const { fail } = require('./fail');
const { run } = require('./run');
const { loadStore } = require('./store');

const MINUTE = 60 * 1000; const HOUR = 60 * MINUTE; const DAY = 24 * HOUR;
const THRESHOLD_DAYS = Math.max(1, Number(process.env.CERT_RENEW_THRESHOLD_DAYS) || 30);
const PAUSES = [HOUR, 3 * HOUR, 12 * HOUR, DAY];
const ONLY = new Set(String(process.env.CERT_RENEW_DOMAINS || '').split(',').map((x) => x.trim().toLowerCase()).filter(Boolean));

const isStaging = (directory) => /staging/i.test(directory);
const iso = (ms) => new Date(ms).toISOString();
// Wildcards need DNS validation, and an address refused by the authority would take the names down with it.
const plainAliases = (site) => (Array.isArray(site.aliases) ? site.aliases : []).filter((a) => !a.startsWith('*.') && !net.isIP(a));

// Is the program there? Looked up in PATH without starting anything.
function legoAvailable() {
  const places = LEGO_BIN.includes('/') ? [LEGO_BIN] : String(process.env.PATH || '').split(':').map((d) => path.join(d, LEGO_BIN));
  return places.some((f) => { try { fs.accessSync(f, fs.constants.X_OK); return fs.statSync(f).isFile(); } catch (_) { return false; } });
}
const toolProblem = () => (!legoAvailable() ? 'no_client' : !ACME_EMAIL ? 'no_email' : null);

// ---- What should happen ---------------------------------------------------
const running = new Set(); // names being requested now

// Where to renew: at the authority that issued it. Older versions kept no note.
function directoryOf(info, state) {
  if (info.directory) return info.directory;
  if (state.directory && state.fingerprint === info.fingerprint_sha256) return state.directory;
  if (info.lets_encrypt) return info.staging ? ACME_DIRECTORY_STAGING : ACME_DIRECTORY_PRODUCTION;
  return ACME_DIRECTORY;
}

// { wanted, auto, state, reason, directory }. wanted: a new certificate is needed now,
// apart from pauses and DNS.
function plan(site, info, state) {
  if (site.tls === 'off') return { wanted: false, auto: false, state: 'off' };
  if (site.tls === 'custom' || info.source === 'custom') return { wanted: false, auto: false, state: 'manual', reason: 'uploaded' };
  const problem = toolProblem();
  const upgrade = info.source === 'acme' && info.staging && (state.requested ? !isStaging(state.requested) : ACME_ENABLED && !isStaging(ACME_DIRECTORY));
  if (info.source === 'acme' && !upgrade) {
    const mine = !!state.fingerprint && state.fingerprint === info.fingerprint_sha256;
    if (ONLY.size && !ONLY.has(site.domain) && !mine) return { wanted: false, auto: false, state: 'manual', reason: 'excluded' };
    if (problem) return { wanted: false, auto: false, state: 'unavailable', reason: problem };
    const base = { auto: true, state: 'ok', directory: directoryOf(info, state) };
    if (info.days_left <= THRESHOLD_DAYS || info.error || !info.covers_domain) return { ...base, wanted: true };
    // Names added later: try once, then again only when the list changes or after a day.
    const names = missingNames(site, info);
    const tried = state.names_tried === names.join(' ') && Date.now() - Date.parse(state.names_tried_at) < DAY;
    return { ...base, wanted: names.length > 0 && !tried };
  }
  // Self-signed, staging or nothing at all.
  if (!ACME_ENABLED && !state.requested) return { wanted: false, auto: false, state: 'self_signed', reason: 'acme_off' };
  if (problem) return { wanted: false, auto: false, state: 'unavailable', reason: problem };
  return { wanted: true, auto: true, state: 'waiting_dns', directory: state.requested || ACME_DIRECTORY };
}
const missingNames = (site, info) => plainAliases(site).filter((a) => !covers(info.names, a));

const REASONS = {
  no_client: 'The program that requests certificates (lego) is missing in this Console image.',
  no_email: 'Set ACME_EMAIL for the Console, then certificates can be requested.',
  acme_off: 'Automatic certificates are switched off (ACME_ENABLED). Request one here, or upload your own.',
  uploaded: 'You uploaded this certificate. Upload the new one before it expires.',
  excluded: 'This name is not in CERT_RENEW_DOMAINS, so this Console does not renew its certificate.',
};
const NOTHING = { auto: false, state: 'manual', reason: null, reason_code: null, last_error: null, hint: null, last_attempt: null, next_attempt: null, directory: null };
function renewalOf(site, info) {
  if (!site) return NOTHING;
  const s = siteState(site.domain);
  const p = plan(site, info, s);
  let { state } = p;
  if (running.has(site.domain)) state = 'requesting';
  else if (p.wanted && s.waiting_dns) state = 'waiting_dns';
  else if (p.wanted && s.last_error) state = 'failed';
  const next = p.wanted ? s.next_attempt || iso(Date.now()) : info.not_after && iso(Date.parse(info.not_after) - THRESHOLD_DAYS * DAY);
  return {
    auto: p.auto, state, reason: p.reason ? REASONS[p.reason] : null, reason_code: p.reason || null,
    last_error: p.wanted ? s.last_error || null : null, hint: p.wanted ? s.hint || null : null, last_attempt: s.last_attempt || null,
    next_attempt: p.auto ? next || null : null, directory: p.directory || null,
  };
}

// ---- One request ----------------------------------------------------------
const LIMITED = /rateLimited|too many (certificates|requests|failed|new orders)/i;
const HINTS = [
  [LIMITED, 'The certificate authority accepts no more requests for now. The Console tries again later by itself.'],
  [/\bCAA\b/, 'A CAA record in the DNS of this domain does not allow this certificate authority. Add it, or remove the record.'],
  [/NXDOMAIN|no such host|no valid (A|AAAA|IP) |DNS problem/i, 'The certificate authority cannot find this name in the public DNS. Check the DNS record.'],
  [/connection refused|timeout|unreachable|Fetching http|error:(connection|unauthorized)/i, 'The certificate authority could not read the test file over HTTP. Port 80 of this WAF must be open to the internet, and the name must lead only here.'],
];
const hintFor = (text) => (HINTS.find(([re]) => re.test(text)) || [null, 'The request did not succeed. The message above says why; the Console log has more.'])[1];

const folderFor = (directory) => path.join(LEGO_DATA, directory === ACME_DIRECTORY_PRODUCTION ? 'production' : isStaging(directory) ? 'staging' : 'ca-' + crypto.createHash('sha256').update(directory).digest('hex').slice(0, 10));

async function runLego(names, directory) {
  const home = folderFor(directory);
  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  const file = (ext) => path.join(home, 'certificates', names[0] + ext);
  // lego answers with its stored certificate while that is still valid. The one in use is
  // in the certificate folder, so lego's own copy is only in the way.
  for (const ext of ['.crt', '.key', '.issuer.crt', '.json', '.pem']) fs.rmSync(file(ext), { force: true });
  const args = ['run', '--accept-tos', '--email', ACME_EMAIL, '--server', directory, '--path', home, '--http', '--http.webroot', ACME_DIR, ...names.flatMap((n) => ['--domains', n])];
  console.log('[certificates] ' + names.join(', ') + ': requesting at ' + directory);
  const r = await run(LEGO_BIN, args, { timeout: 180000 });
  let crt = ''; let key = '';
  try { crt = fs.readFileSync(file('.crt'), 'utf8'); key = fs.readFileSync(file('.key'), 'utf8'); } catch (_) { /* reported below */ }
  if (r.code !== 0 || !crt || !key) throw new Error((r.stderr || r.stdout || (r.error && r.error.message) || 'no answer').trim().split('\n').slice(-6).join('\n').slice(-600));
  return { ...certs.readPair(crt, key, { domain: names[0] }), source: 'acme', directory };
}

// Why this pair must not replace the one in use, or null.
function whyWorse(current, pair) {
  if (!current.trusted || !current.covers_domain) return null;
  if (!pair.trusted) return 'The new certificate is not trusted by browsers, so the current one stays.';
  if (Date.parse(pair.not_after) <= Date.parse(current.not_after)) return 'The new certificate does not last longer than the current one, so that one stays.';
  return null;
}

// Requests, checks and installs. Stores the result; false when it failed.
async function obtain(domain, directory, { req, user, aliases = [] } = {}) {
  const started = Date.now();
  running.add(domain);
  try {
    const pair = await runLego([domain, ...aliases], directory);
    await changeSites((sites, tx) => {
      const site = sites.find((s) => s.domain === domain);
      if (!site || site.tls !== 'automatic') throw new Error('The site changed while its certificate was requested.');
      const current = certs.certInfo(site);
      if (current.source === 'custom') throw new Error('Somebody uploaded a certificate in the meantime.');
      const worse = whyWorse(current, pair);
      if (worse) throw new Error(worse);
      tx.cert(domain, pair);
    }, { quiet: true });
    await setSiteState(domain, { fingerprint: pair.fingerprint, directory, requested: null, waiting_dns: false, last_error: null, hint: null, fails: 0, failed_at: [], next_attempt: null, last_attempt: iso(started), last_success: iso(Date.now()) });
    auditLog(req || null, 'cert.issue', { actor: user || 'system', target: domain, detail: 'issuer=' + pair.issuer + ' until=' + pair.not_after.slice(0, 10) });
    console.log('[certificates] ' + domain + ': installed, valid until ' + pair.not_after);
    return true;
  } catch (e) {
    const text = String(e.message).slice(0, 600);
    const limited = LIMITED.test(text);
    const fails = (siteState(domain).fails || 0) + 1;
    const next = iso(Date.now() + (limited ? retryAfter(text) : PAUSES[Math.min(fails, PAUSES.length) - 1]));
    const hint = hintFor(text);
    console.error('[certificates] ' + domain + ': request ' + fails + ' failed: ' + text);
    await updateState((v) => {
      const old = v.sites[domain] || {};
      const recent = (old.failed_at || []).filter((t) => Date.now() - t < HOUR);
      v.sites[domain] = { ...old, last_error: text, hint, fails, failed_at: recent.concat(Date.now()), next_attempt: next, last_attempt: iso(started) };
      if (limited) v.paused[directory] = next;
    });
    auditLog(req || null, 'cert.issue', { actor: user || 'system', target: domain, result: 'fail', detail: text.replace(/\s+/g, ' ').slice(0, 200) });
    return false;
  } finally { running.delete(domain); }
}
// "retry after 2026-12-24 10:00:00 UTC" as Let's Encrypt writes it; six hours otherwise.
function retryAfter(text) {
  const m = text.match(/retry after (\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})/i);
  const wait = m ? Date.parse(m[1] + 'T' + m[2] + 'Z') - Date.now() : 6 * HOUR;
  return Math.min(Math.max(wait, HOUR), 7 * DAY);
}
const pausedUntil = (directory) => { const t = Date.parse(readState().paused[directory] || ''); return t > Date.now() ? t : 0; };

// Requests go one at a time, whoever asked.
let queue = Promise.resolve();
const enqueue = (fn) => { const p = queue.then(fn, fn); queue = p.catch(() => {}); return p; };

// Only names that lead here: one wrong name makes the whole request fail.
async function readyAliases(site) {
  const list = plainAliases(site).slice(0, 99);
  const checks = await Promise.all(list.map((a) => verifyDns(a).catch(() => ({ ok: false }))));
  return list.filter((_, i) => checks[i].ok);
}

// ---- On demand ------------------------------------------------------------
// directory: 'production' | 'staging' | nothing (where it came from, else ACME_DIRECTORY).
async function request(domain, { directory, req, ctx } = {}) {
  const site = loadStore().find((s) => s.domain === domain);
  if (!site) throw fail(404, 'There is no site for {domain}. Add the site first, then request its certificate.', { domain }, { code: 'not_found', field: 'domain' });
  if (site.tls !== 'automatic') throw fail(409, 'Choose automatic HTTPS for this site first.', null, { code: 'not_automatic', field: 'tls' });
  if (directory && !['production', 'staging'].includes(directory)) throw fail(400, 'Choose production or staging.', null, { field: 'directory' });
  const problem = toolProblem();
  if (problem) throw fail(409, REASONS[problem], null, { code: problem });
  const info = certs.certInfo(site); const state = siteState(domain);
  let target = info.source === 'acme' && !info.staging ? directoryOf(info, state) : ACME_DIRECTORY;
  if (directory) target = directory === 'production' ? ACME_DIRECTORY_PRODUCTION : ACME_DIRECTORY_STAGING;
  const good = info.trusted && info.covers_domain;
  if (good && info.source === 'custom') throw fail(409, 'This site uses a certificate you uploaded, and it still works. Remove it first if you want an automatic one.', null, { code: 'uploaded' });
  if (good && isStaging(target)) throw fail(409, 'This site has a certificate browsers trust. A test certificate would replace it and visitors would see a warning.', null, { code: 'would_downgrade' });
  if (running.has(domain)) throw fail(409, 'A certificate for this site is being requested right now.', null, { code: 'busy' });
  const paused = pausedUntil(target);
  if (paused) throw fail(429, 'The certificate authority accepts no more requests for now. Try again after {time}.', { time: iso(paused) }, { code: 'paused' });
  const recent = (state.failed_at || []).filter((t) => Date.now() - t < HOUR);
  if (recent.length >= 4) throw fail(429, 'Four requests failed within one hour. Solve the problem shown, then try again after {time}.', { time: iso(recent[0] + HOUR) }, { code: 'too_many_failures' });
  const dns = await verifyDns(domain);
  if (!dns.ok) {
    if (!addressKnown && !dns.proxy) throw fail(409, 'This WAF does not know its public address. Set WAF_PUBLIC_IP or WAF_PUBLIC_HOSTNAME for the Console.', null, { code: 'no_address' });
    await setSiteState(domain, { waiting_dns: true });
    throw fail(409, 'The name {domain} does not lead to this WAF yet. Expected: {expected}. Found: {found}.', { domain, expected: expected.join(', '), found: dns.detected.concat(dns.detected6).join(', ') || '-' }, { code: 'dns_mismatch' });
  }
  if (running.has(domain)) throw fail(409, 'A certificate for this site is being requested right now.', null, { code: 'busy' });
  running.add(domain);
  await setSiteState(domain, { requested: target, waiting_dns: false });
  enqueue(async () => obtain(domain, target, { req, user: ctx && ctx.user, aliases: await readyAliases(site) })).catch((e) => { running.delete(domain); console.error('[certificates] ' + e.message); });
  return renewalOf(site, info);
}

// ---- In the background ----------------------------------------------------
async function renewSelfSigned(domain) {
  const pair = await selfSignedPair(domain);
  await changeSites((sites, tx) => {
    const site = sites.find((s) => s.domain === domain);
    if (site && certs.certInfo(site).source === 'self_signed') tx.cert(domain, pair);
  }, { quiet: true });
}
// The next check of a name that does not lead here yet: soon at first, then hourly.
async function waitForDns(domain, state) {
  const since = (state.waiting_dns && state.waiting_since) || iso(Date.now());
  const pause = Date.now() - Date.parse(since) < HOUR ? 5 * MINUTE : HOUR;
  await setSiteState(domain, { waiting_dns: true, waiting_since: since, next_attempt: iso(Date.now() + pause) });
}
// One site. true: new certificate, false: failed, null: nothing to do.
async function step(site) {
  const info = certs.certInfo(site); const state = siteState(site.domain);
  if (site.tls === 'automatic' && info.source === 'self_signed' && info.days_left <= THRESHOLD_DAYS && !info.shared) await renewSelfSigned(site.domain);
  const p = plan(site, info, state);
  if (!p.wanted || running.has(site.domain) || Date.parse(state.next_attempt || '') > Date.now() || pausedUntil(p.directory)) return null;
  if (!(await verifyDns(site.domain)).ok) { await waitForDns(site.domain, state); return null; }
  if (state.waiting_dns) await setSiteState(site.domain, { waiting_dns: false });
  const aliases = await readyAliases(site);
  const names = missingNames(site, info);
  if (names.length) await setSiteState(site.domain, { names_tried: names.join(' '), names_tried_at: iso(Date.now()) });
  // Only other names are missing, and none of them leads here yet.
  if (info.trusted && info.covers_domain && info.days_left > THRESHOLD_DAYS && !names.some((n) => aliases.includes(n))) return null;
  if (running.has(site.domain)) return null; // somebody asked for it while the names were checked
  return obtain(site.domain, p.directory, { aliases });
}

// { done, failed }: names.
const runDue = () => enqueue(async () => {
  const out = { done: [], failed: [] };
  for (const site of loadStore()) {
    let r = null;
    try { r = await step(site); } catch (e) { r = false; console.error('[certificates] ' + site.domain + ': ' + e.message); }
    if (r !== null) out[r ? 'done' : 'failed'].push(site.domain);
  }
  const known = new Set(loadStore().map((s) => s.domain));
  if (Object.keys(readState().sites).some((d) => !known.has(d))) await updateState((v) => { for (const d of Object.keys(v.sites)) if (!known.has(d)) delete v.sites[d]; });
  return out;
});

// Look again soon, because sites changed. Does nothing before the job has started.
let enabled = false; let timer = null;
const enable = () => { enabled = true; };
function wake() {
  if (!enabled || timer) return;
  timer = setTimeout(() => { timer = null; runDue().catch((e) => console.error('[certificates] ' + e.message)); }, 1500);
  timer.unref();
}

module.exports = { ONLY, THRESHOLD_DAYS, enable, legoAvailable, renewalOf, request, runDue, toolProblem, wake };
