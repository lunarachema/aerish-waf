'use strict';
// ---------------------------------------------------------------------------
// Bringing a backup back.
//
//   const report = await restore(content, { mode, dryRun, req, ctx });
//
// mode 'merge'    adds and overwrites what the backup contains; everything else stays
// mode 'replace'  makes the installation equal to the backup
//
// A dry run uses the same code and returns the same report; it only does not write.
// For real, in this order: ask the engine, make a copy of the present state, write the
// files, change the sites. When any step fails everything written is put back.
//
// Sections with emptied secrets (backup without a passphrase) never overwrite settings
// this server already has: half a mail account is worse than the working one.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const acmeDns = require('./acme-dns');
const { refilledAddresses } = require('./address-keys');
const { writeBanFile } = require('./bans');
const approval = require('./approval');
const auth = require('./auth');
const { auditLog } = require('./audit');
const { folderOf } = require('./cert-files');
const { chooseCertificates, stored, wildcardOf } = require('./backup-certs');
const { DATA, STORES, store } = require('./backup-stores');
const target = require('./backup-target');
const { hasCert, replaceCert, selfSignedPair } = require('./certs');
const { changeSites, regenerate } = require('./change-sites');
const { WAF_ENGINE } = require('./config');
const { clientIp } = require('./client-address');
const { validateSites } = require('./engine-client');
const { forEngine } = require('./engine-access');
const { fail } = require('./fail');
const forwarding = require('./forwarding');
const { fill } = require('./i18n');
const { StoreError, readJson, withLock, writeJson } = require('./json-store');
const { ipAllowed, normalizeIpList } = require('./net');
const { checkOriginAddress } = require('./origin-check');
const { serversIn } = require('./policy');
const { administrators, planAccounts } = require('./restore-accounts');
const history = require('./revisions');
const { refilled } = require('./routes');
const sessions = require('./sessions');
const sso = require('./sso-config');
const { ssoChanged } = require('./sso-change');
const { checkSettings, publishEngineSettings } = require('./settings');
const { DOMAIN, HOST } = require('./site-fields');
const { isFact, migrateSite, sameValue: same } = require('./store');
const { restoredTokens } = require('./tokens');
const { weakens } = require('./weaker');

const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const copy = (v) => JSON.parse(JSON.stringify(v));
const badBackup = (sentence, field, error) => fail(400, sentence, null, { field: 'bundle', code: 'bad_backup', errors: [{ field, error }] });
// Something the administrator has to do afterwards. key and params are for translation.
const todo = (code, key, params, extra) => ({ code, text: fill(key, params), key, params: params || {}, ...extra });

function deepMerge(base, over) {
  const out = { ...base };
  for (const [k, v] of Object.entries(over)) if (k !== '__proto__') out[k] = isObject(out[k]) && isObject(v) ? deepMerge(out[k], v) : v;
  return out;
}

// --- Sites --------------------------------------------------------------------
// What this server found out itself (DNS, certificate, state) is not configuration.
const part = (site, facts) => Object.fromEntries(Object.entries(site).filter(([k]) => isFact(k) === facts));

// The engine connects to `addr` and the page shows host and port, so one is made from the other.
function sameAddress(o) {
  const old = o.host ? null : /^([^:]+):(\d+)$/.exec(String(o.addr || '')); // of an early version
  if (old) { o.host = old[1]; o.port = old[2]; }
  const host = String(o.host || ''); const port = Number(o.port);
  if (!HOST.test(host) || !Number.isInteger(port) || port < 1 || port > 65535) return false;
  if (o.addr !== undefined) o.addr = host + ':' + port;
  return true;
}
function checkSites(list) {
  const seen = new Set();
  for (const s of list) {
    const domain = isObject(s) ? String(s.domain || '').toLowerCase() : '';
    // The name becomes a folder and a file name, so it must be a plain host name.
    if (!DOMAIN.test(domain) || seen.has(domain) || !Array.isArray(s.origins) || !s.origins.every(isObject)) throw badBackup('This backup contains a site that cannot be used here.', 'sites', domain.slice(0, 100) || 'without a name');
    const servers = s.origins.concat((Array.isArray(s.routes) ? s.routes : []).flatMap((r) => (r && Array.isArray(r.origins) ? r.origins : [])));
    if (!servers.every((o) => isObject(o) && sameAddress(o))) throw badBackup('This backup contains a site that cannot be used here.', 'sites', domain + ': the address of a server');
    seen.add(domain);
  }
}
// A file can name any server. What nobody could enter here does not come in this way either: the
// services of the WAF, this machine itself, a cloud. Servers that are in use here stay.
async function checkServers({ mine, sites }) {
  const key = (o) => o.host + ':' + o.port; const known = new Set(mine.flatMap(serversIn).map(key)); const asked = new Map(); const errors = [];
  const changed = new Set(sites.report.added.concat(sites.report.changed.map((c) => c.domain)));
  await Promise.all(sites.next.filter((s) => changed.has(s.domain)).flatMap((s) => serversIn(s).map(async ({ field, ...o }) => {
    if (known.has(key(o))) return;
    if (!asked.has(key(o))) asked.set(key(o), checkOriginAddress(o));
    const r = await asked.get(key(o));
    if (!r.ok && r.code !== 'unresolved') errors.push({ domain: s.domain, server: key(o), field, error: fill(r.sentence, r.params) });
  })));
  if (!errors.length) return;
  const [e] = errors.sort((a, b) => (a.domain + a.field < b.domain + b.field ? -1 : 1));
  throw fail(400, 'This backup sends visitors of {domain} to {server}, and the WAF must not do that: it is the WAF itself, this machine or its cloud provider. Nothing was changed. If this is really your application, add it to ALLOWED_PRIVATE_ORIGINS.', { domain: e.domain, server: e.server }, { field: 'bundle', code: 'bad_backup', errors });
}

// ids remembers the id given to each new site, so that repeating the plan gives the same result.
function planSites(current, incoming, { mode, ids }) {
  const report = { added: [], changed: [], unchanged: 0, removed: [] };
  const mine = new Map(current.map((s) => [s.domain, s]));
  const taken = new Set(current.map((s) => s.id));
  const next = incoming.map((raw) => {
    const domain = raw.domain.toLowerCase();
    const have = mine.get(domain);
    const settings = { ...part(raw, false), domain };
    if (have) {
      if (same(part(have, false), settings)) { report.unchanged += 1; return have; }
      report.changed.push({ domain, fields: Object.keys({ ...have, ...settings }).filter((k) => !isFact(k) && !same(have[k], settings[k])).sort() });
      return { ...part(have, true), ...settings };
    }
    report.added.push(domain);
    if (!ids.has(domain)) ids.set(domain, /^[\w-]{8,64}$/.test(raw.id || '') && !taken.has(raw.id) ? raw.id : crypto.randomUUID());
    const id = ids.get(domain); taken.add(id);
    return { id, created_at: raw.created_at || new Date().toISOString(), cert_issuer: raw.cert_issuer || null, cert_subject: raw.cert_subject || null, dns_status: 'pending', dns_checked_at: null, dns_detected: [], ...settings };
  });
  const names = new Set(next.map((s) => s.domain));
  const others = current.filter((s) => !names.has(s.domain));
  if (mode === 'merge') { report.unchanged += others.length; return { next: others.concat(next), report }; }
  report.removed = others.map((s) => s.domain);
  return { next, report };
}

// History belongs to a site id. Entries of both sides are kept: nobody's trail disappears.
// Returns [[id of the site here, entries of the backup]] for the sites that get new entries.
function planHistory(incoming, sites, incomingSites) {
  const oldId = new Map(incomingSites.map((s) => [s.domain.toLowerCase(), s.id]));
  return sites.map((s) => [s.id, incoming[oldId.get(s.domain)] || []]).filter(([id, list]) => list.length && history.add(id, list, { dryRun: true }));
}

// Every HTTPS site needs a certificate, or its visitors only see an error.
function planCertificates(list, sites, report, attention) {
  const chosen = chooseCertificates(list, sites);
  const need = []; // sites with their own certificate that nobody has
  report.installed = [...chosen.pairs.keys()].sort(); report.kept = chosen.kept.sort(); report.broken = chosen.broken.sort(); report.missing = []; report.requested = [];
  // The temporary certificate of an earlier restore does not count for a site that wants its own.
  const available = (name, custom) => {
    const pair = name && (chosen.pairs.get(folderOf(name)) || stored(name));
    return !!pair && !(custom && pair.source === 'self_signed');
  };
  for (const s of sites) {
    if (s.tls === 'off' || available(s.domain, s.tls === 'custom') || available(wildcardOf(s.domain), s.tls === 'custom')) continue;
    if (s.tls === 'custom') { need.push(s.domain); report.missing.push(s.domain); } else report.requested.push(s.domain);
  }
  for (const domain of need) attention.push(todo('certificate_missing', '{domain} needs its certificate again: upload it under Certificates. Until then visitors see a security warning.', { domain }, { domain }));
  return { ...chosen, need };
}

// --- The other files ------------------------------------------------------------
// After secrets were emptied a channel cannot work: switch it off and say what to enter.
function switchOff(value, removed) {
  const out = copy(value); const names = new Set();
  for (const p of removed) {
    let at = out; let target = typeof out.enabled === 'boolean' ? { of: out, name: '' } : null;
    for (const k of p.split(/[.[\]]+/).filter(Boolean).slice(0, -1)) {
      at = isObject(at) || Array.isArray(at) ? at[k] : undefined;
      if (isObject(at) && typeof at.enabled === 'boolean') target = { of: at, name: k };
    }
    if (!target) continue;
    if (target.of.enabled) names.add(target.name);
    target.of.enabled = false;
  }
  return { value: out, names: [...names] };
}

const activeBans = (v) => ({ ...v, bans: Object.fromEntries(Object.entries(v.bans || {}).filter(([, b]) => b && (b.expires == null || b.expires > Date.now()))) });

function usable(theirs, check, id, sentence) {
  try { check(theirs); } catch (e) { throw badBackup(sentence, id + '.' + ((e.extra || {}).field || ''), e.message); }
  return theirs;
}
// Per store: how the two sides become one. (mine may be null)
const COMBINE = {
  blocklist: (mine, theirs, merge) => normalizeIpList(merge ? (mine || []).concat(theirs) : theirs, 'blocklist'),
  bans: (mine, theirs, merge) => activeBans(merge ? deepMerge(mine || {}, theirs) : theirs),
  license: (mine, theirs, merge) => (merge && mine ? mine : theirs),
  // One account at one service: a mixture of two would work with neither. The values of the DNS
  // provider become the environment of a program, so nothing gets in that could not be typed here.
  backup_target: (_mine, theirs) => usable(theirs, target.checkStored, 'backup_target', 'This backup contains settings of the storage for backups that cannot be used here.'),
  acme_dns: (_mine, theirs) => usable(theirs, acmeDns.checkStored, 'acme_dns', 'This backup contains settings of the DNS provider that cannot be used here.'),
  settings: (mine, theirs, merge) => {
    let checked;
    try { checked = checkSettings(theirs); } catch (e) { throw badBackup('This backup contains general settings that cannot be used here.', 'settings.' + e.extra.field, e.message); }
    return { ...(merge ? deepMerge(mine || {}, checked) : checked), updated_at: new Date().toISOString() };
  },
};

// { action, next } for one store. action: restored | cleared | unchanged | kept | absent; next undefined = leave the file.
function planStore(s, mine, content, env, attention) {
  const state = isObject(content.sections[s.id]) ? content.sections[s.id].state : undefined;
  if (state === 'empty' && env.mode === 'replace' && mine !== null && s.keep !== 'server') return { action: 'cleared', next: null };
  if (state === 'empty' || state === undefined) return { action: 'absent' };
  if (state === 'omitted') return { action: mine === null ? 'absent' : 'kept' };
  let theirs = content.data[s.id];
  if (s.id === 'console_access') {
    const list = Array.isArray(theirs.ip_allowlist) ? theirs.ip_allowlist : [];
    if (list.length && !ipAllowed(env.ip, list)) {
      attention.push(todo('console_access_kept', 'The list of addresses that may open the Console was not restored, because your address {ip} is not on it. Check the list under Account security.', { ip: env.ip }));
      return { action: 'kept' };
    }
  }
  if (state === 'redacted') {
    if (mine !== null) return { action: 'kept' };
    const off = switchOff(theirs, content.sections[s.id].removed || []);
    theirs = off.value;
    if (s.id === 'acme_dns' && theirs.provider) attention.push(todo('dns_keys_missing', 'The backup has no keys for the DNS provider. Enter them again on the page Certificates.', {}, { section: s.id }));
    if (off.names.length) attention.push(todo('secrets_missing', 'The backup has no passwords. Enter them again and switch on: {names}.', { names: off.names.map((n) => n || s.title).join(', ') }, { section: s.id }));
  }
  if (['tokens', 'tv_links'].includes(s.id)) {
    const names = Object.keys(theirs).filter((k) => !mine || !mine[k]).map((k) => String(theirs[k].name || k).slice(0, 80));
    if (names.length) attention.push(todo('keys_work_again', 'These access keys work again. Delete the ones nobody needs: {names}.', { names: names.join(', ') }, { section: s.id }));
  }
  const combine = COMBINE[s.id] || ((a, b, merge) => (merge && a ? deepMerge(a, b) : b));
  if (s.id === 'tokens') theirs = restoredTokens(mine, theirs, env.by);
  const next = combine(mine, theirs, env.mode === 'merge');
  const ignoreTime = (v) => (isObject(v) ? { ...v, updated_at: null } : v);
  return mine !== null && same(ignoreTime(mine), ignoreTime(next)) ? { action: 'unchanged' } : { action: 'restored', next };
}

// --- The whole plan -------------------------------------------------------------
// The present content of a store. A damaged file counts as empty: restoring is the way out.
function present(s, fallback, damaged) {
  try { return readJson(s.file, fallback, { check: s.check }); } catch (e) {
    if (!(e instanceof StoreError)) throw e;
    damaged.add(s.id); return fallback;
  }
}

function makePlan(content, env) {
  const attention = []; const damaged = new Set();
  const incoming = (content.data.sites === undefined ? [] : content.data.sites).map((s) => migrateSite(copy(s)));
  checkSites(incoming);
  const mine = present(store('sites'), [], damaged);
  // A readable backup has no passwords for paths. This server may still have them.
  const redacted = (content.sections.sites || {}).state === 'redacted';
  for (const s of incoming) {
    const here = mine.find((x) => x.domain === s.domain.toLowerCase()) || {};
    if (redacted) {
      const { value, without } = refilledAddresses(s, here); Object.assign(s, value);
      for (const address of new Set(without)) attention.push(todo('address_key_missing', '{domain}: the backup does not have the key in the address {address}. Enter the whole address again. Until then the service behind it may refuse.', { domain: s.domain, address }, { domain: s.domain }));
    }
    if (!Array.isArray(s.routes)) continue;
    const { routes, without } = refilled(s.routes, here.routes);
    s.routes = routes;
    if (without.length) attention.push(todo('path_passwords_missing', '{domain}: the backup has no passwords for the sign-in of a path. Enter them again for: {names}. Until then these people cannot sign in there.', { domain: s.domain, names: [...new Set(without)].join(', ').slice(0, 300) }, { domain: s.domain }));
  }
  const hasSites = content.data.sites !== undefined || (env.mode === 'replace' && (content.sections.sites || {}).state === 'empty');
  const sites = hasSites ? planSites(mine, incoming, env) : { next: mine, report: { added: [], changed: [], unchanged: mine.length, removed: [] } };
  const weaker = approval.required() ? weakens(mine, sites.next) : [];
  if (weaker.length) {
    throw fail(409, 'This restore lowers the protection of some sites, and here that needs a second administrator. Switch off the approval under Settings first.', null, { code: 'approval_on', errors: weaker });
  }
  const report = { sites: sites.report, certificates: {}, accounts: null, sections: [], attention };
  const mentioned = new Set(incoming.map((s) => s.domain.toLowerCase()));
  const certificates = planCertificates(content.data.certificates, sites.next.filter((s) => mentioned.has(s.domain)), report.certificates, attention);
  const files = []; let given = []; let office = [];
  for (const s of STORES) {
    if (s.id === 'sites') continue;
    if (s.id === 'revisions') {
      const next = planHistory(content.data.revisions || {}, sites.next, incoming);
      files.push({ store: s, ...(next.length ? { action: 'restored', next } : { action: 'unchanged' }) }); continue;
    }
    const now = present(s, null, damaged);
    let r;
    if (s.id === 'accounts') {
      if (!content.data.accounts) r = { action: 'kept' };
      else { const a = planAccounts({ version: 2, ...(now || {}), users: (now || {}).users || {} }, content.data.accounts, env); report.accounts = a.report; given = a.given; r = { action: 'restored', next: a.next }; }
    } else r = planStore(s, now, content, env, attention);
    if (s.id === 'sso' && r.next !== undefined) { const noted = sso.noteRestored(now, r.next || {}, env.approval ? env.behind : null); office = noted.changes; if (r.next) r.next = noted.next; }
    if (r.next !== undefined && r.next !== null && now !== null && same(now, r.next)) r = { action: 'unchanged' };
    files.push({ store: s, ...r });
  }
  report.sections = files.map((f) => ({ id: f.store.id, title: f.store.title, action: f.action }));
  if (report.accounts) {
    const a = report.accounts;
    if (a.need_password.length) attention.push(todo('accounts_need_password', 'These accounts are switched off until you give them a new password: {names}.', { names: a.need_password.join(', ') }, { names: a.need_password }));
    if (a.need_mfa.length) attention.push(todo('accounts_need_mfa', 'These people must set up 2-step sign-in again: {names}.', { names: a.need_mfa.join(', ') }, { names: a.need_mfa }));
  }
  // Nobody can approve their own change: with one administrator every change would wait for ever.
  const rules = files.find((f) => f.store.id === 'settings' && f.next && f.next.approval && f.next.approval.required);
  const people = files.find((f) => f.store.id === 'accounts');
  if (rules && administrators((people.next || present(people.store, { users: {} }, damaged)).users || {}).length < 2) {
    rules.next.approval.required = false;
    attention.push(todo('approval_off', 'Approval by a second person stays off, because there is only one administrator here.'));
  }
  for (const id of damaged) attention.push(todo('damaged_file', 'A damaged file will be set aside and replaced: {name}.', { name: path.basename(store(id).file) }, { section: id }));
  return { incoming, mine, sites, certificates, files, report, damaged, given, office };
}

// { checked, errors, warnings }: would the engine accept these sites?
async function askEngine(plan) {
  if (WAF_ENGINE !== 'coraza') return { checked: false, errors: [], warnings: [] };
  const touched = new Set([...plan.report.sites.added, ...plan.report.sites.changed.map((c) => c.domain)]);
  if (!touched.size) return { checked: false, errors: [], warnings: [] };
  const v = await validateSites(JSON.stringify(plan.sites.next, null, 2));
  return { checked: v.supported, errors: v.ok ? [] : v.errors.filter((e) => !e.domain || touched.has(e.domain)), warnings: v.warnings };
}

// --- Writing --------------------------------------------------------------------
function putBack(file, bytes, { secret, engine }) {
  if (bytes === null) { fs.rmSync(file, { force: true }); return; }
  fs.writeFileSync(file + '.undo', bytes, { mode: secret || engine ? 0o600 : 0o644 });
  if (engine) forEngine(file + '.undo');
  fs.renameSync(file + '.undo', file);
}
function rawBytes(file) { try { return fs.readFileSync(file); } catch (_) { return null; } }

function setAside(plan, undo) {
  for (const id of plan.damaged) {
    const { file } = store(id);
    for (const f of [file, file + '.bak']) {
      const bytes = rawBytes(f);
      if (bytes === null) continue;
      const aside = path.join(DATA, 'backups', 'damaged-' + new Date().toISOString().replace(/[:.]/g, '-') + '-' + path.basename(f));
      fs.mkdirSync(path.dirname(aside), { recursive: true, mode: 0o700 });
      fs.writeFileSync(aside, bytes, { mode: 0o600 }); fs.rmSync(f);
      undo.push(() => putBack(f, bytes, store(id)));
    }
  }
}
function writeFiles(plan, undo) {
  return plan.files.filter((f) => f.next !== undefined).reduce((before, f) => before.then(() => withLock(f.store.file, () => {
    if (f.store.id === 'revisions') { for (const [id, list] of f.next) { const back = history.add(id, list); if (back) undo.push(back); } return; }
    const { file, secret, engine } = f.store; const bytes = rawBytes(file);
    undo.push(() => putBack(file, bytes, f.store));
    // Without the .bak an emptied store would come back at the next read.
    if (f.next === null) { fs.rmSync(file, { force: true }); fs.rmSync(file + '.bak', { force: true }); } else writeJson(file, f.next, { secret, engine });
  })), Promise.resolve());
}

async function writeSites(content, plan, env, undo) {
  const { pairs, need } = plan.certificates;
  // A wildcard serves many sites, so it must be in place before they are checked.
  for (const [folder, pair] of pairs) if (folder.startsWith('_.')) undo.push(replaceCert(folder, pair));
  const placeholders = new Map();
  for (const domain of need) placeholders.set(domain, await selfSignedPair(domain));
  const all = content.data.sites !== undefined || plan.report.sites.removed.length > 0;
  const change = await changeSites((sites, tx) => {
    // Counted again on the list as it is now: another change may have come in between.
    if (all) sites.splice(0, sites.length, ...planSites(sites, plan.incoming, env).next);
    for (const s of sites) {
      if (s.tls === 'off') continue;
      if (pairs.has(s.domain)) tx.cert(s.domain, pairs.get(s.domain));
      else if (placeholders.has(s.domain) && !hasCert(s.domain)) tx.cert(s.domain, placeholders.get(s.domain));
    }
  }, { req: env.req, ctx: env.ctx, note: 'restore' });
  return change.engine;
}

// Settings some modules keep in memory, files made from the restored ones, and old sessions.
// A part that fails is reported and must not keep the others, the engine's above all, waiting.
async function activate(plan, env, beginForwarding) {
  const written = new Map(plan.files.filter((f) => f.next).map((f) => [f.store.id, f.next]));
  const a = plan.report.accounts;
  for (const part of [
    () => { if (written.has('console_access')) auth.saveAllowlist(written.get('console_access').ip_allowlist || []); },
    () => { if (a) for (const name of [...a.changed, ...a.removed]) if (name !== env.actor) sessions.endAll(name); },
    () => { if (env.approval && !approval.required()) approval.switchedOff(env.ctx.user); },
    () => { for (const name of plan.given) approval.administratorGiven(name, env.ctx.user); },
    () => { if (plan.office.length) ssoChanged(plan.office, sso.getSso(), { req: env.req, ctx: env.ctx, noted: env.approval }); },
    () => publishEngineSettings(), () => writeBanFile(), () => regenerate(), beginForwarding,
  ]) { try { await part(); } catch (e) { console.error('[aerish-console] after the restore: ' + e.message); } }
}

const summary = (r) => 'sites +' + r.sites.added.length + ' ~' + r.sites.changed.length + ' -' + r.sites.removed.length +
  (r.accounts ? ', accounts +' + r.accounts.added.length + ' ~' + r.accounts.changed.length + ' -' + r.accounts.removed.length : '') +
  ', ' + r.sections.filter((s) => ['restored', 'cleared'].includes(s.action)).map((s) => s.id).join(' ');

// content: from openFile(). copyFirst(): makes the copy of the present state and returns it.
async function restore(content, { mode, dryRun, req, ctx, copyFirst }) {
  return withLock('restore', async () => {
    const env = { mode, req, ctx, ids: new Map(), ip: clientIp(req), actor: ctx.token ? null : ctx.user, by: approval.personOf(ctx), behind: approval.behind(ctx), approval: approval.required() };
    let plan = makePlan(content, env);
    await checkServers(plan);
    const engine = await askEngine(plan);
    const answer = {
      ok: true, dry_run: !!dryRun, mode,
      source: { version: content.version, created_at: content.created_at, console_version: content.console_version, encrypted: content.encrypted, secrets_included: content.secrets_included },
      ...plan.report, engine,
    };
    if (dryRun) return answer;
    if (engine.errors.length) throw fail(422, 'The WAF engine did not accept this configuration, so nothing was changed: {reason}', { reason: engine.errors[0].error }, { code: 'config_rejected', errors: engine.errors });
    const before = await copyFirst();
    return forwarding.paused(async (beginForwarding) => {
      const undo = [];
      try {
        setAside(plan, undo);
        plan = { ...makePlan(content, env), damaged: plan.damaged };
        await writeFiles(plan, undo);
        const live = await writeSites(content, plan, env, undo);
        Object.assign(answer, plan.report, { engine: { ...engine, ...live, errors: [] } });
      } catch (e) {
        for (const u of undo.reverse()) { try { u(); } catch (x) { console.error('[aerish-console] a restore could not be undone completely: ' + x.message); } }
        auditLog(req, 'backup.import', { actor: ctx.user, result: 'fail', detail: 'mode=' + mode + ' ' + String(e.message).slice(0, 200) });
        throw e;
      }
      await activate(plan, env, beginForwarding);
      auditLog(req, 'backup.import', { actor: ctx.user, detail: 'mode=' + mode + ', ' + summary(plan.report) + (before ? ', copy before: ' + before.id : '') });
      return { ...answer, copy_before: before ? before.id : null };
    });
  });
}

module.exports = { restore };
