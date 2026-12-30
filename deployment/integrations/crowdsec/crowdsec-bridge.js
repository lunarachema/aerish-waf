#!/usr/bin/env node
'use strict';
// ---------------------------------------------------------------------------
// Hands the decisions of CrowdSec to Aerish WAF as temporary bans, and takes them back.
// One file for Node.js 18 or later, no packages. The image of the Console has Node.js too:
// see docker-compose.yml next to this file.
//
//   node crowdsec-bridge.js              work until it is stopped
//   node crowdsec-bridge.js --once       one round, then end (exit code 1 when it failed)
//   node crowdsec-bridge.js --dry-run    only say what would happen
//   node crowdsec-bridge.js --clear      take back every ban of this program, then end
//
// Settings (environment):
//   CROWDSEC_LAPI_URL   http://127.0.0.1:8080
//   CROWDSEC_LAPI_KEY   from "cscli bouncers add aerish-waf"
//   AERISH_URL          http://127.0.0.1:4000, the address of the Console
//   AERISH_TOKEN        a token with the role "operator", from the page Users of the Console
//   ..._KEY_FILE, ..._TOKEN_FILE   read them from a file instead
//   CROWDSEC_ORIGINS    crowdsec,cscli = what your own CrowdSec found and what people decided.
//                       Also possible: CAPI (the community list, thousands of addresses), lists; * = all
//   MAX_BANS            1000, at most 5000. More decisions than that: first those of your own
//                       CrowdSec, then those that last longest
//   INTERVAL_SECONDS    30, at least 10
//   EXEMPT              addresses and ranges that are never banned, separated by commas
//   DRY_RUN             true: the same as --dry-run
//
// The Console's own list of bans is the only memory. So a restart doubles nothing, and when this
// program stays away every ban ends at the time CrowdSec gave it. It only ever touches bans whose
// reason begins with "CrowdSec: " and that a token made; those of people stay as they are.
// Never banned: private networks, addresses that a site lets in or trusts, the servers of your
// applications, Cloudflare, and what EXEMPT names.
// ---------------------------------------------------------------------------
const fs = require('node:fs');
const net = require('node:net');

const MARK = 'CrowdSec: ';
const MINUTE = 60 * 1000;
const LONGEST = 43200 * MINUTE; // what the Console takes: 30 days
const SLACK = 3 * MINUTE; // bans are counted in whole minutes, and rounds take a while
const RELOAD = 60 * MINUTE; // so often everything is asked for anew, not only the changes
const BODY = 64 * 1024 * 1024; // the largest answer that is read
const PER_ROUND = 250; // bans that are changed in one round; the others wait for the next one
const WIDEST = { 4: 16, 6: 32 }; // larger ranges are refused by the Console
const PRIVATE = ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/3', '::/127', 'fc00::/7', 'fe80::/10', 'ff00::/8'];
// A ban on Cloudflare would hit everybody who comes through it. https://www.cloudflare.com/ips/
const CLOUDFLARE = ['173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20',
  '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
  '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32'];

const log = (text) => console.log('[crowdsec-bridge] ' + text);
// Texts of others in our log and in the Console: one line, not too long.
const plain = (v, max = 120) => String(v === undefined || v === null ? '' : v).replace(/[^\x20-\x7e\u00a0-\uffff]+/g, ' ').trim().slice(0, max);

// ---- Addresses --------------------------------------------------------------------------
function number(ip, family) {
  if (family === 4) return ip.split('.').reduce((n, part) => n * 256n + BigInt(part), 0n);
  const [left, right] = new URL('http://[' + ip + ']/').hostname.slice(1, -1).split('::').map((half) => (half ? half.split(':') : []));
  const parts = right ? [...left, ...Array(8 - left.length - right.length).fill('0'), ...right] : left;
  return parts.reduce((n, part) => n * 65536n + BigInt('0x' + part), 0n);
}
function text(n, family) {
  if (family === 4) return [24n, 16n, 8n, 0n].map((s) => String((n >> s) & 255n)).join('.');
  const parts = [112n, 96n, 80n, 64n, 48n, 32n, 16n, 0n].map((s) => ((n >> s) & 65535n).toString(16));
  return new URL('http://[' + parts.join(':') + ']/').hostname.slice(1, -1);
}
// { text, family, bits, from, to } in one way of writing, or null. 203.0.113.9/24 is 203.0.113.0/24.
function range(value) {
  const [ip, size, more] = String(value === undefined || value === null ? '' : value).trim().split('/');
  let family = net.isIP(ip); if (!family || more !== undefined || ip.includes('%')) return null;
  const all = family === 4 ? 32 : 128; if (size !== undefined && !/^\d{1,3}$/.test(size)) return null;
  let bits = size === undefined ? all : Number(size); if (bits > all) return null;
  let n = number(ip, family);
  if (family === 6 && bits >= 96 && n >> 32n === 0xffffn) { family = 4; bits -= 96; n &= 0xffffffffn; } // ::ffff:203.0.113.9
  const rest = (1n << BigInt((family === 4 ? 32 : 128) - bits)) - 1n; const from = n - (n & rest);
  return { family, bits, from, to: from + rest, text: text(from, family) + (rest ? '/' + bits : '') };
}
const overlap = (a, b) => a.family === b.family && a.from <= b.to && b.from <= a.to;
const ranges = (list) => list.map(range).filter(Boolean);
const NEVER = ranges([...PRIVATE, ...CLOUDFLARE]);

// "3h59m57.6s" of Go in milliseconds; null = cannot be read.
function duration(value) {
  const m = /^(-?)(?:(\d+)h)?(?:(\d+)m)?(?:(\d+(?:\.\d+)?)s)?$/.exec(String(value || '')) || (/^-?[\d.]+(?:ms|us|\u00b5s|ns)$/.test(String(value)) ? ['', '', 0, 0, 0] : null);
  if (!m || (m[2] === undefined && m[3] === undefined && m[4] === undefined)) return null;
  return (m[1] ? -1 : 1) * ((Number(m[2] || 0) * 60 + Number(m[3] || 0)) * MINUTE + Number(m[4] || 0) * 1000);
}

// ---- Settings ---------------------------------------------------------------------------
class Wrong extends Error {}
function settings(env = process.env, args = process.argv.slice(2)) {
  const unknown = args.find((a) => !['--once', '--dry-run', '--clear'].includes(a)); if (unknown) throw new Wrong('unknown: ' + unknown + '. Known are --once, --dry-run and --clear.');
  const address = (name, usual) => {
    let u; try { u = new URL(env[name] || usual); } catch (_) { throw new Wrong(name + ' is no address: ' + plain(env[name])); }
    if (!/^https?:$/.test(u.protocol) || u.username || u.search || u.hash) throw new Wrong(name + ' has to look like ' + usual);
    return u.href.replace(/\/+$/, '');
  };
  const secret = (name) => {
    let v = env[name];
    if (!v && env[name + '_FILE']) { try { v = fs.readFileSync(env[name + '_FILE'], 'utf8'); } catch (e) { throw new Wrong(name + '_FILE: ' + e.message); } }
    v = String(v || '').trim(); if (!v || /[^\x21-\x7e]/.test(v)) throw new Wrong(name + ' is missing or has characters that cannot be right.');
    return v;
  };
  const whole = (name, usual, least, most) => {
    const v = String(env[name] || '').trim(); if (!v) return usual;
    if (!/^\d+$/.test(v) || Number(v) < least || Number(v) > most) throw new Wrong(name + ' has to be a whole number from ' + least + ' to ' + most + ', not "' + plain(v) + '".');
    return Number(v);
  };
  const words = (name) => String(env[name] || '').split(/[\s,]+/).filter(Boolean);
  const bad = words('EXEMPT').find((x) => !range(x)); if (bad) throw new Wrong('EXEMPT: "' + plain(bad) + '" is no address and no range.');
  const dry = String(env.DRY_RUN || '').trim().toLowerCase(); if (!['', 'true', 'false'].includes(dry)) throw new Wrong('DRY_RUN has to be true or false, not "' + plain(dry) + '".');
  const clear = args.includes('--clear');
  return {
    lapi: address('CROWDSEC_LAPI_URL', 'http://127.0.0.1:8080'), key: clear ? '' : secret('CROWDSEC_LAPI_KEY'), console: address('AERISH_URL', 'http://127.0.0.1:4000'), token: secret('AERISH_TOKEN'),
    origins: words('CROWDSEC_ORIGINS').length ? words('CROWDSEC_ORIGINS') : ['crowdsec', 'cscli'], max: whole('MAX_BANS', 1000, 1, 5000), interval: whole('INTERVAL_SECONDS', 30, 10, 86400) * 1000,
    exempt: ranges(words('EXEMPT')), dry: dry === 'true' || args.includes('--dry-run'), once: args.includes('--once'), clear,
  };
}

// ---- Asking -----------------------------------------------------------------------------
// redirect: error, because keys must not go to another server.
async function ask(who, url, { method = 'GET', headers = {}, body } = {}) {
  let res; let size = 0; const chunks = [];
  try {
    res = await fetch(url, { method, redirect: 'error', signal: AbortSignal.timeout(60000), headers: { 'User-Agent': 'aerish-waf-bouncer/v1.0', Accept: 'application/json', ...headers }, ...(body ? { body: JSON.stringify(body) } : {}) });
    for await (const c of res.body || []) { size += c.length; if (size > BODY) throw new Error('the answer is larger than ' + (BODY >> 20) + ' MB'); chunks.push(c); }
  } catch (e) { throw new Error(who + ' does not answer: ' + plain((e.cause && (e.cause.code || e.cause.message)) || e.message)); }
  let json; try { json = JSON.parse(Buffer.concat(chunks).toString('utf8') || 'null'); } catch (_) { json = null; }
  if (res.ok && (json === null || typeof json !== 'object')) throw new Error(who + ' sent something that is no JSON (' + res.status + '). Is the address right?');
  if (!res.ok) throw Object.assign(new Error(who + ' answers ' + res.status + (json && (json.error || json.message) ? ': ' + plain(json.error || json.message, 300) : '')), { status: res.status, code: json && json.code });
  return json;
}

class Bridge {
  constructor(options) {
    this.o = options; this.decisions = new Map(); this.loaded = 0; this.freed = new Map(); this.refused = new Set(); this.before = null; this.said = '';
  }
  // dedup=false: otherwise CrowdSec leaves out a decision while another one about the same address lasts
  // longer, even one of an origin that is not asked for. Whom the community list names for days would never
  // be banned here, and of two decisions the end of the longer one would not say that the other still counts.
  crowdsec(startup) {
    const { lapi, key, origins } = this.o; const q = new URLSearchParams({ startup: String(startup), scopes: 'ip,range,country,as', dedup: 'false' });
    if (!origins.includes('*')) q.set('origins', origins.join(','));
    return ask('CrowdSec', lapi + '/v1/decisions/stream?' + q, { headers: { 'X-Api-Key': key } });
  }
  aerish(path, more = {}) { return ask('The Console', this.o.console + path, { ...more, headers: { Authorization: 'Bearer ' + this.o.token, ...(more.body ? { 'Content-Type': 'application/json' } : {}) } }); }

  // What CrowdSec has decided, by the number of the decision.
  async listen(now) {
    const startup = !this.loaded || now - this.loaded >= RELOAD;
    const answer = await this.crowdsec(startup);
    // Another program at that address would look like a CrowdSec that has taken everything back.
    if (![answer.new, answer.deleted].every((v) => v === null || Array.isArray(v))) throw new Error('CrowdSec sent no list of decisions. Is CROWDSEC_LAPI_URL right?');
    const list = (v) => (Array.isArray(v) ? v : []).filter((d) => d && typeof d === 'object');
    if (startup) this.decisions = new Map();
    for (const d of list(answer.deleted)) this.decisions.delete(d.id);
    for (const d of list(answer.new)) { const left = duration(d.duration); this.decisions.set(d.id, { id: d.id, origin: plain(d.origin, 40), scenario: plain(d.scenario), type: d.type, scope: String(d.scope || '').toLowerCase(), value: d.value, simulated: d.simulated === true, until: left === null ? null : now + left }); }
    if (startup) this.loaded = now;
  }

  // Map of the bans that should be there, and why others are not.
  wanted(now, trusted, ours) {
    const ignored = {}; const skip = (why) => { ignored[why] = (ignored[why] || 0) + 1; }; const found = new Map();
    for (const [id, d] of this.decisions) {
      if (d.until !== null && d.until <= now) { this.decisions.delete(id); continue; }
      if (d.simulated) { skip('only simulated'); continue; }
      if (d.type !== 'ban') { skip('type ' + plain(d.type, 20)); continue; }
      if (d.scope !== 'ip' && d.scope !== 'range') { skip('scope ' + plain(d.scope, 20)); continue; }
      const r = range(d.value); if (!r || d.until === null) { skip('cannot be read'); continue; }
      if (r.bits < WIDEST[r.family]) { skip('range too large'); continue; }
      if (NEVER.some((p) => overlap(r, p))) { skip('private network or Cloudflare'); continue; }
      const have = found.get(r.text); if (!have || d.until > have.until) found.set(r.text, { ...d, ip: r.text, range: r });
    }
    const rank = (d) => (/^(crowdsec|cscli)$/i.test(d.origin) ? 0 : 1);
    const all = [...found.values()].sort((a, b) => rank(a) - rank(b) || Number(ours.has(b.ip)) - Number(ours.has(a.ip)) || b.until - a.until);
    const want = new Map();
    for (const [i, d] of all.entries()) {
      if (want.size === this.o.max) { ignored['more than MAX_BANS'] = all.length - i; break; }
      if (trusted.some((p) => overlap(d.range, p))) skip('trusted');
      else if (this.refused.has(d.ip + ' ' + d.id)) skip('refused by the Console'); // the address of this server, for example
      else want.set(d.ip, d);
    }
    return { want, ignored };
  }

  async bans() {
    const answer = await this.aerish('/api/threat/bans'); if (!Array.isArray(answer.bans)) throw new Error('The Console sent no list of bans.');
    const ours = new Map(); const others = new Set(); const engine = new Set();
    for (const b of answer.bans) {
      const r = range(b.ip); if (!r) continue;
      if (b.source === 'auto') engine.add(r.text);
      else if (String(b.reason).startsWith(MARK) && String(b.by).startsWith('token:')) ours.set(r.text, { ip: b.ip, until: b.until ? Date.parse(b.until) : Infinity });
      else others.add(r.text);
    }
    return { ours, others, engine };
  }
  // Whom the owner lets in: these are never banned, and a site with a new one frees it.
  async trusted() {
    const { sites } = await this.aerish('/api/sites'); if (!Array.isArray(sites)) throw new Error('The Console sent no list of sites.');
    const all = (l) => (Array.isArray(l) ? l.filter(Boolean) : []); const hosts = (x) => all(x.origins).map((o) => o.host); const now = Date.now();
    const active = (r) => !r.expires_at || Date.parse(r.expires_at) > now;
    // A path can have lists and servers of its own. In path_rules the addresses of "block" are nobody's friends.
    const lists = sites.flatMap((s) => { const a = s.access_rules || {}; const routes = all(s.routes); return [a.allow_ips, a.trusted_ips, (s.maintenance || {}).allow_ips, hosts(s), routes.flatMap(hosts), ...routes.map((r) => r.allow_ips),
      ...all(s.path_rules).filter((r) => r.action === 'allow_only_ips').map((r) => r.ips), ...all(s.bypass_rules).filter(active).map((r) => r.source_ips)].flatMap(all); });
    return [...this.o.exempt, ...ranges(lists)];
  }

  ban(d, now) {
    const minutes = Math.min(43200, Math.max(1, Math.ceil((d.until - now) / MINUTE)));
    return this.aerish('/api/threat/bans', { method: 'POST', body: { ip: d.ip, reason: MARK + (d.scenario || d.origin), ttl_minutes: minutes } });
  }
  // Lifting would also end a ban that the engine made itself after attacks. Ours then ends by itself.
  free(b, ip, engine) {
    if (engine.has(ip)) return this.aerish('/api/threat/bans', { method: 'POST', body: { ip: b.ip, reason: MARK + 'ended', ttl_minutes: 1 } });
    return this.aerish('/api/threat/bans/' + encodeURIComponent(b.ip), { method: 'DELETE' }).catch((e) => { if (e.status !== 404) throw e; });
  }

  async round() {
    const now = Date.now(); const { dry } = this.o;
    await this.listen(now);
    const [{ ours, others, engine }, trusted] = await Promise.all([this.bans(), this.trusted()]);
    const { want, ignored } = this.wanted(now, trusted, ours);
    // Somebody lifted a ban in the Console: it stays lifted until CrowdSec decides anew.
    // Nearly all gone at once is no such wish but, for example, an older backup that was restored.
    const gone = [...this.before || []].filter(([ip, b]) => !ours.has(ip) && !others.has(ip) && b.until > now + SLACK);
    if (gone.length <= 20 || gone.length <= this.before.size / 2) for (const [ip, b] of gone) { this.freed.set(ip, b.id); log(ip + ' was taken back in the Console and stays free until CrowdSec decides anew. In CrowdSec: cscli decisions delete --value ' + ip); }
    for (const [ip, id] of this.freed) { const d = want.get(ip); if (!d || d.id !== id) this.freed.delete(ip); else { want.delete(ip); ignored['taken back in the Console'] = (ignored['taken back in the Console'] || 0) + 1; } }

    const add = []; const drop = [];
    for (const [ip, d] of want) {
      if (others.has(ip)) { want.delete(ip); ignored['banned by somebody else'] = (ignored['banned by somebody else'] || 0) + 1; continue; }
      const b = ours.get(ip); const target = Math.min(d.until, now + LONGEST);
      // The Console holds a ban for 30 days at most, so a longer one is renewed once a day.
      if (!b || b.until > target + SLACK || b.until < target - (d.until > now + LONGEST ? 24 * 60 * MINUTE : SLACK)) add.push(d);
    }
    for (const [ip, b] of ours) if (!want.has(ip) && !(engine.has(ip) && b.until <= now + SLACK)) drop.push([ip, b]);

    let left = PER_ROUND; let warning = ''; let failed = 0;
    const step = async (what, { ip, id }, act) => {
      if (left <= 0) return false; left -= 1;
      if (left >= PER_ROUND - 20) log((dry ? 'would ' : '') + what); else if (left === PER_ROUND - 21) log('and so on');
      if (dry) return true;
      try { const a = await act(); if (a && a.warning) warning = a.warning; return true; } catch (e) {
        if (e.code === 'protected_address') { if (this.refused.size > 5000) this.refused.clear(); this.refused.add(ip + ' ' + id); ignored['refused by the Console'] = (ignored['refused by the Console'] || 0) + 1; return false; }
        if (e.status === undefined || e.status === 401 || e.status === 403 || e.status >= 500) throw e; // the others would fail as well
        failed += 1; log(ip + ': ' + e.message); return false;
      }
    };
    let banned = 0; let freed = 0; const after = new Map([...ours].map(([ip, b]) => [ip, { ...b, id: want.has(ip) ? want.get(ip).id : null }]));
    // First take back: who is innocent should not wait for the others.
    for (const [ip, b] of drop) if (await step('take back ' + ip, { ip }, () => this.free(b, ip, engine))) { freed += 1; after.delete(ip); }
    for (const d of add) if (await step('ban ' + d.ip + ' until ' + new Date(d.until).toISOString().slice(0, 16) + 'Z: ' + (d.scenario || d.origin), d, () => this.ban(d, now))) { banned += 1; after.set(d.ip, { ip: d.ip, until: Math.min(d.until, now + LONGEST), id: d.id }); }
    this.before = dry ? null : after;

    const why = Object.entries(ignored).map(([k, n]) => k + ' ' + n).join(', ');
    const waiting = add.length + drop.length - (PER_ROUND - left);
    const say = (dry ? ours.size : after.size) + ' bans from CrowdSec' + (why ? '; ignored: ' + why : '') + (warning ? '. ' + warning : '');
    if (banned || freed || say !== this.said) log((dry ? 'dry run: ' : '') + (banned || freed ? banned + (dry ? ' would be banned, ' : ' banned, ') + freed + (dry ? ' would be taken back. ' : ' taken back. ') : '') + say + (waiting > 0 ? '. The next round goes on with ' + waiting + ' more.' : ''));
    this.said = say;
    return { banned, freed, waiting: Math.max(0, waiting), failed, ignored, count: after.size };
  }

  async clear() {
    for (let n = 0, pass = 0; ; pass += 1) {
      const { ours, engine } = await this.bans(); const list = [...ours].filter(([ip, b]) => !(engine.has(ip) && b.until <= Date.now() + SLACK));
      if (pass > 2) throw new Error('The Console keeps ' + list.length + ' bans although it was asked to end them.');
      if (!list.length || this.o.dry) { log((this.o.dry ? 'would take back ' + list.length : 'took back ' + n) + ' bans'); return; }
      for (const [ip, b] of list) { await this.free(b, ip, engine); n += 1; }
    }
  }

  async run() {
    let trouble = 0; let stop = () => {}; let going = true;
    for (const s of ['SIGTERM', 'SIGINT']) process.once(s, () => { going = false; stop(); });
    log('from ' + this.o.lapi + ' to ' + this.o.console + ', every ' + this.o.interval / 1000 + ' seconds, origins ' + this.o.origins.join(', ') + ', at most ' + this.o.max + ' bans' + (this.o.dry ? ', DRY RUN: nothing is changed' : ''));
    while (going) {
      let pause = this.o.interval;
      try {
        const r = await this.round(); if (trouble) log('works again'); trouble = 0; if (r.waiting && !this.o.dry) pause = 1000;
      } catch (e) {
        // The stream only tells changes once, so after an error everything is asked for again.
        this.loaded = 0; trouble += 1; pause = Math.min(10 * MINUTE, this.o.interval * 2 ** Math.min(5, trouble - 1));
        if (trouble <= 3 || trouble % 20 === 0) log(e.message + '. Bans that are there stay until they end. Next try in ' + Math.round(pause / 1000) + ' seconds.');
      }
      if (going) await new Promise((r) => { const t = setTimeout(r, pause); stop = () => { clearTimeout(t); r(); }; });
    }
    log('stopped. The bans stay until they end; --clear takes them back.');
  }
}

async function main() {
  if (process.argv.includes('--help') || process.argv.includes('-h')) { console.log(fs.readFileSync(__filename, 'utf8').split('\n').filter((l) => l.startsWith('//')).slice(1, -1).map((l) => l.slice(3)).join('\n').split('\n----')[0]); return; }
  let o; try { o = settings(); } catch (e) { if (!(e instanceof Wrong)) throw e; console.error('[crowdsec-bridge] ' + e.message + ' (--help)'); process.exitCode = 2; return; }
  const b = new Bridge(o);
  if (!o.once && !o.clear) { await b.run(); return; }
  try { if (o.clear) await b.clear(); else for (let r = { waiting: 1 }; r.waiting && !r.stop;) { r = await b.round(); if (o.dry || r.failed) r.stop = true; if (r.failed) process.exitCode = 1; } } catch (e) { console.error('[crowdsec-bridge] ' + e.message); process.exitCode = 1; }
}

module.exports = { Bridge, CLOUDFLARE, duration, overlap, range, settings };
if (require.main === module) main();
