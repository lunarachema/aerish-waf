'use strict';
// ---------------------------------------------------------------------------
// Directory sign-in (LDAPv3: Active Directory, OpenLDAP). The password is checked by a
// simple bind as the person; the groups are then read with that person's own rights.
//
//   authenticate(name, password) -> { ok, id, name, role, mapped } or { ok: false, problem? }
//   problem: something for the log (directory away ...); nothing for a wrong password
//
// bind_dn_template decides how the person is found:
//   uid=%s,ou=people,dc=example,dc=com    a full name in the directory
//   %s@example.local  or  EXAMPLE\%s      Active Directory; groups need base_dn too
// ---------------------------------------------------------------------------
const net = require('net');
const tls = require('tls');
const { URL } = require('url');
const { lookup, refusal } = require('./cloud-addresses');
const { getSso, roleFrom } = require('./sso-config');

const TIMEOUT = Math.max(1000, parseInt(process.env.SSO_LDAP_TIMEOUT_MS, 10) || 6000);
const MAX_ANSWER = 1024 * 1024;

// ---- BER, the binary form of LDAP -------------------------------------------
function tlv(tag, value) {
  const v = Buffer.isBuffer(value) ? value : Buffer.from(String(value), 'utf8');
  if (v.length < 128) return Buffer.concat([Buffer.from([tag, v.length]), v]);
  const size = Buffer.alloc(4); size.writeUInt32BE(v.length);
  return Buffer.concat([Buffer.from([tag, 0x84]), size, v]);
}
const seq = (tag, ...parts) => tlv(tag, Buffer.concat(parts));
const int = (n) => tlv(0x02, Buffer.from([n]));
const message = (id, op) => seq(0x30, int(id), op);
const bindRequest = (id, dn, password) => message(id, seq(0x60, int(3), tlv(0x04, dn), tlv(0x80, password)));
const startTls = (id) => message(id, seq(0x77, tlv(0x80, '1.3.6.1.4.1.1466.20037')));
// The name travels as a value of its own, never as part of a filter text, so characters
// such as * or ) have no meaning.
const equals = (attribute, value) => seq(0xa3, tlv(0x04, attribute), tlv(0x04, value));
const searchRequest = (id, base, scope, filter, attributes) => message(id, seq(0x63, tlv(0x04, base), tlv(0x0a, Buffer.from([scope])), tlv(0x0a, Buffer.from([0])), int(2), int(Math.ceil(TIMEOUT / 1000) & 0x7f), tlv(0x01, Buffer.from([0])), filter, seq(0x30, ...attributes.map((a) => tlv(0x04, a)))));

// One element at `at`, or null when more bytes are needed.
function element(buf, at = 0) {
  if (at + 2 > buf.length) return null;
  let size = buf[at + 1]; let from = at + 2;
  if (size === 0x80 || size > 0x84) throw new Error('unreadable answer');
  if (size > 0x80) { const n = size - 0x80; if (from + n > buf.length) return null; size = buf.readUIntBE(from, n); from += n; }
  if (size > MAX_ANSWER) throw new Error('answer too large');
  return from + size > buf.length ? null : { tag: buf[at], value: buf.subarray(from, from + size), end: from + size };
}
function children(value) {
  const out = []; let at = 0;
  while (at < value.length) { const e = element(value, at); if (!e) throw new Error('unreadable answer'); out.push(e); at = e.end; }
  return out;
}

// ---- One connection -----------------------------------------------------------
class Connection {
  constructor(socket) { this.socket = socket; this.rest = Buffer.alloc(0); this.queue = []; this.wake = null; this.error = null; this.listen(); }
  listen() {
    this.socket.on('data', (d) => {
      this.rest = Buffer.concat([this.rest, d]);
      try { for (let e = element(this.rest); e; e = element(this.rest)) { this.queue.push(e); this.rest = this.rest.subarray(e.end); } } catch (err) { this.stop(err); }
      if (this.wake) this.wake();
    });
    this.socket.on('error', (e) => this.stop(e));
    this.socket.on('close', () => this.stop(new Error('the directory closed the connection')));
  }
  stop(e) { if (!this.error) this.error = e; if (this.wake) this.wake(); }
  // The next answer with this number: { op, parts }.
  async next(id) {
    for (;;) {
      while (this.queue.length) {
        const [number, op] = children(this.queue.shift().value);
        if (number && op && number.value[number.value.length - 1] === id) return { op: op.tag, parts: children(op.value) };
      }
      if (this.error) throw this.error;
      await new Promise((r) => { this.wake = r; });
      this.wake = null;
    }
  }
  async ask(id, request) { this.socket.write(request); return this.next(id); }
}
const codeOf = (answer) => (answer.parts[0] && answer.parts[0].tag === 0x0a ? answer.parts[0].value[0] : -1);

function open(c) {
  const u = new URL(c.url); const secure = u.protocol === 'ldaps:';
  const host = u.hostname.replace(/^\[|\]$/g, '');
  const options = { host, port: Number(u.port) || (secure ? 636 : 389), lookup, ...tlsOptions(host, c) };
  return new Promise((resolve, reject) => {
    if (refusal(host)) { reject(refusal(host)); return; }
    const s = secure ? tls.connect(options, () => resolve({ s, host })) : net.connect(options, () => resolve({ s, host }));
    s.once('error', reject);
  });
}
const tlsOptions = (host, c) => ({ servername: net.isIP(host) ? undefined : host, rejectUnauthorized: c.tls_reject_unauthorized });
async function encrypt(s, host, c) {
  const plain = new Connection(s);
  if (codeOf(await plain.ask(1, startTls(1))) !== 0) throw new Error('the directory refuses StartTLS');
  s.removeAllListeners('data'); s.removeAllListeners('close');
  return new Promise((resolve, reject) => { const t = tls.connect({ socket: s, host, ...tlsOptions(host, c) }, () => resolve(t)); t.once('error', reject); });
}

// The text of one attribute of the person, for example every "memberOf".
async function groupsOf(conn, c, name, bound) {
  const isDn = c.bind_dn_template.includes('=');
  if (!c.role_attribute || !Object.keys(c.role_map).length || (!isDn && !c.base_dn)) return [];
  const present = tlv(0x87, 'objectClass');
  const filter = isDn ? present : seq(0xa1, equals('sAMAccountName', name), equals('userPrincipalName', bound), equals('uid', name));
  let answer = await conn.ask(3, searchRequest(3, isDn ? bound : c.base_dn, isDn ? 0 : 2, filter, [c.role_attribute]));
  const people = [];
  while (answer.op !== 0x65) { if (answer.op === 0x64) people.push(answer.parts); answer = await conn.next(3); }
  // Two people fit: guessing could give somebody else's rights.
  if (people.length !== 1) return [];
  return children(people[0][1].value).flatMap((a) => {
    const [type, values] = children(a.value);
    return type.value.toString('utf8').toLowerCase() === c.role_attribute.toLowerCase() ? children(values.value).map((v) => v.value.toString('utf8')) : [];
  });
}

// RFC 4514: characters with a meaning inside a directory name.
const escapeDn = (v) => v.replace(/[\\,+"<>;=\u0000]/g, (ch) => '\\' + ch.charCodeAt(0).toString(16).padStart(2, '0')).replace(/^[ #]| $/g, (ch) => '\\' + ch.charCodeAt(0).toString(16));
// The map may hold the full name of a group or only its first part ("WAF Admins").
const sameGroup = (wanted, found) => { const a = wanted.toLowerCase(); const b = found.toLowerCase(); return a === b || b.startsWith('cn=' + a + ','); };

async function talk(c, name, password, hold) {
  let { s, host } = await open(c); hold(s);
  if (!c.url.toLowerCase().startsWith('ldaps:') && c.start_tls) { s = await encrypt(s, host, c); hold(s); }
  const conn = new Connection(s);
  const bound = c.bind_dn_template.split('%s').join(c.bind_dn_template.includes('=') ? escapeDn(name) : name);
  const code = codeOf(await conn.ask(2, bindRequest(2, bound, password)));
  if (code !== 0) return { ok: false, problem: [49, 32].includes(code) ? null : 'the directory answered with code ' + code };
  let groups = [];
  try { groups = await groupsOf(conn, c, name, bound); } catch (e) { console.warn('[aerish-console] directory groups could not be read: ' + e.message); }
  return { ok: true, id: '', name, ...roleFrom(groups, c, sameGroup) };
}

const settings = () => getSso().ldap;
const enabled = () => { try { const c = settings(); return !!(c.enabled && c.url && c.bind_dn_template); } catch (_) { return false; } };
async function authenticate(name, password) {
  // Many directories accept an empty password as "anonymous", which would let anybody in.
  if (!password || !/^[^\s\\/"[\]:;|=,+*?<>()\u0000-\u001f]{1,128}$/.test(name)) return { ok: false };
  let socket = null; let timer;
  const late = new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('no answer in time')), TIMEOUT); });
  try { return await Promise.race([talk(settings(), name, password, (s) => { socket = s; }), late]); } catch (e) { return { ok: false, problem: e.code || e.message }; } finally { clearTimeout(timer); if (socket) socket.destroy(); }
}

module.exports = { authenticate, enabled };
