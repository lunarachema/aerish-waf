'use strict';
// Local stand-ins for the outside world: a DNS server, an ACME client, certificates.
const { execFileSync } = require('node:child_process');
const dgram = require('node:dgram');
const fs = require('node:fs');
const os = require('node:os');
const net = require('node:net');
const path = require('node:path');
const tls = require('node:tls');

// Answers A questions from a map { 'a.test': '203.0.113.1' }; everything else does not exist.
// Questions about names in `hold` wait in `held` until release().
async function startDns(names = {}) {
  const socket = dgram.createSocket('udp4'); const hold = new Set(); const held = [];
  const answerTo = (q, from) => {
    const labels = []; let i = 12;
    while (q[i]) { labels.push(q.toString('latin1', i + 1, i + 1 + q[i])); i += q[i] + 1; }
    const type = q.readUInt16BE(i + 1); const name = labels.join('.').toLowerCase(); const ip = names[name];
    if (hold.has(name)) { held.push([q, from]); return; }
    const head = Buffer.from(q.subarray(0, 12));
    head[2] = 0x81; head[3] = ip ? 0x80 : 0x83; head.writeUInt16BE(1, 4); head.writeUInt16BE(ip && type === 1 ? 1 : 0, 6); head.writeUInt32BE(0, 8);
    const answer = ip && type === 1 ? Buffer.concat([Buffer.from([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4]), Buffer.from(ip.split('.').map(Number))]) : Buffer.alloc(0);
    socket.send(Buffer.concat([head, q.subarray(12, i + 5), answer]), from.port, from.address);
  };
  socket.on('message', answerTo);
  await new Promise((r) => socket.bind(0, '127.0.0.1', r));
  return { names, hold, held, release: () => { hold.clear(); for (const [q, from] of held.splice(0)) answerTo(q, from); }, address: '127.0.0.1:' + socket.address().port, stop: () => new Promise((r) => socket.close(r)) };
}

// A small certificate authority. ca.issue(names, days, algo) -> { cert, key } (chain included).
function makeCa(cn = "Let's Encrypt") {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-ca-'));
  const f = (n) => path.join(dir, n);
  const ssl = (...args) => execFileSync('openssl', args, { stdio: ['ignore', 'pipe', 'ignore'] });
  ssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', f('ca.key'), '-out', f('ca.pem'), '-days', '3650', '-subj', '/O=' + cn + '/CN=' + cn + ' Root', '-addext', 'basicConstraints=critical,CA:TRUE');
  let n = 0;
  const issue = (names, days = 90, algo = ['-newkey', 'rsa:2048']) => {
    n += 1;
    fs.writeFileSync(f('ext'), 'subjectAltName=' + names.map((x) => 'DNS:' + x).join(',') + '\n');
    ssl('req', ...algo, '-nodes', '-keyout', f('k'), '-out', f('csr'), '-subj', '/CN=' + names[0]);
    const end = new Date(Date.now() + days * 86400000 + 3600000).toISOString().replace(/[-:T]/g, '').slice(0, 14) + 'Z';
    const start = new Date(Date.now() - 100 * 86400000).toISOString().replace(/[-:T]/g, '').slice(0, 14) + 'Z';
    fs.writeFileSync(f('ca.cnf'), '[ca]\ndefault_ca=d\n[d]\ndatabase=' + f('db') + '\nserial=' + f('serial') + '\nnew_certs_dir=' + dir + '\ndefault_md=sha256\npolicy=p\n[p]\ncommonName=supplied\n');
    fs.writeFileSync(f('db'), ''); fs.writeFileSync(f('serial'), (4096 + n).toString(16) + '\n');
    ssl('ca', '-batch', '-config', f('ca.cnf'), '-cert', f('ca.pem'), '-keyfile', f('ca.key'), '-in', f('csr'), '-out', f('c'), '-extfile', f('ext'), '-startdate', start, '-enddate', end, '-notext');
    return { cert: fs.readFileSync(f('c'), 'utf8'), key: fs.readFileSync(f('k'), 'utf8') };
  };
  return { dir, file: f('ca.pem'), pem: fs.readFileSync(f('ca.pem'), 'utf8'), issue, stop: () => fs.rmSync(dir, { recursive: true, force: true }) };
}
function selfSigned(cn, days = 30, algo = ['-newkey', 'rsa:2048']) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-pair-'));
  try {
    const c = path.join(dir, 'c'); const k = path.join(dir, 'k');
    execFileSync('openssl', ['req', '-x509', ...algo, '-nodes', '-keyout', k, '-out', c, '-days', String(days), '-subj', '/CN=' + cn, '-addext', 'subjectAltName=DNS:' + cn], { stdio: 'ignore' });
    return { cert: fs.readFileSync(c, 'utf8'), key: fs.readFileSync(k, 'utf8') };
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}

// A `lego` that writes down how it was called and copies prepared files:
// <dir>/lego/next.crt and next.key, or fails with the text in <dir>/lego/fail.
function fakeLego(dir) {
  const home = path.join(dir, 'lego'); fs.mkdirSync(home, { recursive: true });
  fs.writeFileSync(path.join(dir, 'bin/lego'), `#!/bin/sh
echo "$*" >> "${home}/calls"
while [ -f "${home}/hold" ]; do sleep 0.1; done
[ -f "${home}/slow" ] && sleep "$(cat "${home}/slow")"
if [ -f "${home}/fail" ]; then cat "${home}/fail" >&2; exit 1; fi
while [ $# -gt 0 ]; do case "$1" in --path) p="$2";; --domains) [ -z "$d" ] && d="$2";; esac; shift; done
mkdir -p "$p/certificates"; cp "${home}/next.crt" "$p/certificates/$d.crt"; cp "${home}/next.key" "$p/certificates/$d.key"
`, { mode: 0o755 });
  return {
    next(pair) { fs.rmSync(path.join(home, 'fail'), { force: true }); fs.writeFileSync(path.join(home, 'next.crt'), pair.cert); fs.writeFileSync(path.join(home, 'next.key'), pair.key); },
    fail(text) { fs.writeFileSync(path.join(home, 'fail'), text); },
    // A request that began does not end before release().
    hold() { fs.writeFileSync(path.join(home, 'hold'), ''); }, release() { fs.rmSync(path.join(home, 'hold'), { force: true }); },
    slow(seconds) { fs.writeFileSync(path.join(home, 'slow'), String(seconds)); },
    calls() { try { return fs.readFileSync(path.join(home, 'calls'), 'utf8').trim().split('\n'); } catch (_) { return []; } },
  };
}
// A mail server that writes down what it gets: { port, log, auth, mails: [{ to, data }], refuse: Set }.
// starttls: offers encryption with `pair`; like real servers it sends no second greeting.
async function startSmtp({ pair, starttls = true, refuse = [] } = {}) {
  const s = { log: [], auth: [], mails: [], refuse: new Set(refuse) };
  const talk = (socket, encrypted) => {
    let buffer = ''; let data = null; let to = '';
    const say = (t) => socket.write(t + '\r\n');
    const onData = (d) => {
      buffer += d;
      for (let i = buffer.indexOf('\r\n'); i !== -1; i = buffer.indexOf('\r\n')) {
        const line = buffer.slice(0, i); buffer = buffer.slice(i + 2);
        if (data !== null) { if (line === '.') { s.mails.push({ to, data }); data = null; say('250 stored'); } else data += line + '\n'; continue; }
        const verb = line.split(' ')[0].toUpperCase(); s.log.push((encrypted ? 'tls ' : 'plain ') + verb);
        if (verb === 'EHLO') say(encrypted || !starttls ? '250-stub\r\n250 AUTH PLAIN LOGIN' : '250-stub\r\n250 STARTTLS');
        else if (verb === 'STARTTLS') { socket.off('data', onData); say('220 go'); talk(new tls.TLSSocket(socket, { isServer: true, cert: pair.cert, key: pair.key }), true); return; }
        else if (verb === 'AUTH') { s.auth.push(Buffer.from(line.split(' ')[2] || '', 'base64').toString()); say('235 ok'); }
        else if (verb === 'RCPT') { to = line.replace(/^.*<|>.*$/g, ''); say(s.refuse.has(to) ? '550 no such mailbox' : '250 ok'); }
        else if (verb === 'DATA') { data = ''; say('354 go'); }
        else if (verb === 'QUIT') { say('221 bye'); socket.end(); } else say('250 ok');
      }
    };
    socket.on('data', onData); socket.on('error', () => {});
  };
  const server = net.createServer((socket) => { socket.on('error', () => {}); socket.write('220 stub\r\n'); talk(socket, false); });
  await new Promise((r) => { server.listen(0, '127.0.0.1', r); }); server.unref(); s.port = server.address().port;
  return s;
}
// The text of a mail as a person reads it.
const mailText = (m) => m.data.split('\n\n').slice(1).map((b) => Buffer.from(b.split('\n--')[0].replace(/\n/g, ''), 'base64').toString()).join('\n');
// Waits for a state, not for a time: the limit only ends a test that would never succeed, so
// it is far beyond what a busy machine needs.
const until = async (fn, ms = 60000) => { const end = Date.now() + ms; for (;;) { const v = await fn(); if (v) return v; if (Date.now() > end) return v; await new Promise((r) => { setTimeout(r, 60); }); } };

module.exports = { fakeLego, mailText, makeCa, selfSigned, startDns, startSmtp, until };
