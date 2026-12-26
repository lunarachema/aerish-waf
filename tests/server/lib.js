'use strict';
// Helpers for run.js: commands on the server, requests of a visitor, the Console as a person
// uses it, and the list of results.
const { spawn } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');

const SSH = (process.env.SERVER || '').split(' ').filter(Boolean); // empty: this machine
const HTTP_PORT = Number(process.env.HTTP_PORT || 80);
const HTTPS_PORT = Number(process.env.HTTPS_PORT || 443);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const secret = () => 'Uji-' + crypto.randomBytes(12).toString('hex');
async function until(fn, seconds = 30, stepMs = 500) { // the first true answer, or null when time is up
  const end = Date.now() + seconds * 1000;
  for (;;) {
    const v = await Promise.resolve().then(fn).catch(() => null);
    if (v) return v;
    if (Date.now() > end) return null;
    await sleep(stepMs);
  }
}

// ---- Results --------------------------------------------------------------------
const results = []; const numbers = []; let part = '';
const say = (text) => console.log(text);
// The reason of a failure stands at the end of what a program says.
const oneLine = (v) => { const s = String(v).replace(/\s+/g, ' ').trim(); return s.length > 400 ? s.slice(0, 100) + ' ... ' + s.slice(-290) : s; };
const setPart = (name) => { part = name; say('\n== ' + name); };
function check(title, ok, detail = '') {
  results.push({ part, title, ok: !!ok, detail: oneLine(detail) });
  say((ok ? '  [ok]    ' : '  [FAIL]  ') + title + (!ok && detail !== '' ? ': ' + oneLine(detail) : ''));
  return !!ok;
}
function same(title, got, want) { return check(title, got === want, 'got ' + JSON.stringify(got) + ', expected ' + JSON.stringify(want)); }
function need(title, ok, detail) { if (!check(title, ok, detail)) throw new Error('cannot go on without: ' + title); }
function number(title, value) { numbers.push({ title, value }); say('  [info]  ' + title + ': ' + value); }

// ---- The server -------------------------------------------------------------------
// The script goes in through stdin, so nothing has to be quoted twice on its way over ssh.
// One-time passwords are cut out of what is printed: the log of a public project is public.
const redact = (s) => s.replace(/(kata sandi sekali pakai|Kata sandi sekali pakai untuk \S+:|one-time password) \S+/g, '$1 ...');
const NOISE = /^\s*[0-9a-f]{12} (Pulling|Waiting|Downloading|Verifying|Download complete|Extracting|Pull complete)/;
function sh(script, { seconds = 120, quiet = false } = {}) {
  const [cmd, ...args] = [...(SSH.length ? SSH : ['bash', '-c']), 'bash -c "$(cat)"'];
  return new Promise((resolve) => {
    const c = spawn(cmd, args, { stdio: ['pipe', 'pipe', 'pipe'], detached: true }); let out = ''; let line = '';
    const take = (d) => {
      out += d; if (quiet) return;
      const rows = (line + d).split(/\r?\n/); line = rows.pop();
      for (const r of rows) if (r.trim() && !NOISE.test(r)) say('    | ' + redact(r).slice(0, 400));
    };
    c.stdout.setEncoding('utf8').on('data', take); c.stderr.setEncoding('utf8').on('data', take);
    const timer = setTimeout(() => { out += '\n(stopped after ' + seconds + ' s)'; try { process.kill(-c.pid, 'SIGKILL'); } catch (_) { /* gone already */ } c.stdout.destroy(); c.stderr.destroy(); }, seconds * 1000);
    c.on('error', (e) => { out += e.message; });
    c.on('close', (code) => { clearTimeout(timer); if (line.trim() && !quiet) say('    | ' + redact(line).slice(0, 400)); resolve({ code, out: out.trim() }); });
    c.stdin.on('error', () => {}); c.stdin.end(script);
  });
}
const value = async (script, opts) => (await sh(script, { quiet: true, ...opts })).out;

// ---- A visitor ----------------------------------------------------------------------
const BROWSER = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36';
function request(lib, options, body) {
  return new Promise((resolve, reject) => {
    const q = lib.request({ agent: false, timeout: 15000, ...options }, (r) => {
      const parts = []; const cert = r.socket.getPeerCertificate ? r.socket.getPeerCertificate() : null;
      r.on('data', (d) => parts.push(d)); r.on('error', reject);
      r.on('end', () => resolve({ status: r.statusCode, headers: r.headers, text: Buffer.concat(parts).toString(), cert, trusted: r.socket.authorized }));
    });
    q.on('timeout', () => q.destroy(new Error('no answer within 15 s'))); q.on('error', reject); q.end(body);
  });
}
function visit(host, path, { method = 'GET', headers = {}, body, ca, secure = false, address = '127.0.0.1' } = {}) {
  const h = { Host: host, 'User-Agent': BROWSER, Accept: '*/*', ...(body === undefined ? {} : { 'Content-Length': Buffer.byteLength(body) }), ...headers };
  const o = { host: address, method, path, headers: h };
  return secure ? request(https, { ...o, port: HTTPS_PORT, servername: host, ca, rejectUnauthorized: false }, body) : request(http, { ...o, port: HTTP_PORT }, body);
}
const status = (host, path, opts) => visit(host, path, opts).then((r) => r.status, (e) => e.code || e.message);

// ---- The Console, as a browser uses it ----------------------------------------------
class Console {
  constructor(port, host = '127.0.0.1') { this.port = port; this.host = host; this.jar = new Map(); }
  async send(method, path, { json, form } = {}) {
    const body = json !== undefined ? JSON.stringify(json) : form ? new URLSearchParams(form).toString() : undefined;
    const headers = { Cookie: [...this.jar].map((c) => c.join('=')).join('; ') };
    if (body !== undefined) Object.assign(headers, { 'Content-Type': json !== undefined ? 'application/json' : 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(body), Origin: 'http://' + this.host + ':' + this.port });
    const r = await request(http, { host: this.host, port: this.port, method, path, headers: { Host: this.host + ':' + this.port, ...headers }, timeout: 60000 }, body);
    for (const c of r.headers['set-cookie'] || []) {
      const [, name, v] = /^([^=]+)=([^;]*)/.exec(c);
      if (!v || /;\s*max-age=0\b/i.test(c)) this.jar.delete(name); else this.jar.set(name, v);
    }
    try { r.body = JSON.parse(r.text); } catch (_) { r.body = null; }
    return r;
  }
  signIn(user, password) { this.jar.clear(); return this.send('POST', '/login', { form: { user, password } }); }
  get(path) { return this.send('GET', path); }
  post(path, json = {}) { return this.send('POST', path, { json }); }
  patch(path, json) { return this.send('PATCH', path, { json }); }
  remove(path) { return this.send('DELETE', path); }
}

// ---- At the end -------------------------------------------------------------------------
// The summary page of the run and the notes on it can be read without signing in.
function report(title) {
  const bad = results.filter((r) => !r.ok); const parts = [...new Set(results.map((r) => r.part))];
  const rows = parts.map((p) => { const all = results.filter((r) => r.part === p); const ok = all.filter((r) => r.ok).length; return '| ' + p + ' | ' + ok + ' of ' + all.length + ' |'; });
  const cell = (s) => String(s).replace(/\|/g, '\\|');
  const md = ['### ' + title, '', '| Part | Passed |', '| --- | --- |', ...rows, '', ...(bad.length ? ['**Failed**', '', ...bad.map((r) => '- ' + r.part + ': ' + cell(r.title) + (r.detail ? ' (`' + r.detail.replace(/`/g, "'") + '`)' : '')), ''] : []),
    '| Measured | |', '| --- | --- |', ...numbers.map((n) => '| ' + cell(n.title) + ' | ' + cell(n.value) + ' |'), ''].join('\n');
  if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, md + '\n');
  if (process.env.GITHUB_ACTIONS) {
    const esc = (s) => String(s).replace(/%/g, '%25').replace(/\r?\n/g, '%0A'); const prop = (s) => esc(s).replace(/:/g, '%3A').replace(/,/g, '%2C');
    for (const r of bad.slice(0, 9)) say('::error title=' + prop(title + ', ' + r.part) + '::' + esc(r.title + (r.detail ? ': ' + r.detail : '')));
    say('::notice title=' + prop(title) + '::' + esc((results.length - bad.length) + ' of ' + results.length + ' checks passed\n' + numbers.map((n) => n.title + ': ' + n.value).join('\n')));
  }
  say('\n' + title + ': ' + (results.length - bad.length) + ' of ' + results.length + ' checks passed');
  return bad.length;
}

module.exports = { Console, HTTP_PORT, SSH, check, need, number, report, same, say, secret, setPart, sh, sleep, status, until, value, visit };
