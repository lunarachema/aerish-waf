'use strict';
// ---------------------------------------------------------------------------
// Test helper: a real Console process on a free loopback port, with an empty data
// folder and a stub WAF engine. No Docker, no network, nothing outside a temp folder.
//
//   const c = await startConsole();            // also: { env, files, engine }
//   const admin = await c.login();             // signed-in client
//   const r = await admin.post('/api/sites', { domain: 'a.test', ... });
//   r.status, r.body (parsed JSON or text), r.headers
//   c.engine.validate = (sites) => ({ ok: false, errors: [{ domain, error }] });   // or a promise of it
//   c.engine.purge = (domain) => [200, { purged: 3 }];   // without it the engine has no cache
//   c.read('sites.json'); await c.stop();
// ---------------------------------------------------------------------------
const { spawn } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { after } = require('node:test');

const ROOT = path.join(__dirname, '..');
const PASSWORD = 'uji-' + crypto.randomBytes(8).toString('hex');

// A failed test does not reach its own stop(): nothing may stay behind then either.
const running = new Set();
after(async () => { for (const c of [...running]) await c.stop(); });
process.on('exit', () => { for (const c of running) c.kill(); });

function listen(handler) {
  return new Promise((resolve) => { const s = http.createServer(handler); s.listen(0, '127.0.0.1', () => resolve({ server: s, port: s.address().port })); });
}

// A port for a process that opens it later. The system gives every other listener and connection one
// from 32768 up, so a port it gave us and got back could go to another test file first, and the test
// then talked to that one. These lie below, and each test file (a process) has twenty of its own.
let taken = 0;
async function ownPort() {
  for (let i = 0; i < 20; i += 1) {
    const port = 20000 + (process.pid % 600) * 20 + (taken++ % 20);
    const probe = http.createServer();
    const free = await new Promise((r) => { probe.once('error', () => r(false)); probe.listen(port, '127.0.0.1', () => r(true)); });
    if (free) { await new Promise((r) => probe.close(r)); return port; }
  }
  throw new Error('no free port for the Console');
}

// The engine's control port as the Console sees it.
async function startEngine(opts = {}) {
  const e = {
    calls: [], up: true, sitesFile: '',
    bans: [], // made by the engine itself: { ip, since, until, reason, blocks }
    validate: () => ({ ok: true, errors: [], warnings: [] }),
    status: (sha) => ({
      engine: 'coraza', version: 'test', node: 'waf-1', started_at: new Date(Date.now() - 60000).toISOString(), draining: false, crs_version: '4.25.3',
      config: { loaded_at: new Date().toISOString(), sha256: sha, sites: 0, last_error: '', site_errors: [] },
      origins: [], security_log: { enabled: true, dropped: 0 }, clickhouse: { enabled: false, queued: 0, dropped: 0, last_error: '' }, geoip: { enabled: true },
    }),
    ...opts,
  };
  const { server, port } = await listen((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', async () => {
      const body = Buffer.concat(chunks).toString('utf8');
      e.calls.push({ method: req.method, path: req.url, key: req.headers['x-aerish-key'] || '', body });
      const send = (code, v) => { res.writeHead(code, { 'Content-Type': 'application/json' }); res.end(typeof v === 'string' ? v : JSON.stringify(v)); };
      if (!e.up) return send(503, 'down');
      if (req.url === '/healthz') return send(200, 'ok sites=0\n');
      if (req.url === '/status') {
        let sha = '';
        try { sha = crypto.createHash('sha256').update(fs.readFileSync(e.sitesFile)).digest('hex'); } catch (_) { /* no file yet */ }
        return send(200, e.status(sha));
      }
      if (req.method === 'GET' && req.url === '/bans') return send(200, { bans: e.bans });
      if (req.method === 'DELETE' && req.url.startsWith('/bans/')) {
        const ip = decodeURIComponent(req.url.slice(6)); const there = e.bans.some((b) => b.ip === ip);
        e.bans = e.bans.filter((b) => b.ip !== ip);
        return there ? send(200, { ok: true }) : send(404, { ok: false, error: 'not banned' });
      }
      if (req.method === 'POST' && req.url === '/reload') return send(200, { ok: true });
      if (req.method === 'POST' && req.url === '/cache/purge' && e.purge) return send(...e.purge(JSON.parse(body).site));
      if (req.method === 'POST' && req.url === '/validate' && !e.old) {
        let sites; try { sites = JSON.parse(body); } catch (_) { return send(200, { ok: false, errors: [{ domain: '', error: 'not JSON' }], warnings: [] }); }
        return send(200, { sites: sites.length, warnings: [], errors: [], ...await e.validate(sites) });
      }
      return send(404, 'not found');
    });
  });
  e.port = port; e.stop = () => new Promise((r) => { server.closeAllConnections(); server.close(r); });
  return e;
}

class Client {
  constructor(port) { this.port = port; this.jar = {}; }
  cookie() { return Object.entries(this.jar).map(([k, v]) => k + '=' + v).join('; '); }
  request(method, url, { json, form, body, headers = {} } = {}) {
    const h = { ...headers };
    if (this.cookie() && !h.Cookie) h.Cookie = this.cookie();
    let data = body;
    if (json !== undefined) { data = JSON.stringify(json); h['Content-Type'] = 'application/json'; }
    if (form !== undefined) { data = new URLSearchParams(form).toString(); h['Content-Type'] = 'application/x-www-form-urlencoded'; }
    if (data !== undefined) h['Content-Length'] = Buffer.byteLength(data);
    return new Promise((resolve, reject) => {
      const req = http.request({ host: '127.0.0.1', port: this.port, method, path: url, headers: h, agent: false, timeout: 120000 }, (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          for (const sc of res.headers['set-cookie'] || []) {
            const [kv, ...attrs] = sc.split(';'); const i = kv.indexOf('='); const name = kv.slice(0, i); const value = kv.slice(i + 1);
            if (!value || attrs.some((a) => /^\s*max-age=0\s*$/i.test(a))) delete this.jar[name]; else this.jar[name] = value;
          }
          const text = Buffer.concat(chunks).toString('utf8');
          let parsed = text;
          if (/application\/json/.test(res.headers['content-type'] || '')) { try { parsed = JSON.parse(text); } catch (_) { /* keep text */ } }
          resolve({ status: res.statusCode, headers: res.headers, body: parsed, text });
        });
        res.on('error', reject);
      });
      req.on('timeout', () => req.destroy(new Error('no answer to ' + method + ' ' + url)));
      req.on('error', reject);
      req.end(data);
    });
  }
  get(url, o) { return this.request('GET', url, o); }
  post(url, json, o) { return this.request('POST', url, { json: json === undefined ? {} : json, ...o }); }
  put(url, json, o) { return this.request('PUT', url, { json, ...o }); }
  patch(url, json, o) { return this.request('PATCH', url, { json, ...o }); }
  del(url, o) { return this.request('DELETE', url, o); }
}

async function startConsole({ env = {}, files = {}, engine: engineOpts } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-console-test-'));
  for (const d of ['data', 'sites', 'certs', 'modsec', 'acme', 'log', 'bin']) fs.mkdirSync(path.join(dir, d));
  for (const [name, value] of Object.entries(files)) {
    const f = path.join(dir, name.includes('/') ? name : 'data/' + name);
    fs.mkdirSync(path.dirname(f), { recursive: true });
    fs.writeFileSync(f, typeof value === 'string' || Buffer.isBuffer(value) ? value : JSON.stringify(value));
  }
  // Any use of the docker CLI is recorded and fails: Coraza mode must not need it.
  fs.writeFileSync(path.join(dir, 'bin/docker'), '#!/bin/sh\necho "$*" >> "' + dir + '/docker-calls.log"\nexit 1\n', { mode: 0o755 });
  const engine = await startEngine(engineOpts);
  engine.sitesFile = path.join(dir, 'data/sites.json');
  let port = await ownPort();
  let output = ''; let child; let launched = 0; let gone;
  const childEnv = {
    PATH: path.join(dir, 'bin') + ':' + process.env.PATH, HOME: dir, TZ: 'UTC',
      PORT: String(port), CONSOLE_BIND: '127.0.0.1', WAF_ENGINE: 'coraza', WAF_SERVICE: 'waf', WAF_REPLICAS: '1',
      WAF_CONTROL_URL: 'http://127.0.0.1:' + engine.port, STORE: path.join(dir, 'data/sites.json'),
      SITES_DIR: path.join(dir, 'sites'), CERTS_DIR: path.join(dir, 'certs'), MODSEC_DIR: path.join(dir, 'modsec'), ACME_DIR: path.join(dir, 'acme'), LEGO_DATA: path.join(dir, 'data/lego'),
      SECURITY_LOG_DIR: path.join(dir, 'log'), CONSOLE_USER: 'admin', CONSOLE_PASSWORD: PASSWORD, CONSOLE_SECRET: crypto.randomBytes(24).toString('hex'),
      COOKIE_SECURE: 'false', ALLOW_PRIVATE_ORIGINS: 'true', ALLOWED_PRIVATE_ORIGINS: 'localhost,127.0.0.0/8', DASHBOARD_UPSTREAM: 'http://127.0.0.1:9', CONSOLE_LANG: 'en',
      TOR_EXIT_LIST_URL: 'http://127.0.0.1:9/', VPN_DC_FEED_URLS: 'http://127.0.0.1:9/', THREAT_INTEL_FEEDS: 'http://127.0.0.1:9/',
      ...env,
  };
  const launch = () => {
    launched = output.length;
    child = spawn(process.execPath, ['server.js'], { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'], env: childEnv });
    child.stdout.on('data', (d) => { output += d; }); child.stderr.on('data', (d) => { output += d; });
    gone = new Promise((r) => { child.once('close', r); });
  };
  const halt = async () => {
    if (!c.alive) return;
    child.kill('SIGTERM'); await Promise.race([new Promise((r) => child.once('exit', r)), new Promise((r) => setTimeout(r, 30000).unref())]);
    if (c.alive) child.kill('SIGKILL');
  };
  const c = {
    get port() { return port; }, dir, engine, env: childEnv, client: () => new Client(port), password: PASSWORD,
    get output() { return output; }, get alive() { return child.exitCode === null && child.signalCode === null; },
    file: (name) => path.join(dir, name.includes('/') ? name : 'data/' + name),
    read: (name) => { const t = fs.readFileSync(c.file(name), 'utf8'); try { return JSON.parse(t); } catch (_) { return t; } },
    exists: (name) => fs.existsSync(c.file(name)),
    dockerCalls: () => { try { return fs.readFileSync(path.join(dir, 'docker-calls.log'), 'utf8').trim().split('\n'); } catch (_) { return []; } },
    async login(user = 'admin', password = PASSWORD, extra = {}) {
      const cl = new Client(port); cl.loginResponse = await cl.request('POST', '/login', { form: { user, password, ...extra } }); return cl;
    },
    kill() { if (c.alive) child.kill('SIGKILL'); },
    async stop() {
      if (!running.delete(c)) return;
      await halt();
      await engine.stop(); fs.rmSync(dir, { recursive: true, force: true });
    },
  };
  const ready = async () => {
    const cl = new Client(port);
    for (const end = Date.now() + 120000; ;) {
      // Its own word that it listens, too: another process could answer on this port.
      try { if (output.includes('] version ', launched) && (await cl.get('/healthz')).status === 200) return; } catch (_) { /* not listening yet */ }
      if (!c.alive) await gone; // then its last words are here
      if (!c.alive || Date.now() > end) throw new Error('the Console did not start:\n' + output);
      await new Promise((r) => setTimeout(r, 50));
    }
  };
  // The same data folder and settings; fn runs while the Console is not running.
  c.restart = async (fn) => { await halt(); if (fn) await fn(); launch(); try { await ready(); } catch (e) { await c.stop(); throw e; } };
  running.add(c);
  for (let i = 1; ; i += 1) {
    launch();
    try { await ready(); return c; } catch (e) {
      // Somebody took the port between the look at it and the start: the next one.
      if (i === 5 || !/cannot listen on .*EADDRINUSE/.test(output.slice(launched))) { await c.stop(); throw e; }
      port = await ownPort(); childEnv.PORT = String(port);
    }
  }
}

// The modules of the browser, with just enough of a page to load them.
async function pageModule(file) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-page-')); const nothing = { addEventListener() {} };
  Object.assign(globalThis, { document: { ...nothing, body: { dataset: {} }, documentElement: { lang: 'en' } }, window: nothing });
  try {
    fs.cpSync(path.join(ROOT, 'public/js'), dir, { recursive: true }); fs.writeFileSync(path.join(dir, 'package.json'), '{"type":"module"}');
    return await import(path.join(dir, file));
  } finally { delete globalThis.document; delete globalThis.window; fs.rmSync(dir, { recursive: true, force: true }); }
}

module.exports = { startConsole, startEngine, listen, ownPort, pageModule, Client };
