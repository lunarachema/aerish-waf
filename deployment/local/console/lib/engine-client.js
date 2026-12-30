'use strict';
// ---------------------------------------------------------------------------
// Talks to every running WAF engine over its internal control port:
//   GET /status      what it serves, since when, last configuration error
//   POST /validate   compile a candidate sites.json without using it
//   POST /reload     load the stored sites.json now
//   GET /bans, DELETE /bans/<ip>   temporary bans the engine made itself
//   POST /cache/purge              forget the answers kept for a site
//
// WAF_CONTROL_URL defaults to http://<WAF_SERVICE>:18081. The name may resolve to
// several addresses (one per replica); each is asked. No Docker access is needed.
// Nothing here throws because an engine is away: the caller gets that as a value.
// ---------------------------------------------------------------------------
const dns = require('dns').promises;
const http = require('http');
const net = require('net');
const { URL } = require('url');
const { WAF_SERVICE } = require('./config');
const { controlKey } = require('./settings');

const BASE = new URL(process.env.WAF_CONTROL_URL || 'http://' + (WAF_SERVICE || 'waf') + ':18081');

// key: false for the open endpoints, so the key travels only where it is needed.
function request(address, method, path, { body, timeout = 2500, key = true, port = BASE.port || 80, raw = false } = {}) {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? null : Buffer.from(body);
    const req = http.request({
      host: address, port, method, path, agent: false,
      headers: { Host: BASE.host, ...(key ? { 'X-Aerish-Key': controlKey() } : {}), ...(data ? { 'Content-Type': 'application/json', 'Content-Length': data.length } : {}) },
    }, (res) => {
      const chunks = []; let size = 0;
      res.on('data', (c) => { size += c.length; if (size > 8 * 1024 * 1024) req.destroy(new Error('answer too large')); else chunks.push(c); });
      res.on('end', () => { const all = Buffer.concat(chunks); resolve({ status: res.statusCode, ...(raw ? { data: all } : { text: all.toString('utf8') }) }); });
      res.on('error', reject);
    });
    // Total time, not only silence: a hung engine must not hold a Console request.
    const timer = setTimeout(() => req.destroy(new Error('no answer within ' + Math.round(timeout / 1000) + ' s')), timeout);
    req.on('close', () => clearTimeout(timer));
    req.on('error', reject);
    req.end(data || undefined);
  });
}

async function addresses() {
  const host = BASE.hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(host)) return [host];
  try { return [...new Set((await dns.lookup(host, { all: true })).map((a) => a.address))].sort(); } catch (_) { return []; }
}

// [{ address, ok, status (parsed /status) | null, error }]; [] when no engine is found.
async function askAll() {
  return Promise.all((await addresses()).map(async (address) => {
    try {
      const r = await request(address, 'GET', '/status', { key: false });
      if (r.status === 200) return { address, ok: true, status: JSON.parse(r.text), error: null };
      if (r.status === 404) { // engine from before /status existed: at least say whether it is alive
        const h = await request(address, 'GET', '/healthz', { key: false });
        return { address, ok: h.status === 200, status: null, error: h.status === 200 ? null : 'not ready' };
      }
      return { address, ok: false, status: null, error: 'answer ' + r.status };
    } catch (e) { return { address, ok: false, status: null, error: e.message }; }
  }));
}
let cached = { at: 0, value: null };
async function engineStatus({ maxAge = 3000 } = {}) {
  if (!cached.value || Date.now() - cached.at > maxAge) cached = { at: Date.now(), value: askAll() };
  return cached.value;
}

// { supported, answered, ok, errors: [{ domain, error }], warnings: [{ domain, field, message }] }.
// supported=false: no engine reachable (answered=false), or it is too old to know /validate.
// An engine that is checking something else, or has not read the key yet (it was just
// created), is asked again for a while: giving up would save without a check.
const RETRY = new Set([403, 409, 429, 503]);
async function validateSites(json, { patience = 5000 } = {}) {
  const end = Date.now() + patience;
  let answered = false;
  for (;;) {
    let again = false;
    for (const address of await addresses()) {
      let r;
      try { r = await request(address, 'POST', '/validate', { body: json, timeout: 60000 }); } catch (_) { continue; }
      answered = true;
      if (RETRY.has(r.status)) again = true;
      if (r.status !== 200) continue;
      let v;
      try { v = JSON.parse(r.text); } catch (_) { continue; }
      return { supported: true, answered, ok: v.ok === true, errors: Array.isArray(v.errors) ? v.errors : [], warnings: Array.isArray(v.warnings) ? v.warnings : [] };
    }
    if (!again || Date.now() >= end) return { supported: false, answered, ok: false, errors: [], warnings: [] };
    await new Promise((r) => setTimeout(r, 400));
  }
}

// Ask every engine to load the stored configuration now instead of at its next poll.
async function reloadEngines() {
  await Promise.all((await addresses()).map((a) => request(a, 'POST', '/reload', { timeout: 15000 }).catch(() => null)));
}

// Wait until every engine that reports its configuration runs the one with this hash.
// { in_sync, replicas }; in_sync is null when no engine answers or one is too old to say.
async function waitInSync(sha256, timeoutMs = 8000) {
  const end = Date.now() + timeoutMs;
  for (;;) {
    const all = await engineStatus({ maxAge: 0 });
    const result = { in_sync: syncState(all, sha256), replicas: all.length };
    if (result.in_sync !== false || Date.now() >= end) return result;
    await new Promise((r) => setTimeout(r, 300));
  }
}
function syncState(all, sha256) {
  if (!all.some((r) => r.ok)) return null; // nobody to ask: waiting would not help
  if (all.some((r) => !r.ok || (r.status && r.status.config && r.status.config.sha256 !== sha256))) return false;
  return all.every((r) => r.status && r.status.config) ? true : null;
}

// Bans made by the engines themselves, one entry per address even when several engines
// have it: [{ ip, since, until, reason, blocks }].
async function engineBans() {
  const byIp = new Map();
  await Promise.all((await addresses()).map(async (a) => {
    try {
      const r = await request(a, 'GET', '/bans');
      for (const b of r.status === 200 ? JSON.parse(r.text).bans || [] : []) {
        const seen = byIp.get(b.ip);
        if (!seen || String(b.until) > String(seen.until)) byIp.set(b.ip, { ...b, blocks: (Number(b.blocks) || 0) + (seen ? seen.blocks : 0) });
        else seen.blocks += Number(b.blocks) || 0;
      }
    } catch (_) { /* that engine is away, and so are its bans */ }
  }));
  return [...byIp.values()];
}
// Resolves with the number of engines that lifted it.
async function liftEngineBan(ip) {
  const done = await Promise.all((await addresses()).map((a) => request(a, 'DELETE', '/bans/' + encodeURIComponent(ip)).then((r) => r.status >= 200 && r.status < 300, () => false)));
  return done.filter(Boolean).length;
}

// Empties what the engines keep for a site: { purged: answers, engines: asked, failed }.
async function purgeCache(site) {
  const all = await Promise.all((await addresses()).map(async (address) => {
    try {
      const r = await request(address, 'POST', '/cache/purge', { body: JSON.stringify({ site }), timeout: 10000 });
      if (r.status === 200) return Number(JSON.parse(r.text).purged) || 0;
      // It does not serve this site yet, so it keeps nothing for it. An older engine has no such address at all.
      return r.status === 404 && /no such site/.test(r.text) ? 0 : null;
    } catch (_) { return null; }
  }));
  return { purged: all.reduce((sum, n) => sum + (n || 0), 0), engines: all.length, failed: all.filter((n) => n === null).length };
}

// Security logs of the engines, for the Console in Kubernetes (lib/jobs/gateway-logs.js):
// [{ address, node, files: [{ name, size }] }]. Engines that do not answer are left out.
async function engineLogs() {
  const all = await Promise.all((await addresses()).map(async (address) => {
    try {
      const r = await request(address, 'GET', '/logs');
      const v = r.status === 200 ? JSON.parse(r.text) : null;
      return v && Array.isArray(v.files) ? { address, node: String(v.node || ''), files: v.files } : null;
    } catch (_) { return null; }
  }));
  return all.filter(Boolean);
}
async function engineLogPart(address, name, from) {
  const r = await request(address, 'GET', '/logs/' + encodeURIComponent(name) + '?from=' + from, { timeout: 15000, raw: true });
  if (r.status !== 200) throw new Error('answer ' + r.status);
  return r.data;
}

// What the ingress controller next to the engines reports; null when none answers.
const CONTROLLER_PORT = parseInt(process.env.WAF_CONTROLLER_PORT || '18082', 10);
async function controllerState() {
  for (const a of await addresses()) {
    try {
      const r = await request(a, 'GET', '/state', { port: CONTROLLER_PORT });
      const v = r.status === 200 ? JSON.parse(r.text) : null;
      if (v && v.ready) return v;
    } catch (_) { /* ask the next pod */ }
  }
  return null;
}

module.exports = { addresses, controllerState, engineBans, engineLogPart, engineLogs, engineStatus, liftEngineBan, purgeCache, reloadEngines, syncState, validateSites, waitInSync };
