'use strict';
// ---------------------------------------------------------------------------
// The deep security test of a site: harmless copies of many real attacks (and of
// requests a weak WAF blocks by mistake), sent to the engine's data port under
// /__aerish-selftest/. The engine checks each with the rules of the site and answers
// what it would have done. The application is never touched (selftestOrigin answers
// "ok"), nothing is counted and nothing is recorded. Only requests with a key that this
// Console made a moment ago are treated like that; the key is deleted afterwards.
//
// The payloads live in selftest-corpus.js. Here is the runner: it sends every probe,
// reads the WAF's verdict, and builds a report that names what got through, how
// dangerous it is, and how to close the hole.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const http = require('http');
const { URL } = require('url');
const { ATTACKS, NORMAL, CATEGORIES } = require('./selftest-corpus');
const { addresses, reloadEngines } = require('./engine-client');
const { fail } = require('./fail');
const { publishEngineSettings } = require('./settings');

// Without WAF_DATA_URL: port 8080 of the address the control port answers on.
const DATA = process.env.WAF_DATA_URL ? new URL(process.env.WAF_DATA_URL) : null;
const PREFIX = '/__aerish-selftest';
const KEY_SECONDS = 180;
const CONCURRENCY = 8;
const BROWSER = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36';
const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1, none: 0 };

async function dataPort() {
  if (DATA) return { host: DATA.hostname.replace(/^\[|\]$/g, ''), port: Number(DATA.port) || 80 };
  const [host] = await addresses();
  return host ? { host, port: 8080 } : null;
}

// The engine's answer, or null when it did not recognise the request as a self-test.
function send(target, host, key, probe) {
  const s = probe.send;
  return new Promise((resolve, reject) => {
    const body = s.body === undefined ? null : Buffer.from(s.body);
    const headers = {
      Host: host, 'User-Agent': s.agent || BROWSER, Accept: 'text/html,application/json;q=0.9,*/*;q=0.8',
      'Accept-Language': 'id,en;q=0.8', 'X-Aerish-Selftest': key,
      ...(body ? { 'Content-Type': s.type, 'Content-Length': body.length } : {}),
      ...(s.headers || {}),
    };
    const req = http.request({ ...target, method: s.method || 'GET', path: PREFIX + (s.path || '/'), headers, agent: false }, (res) => {
      let text = '';
      res.setEncoding('utf8');
      res.on('data', (d) => { text += d; if (text.length > 65536) req.destroy(new Error('answer too large')); });
      res.on('end', () => {
        try { const v = JSON.parse(text); if (res.statusCode === 200 && ['allowed', 'blocked', 'detected'].includes(v.action)) return resolve(v); } catch (_) { /* an ordinary answer */ }
        return resolve(null);
      });
      res.on('error', reject);
    });
    const timer = setTimeout(() => req.destroy(new Error('no answer within 5 s')), 5000);
    req.on('close', () => clearTimeout(timer)); req.on('error', reject);
    req.end(body || undefined);
  });
}

// The engine reads the new key within a moment; ask until it knows it.
async function waitForKey(target, host, key) {
  let reached = false;
  for (let i = 0; i < 12; i += 1) {
    try { if (await send(target, host, key, NORMAL[0])) return; reached = true; } catch (_) { /* tried again */ }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw reached
    ? fail(502, 'The WAF did not accept the test. It may be an older version, or the site is not active there yet. Try again in a minute.', null, { code: 'selftest_unsupported' })
    : fail(502, 'The WAF cannot be reached for the test. Check on the page System that it is running.', null, { code: 'engine_down' });
}

// What should happen. A site that is off stops nothing, and the test says so.
const expectedOf = (kind, mode) => (kind === 'normal' ? 'allowed' : mode === 'monitor' ? 'detected' : 'blocked');

// Stopped, or recorded on a site that only watches. When the site blocks, an attack that was
// only recorded still reached the application: it got through.
const isCaught = (actual, mode) => actual === 'blocked' || (actual === 'detected' && mode === 'monitor');

// The advice for a kind of attack says "turn on blocking", which does not help a site that already blocks.
const RECORDED_FIX = 'The rules noticed this, but not strongly enough to block it at this strictness. A stricter level stops more, and may also refuse ordinary visitors';

// Only method, path, headers and a short body, for the report; never the one-time key.
function requestView(s) {
  const headers = { ...(s.headers || {}) };
  if (s.agent) headers['User-Agent'] = s.agent;
  return { method: s.method || 'GET', path: s.path || '/', headers, type: s.type || null, body: s.body != null ? String(s.body).slice(0, 2048) : null };
}

async function runPool(items, worker) {
  const out = new Array(items.length);
  let next = 0;
  const run = async () => { while (next < items.length) { const i = next; next += 1; out[i] = await worker(items[i]); } };
  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, items.length) }, run));
  return out;
}

// Turn the raw verdicts into a report: score, counts, what got through. An attack without
// an answer is neither caught nor leaked.
function summarize(results) {
  const attacks = results.filter((r) => r.kind === 'attack');
  const benign = results.filter((r) => r.kind === 'normal');
  const leaked = attacks.filter((r) => r.leaked);
  const caught = attacks.filter((r) => !r.leaked && r.actual !== 'no_answer');
  const falsePos = benign.filter((r) => r.actual !== 'allowed' && r.actual !== 'no_answer');
  const byCat = new Map();
  for (const r of attacks) {
    const c = byCat.get(r.category) || { category: r.category, title: (CATEGORIES[r.category] || {}).title || r.category, severity: (CATEGORIES[r.category] || {}).severity || 'medium', total: 0, caught: 0, leaked: 0 };
    c.total += 1; if (r.leaked) c.leaked += 1; else if (r.actual !== 'no_answer') c.caught += 1;
    byCat.set(r.category, c);
  }
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const r of leaked) if (bySeverity[r.severity] !== undefined) bySeverity[r.severity] += 1;
  return {
    attacks: attacks.length, caught: caught.length, leaked: leaked.length,
    leaked_recorded: leaked.filter((r) => r.actual === 'detected').length, no_answer: attacks.filter((r) => r.actual === 'no_answer').length,
    benign: benign.length, false_positives: falsePos.length,
    score: attacks.length ? Math.round((caught.length / attacks.length) * 100) : 0,
    by_category: [...byCat.values()].sort((a, b) => (b.leaked - a.leaked) || (SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity])),
    leaks_by_severity: bySeverity,
  };
}

async function run(site) {
  const target = await dataPort();
  if (!target) throw fail(502, 'The WAF cannot be reached for the test. Check on the page System that it is running.', null, { code: 'engine_down' });
  const host = String(site.domain).replace(/^\*\./, 'selftest.');
  const key = crypto.randomBytes(24).toString('hex');
  await publishEngineSettings({ selftest: { key, expires_at: Math.floor(Date.now() / 1000) + KEY_SECONDS } });
  const probes = ATTACKS.map((p) => ({ ...p, kind: 'attack' })).concat(NORMAL.map((p) => ({ ...p, kind: 'normal' })));
  let results = [];
  try {
    await reloadEngines();
    await waitForKey(target, host, key);
    results = await runPool(probes, async (probe) => {
      const v = await send(target, host, key, probe).catch(() => null);
      const actual = v ? v.action : 'no_answer';
      const expected = expectedOf(probe.kind, site.mode);
      return {
        id: probe.id, title: probe.title, category: probe.category, technique: probe.technique, placement: probe.placement,
        kind: probe.kind, severity: probe.severity, expected, actual, passed: actual === expected,
        leaked: probe.kind === 'attack' && actual !== 'no_answer' && !isCaught(actual, site.mode),
        rule_id: v && actual !== 'allowed' ? String(v.rule_id || '') : '',
        matched: v && actual !== 'allowed' ? String(v.matched || '') : '',
        fix: actual === 'detected' && site.mode === 'block' ? RECORDED_FIX : (CATEGORIES[probe.category] || {}).fix || '',
        request: requestView(probe.send),
      };
    });
  } finally {
    await publishEngineSettings({ selftest: null });
    reloadEngines().catch(() => {});
  }
  return {
    ran_at: new Date().toISOString(), mode: site.mode, policy: site.policy || 'standard',
    results, passed: results.filter((r) => r.passed).length, total: results.length,
    summary: summarize(results),
  };
}

module.exports = { ATTACKS, NORMAL, run, summarize };
