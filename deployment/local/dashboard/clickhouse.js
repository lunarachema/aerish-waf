'use strict';
// Read-only client for the ClickHouse HTTP interface: few queries at a time, a time
// limit for each, no credentials in messages.
const http = require('http');
const https = require('https');

const TIMEOUT_MS = 10000;
const AT_ONCE = 4;

// CLICKHOUSE_URL may carry the credentials (http://user:pass@host:8123); separate
// CLICKHOUSE_USER / CLICKHOUSE_PASSWORD win and may contain any character.
function readTarget(env) {
  const raw = String(env.CLICKHOUSE_URL || 'http://clickhouse:8123').trim();
  const m = raw.match(/^(https?):\/\/(?:(.*)@)?([^/?#@]+)(?:[/?#].*)?$/i);
  let url = null;
  try { url = m && new URL(m[1] + '://' + m[3]); } catch (_) { /* reported below */ }
  if (!url) throw new Error('CLICKHOUSE_URL is not a valid address. Expected http://host:8123, with CLICKHOUSE_USER and CLICKHOUSE_PASSWORD set separately.');
  const plain = (s) => { try { return decodeURIComponent(s); } catch (_) { return s; } };
  const cut = (m[2] || '').indexOf(':');
  const user = m[2] ? plain(cut < 0 ? m[2] : m[2].slice(0, cut)) : '';
  const pass = m[2] && cut >= 0 ? plain(m[2].slice(cut + 1)) : '';
  return { url, label: url.origin, user: env.CLICKHOUSE_USER || user, pass: env.CLICKHOUSE_PASSWORD || pass };
}

function createClient(env = process.env) {
  const target = readTarget(env);
  const waiting = []; let running = 0;
  const next = () => { while (running < AT_ONCE && waiting.length) { running += 1; waiting.shift()(); } };

  function send(sql, params) {
    return new Promise((resolve, reject) => {
      const u = new URL(target.url);
      u.searchParams.set('query', sql + ' FORMAT JSON');
      u.searchParams.set('max_execution_time', String(Math.floor(TIMEOUT_MS / 1000) - 1));
      u.searchParams.set('cancel_http_readonly_queries_on_client_close', '1');
      for (const [k, v] of Object.entries(params || {})) u.searchParams.set('param_' + k, String(v));
      const headers = target.user ? { 'X-ClickHouse-User': target.user, 'X-ClickHouse-Key': target.pass } : {};
      // GET: ClickHouse itself then refuses anything that is not a read.
      const req = (u.protocol === 'https:' ? https : http).get(u, { headers }, (res) => {
        const parts = [];
        res.on('data', (c) => parts.push(c));
        res.on('error', reject);
        res.on('end', () => {
          const body = Buffer.concat(parts).toString('utf8');
          if (res.statusCode !== 200) return reject(new Error('ClickHouse answered ' + res.statusCode + ': ' + body.slice(0, 300)));
          try { return resolve(JSON.parse(body).data || []); } catch (_) { return reject(new Error('ClickHouse sent an unreadable answer')); }
        });
      });
      const timer = setTimeout(() => req.destroy(new Error('ClickHouse did not answer in time')), TIMEOUT_MS);
      req.on('error', reject);
      req.on('close', () => clearTimeout(timer));
    });
  }
  const query = (sql, params) => new Promise((resolve, reject) => {
    waiting.push(() => send(sql, params).then(resolve, reject).finally(() => { running -= 1; next(); }));
    next();
  });
  return { query, label: target.label };
}

module.exports = { createClient, readTarget };
