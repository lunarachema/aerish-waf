'use strict';
// ---------------------------------------------------------------------------
// The Kubernetes API, with the ServiceAccount of this pod. Only used when the Console was
// installed in a cluster:
//   KUBERNETES_UI = read | write   what the page "Kubernetes" may do; missing = no page
//   KUBERNETES_CLASS               IngressClass of our gateway, default aerish
//   KUBERNETES_API                 other address, for tests
// What is really allowed is decided by the role the installation gave the ServiceAccount.
// ---------------------------------------------------------------------------
const fs = require('fs');
const http = require('http');
const https = require('https');
const net = require('net');
const path = require('path');
const { URL } = require('url');
const { fail } = require('./fail');

const UI = String(process.env.KUBERNETES_UI || '').trim().toLowerCase();
const ENABLED = UI === 'read' || UI === 'write';
const WRITE = UI === 'write';
const CLASS = String(process.env.KUBERNETES_CLASS || 'aerish').trim();
// The installation may be limited to some namespaces; then nothing cluster-wide may be asked.
const NAMESPACES = String(process.env.KUBERNETES_NAMESPACES || '').split(/[\s,]+/).filter(Boolean);
const ACCOUNT = process.env.KUBERNETES_ACCOUNT_DIR || '/var/run/secrets/kubernetes.io/serviceaccount';
const MAX_ANSWER = 64 * 1024 * 1024;

function base() {
  if (process.env.KUBERNETES_API) return new URL(process.env.KUBERNETES_API);
  const host = process.env.KUBERNETES_SERVICE_HOST || 'kubernetes.default.svc';
  return new URL('https://' + (net.isIPv6(host) ? '[' + host + ']' : host) + ':' + (process.env.KUBERNETES_SERVICE_PORT || '443'));
}
// Read every time: Kubernetes replaces the token every hour.
const account = (name) => { try { return fs.readFileSync(path.join(ACCOUNT, name), 'utf8'); } catch (_) { return ''; } };

function send(method, apiPath, body) {
  const url = base(); const secure = url.protocol === 'https:';
  const data = body === undefined ? null : Buffer.from(JSON.stringify(body));
  const token = account('token').trim();
  return new Promise((resolve, reject) => {
    const req = (secure ? https : http).request({
      host: url.hostname.replace(/^\[|\]$/g, ''), port: url.port || (secure ? 443 : 80), method, path: apiPath, agent: false,
      ...(secure ? { ca: account('ca.crt') || undefined } : {}),
      headers: { Host: url.host, Accept: 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}), ...(data ? { 'Content-Type': 'application/json', 'Content-Length': data.length } : {}) },
    }, (res) => {
      const chunks = []; let size = 0;
      res.on('data', (c) => { size += c.length; if (size > MAX_ANSWER) req.destroy(new Error('answer too large')); else chunks.push(c); });
      res.on('end', () => resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString('utf8') }));
      res.on('error', reject);
    });
    const timer = setTimeout(() => req.destroy(new Error('no answer within 15 s')), 15000);
    req.on('close', () => clearTimeout(timer));
    req.on('error', reject);
    req.end(data || undefined);
  });
}

// Resolves with the parsed answer. Errors become sentences for the person at the page.
async function kube(method, apiPath, body) {
  let r;
  try { r = await send(method, apiPath, body); } catch (e) { throw fail(502, 'Kubernetes does not answer: {reason}', { reason: e.message }, { code: 'kube_down' }); }
  let v = null;
  try { v = JSON.parse(r.text); } catch (_) { /* an answer without a body */ }
  if (r.status >= 200 && r.status < 300) return v;
  const reason = String((v && v.message) || 'HTTP ' + r.status).slice(0, 600);
  if (r.status === 404) throw fail(404, 'Kubernetes does not know this any more: {reason}', { reason }, { code: 'not_found' });
  if (r.status === 409 && v && v.reason === 'AlreadyExists') throw fail(409, 'There is already something with this name in this namespace.', null, { code: 'exists', field: 'name' });
  if (r.status === 409) throw fail(409, 'Somebody else changed this in the meantime. Close the window and open it again.', null, { code: 'conflict' });
  if (r.status === 401 || r.status === 403) throw fail(403, 'The Console may not do this in the cluster: {reason}', { reason }, { code: 'kube_forbidden' });
  throw fail(r.status >= 500 ? 502 : 400, 'Kubernetes refused this: {reason}', { reason }, { code: 'kube_refused' });
}

// Objects of one kind: kubeList('/api/v1', 'services').
async function kubeList(prefix, plural) {
  if (!NAMESPACES.length) { const v = await kube('GET', prefix + '/' + plural); return (v && v.items) || []; }
  const parts = await Promise.all(NAMESPACES.map((ns) => kube('GET', prefix + '/namespaces/' + encodeURIComponent(ns) + '/' + plural)));
  return parts.flatMap((v) => (v && v.items) || []);
}

module.exports = { CLASS, ENABLED, NAMESPACES, WRITE, kube, kubeList };
