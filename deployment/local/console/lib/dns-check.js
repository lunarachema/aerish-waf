'use strict';
// ---------------------------------------------------------------------------
// Does a host name lead to this WAF? Nothing here writes; lib/jobs/dns.js stores answers.
// ---------------------------------------------------------------------------
const dns = require('dns').promises;
const { believed, cdnOf } = require('./cdn');
const { AERISH_CLI, WAF_PUBLIC_HOSTNAME, WAF_PUBLIC_IP } = require('./config');
const { reach } = require('./reach-check');

// Servers for the check, when the ones of this machine answer differently from the public
// ones (an internal DNS zone): DNS_CHECK_SERVERS=1.1.1.1,8.8.8.8
const SERVERS = String(process.env.DNS_CHECK_SERVERS || '').split(',').map((s) => s.trim()).filter(Boolean);
const resolver = new dns.Resolver({ timeout: 2000, tries: 2 });
if (SERVERS.length) resolver.setServers(SERVERS);

// Known: this installation was told its own public address.
const configured = !!(WAF_PUBLIC_IP || WAF_PUBLIC_HOSTNAME);
const expected = [WAF_PUBLIC_IP || WAF_PUBLIC_HOSTNAME].filter(Boolean);
// What to do when it was not.
const NO_ADDRESS = AERISH_CLI ? 'The Console does not know the public address of this server. On the server, write it into the file .env, for example WAF_PUBLIC_IP=203.0.113.10, then run ./aerish start.'
  : 'The Console does not know the public address of this WAF. Set WAF_PUBLIC_IP or WAF_PUBLIC_HOSTNAME for the Console.';

// The record a customer must create so that the name points at this WAF.
function dnsRecord(domain) {
  const value = WAF_PUBLIC_HOSTNAME || WAF_PUBLIC_IP;
  if (!value) return { configured: false, type: null, name: domain, value: null, text: NO_ADDRESS };
  const type = WAF_PUBLIC_HOSTNAME ? 'CNAME' : WAF_PUBLIC_IP.includes(':') ? 'AAAA' : 'A';
  return { configured: true, type, name: domain, value, text: domain + '  ' + type + '  ' + value };
}

// { a, aaaa }
async function addressesOf(name) {
  const [a, aaaa] = await Promise.all([resolver.resolve4(name).catch(() => []), resolver.resolve6(name).catch(() => [])]);
  if (a.length || aaaa.length || SERVERS.length) return { a, aaaa };
  // Names from a hosts file or another local source.
  const all = await dns.lookup(name, { all: true }).catch(() => []);
  return { a: all.filter((x) => x.family === 4).map((x) => x.address), aaaa: all.filter((x) => x.family === 6).map((x) => x.address) };
}

// Why a CDN did not get through to this WAF, from the error page it sent.
const PROBLEMS = { 525: 'certificate', 526: 'certificate', 520: 'unreachable', 521: 'unreachable', 522: 'unreachable', 523: 'unreachable', 524: 'unreachable', 403: 'refused', 429: 'refused', 503: 'refused' };

// { ok, status: 'ok'|'mismatch'|'unknown', type, cname, detected (IPv4), detected6, proxy }.
// unknown: nobody can tell, because this WAF does not know its own address or because a
// CDN did not let the test through. proxy: { name, reached, problem } or null.
async function verifyDns(domain) {
  const [cnames, found] = await Promise.all([resolver.resolveCname(domain).catch(() => []), addressesOf(domain)]);
  const cname = cnames[0] || null;
  let wanted = WAF_PUBLIC_IP ? [WAF_PUBLIC_IP] : [];
  if (!wanted.length && WAF_PUBLIC_HOSTNAME) { const w = await addressesOf(WAF_PUBLIC_HOSTNAME); wanted = w.a.concat(w.aaaa); }
  const hit = [...found.a, ...found.aaaa].some((x) => wanted.includes(x))
    || (!!WAF_PUBLIC_HOSTNAME && String(cname || '').replace(/\.$/, '').toLowerCase() === WAF_PUBLIC_HOSTNAME.toLowerCase());
  const all = [...found.a, ...found.aaaa]; const name = cdnOf(all); let proxy = null; let reached = false;
  if (!hit && all.length) {
    // Through a CDN, HTTP and HTTPS can lead to different results: only HTTPS shows that
    // it does not accept the certificate of this WAF.
    const [r, s] = await Promise.all([reach(domain, all[0]), name ? reach(domain, all[0], { scheme: 'https' }) : { reached: false, status: 0 }]);
    reached = r.reached || s.reached;
    if (name || reached) proxy = { name, reached, problem: s.reached ? null : PROBLEMS[s.status] || (reached ? null : PROBLEMS[r.status] || (r.status ? 'elsewhere' : 'refused')) };
  }
  const status = hit || reached ? 'ok' : (proxy ? proxy.problem !== 'elsewhere' : !configured) ? 'unknown' : 'mismatch';
  return { ok: status === 'ok', status, proxy, type: cname ? 'CNAME' : 'A', cname, detected: found.a, detected6: found.aaaa };
}
// The answer of verifyDns as it is stored with the site.
const dnsFacts = (check) => ({ dns_status: check.status === 'unknown' ? 'pending' : check.status, dns_detected: check.detected.concat(check.detected6), dns_proxy: check.proxy, dns_checked_at: new Date().toISOString() });

// For the pages: is the visitor's own address known behind this proxy?
const proxyView = (proxy, addresses) => (proxy ? { ...proxy, visitor_known: believed(proxy.name, addresses || []) } : null);

module.exports = { NO_ADDRESS, configured, dnsFacts, dnsRecord, expected, proxyView, verifyDns };
