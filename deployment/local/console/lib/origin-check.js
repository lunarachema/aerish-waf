'use strict';
// ---------------------------------------------------------------------------
// May the WAF send visitors to this server? Private networks are normal for a WAF that
// runs next to the applications. Refused are addresses through which a visitor could reach
// the inside of the server: this machine itself, link-local addresses (cloud metadata with
// access keys), and the services of the WAF.
//
// Exceptions: ALLOWED_PRIVATE_ORIGINS and the older ORIGIN_HOST_ALLOWLIST list names,
// *.names, addresses or ranges. ALLOW_PRIVATE_ORIGINS=true allows every address, but not
// the WAF's own services, not 127.0.0.1 (the WAF runs in a container, so there it would ask
// itself) and not those of a cloud: both products ship with true. Checked is the address a name
// leads to now. When it leads to one of a cloud later, the engine refuses it (cloudaddresses.go).
// ---------------------------------------------------------------------------
const dns = require('dns').promises;
const net = require('net');
const os = require('os');
const { URL } = require('url');
const { AERISH_CLI, ALLOW_PRIVATE_ORIGINS, AERISH_CP_UPSTREAM, ORIGIN_DNS_TIMEOUT_MS, ORIGIN_HOST_ALLOWLIST, PORT, WAF_SERVICE } = require('./config');
const { ipMatcher } = require('./client-address');
const { CLOUD, isCloud } = require('./cloud-addresses');
const { normalizeIpOrCidr } = require('./net');
const { withTimeout } = require('./run');

const forbidden = ipMatcher([
  ...CLOUD, '0.0.0.0/8', '127.0.0.0/8', '224.0.0.0/4', '240.0.0.0/4', '::', '::1', 'ff00::/8',
]);
const itself = ipMatcher(['0.0.0.0/8', '127.0.0.0/8', '::', '::1']);
const LISTED = ORIGIN_HOST_ALLOWLIST.concat(String(process.env.ALLOWED_PRIVATE_ORIGINS || '').toLowerCase().split(/[\s,]+/).filter(Boolean));
const listedAddress = ipMatcher(LISTED.map(normalizeIpOrCidr).filter(Boolean));
const listedName = (host) => LISTED.some((x) => x === host || (x.startsWith('*.') && host.endsWith(x.slice(1))));

// host and port of everything that belongs to the WAF itself.
const OWN = [process.env.WAF_CONTROL_URL || WAF_SERVICE + ':18081', AERISH_CP_UPSTREAM, ...['DASHBOARD_UPSTREAM', 'CLICKHOUSE_URL', 'REDIS_URL', 'DOCKER_HOST'].map((name) => process.env[name])].flatMap((v) => {
  if (!v) return [];
  try { const u = new URL(/^\w+:\/\//.test(v) ? v : 'http://' + v); return u.hostname ? [{ host: u.hostname.toLowerCase().replace(/^\[|\]$/g, ''), port: Number(u.port) || (u.protocol === 'https:' ? 443 : 80) }] : []; } catch (_) { return []; }
});

const plainIp = (a) => String(a).toLowerCase().replace(/^::ffff:(?=\d+\.)/, '');
async function addressesOf(name) {
  if (net.isIP(name)) return [name];
  try { return (await withTimeout(dns.lookup(name, { all: true, verbatim: true }), ORIGIN_DNS_TIMEOUT_MS, 'DNS lookup timed out')).map((r) => plainIp(r.address)); } catch (_) { return []; }
}
// Another name for one of our own services counts as well.
async function isOwn(name, addresses, port) {
  if (OWN.some((o) => o.host === name && !net.isIP(name))) return true;
  const here = Object.values(os.networkInterfaces()).flat().map((i) => plainIp(i.address));
  if (port === Number(PORT) && addresses.some((a) => here.includes(a))) return true;
  const same = OWN.filter((o) => o.port === port);
  return (await Promise.all(same.map((o) => addressesOf(o.host)))).flat().some((a) => addresses.includes(a));
}

const refuse = (code, sentence, params) => ({ ok: false, code, sentence, params, addresses: [] });
// { ok, addresses } or { ok: false, code: 'own'|'forbidden'|'unresolved', sentence, params }.
async function checkOriginAddress({ host, port }) {
  const name = String(host || '').trim().toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
  const addresses = await addressesOf(name);
  if (listedName(name)) return { ok: true, addresses };
  if (await isOwn(name, addresses, Number(port))) return refuse('own', 'This address belongs to the WAF itself. Enter the address of your application.');
  const local = name === 'localhost' || name.endsWith('.localhost') ? name : addresses.find((a) => (ALLOW_PRIVATE_ORIGINS ? itself(a) || isCloud(a) : forbidden(a)) && !listedAddress(a));
  if (local) {
    const address = local === name ? host : host + ' (' + local + ')';
    // The installer gives the containers this name for the server they run on.
    if (AERISH_CLI && (local === name && !net.isIP(name) || itself(local))) return refuse('forbidden', 'For the WAF, {address} is the WAF itself, not this server. If your application runs on this server, enter host.docker.internal.', { address });
    return refuse('forbidden', 'The WAF must not send visitors to {address}: it leads to this machine itself or to its cloud settings. If this is really your application, add it to ALLOWED_PRIVATE_ORIGINS.', { address });
  }
  // One word is usually the name of a container; the installer lists those in APP_CONTAINERS.
  if (!addresses.length && !name.includes('.') && !AERISH_CLI) return refuse('unresolved', 'The name {host} is not known here. Enter an IP address or a full name such as app.example.com. If it is a container, start it in a network that the WAF is part of. If it starts later, add {host} to ALLOWED_PRIVATE_ORIGINS in the .env file and restart the Console.', { host });
  if (!addresses.length && !name.includes('.')) return refuse('unresolved', 'The name {host} is not known here. Enter an IP address or a full name such as app.example.com. If it is a container, add {host} to APP_CONTAINERS in the .env file and restart the Console.', { host });
  if (!addresses.length) return refuse('unresolved', 'The name {host} cannot be found in the DNS from here. Check the spelling, or enter the IP address.', { host });
  return { ok: true, addresses };
}

module.exports = { checkOriginAddress, forbidden };
