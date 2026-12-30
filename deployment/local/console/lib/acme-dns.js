'use strict';
// ---------------------------------------------------------------------------
// Certificates over DNS (the DNS-01 challenge): lego puts a short record into the DNS of the
// domain instead of a file on port 80. Needed for servers without an open port 80 and for
// names such as *.example.com. Off until an administrator chooses a provider.
//
//   acme-dns.json (0600)   { provider, values: { NAME: value } }
//     provider   the code that lego knows, https://go-acme.github.io/lego/dns/
//     values     the environment variables of that provider. All of them count as secret: they
//                are never shown again, go only to the lego process, and are taken out of
//                everything it says.
//
//   ready()          { provider, values } or null when it is not set up; never throws
//   environment(d)   what lego gets instead of the environment of the Console
//   clean(text, d)   the text without the values
// ---------------------------------------------------------------------------
const fs = require('fs');
const path = require('path');
const { URL } = require('url');
const { LEGO_BIN, STORE } = require('./config');
const { fail } = require('./fail');
const { jsonStore } = require('./json-store');
const { sameServer } = require('./net');
const { run } = require('./run');
const { never } = require('./cloud-addresses');

const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const store = jsonStore(path.join(path.dirname(STORE), 'acme-dns.json'), {}, { secret: true, check: isObject });

// Common ones with the names that "lego dnshelp -c CODE" of the version in the Dockerfile gives.
// Every other provider of lego can be entered with its code. optional: works without.
const need = (...names) => names.map((name) => ({ name })); const extra = (...names) => names.map((name) => ({ name, optional: true }));
const PROVIDERS = [
  { code: 'cloudflare', name: 'Cloudflare', values: need('CF_DNS_API_TOKEN') },
  { code: 'route53', name: 'Amazon Route 53', values: [...need('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_REGION'), ...extra('AWS_HOSTED_ZONE_ID')] },
  { code: 'alidns', name: 'Alibaba Cloud', values: need('ALICLOUD_ACCESS_KEY', 'ALICLOUD_SECRET_KEY') },
  { code: 'azuredns', name: 'Azure DNS', values: need('AZURE_TENANT_ID', 'AZURE_CLIENT_ID', 'AZURE_CLIENT_SECRET', 'AZURE_SUBSCRIPTION_ID', 'AZURE_RESOURCE_GROUP') },
  { code: 'desec', name: 'deSEC', values: need('DESEC_TOKEN') },
  { code: 'digitalocean', name: 'DigitalOcean', values: need('DO_AUTH_TOKEN') },
  { code: 'duckdns', name: 'Duck DNS', values: need('DUCKDNS_TOKEN') },
  { code: 'gandiv5', name: 'Gandi', values: need('GANDIV5_PERSONAL_ACCESS_TOKEN') },
  { code: 'gcloud', name: 'Google Cloud', values: need('GCE_PROJECT', 'GCE_SERVICE_ACCOUNT') },
  { code: 'hetzner', name: 'Hetzner', values: need('HETZNER_API_TOKEN') },
  { code: 'hostinger', name: 'Hostinger', values: need('HOSTINGER_API_TOKEN') },
  { code: 'ionos', name: 'IONOS', values: need('IONOS_API_KEY') },
  { code: 'linode', name: 'Linode', values: need('LINODE_TOKEN') },
  { code: 'namecheap', name: 'Namecheap', values: need('NAMECHEAP_API_USER', 'NAMECHEAP_API_KEY') },
  { code: 'ovh', name: 'OVHcloud', values: need('OVH_ENDPOINT', 'OVH_APPLICATION_KEY', 'OVH_APPLICATION_SECRET', 'OVH_CONSUMER_KEY') },
  { code: 'porkbun', name: 'Porkbun', values: need('PORKBUN_API_KEY', 'PORKBUN_SECRET_API_KEY') },
  { code: 'pdns', name: 'PowerDNS', values: need('PDNS_API_URL', 'PDNS_API_KEY') },
  { code: 'vultr', name: 'Vultr', values: need('VULTR_API_KEY') },
];
const common = (code) => PROVIDERS.find((p) => p.code === code);
const nameOf = (code) => (common(code) || { name: code }).name;

// Not providers but ways to start a program or to wait for a person.
const NOT_HERE = ['exec', 'manual', 'bindman'];
// Variables that would change how lego or its libraries work: another program, another server for
// everything, a file of this server as value, a log with the secrets.
const OPTIONS = /^LEGO_DNS_(RESOLVERS|TIMEOUT|PROPAGATION_(WAIT|DISABLE_ANS|DISABLE_RNS))$/;
const REFUSED = /^(PATH|HOME|SHELL|IFS|ENV|TMPDIR|TZ|LANG|LEGO_.*|LD_.*|DYLD_.*|GO[A-Z]*|GO_.*|NODE_.*|SSL_CERT_.*|EXEC_.*|GOOGLE_EXTERNAL_ACCOUNT_.*|HOSTALIASES|LOCALDOMAIN|RES_OPTIONS)$|(_FILE|_PATH|_PROXY)$/;
const MAX_VALUES = 20; const MAX_LENGTH = 8192;

// ---- Reading ------------------------------------------------------------------------------
// Asked for every site on every list, so the file is kept while it is unchanged.
let cache = { sig: null, value: null, error: null };
function load() {
  let sig = 'none'; try { const s = fs.statSync(store.file); sig = s.ino + ':' + s.mtimeMs + ':' + s.size; } catch (_) { /* not set up */ }
  if (cache.sig === sig) return cache;
  cache = { sig, value: null, error: null };
  try { const v = store.read(); if (v.provider) cache.value = checkStored(v); } catch (e) { cache.error = e.message; console.error('[certificates] ' + e.message); }
  return cache;
}
const missing = (d) => ((common(d.provider) || {}).values || []).filter((v) => !v.optional && !d.values[v.name]).map((v) => v.name);
// A restore of a backup without passwords leaves the provider without its keys.
const ready = () => { const d = load().value; return d && !missing(d).length ? d : null; };
function publicSettings() {
  const { value: d, error } = load();
  return {
    provider: d ? d.provider : '', name: d ? nameOf(d.provider) : '', values: Object.fromEntries(Object.keys(d ? d.values : {}).map((k) => [k, ''])), set: Object.keys(d ? d.values : {}).filter((k) => d.values[k]),
    missing: d ? missing(d) : [], error,
  };
}

// ---- Changing -----------------------------------------------------------------------------
const bad = (field, sentence, params) => { throw fail(400, sentence, params, { field }); };
function checkValue(name, v) {
  const field = 'values.' + name;
  if (typeof v !== 'string' || /\0/.test(v)) bad(field, 'Enter a text.');
  const s = v.trim(); if (s.length > MAX_LENGTH) bad(field, 'This text is too long.');
  const web = /^https?:/i.test(s);
  if (web || isPlace(name, s)) {
    let u = { hostname: '' }; try { u = new URL(web ? s : 'http://' + s); } catch (_) { if (web) bad(field, 'Enter a complete web address that starts with https://.'); }
    if (never(u.hostname.replace(/^\[|\]$/g, ''))) bad(field, 'This address belongs to this server or to its cloud provider and cannot be used here.');
  }
  return s;
}
// Names that say where the provider is. Many of them hold a plain name without https://.
const isPlace = (name, v) => /^https?:/i.test(v || '') || /(URL|URI|ENDPOINT|HOST|HOSTNAME|SERVER|BASE)$/.test(name);
function checkProvider(provider) {
  if (!/^[a-z0-9][a-z0-9-]{0,39}$/.test(provider)) bad('provider', 'A provider code has only small letters, digits and hyphens.');
  if (NOT_HERE.includes(provider)) bad('provider', 'This kind starts a program or waits for a person, which the Console does not do. Choose another one.');
}
function checkName(name) {
  if (!/^[A-Z][A-Z0-9_]{1,79}$/.test(name)) bad('values', 'A name has only capital letters, digits and _: {name}.', { name: name.slice(0, 80) });
  if (REFUSED.test(name) && !OPTIONS.test(name)) bad('values.' + name, 'This name cannot be used here: {name}.', { name });
}
// What comes from a file, for example out of a backup of somebody else, gets the same checks as what
// is typed: a name such as LD_PRELOAD would start a program inside of lego.
function checkStored(v) {
  const values = v.values === undefined ? {} : v.values; const provider = String(v.provider || '');
  if (!isObject(values)) bad('values', 'Send the values as name and value pairs.');
  if (provider) checkProvider(provider);
  for (const [name, x] of Object.entries(values)) { checkName(name); checkValue(name, x); }
  if (Object.keys(values).length > MAX_VALUES) bad('values', 'Enter at most {max} values.', { max: MAX_VALUES });
  return { provider, values };
}

// Values: '' keeps the stored one, null removes it. Another provider starts empty.
function merge(input) {
  if (!isObject(input)) throw fail(400, 'Nothing to save: send at least one field.');
  const before = load().value || { provider: '', values: {} };
  const provider = input.provider === undefined ? before.provider : String(input.provider || '').trim().toLowerCase();
  if (!provider) bad('provider', 'Choose the provider of your DNS.');
  checkProvider(provider);
  const old = provider === before.provider ? before.values : {}; const values = { ...old };
  if (input.values !== undefined && !isObject(input.values)) bad('values', 'Send the values as name and value pairs.');
  for (const [name, v] of Object.entries(input.values || {})) {
    checkName(name);
    if (v === '') continue;
    if (v === null) delete values[name]; else values[name] = checkValue(name, v);
    if (values[name] === '') delete values[name];
  }
  if (Object.keys(values).length > MAX_VALUES) bad('values', 'Enter at most {max} values.', { max: MAX_VALUES });
  // A stored key must not follow the settings to a server of somebody else.
  const moved = Object.keys({ ...old, ...values }).find((n) => old[n] !== values[n] && isPlace(n, values[n] || old[n]) && !(old[n] && values[n] && sameServer(old[n], values[n])));
  const kept = Object.keys(old).filter((n) => n !== moved && values[n] === old[n] && !isPlace(n, old[n]) && !(input.values || {})[n]);
  if (moved && kept.length) bad('values.' + kept[0], 'The address {name} changed. Enter the other values again.', { name: moved });
  const gap = missing({ provider, values })[0]; if (gap) bad('values.' + gap, 'Enter this value.');
  return { provider, values };
}

// What the installed lego says about a provider: { known, names }. names: [] when it is not there.
async function describe(provider) {
  const r = await run(LEGO_BIN, ['dnshelp', '-c', provider], { timeout: 15000, env: base() });
  const names = [...r.stdout.matchAll(/^\s*- "([A-Z][A-Z0-9_]+)"/gm)].map((m) => m[1]);
  return { known: names.length > 0 || !/not yet supported|unrecognized|unknown/i.test(r.stderr + r.stdout), names };
}
async function change(input) {
  const next = merge(input); const { known, names } = await describe(next.provider);
  if (!known) bad('provider', 'lego does not know a provider with this code: {code}. Look it up in the list of lego.', { code: next.provider });
  await store.update((v) => { for (const k of Object.keys(v)) delete v[k]; Object.assign(v, next, { updated_at: new Date().toISOString() }); });
  const strange = names.length ? Object.keys(next.values).filter((n) => !names.includes(n) && !OPTIONS.test(n)) : [];
  return { settings: next, warnings: strange.length ? [{ code: 'unknown_names', key: 'lego does not name these values for this provider, so they may do nothing: {names}. Check the spelling.', params: { names: strange.join(', ') }, message: 'lego does not name these values for this provider, so they may do nothing: ' + strange.join(', ') + '. Check the spelling.' }] : [] };
}
async function forget() {
  await store.update((v) => { for (const k of Object.keys(v)) delete v[k]; });
  fs.rmSync(store.file + '.bak', { force: true }); // the keys were in it
}

// ---- For lego -----------------------------------------------------------------------------
// The Console's own environment holds passwords that no DNS provider needs to see.
const PASSED = /^(PATH|HOME|TMPDIR|TZ|SSL_CERT_FILE|SSL_CERT_DIR|LEGO_CA_CERTIFICATES|LEGO_CA_SYSTEM_CERT_POOL|LEGO_CA_SERVER_NAME|HTTPS?_PROXY|NO_PROXY|https?_proxy|no_proxy)$/;
const base = () => Object.fromEntries(Object.entries(process.env).filter(([k]) => PASSED.test(k)));
const environment = (d) => ({ ...base(), ...d.values });
// Several providers want the key in the address, and Go puts the whole address into its errors: the
// key stands there as Go encodes it (! ' ( ) * too, a blank as +), and in quotes inside of quotes.
const quoted = (v) => JSON.stringify(v).slice(1, -1);
function clean(text, d) {
  const url = (v) => encodeURIComponent(v).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
  const forms = Object.values(d.values).filter((v) => v.length >= 6).flatMap((v) => [v, encodeURIComponent(v), url(v), url(v).replace(/%20/g, '+'), quoted(v), quoted(quoted(v))]).sort((a, b) => b.length - a.length);
  return forms.reduce((t, v) => t.split(v).join('***'), String(text));
}

const HINTS = [
  [/credentials information are missing|some credentials|is missing|are missing/i, 'The DNS provider needs another value. Add it under Certificates over DNS.'],
  [/could not find zone|failed to find zone|unable to find (the )?(hosted )?zone|zone .{0,80}not found|no (matching |hosted )?zone|find zone|zone could not be found/i, 'The DNS provider has no zone for this domain in your account. Check that the key belongs to the account with this domain.'],
  [/\b40[13]\b|unauthori[sz]ed|forbidden|authenticat|invalid .{0,30}(token|key|credential|signature)|InvalidClientTokenId|AccessDenied/i, 'The DNS provider refuses the key. Check it, and that it may change DNS records of this domain.'],
  [/propagation|time limit exceeded|Incorrect TXT|No TXT record/i, 'The DNS record was not visible in time. The Console tries again by itself.'],
];
const hintFor = (text) => (HINTS.find(([re]) => re.test(text)) || [null, null])[1];

module.exports = { OPTIONS, PROVIDERS, change, checkStored, clean, environment, forget, hintFor, nameOf, publicSettings, ready };
