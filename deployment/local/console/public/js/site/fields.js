// ---------------------------------------------------------------------------
// Every setting of a site in plain words: its name and what a value means. Used by the
// change summary before saving, by the history page and by the approval queue, so the
// same setting is called the same everywhere.
// ---------------------------------------------------------------------------
import { api, fmtDateTime, fmtNum, t, tServer, tx } from '../ui.js';
import { MODE, POLICY } from '../labels.js';

export const CATEGORIES = {
  sqli: [tx('Database injection (SQL injection)'), tx('Attempts to read or change your database through a form or address.')],
  xss: [tx('Script injection (XSS)'), tx('Scripts planted in your pages to steal the accounts of visitors.')],
  fileinclusion: [tx('File theft (path traversal)'), tx('Attempts to read files on your server, such as settings and passwords.')],
  rce: [tx('Command execution'), tx('Attempts to run programs on your server.')],
  injection: [tx('Program code injection (PHP, Node.js, Java)'), tx('Attacks on applications such as WordPress, Laravel or Java servers.')],
  ssrf: [tx('Misuse of your server (SSRF)'), tx('Attempts to make your server open addresses inside your own network.')],
  session: [tx('Session theft'), tx('Attempts to force a sign-in session on somebody.')],
  protocol: [tx('Malformed requests'), tx('Requests built in a way no browser does, to slip past checks.')],
  scanner: [tx('Vulnerability scanners'), tx('Automatic tools looking for weak spots.')],
};
export const RATE_KEYS = { ip: tx('Visitor address (IP)'), header: tx('Request header'), cookie: tx('Cookie'), arg: tx('Form field or address parameter'), auth: tx('Signed-in token (Authorization)'), jwt_sub: tx('Signed-in token (Authorization)') };
export const DETECTORS = { credit_card: tx('Credit card number'), nik: tx('National ID number (NIK)'), email: tx('Email address'), phone_id: tx('Indonesian phone number') };

const yes = (v) => (v ? t('On') : t('Off'));
const many = (list, one) => (Array.isArray(list) && list.length ? list.map(one).join('\n') : t('None'));
const ips = (list) => (Array.isArray(list) && list.length ? list.join(', ') : t('None'));
const until = (v) => (v ? ', ' + t('until {date}', { date: fmtDateTime(v) }) : '');
const country = new Intl.DisplayNames([document.documentElement.lang || 'id'], { type: 'region' });
export const countryName = (cc) => { try { return country.of(cc); } catch (_) { return cc; } };
export const originText = (o) => (o.scheme || 'http') + '://' + (String(o.host || '').includes(':') ? '[' + o.host + ']' : o.host) + ':' + o.port + (o.is_backup ? ' (' + t('spare') + ')' : '');
export const pathText = (r, kind = r.match || r.path_match) => (kind === 'exact' ? t('only {path}', { path: r.path }) : kind === 'regex' ? t('pattern {path}', { path: r.path }) : t('{path} and below', { path: r.path }));

// "20m" (as the engine reads it) <-> megabytes for the page
export const sizeToMb = (v) => { const m = String(v || '').trim().match(/^(\d+(?:\.\d+)?)\s*([kmg]?)b?$/i); return m ? Number(m[1]) * { '': 1 / 1048576, k: 1 / 1024, m: 1, g: 1024 }[m[2].toLowerCase()] : null; };
const sizeText = (v) => (String(v) === '0' ? t('No limit') : sizeToMb(v) == null ? String(v) : fmtNum(sizeToMb(v)) + ' MB');

const PATH_ACTION = { block: tx('closed for everybody'), allow_only_ips: tx('only for {ips}') };
const CUSTOM_FIELD = { uri: tx('Page address'), arg: tx('Form field or address parameter'), header: tx('Request header'), cookie: tx('Cookie'), method: tx('Request method'), ip: tx('Visitor address (IP)') };
const CUSTOM_OP = { equals: tx('is exactly'), regex: tx('matches the pattern'), regex_i: tx('matches the pattern, ignoring case') };
export const customRuleText = (r) => t(CUSTOM_FIELD[r.field] || r.field) + (r.name ? ' ' + r.name : '') + ' ' + t(CUSTOM_OP[r.op] || r.op) + ' ' + r.value;
// ---- Exceptions ---------------------------------------------------------------------
// People choose "Database command in the input"; the engine wants the numbers behind it.
// Exceptions that differ only in the number are therefore shown and edited as one.
export let kinds = [];
export const loadKinds = (domain) => api('/api/events/kinds' + (domain ? '?range=7d&site=' + encodeURIComponent(domain) : '')).then((r) => { kinds = r.kinds; }, () => { /* the numbers are shown instead */ });
export const kindOf = (id) => kinds.find((k) => k.rule_ids.includes(Number(id)));
export function groupExceptions(list) {
  const groups = new Map();
  for (const one of list || []) {
    const { rule_id: id, ...rest } = one && typeof one === 'object' ? one : { rule_id: one };
    const key = JSON.stringify([Object.entries(rest).filter(([k]) => !['key', 'created_at', 'created_by', 'active', 'event_id'].includes(k)).sort()]);
    if (groups.has(key)) groups.get(key).rule_ids.push(Number(id)); else groups.set(key, { ...rest, rule_ids: [Number(id)] });
  }
  return [...groups.values()];
}
export const kindName = (ids) => [...new Set(ids.map((id) => { const k = kindOf(id); return k ? tServer(k.title) : t('Rule {id}', { id }); }))].join(', ');
const PLACES = { ARGS: tx('field {name}'), REQUEST_COOKIES: tx('cookie {name}'), REQUEST_HEADERS: tx('header {name}') };
const placeText = (param) => { const [kind, ...name] = param.split(':'); return name.length ? t(PLACES[kind] || PLACES.ARGS, { name: name.join(':') }) : param; };
export const exceptionText = (r) => {
  const x = r && r.rule_ids ? r : groupExceptions([r])[0];
  const where = [x.path ? pathText(x, x.path_match || 'prefix') : t('the whole site'), x.param ? placeText(x.param) : '', x.method || '', x.source_ip || ''].filter(Boolean);
  return kindName(x.rule_ids) + ': ' + (x.scoped ? where.join(', ') : t('the whole site')) + until(x.expires_at);
};
export const rateRuleText = (r) => t('{n} requests per {s} seconds', { n: fmtNum(r.requests), s: fmtNum(r.period) }) + ', ' + pathText(r, r.path_match);

// field: [name, value => text]
const FIELDS = {
  domain: [tx('Domain'), String], aliases: [tx('Other names of this site'), ips],
  origins: [tx('Server behind the WAF'), (v) => many(v, originText)],
  origin_options: [tx('Connection to the server'), (v) => [v.host_header === 'origin' ? t('sends the server address as host name') : v.host_header === 'site' ? t('sends the site name as host name') : '', v.response_timeout !== undefined ? t('waits {n} seconds for an answer', { n: v.response_timeout }) : '', v.connect_timeout !== undefined ? t('waits {n} seconds for a connection', { n: v.connect_timeout }) : '', v.tls_verify === false ? t('does not check the certificate of the server') : '', v.ca_pem ? t('own certificate authority') : '', v.server_name || ''].filter(Boolean).join(', ') || t('Standard')],
  health_check: [tx('Health check'), (v) => (v && v.path ? t('opens {path} every {n} seconds', { path: v.path, n: v.interval || 15 }) : t('Standard'))],
  mode: [tx('Protection mode'), (v) => MODE[v] || v], policy: [tx('Strictness'), (v) => POLICY[v] || v],
  protection: [tx('Attack types'), (v) => { const off = Object.keys(CATEGORIES).filter((k) => v && v[k] === false); return off.length ? t('Not checked: {list}', { list: off.map((k) => t(CATEGORIES[k][0])).join(', ') }) : t('All are checked'); }],
  semantic: [tx('Deep analysis'), (v) => yes(!v || v.enabled !== false)],
  rule_exceptions: [tx('Exceptions'), (v) => many(groupExceptions(v), exceptionText)],
  access_rules: [tx('Address lists'), (v) => (v && (v.allow_ips || []).length ? t('Only these may open the site: {list}', { list: ips(v.allow_ips) }) + '\n' : '') + t('Trusted: {list}', { list: ips(v && v.trusted_ips) }) + '\n' + t('Always blocked: {list}', { list: ips(v && v.block_ips) })],
  geo_block: [tx('Countries'), (v) => (!v || v.mode === 'off' ? t('Off') : (v.mode === 'allow' ? t('Only from: {list}', { list: v.countries.map(countryName).join(', ') }) : t('Not from: {list}', { list: v.countries.map(countryName).join(', ') })) + (v.unknown ? '\n' + (v.unknown === 'block' ? t('Unknown countries are blocked') : t('Unknown countries are let in')) : ''))],
  vpn_block: [tx('VPN, proxy and Tor'), (v) => (!v || !v.enabled ? t('Off') : (v.level === 'strict' ? t('Blocked, data centres too') : t('Blocked')) + (v.extra_cidrs && v.extra_cidrs.length ? '\n' + ips(v.extra_cidrs) : ''))],
  path_rules: [tx('Closed pages'), (v) => many(v, (r) => pathText(r) + ' ' + (r.methods && r.methods.length ? '(' + r.methods.join(', ') + ') ' : '') + t(PATH_ACTION[r.action] || r.action, { ips: ips(r.ips) }))],
  bypass_rules: [tx('Pages that are not inspected'), (v) => many(v, (r) => pathText(r) + (r.source_ips && r.source_ips.length ? ', ' + ips(r.source_ips) : '') + until(r.expires_at))],
  rate_limit: [tx('Request limit'), (v) => (!v || !v.enabled ? t('Off') : t('{n} per second, bursts up to {b}', { n: fmtNum(v.rate), b: fmtNum(v.burst) }) + ', ' + t(RATE_KEYS[v.key] || v.key) + (v.name ? ' ' + v.name : ''))],
  rate_rules: [tx('Limits for single pages'), (v) => many(v, (r) => (r.name ? r.name + ': ' : '') + rateRuleText(r) + (r.enabled === false ? ' (' + t('Off') + ')' : ''))],
  conn_limit: [tx('Open connections per address'), (v) => (v ? fmtNum(v) : t('No limit'))],
  upload_check: [tx('Uploaded files'), (v) => (!v || !v.mode || v.mode === 'off' ? t('Not checked') : [v.mode === 'block' ? t('Disguised and dangerous files are refused') : t('Recorded only'), v.allow && v.allow.length ? t('only {list}', { list: v.allow.join(', ') }) : '', v.block_archives ? t('no archives and disk images') : ''].filter(Boolean).join(', '))],
  body_limit: [tx('Largest upload'), (v) => (v && v.max_body_size ? sizeText(v.max_body_size) : t('Standard'))],
  bot_block: [tx('Bad bots'), (v) => (!v || !v.enabled ? t('Off') : v.block_empty_ua ? t('Blocked, also when the program does not say its name') : t('Blocked'))],
  challenge: [tx('Browser check'), (v) => yes(v && v.enabled)], dynamic_protection: [tx('Protection inside the browser'), (v) => yes(v && v.enabled)],
  dlp: [tx('Personal data in responses'), (v) => (!v || !v.enabled ? t('Off') : { monitor: t('Recorded only'), block: t('Response is blocked'), redact: t('Data is masked') }[v.mode] + ': ' + (Object.keys(DETECTORS).filter((k) => v.detectors && v.detectors[k]).map((k) => t(DETECTORS[k])).concat(((v.detectors && v.detectors.custom) || []).map((c) => c.name)).join(', ') || t('None')))],
  security_headers: [tx('Browser security headers'), (v) => { const x = v || {}; return [x.hsts && x.hsts.enabled ? t('always HTTPS (HSTS)') : '', x.csp ? 'Content-Security-Policy' : '', x.x_frame_options ? t('no embedding in other sites') : '', x.referrer_policy ? 'Referrer-Policy' : '', x.permissions_policy ? 'Permissions-Policy' : '', x.coop ? 'COOP' : '', x.corp ? 'CORP' : ''].filter(Boolean).join(', ') || t('None'); }],
  api_security: [tx('API rules'), (v) => { const x = v || {}; return [x.require_auth && x.require_auth.enabled ? t('sign-in header required') : '', x.allowed_methods && x.allowed_methods.length ? x.allowed_methods.join(', ') : '', x.json_only ? t('only JSON') : '', x.openapi && x.openapi.enabled ? t('only addresses in the API description') : '', { monitor: t('parameters and content compared with the API description, recorded only'), block: t('only parameters and content that fit the API description') }[x.openapi && x.openapi.check] || '', x.openapi && x.openapi.only_listed && x.openapi.check !== 'off' ? t('no names the description does not mention') : ''].filter(Boolean).join(', ') || t('Off'); }],
  crs_allowed_methods: [tx('Request methods the application uses'), (v) => (Array.isArray(v) && v.length ? v.join(', ') : t('Standard'))],
  tls: [tx('HTTPS'), (v) => ({ automatic: t('Automatic certificate'), custom: t('Your own certificate'), off: t('Off') }[v] || v)],
  redirect: [tx('Move visitors to HTTPS'), yes], tls_min: [tx('Oldest TLS version'), (v) => 'TLS ' + (v || '1.2')],
  mtls: [tx('Client certificates'), (v) => (!v || !v.enabled ? t('Off') : v.mode === 'optional' ? t('Asked for, not required') : t('Required'))],
  custom_rules: [tx('Your own rules'), (v) => many(v, (r) => (r.description ? r.description + ': ' : '') + customRuleText(r))],
};
export const FIELD_KEYS = Object.keys(FIELDS);
export const fieldName = (f) => (FIELDS[f] ? t(FIELDS[f][0]) : f);
export function fieldText(f, v) {
  if (v === undefined || v === null) return t('Not set');
  try { if (FIELDS[f]) return FIELDS[f][1](v); } catch (_) { /* unexpected shape: show it raw */ }
  return typeof v === 'object' ? JSON.stringify(v) : String(v);
}
