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
  disclosure: [tx('Server details in answers'), tx('Error texts and source code in the answers of your application.')],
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
// Every server behind a site, those of its paths too.
export const serversOf = (s) => [...new Set([...(s.origins || []), ...(s.routes || []).flatMap((r) => r.origins || [])].map(originText))];
export const pathText = (r, kind = r.match || r.path_match) => (kind === 'exact' ? t('only {path}', { path: r.path }) : kind === 'regex' ? t('pattern {path}', { path: r.path }) : t('{path} and below', { path: r.path }));
export const pathName = (r) => (r.path === '/' && r.match !== 'exact' && r.match !== 'regex' ? t('The whole site') : pathText(r));
// What happens on a path of its own (routes): who answers, and who may open it.
// all: every setting, so that no change looks like none in the history or to a second person.
const others = (o, known) => Object.entries(o || {}).filter(([k, v]) => !known.includes(k) && v != null && v !== '' && !(Array.isArray(v) && !v.length)).map(([k, v]) => k + ': ' + (typeof v === 'object' ? JSON.stringify(v) : v));
export function routeText(r, all = true) {
  const { basic, external, any } = r.auth || {}; const users = (basic && basic.users) || [];
  const who = users.map((u) => u.name + (u.password || u.password_changed ? ' (' + t('new password') + ')' : !u.password_set ? ' (' + t('no password') + ')' : '')).join(', ');
  const closed = r.auth && !external && !users.some((u) => u.password || u.password_set);
  const service = external && all ? [external.signin ? t('sign-in page {url}', { url: external.signin }) : '', (external.response_headers || []).length ? t('tells the application {list}', { list: external.response_headers.join(', ') }) : '',
    external.tls_verify === false ? t('does not check the certificate of the server') : '', ...others(external, ['url', 'signin', 'response_headers', 'tls_verify'])].filter(Boolean) : [];
  const more = !all ? [] : [...['origin_options', 'health_check', 'sticky'].filter((k) => r[k] && Object.keys(r[k]).length).map((k) => fieldName(k) + ': ' + fieldText(k, r[k])), ...others(basic, ['users']), ...others(r.auth, ['basic', 'external', 'any'])];
  // What no page can set, such as a redirect, changes who answers, so it is always told.
  more.push(...others(r, ['match', 'path', 'origins', 'origin_options', 'health_check', 'sticky', 'replace_prefix', 'allow_ips', 'block_ips', 'auth']));
  return [(r.origins || []).length ? t('to {list}', { list: r.origins.map(originText).join(', ') }) : '', r.replace_prefix === '/' ? t('without this path') : r.replace_prefix ? t('as {path}', { path: r.replace_prefix }) : '',
    closed ? t('closed for everybody, because nobody has a password') : basic ? t('with name and password: {list}', { list: who }) : '', basic && external ? (any ? t('or') : t('and')) : '',
    external ? t('with the sign-in service {url}', { url: external.url }) + (service.length ? ' (' + service.join(', ') + ')' : '') : '',
    (r.allow_ips || []).length ? t('only for {ips}', { ips: ips(r.allow_ips) }) : '', (r.block_ips || []).length ? t('not for {list}', { list: ips(r.block_ips) }) : '', ...more].filter(Boolean).join(', ') || t('open, answered by the server of the site');
}

// "20m" (as the engine reads it) <-> megabytes for the page
export const sizeToMb = (v) => { const m = String(v || '').trim().match(/^(\d+(?:\.\d+)?)\s*([kmg]?)b?$/i); return m ? Number(m[1]) * { '': 1 / 1048576, k: 1 / 1024, m: 1, g: 1024 }[m[2].toLowerCase()] : null; };
const sizeText = (v) => (String(v) === '0' ? t('No limit') : sizeToMb(v) == null ? String(v) : fmtNum(sizeToMb(v)) + ' MB');

const PATH_ACTION = { block: tx('closed for everybody'), allow_only_ips: tx('only for {ips}') };
export const CUSTOM_FIELD = { path: tx('Page address'), uri: tx('Whole address'), arg: tx('Parameter in the address'), header: tx('Request header'), cookie: tx('Cookie'), method: tx('Request method'), host: tx('Name of the site'), country: tx('Country'), ip: tx('Visitor address (IP)') };
export const CUSTOM_OP = { equals: tx('is exactly'), prefix: tx('begins with'), contains: tx('contains'), in: tx('is one of'), regex: tx('matches the pattern'), regex_i: tx('matches the pattern, ignoring case') };
const CUSTOM_ACTION = { log: tx('only recorded'), challenge: tx('browser check') };
// A rule has one condition of its own or a list of them; both read as a list.
export const conditionsOf = (r) => (Array.isArray(r.when) ? r.when : [{ field: r.field, op: r.op, value: r.value, name: r.name }]).map((c) => Object.fromEntries(Object.entries(c).filter(([, v]) => v !== undefined)));
// A list can also be stored as a text, a,b or ["a, b","c"], because older engines know no lists.
export function valuesOf(value) {
  if (Array.isArray(value)) return value;
  const s = String(value ?? '');
  if (s.trim().startsWith('[')) { try { const v = JSON.parse(s); if (Array.isArray(v)) return v.map(String); } catch (_) { /* a text that only looks like one */ } }
  return s.split(',').map((x) => x.trim()).filter(Boolean);
}
function conditionText(c, i) {
  const plain = t(CUSTOM_FIELD[c.field] || c.field || tx('Unknown')); const what = (i ? plain.charAt(0).toLowerCase() + plain.slice(1) : plain) + (c.name ? ' ' + c.name : ''); const values = Array.isArray(c.value) || (c.op === 'in' && c.value) ? valuesOf(c.value) : [c.value];
  if (values.every((v) => v === '' || v == null)) return what + ' ' + (c.field === 'country' ? t('is not known') : t('is missing or empty'));
  return what + ' ' + t(CUSTOM_OP[c.op] || c.op || CUSTOM_OP.equals) + ' ' + values.map((v) => (v === '' ? t('unknown') : c.field === 'country' ? countryName(v) : ['ip', 'method'].includes(c.field) ? v : '"' + v + '"')).join(', ');
}
// all: also what happens and whether the rule is in use
export const customRuleText = (r, all = true) => conditionsOf(r).map(conditionText).join(' ' + t('and') + ' ') + (all && CUSTOM_ACTION[r.action] ? ' (' + t(CUSTOM_ACTION[r.action]) + ')' : '') + (all && r.enabled === false ? ' (' + t('Off') + ')' : '');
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
const PLACES = { ARGS: tx('field {name}'), REQUEST_COOKIES: tx('cookie {name}'), REQUEST_HEADERS: tx('header {name}'), REQUEST_HEADERS_NAMES: tx('header {name}') };
export const placeText = (param) => { const [kind, ...name] = param.split(':'); if (param === 'REQUEST_BASENAME') return t('name of the file'); return name.length ? t(PLACES[kind] || PLACES.ARGS, { name: name.join(':') }) : param; };
export const exceptionText = (r) => {
  const x = r && r.rule_ids ? r : groupExceptions([r])[0];
  const where = [x.path ? pathText(x, x.path_match || 'prefix') : t('the whole site'), x.param ? placeText(x.param) : '', x.method || '', x.source_ip || ''].filter(Boolean);
  return kindName(x.rule_ids) + ': ' + (x.scoped ? where.join(', ') : t('the whole site')) + until(x.expires_at);
};
export const rateRuleText = (r) => t('{n} requests per {s} seconds', { n: fmtNum(r.requests), s: fmtNum(r.period) }) + ', ' + pathText(r, r.path_match);

// Every number that somebody set is named, because each of them can be a change.
function graphqlText(g) {
  if (!g || !g.mode || g.mode === 'off') return '';
  const n = [['max_depth', tx('{n} levels')], ['max_root_fields', tx('{n} fields at the top')], ['max_aliases', tx('{n} renamed fields')], ['max_batch', tx('{n} queries in one request')]].filter(([k]) => g[k] !== undefined).map(([k, text]) => t(text, { n: fmtNum(g[k]) }));
  return (g.mode === 'block' ? t('GraphQL limited') : t('GraphQL limits, recorded only')) + ' (' + [(g.paths || []).join(', ') || '/graphql', ...n, g.introspection === 'block' ? t('no questions about the schema') : ''].filter(Boolean).join(', ') + ')';
}
function jwtText(j) {
  if (!j || !j.mode || j.mode === 'off') return '';
  const more = [j.jwks_url, j.jwks ? t('pasted keys') : '', j.issuer, ...(j.audience || []), j.header, j.cookie ? t('cookie {name}', { name: j.cookie }) : '', ...(j.algorithms || []), j.leeway !== undefined ? t('{n} seconds', { n: fmtNum(j.leeway) }) : '', (j.exempt_paths || []).length ? t('not for {list}', { list: j.exempt_paths.join(', ') }) : ''];
  return (j.mode === 'block' ? t('only with a valid token') : t('tokens checked, recorded only')) + ' (' + more.filter(Boolean).join(', ') + ')';
}

// field: [name, value => text]
const FIELDS = {
  domain: [tx('Domain'), String], aliases: [tx('Other names of this site'), ips],
  origins: [tx('Server behind the WAF'), (v) => many(v, originText)],
  origin_options: [tx('Connection to the server'), (v) => [v.host_header === 'origin' ? t('sends the server address as host name') : v.host_header === 'site' ? t('sends the site name as host name') : '', v.response_timeout !== undefined ? t('waits {n} seconds for an answer', { n: v.response_timeout }) : '', v.connect_timeout !== undefined ? t('waits {n} seconds for a connection', { n: v.connect_timeout }) : '', v.tls_verify === false ? t('does not check the certificate of the server') : '', v.ca_pem ? t('own certificate authority') : '', v.server_name || ''].filter(Boolean).join(', ') || t('Standard')],
  health_check: [tx('Health check'), (v) => [v && v.path ? t('opens {path} every {n} seconds', { path: v.path, n: v.interval || 15 }) : t('Standard'), v && v.eject_errors === false ? t('a server that mostly answers with errors stays in use') : ''].filter(Boolean).join(', ')],
  sticky: [tx('Visitors stay on one server'), (v) => yes(v && v.mode === 'cookie')],
  maintenance: [tx('Maintenance page'), (v) => (!v || !v.enabled ? t('Off') : [t('On') + until(v.until), v.message || '', (v.allow_ips || []).length ? t('except for {list}', { list: ips(v.allow_ips) }) : ''].filter(Boolean).join('\n'))],
  compression: [tx('Packed answers'), (v) => (!v || !v.enabled ? t('Off') : v.html ? t('On, whole pages too') : t('On'))],
  cache: [tx('Answers from memory'), (v) => (!v || !v.enabled ? t('Off') : ips(v.paths) + [v.max_mb ? fmtNum(v.max_mb) + ' MB' : '', v.stale_if_error !== undefined ? t('{n} seconds longer while the server fails', { n: fmtNum(v.stale_if_error) }) : ''].filter(Boolean).map((x) => ', ' + x).join(''))],
  websocket: [tx('Messages in WebSockets'), (v) => (!v || !v.mode || v.mode === 'off' ? t('Not checked') : (v.mode === 'block' ? t('Attacks are blocked') : t('Recorded only')) + (v.max_message_kb ? ', ' + t('up to {n} KB', { n: fmtNum(v.max_message_kb) }) : ''))],
  mode: [tx('Protection mode'), (v) => MODE[v] || v], policy: [tx('Strictness'), (v) => POLICY[v] || v],
  protection: [tx('Attack types'), (v) => { const off = Object.keys(CATEGORIES).filter((k) => v && v[k] === false); return off.length ? t('Not checked: {list}', { list: off.map((k) => t(CATEGORIES[k][0])).join(', ') }) : t('All are checked'); }],
  semantic: [tx('Deep analysis'), (v) => yes(!v || v.enabled !== false)],
  rule_exceptions: [tx('Exceptions'), (v) => many(groupExceptions(v), exceptionText)],
  access_rules: [tx('Address lists'), (v) => (v && (v.allow_ips || []).length ? t('Only these may open the site: {list}', { list: ips(v.allow_ips) }) + '\n' : '') + t('Trusted: {list}', { list: ips(v && v.trusted_ips) }) + '\n' + t('Always blocked: {list}', { list: ips(v && v.block_ips) })],
  geo_block: [tx('Countries'), (v) => (!v || v.mode === 'off' ? t('Off') : (v.mode === 'allow' ? t('Only from: {list}', { list: v.countries.map(countryName).join(', ') }) : t('Not from: {list}', { list: v.countries.map(countryName).join(', ') })) + (v.unknown ? '\n' + (v.unknown === 'block' ? t('Unknown countries are blocked') : t('Unknown countries are let in')) : ''))],
  vpn_block: [tx('VPN, proxy and Tor'), (v) => (!v || !v.enabled ? t('Off') : (v.level === 'strict' ? t('Blocked, data centres too') : t('Blocked')) + (v.extra_cidrs && v.extra_cidrs.length ? '\n' + ips(v.extra_cidrs) : ''))],
  routes: [tx('Paths and sign-in'), (v) => many(v, (r) => pathName(r) + ': ' + routeText(r))],
  path_rules: [tx('Closed pages'), (v) => many(v, (r) => pathText(r) + ' ' + (r.methods && r.methods.length ? '(' + r.methods.join(', ') + ') ' : '') + t(PATH_ACTION[r.action] || r.action, { ips: ips(r.ips) }))],
  bypass_rules: [tx('Pages that are not inspected'), (v) => many(v, (r) => pathText(r) + (r.source_ips && r.source_ips.length ? ', ' + ips(r.source_ips) : '') + until(r.expires_at))],
  rate_limit: [tx('Request limit'), (v) => (!v || !v.enabled ? t('Off') : t('{n} per second, bursts up to {b}', { n: fmtNum(v.rate), b: fmtNum(v.burst) }) + ', ' + t(RATE_KEYS[v.key] || v.key) + (v.name ? ' ' + v.name : ''))],
  rate_rules: [tx('Limits for single pages'), (v) => many(v, (r) => (r.name ? r.name + ': ' : '') + rateRuleText(r) + (r.enabled === false ? ' (' + t('Off') + ')' : ''))],
  conn_limit: [tx('Open connections per address'), (v) => (v ? fmtNum(v) : t('No limit'))],
  upload_check: [tx('Uploaded files'), (v) => (!v || !v.mode || v.mode === 'off' ? t('Not checked') : [v.mode === 'block' ? t('Disguised and dangerous files are refused') : t('Recorded only'), v.allow && v.allow.length ? t('only {list}', { list: v.allow.join(', ') }) : '', v.block_archives ? t('no archives and disk images') : ''].filter(Boolean).join(', '))],
  body_limit: [tx('Largest upload'), (v) => (v && v.max_body_size ? sizeText(v.max_body_size) : t('Standard'))],
  bot_block: [tx('Bad bots'), (v) => (!v || !v.enabled ? t('Off') : v.block_empty_ua ? t('Blocked, also when the program does not say its name') : t('Blocked')) + (v && v.ai_training ? ', ' + t('crawlers for AI training refused') : '')],
  challenge: [tx('Browser check'), (v) => yes(v && v.enabled)], dynamic_protection: [tx('Protection inside the browser'), (v) => yes(v && v.enabled)],
  dlp: [tx('Personal data in responses'), (v) => (!v || !v.enabled ? t('Off') : { monitor: t('Recorded only'), block: t('Response is blocked'), redact: t('Data is masked') }[v.mode] + ': ' + (Object.keys(DETECTORS).filter((k) => v.detectors && v.detectors[k]).map((k) => t(DETECTORS[k])).concat(((v.detectors && v.detectors.custom) || []).map((c) => c.name)).join(', ') || t('None')))],
  security_headers: [tx('Browser security headers'), (v) => { const x = v || {}; return [x.hsts && x.hsts.enabled ? t('always HTTPS (HSTS)') : '', x.csp ? 'Content-Security-Policy' : '', x.x_frame_options ? t('no embedding in other sites') : '', x.referrer_policy ? 'Referrer-Policy' : '', x.permissions_policy ? 'Permissions-Policy' : '', x.coop ? 'COOP' : '', x.corp ? 'CORP' : ''].filter(Boolean).join(', ') || t('None'); }],
  api_security: [tx('API rules'), (v) => { const x = v || {}; return [x.require_auth && x.require_auth.enabled ? t('sign-in header required') : '', x.allowed_methods && x.allowed_methods.length ? x.allowed_methods.join(', ') : '', x.json_only ? t('only JSON') : '', x.openapi && x.openapi.enabled ? t('only addresses in the API description') : '', { monitor: t('parameters and content compared with the API description, recorded only'), block: t('only parameters and content that fit the API description') }[x.openapi && x.openapi.check] || '', x.openapi && x.openapi.only_listed && x.openapi.check !== 'off' ? t('no names the description does not mention') : '', graphqlText(x.graphql), jwtText(x.jwt)].filter(Boolean).join(', ') || t('Off'); }],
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
