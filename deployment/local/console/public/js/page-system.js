// System: health of the parts, then the settings that belong to the whole installation.
import { $, api, badge, busy, can, card, confirmDialog, fill, fmtBytes, fmtDate, fmtDateTime, fmtNum, h, icon, kv, lang, notice, t, tabbed, table, timeEl, toast, toggle, tServer, tx, titled } from './ui.js';
import { check, field, input, number, select, setting, showErrors, textarea } from './forms.js';
import { settingHref, settingName } from './setting-place.js';

const admin = can('admin');
// What each check says when all is well, and when it is not.
const CHECKS = {
  engine: [tx('The WAF answers'), tx('The WAF does not answer')], sync: [tx('The WAF uses the latest settings'), tx('The WAF still uses older settings')], log: [tx('Events are being recorded'), tx('Events are not being recorded')],
  disk: [tx('Enough disk space'), tx('Little disk space left')], time: [tx('The clock is right'), tx('The clock is wrong')], backup: [tx('A recent backup exists'), tx('No recent backup')], backup_target: [tx('Copies outside this server work'), tx('Copies outside this server need attention')], feeds: [tx('The attacker lists are up to date'), tx('The attacker lists are old')],
  geo: [tx('Country data is loaded'), tx('Country data is missing')], alerts: [tx('Somebody is told about problems'), tx('Nobody is told about problems')], certificates: [tx('Certificates are valid'), tx('A certificate needs attention')], acme: [tx('Automatic certificates work'), tx('Automatic certificates do not work')],
  clickhouse: [tx('The traffic database answers'), tx('The traffic database does not answer')], cert_keys: [tx('Private keys are protected'), tx('Private keys are readable for others')], secrets: [tx('Own secrets instead of the defaults'), tx('Default secrets are still in use')],
};
Object.assign(CHECKS, { settings: CHECKS.sync, events: CHECKS.log, countries: CHECKS.geo,
  log_writing: [tx('Events are being written'), tx('Events are being lost')], event_database: [tx('The event database receives events'), tx('The event database receives no events')],
  settings_warnings: [tx('All settings work as written'), tx('Some settings do not work as written')], virtual_patches: [tx('Virtual patches are in use'), tx('The virtual patches need attention')],
  public_address: [tx('The public address is known'), tx('The public address is not known')], license: [tx('The licence is valid'), tx('The licence needs attention')] });
CHECKS.certificates = CHECKS.acme;
CHECKS.engine_override = [tx('Every site keeps its own mode'), tx('An emergency setting is in use')];
const LISTS = { threat: tx('known attackers'), tor: 'Tor', datacenter: tx('data centres and VPN') };
// Times and names inside a sentence, as people read them.
function sentence(c) {
  const p = { ...c.params };
  if (p.time) p.time = fmtDateTime(p.time);
  if (p.lists) p.lists = String(p.lists).split(', ').map((x) => (LISTS[x] ? t(LISTS[x]) : x)).join(', ');
  return c.key ? tServer({ key: c.key, params: p, message: c.detail }) : tServer(c.detail);
}
const checkName = (c) => { const x = CHECKS[c.id]; return !x ? c.id : c.state === 'off' && c.id === 'certificates' ? t('Automatic certificates are off') : c.state === 'off' && c.id === 'virtual_patches' ? t('No virtual patches') : c.state === 'warn' && c.id === 'engine' ? t('Some WAF servers do not answer') : t(x[c.state === 'ok' ? 0 : 1]); };
const TONE = { ok: ['ok', 'check-circle'], warn: ['warn', 'warn'], warning: ['warn', 'warn'], fail: ['danger', 'alert'], error: ['danger', 'alert'], danger: ['danger', 'alert'], off: ['', 'info'], info: ['', 'info'], unknown: ['', 'info'] };

// Settings that the WAF took but that do not do what somebody wrote, each with the way to its place.
async function warnings(w) {
  if (!w || !w.list.length) return null;
  const rows = await Promise.all(w.list.map(async (x) => [x, x.site_id ? await settingHref(x.site_id, x.field) : x.ingress ? '/kubernetes' : '']));
  const away = w.asked - w.answered; const more = w.total - w.list.length;
  return card(t('Settings that do not work as written'), t('The WAF took these settings, but left out or changed a part of them. Visitors are served as described here.'), null,
    away > 0 ? h('div.card-body', notice(t('{n} of {total} WAF servers do not answer. What they would say is missing here.', { n: away, total: w.asked }), 'warn')) : null,
    h('ul.tasks', { style: 'margin-top:10px' }, rows.map(([x, href]) => h('li', h('span.mark.warn', icon('warn')), h('div', h('b.break', x.domain + (x.field ? ': ' + settingName(x.field) : '')), h('p.break', tServer(x.message)),
      x.only_on.length ? h('p.small.muted.break', t('Only on: {list}', { list: x.only_on.join(', ') })) : null, /[.[]/.test(x.field) ? h('p.small.muted.mono.break', x.field) : null), href ? h('a.btn.btn-s', { href }, t('Open setting')) : null))),
    more > 0 ? h('div.card-body', h('p.muted', t('And {n} more. They appear when the first ones are solved.', { n: fmtNum(more) }))) : null);
}

async function health(box) {
  const s = await api('/api/system'); const settings = await warnings(s.warnings); const list = s.checks || []; const bad = list.filter((c) => ['warn', 'warning', 'fail', 'error', 'danger'].includes(c.state)); const eng = s.engine || {}; const rep = eng.replicas || s.replicas || []; const st = s.storage || {};
  const again = h('button.btn.btn-s', { type: 'button', onclick: () => busy(again, () => health(box)) }, icon('refresh'), t('Check again'));
  fill(box, h('section.posture', { class: bad.length ? (bad.some((c) => TONE[c.state][0] === 'danger') ? 'danger' : 'warn') : 'ok' }, h('div.mark', icon(bad.length ? 'alert' : 'check-circle', 'icon-l')), h('div.grow', h('h2', bad.length === 1 ? t('One thing needs attention') : bad.length ? t('{n} things need attention', { n: bad.length }) : t('Everything is running')), h('p', bad.length ? t('Details are in the list below.') : t('All parts of the WAF answer and work together.'))), again),
    card(t('Checks'), null, null, h('ul.tasks', { style: 'margin-top:10px' }, list.map((c) => { const [tone, ic] = TONE[c.state] || TONE.unknown; return h('li', h('span.mark', { class: tone }, icon(ic)), tone === 'ok' ? h('div', titled('b', checkName(c), c.detail ? sentence(c) : '')) : h('div', h('b', checkName(c)), c.detail ? h('p', sentence(c)) : null)); }))),
    settings,
    rep.length ? card(t('WAF servers'), null, null, h('div', { style: 'margin-top:12px' }, table([t('Name'), t('State'), t('Settings'), t('Running since')], rep.map((r) => [h('b.break', r.node || r.name || r.address || '-'), badge(r.state === 'down' || r.ok === false ? t('Does not answer') : t('Running'), r.state === 'down' || r.ok === false ? 'danger' : 'ok'), r.in_sync === false ? badge(t('Older version'), 'warn') : badge(t('Up to date'), 'ok'), r.started_at ? timeEl(r.started_at) : '-'])))) : null,
    card(t('About this installation'), null, null, h('div.card-body', kv([[t('Console version'), (s.versions || {}).console || s.version], [t('WAF version'), (s.versions || {}).engine || eng.version], [t('Attack rules (OWASP CRS)'), (s.versions || {}).rules], st.data ? [t('Settings and history'), fmtBytes(st.data.used)] : null, st.logs ? [t('Event log'), fmtBytes(st.logs.used) + (s.log_retention_days || st.logs.retention_days ? ', ' + t('kept for {n} days', { n: s.log_retention_days || st.logs.retention_days }) : '')] : null, st.data && st.data.free != null ? [t('Free disk space'), fmtBytes(st.data.free)] : null, s.time_zone ? [t('Time zone'), s.time_zone] : null]))));
}
async function put(box, path, body, again) { try { const r = await api(path, { method: 'PUT', body }); toast(t('Saved.')); await again(box); return r; } catch (e) { showErrors(box, e); return null; } }

async function organisation(box) {
  const r = await api('/api/settings'); const s = r.settings || r; const b = s.block_page || {};
  const f = { org_name: input({ value: s.org_name || '', maxlength: 80 }), contact: input({ value: s.contact || '', placeholder: 'it@contoh.id' }), support_url: input({ value: s.support_url || '', placeholder: 'https://contoh.id/bantuan' }), language: select([['auto', t('Language of the visitor')], ['id', 'Indonesia'], ['en', 'English']], { value: b.language || 'auto' }), note: textarea({ value: b.note || '', rows: 3, maxlength: 500 }) };
  const save = h('button.btn.btn-primary', { type: 'button', onclick: () => busy(save, () => put(box, '/api/settings', { org_name: f.org_name.value.trim(), contact: f.contact.value.trim(), support_url: f.support_url.value.trim(), block_page: { ...b, language: f.language.value, note: f.note.value.trim() } }, organisation)) }, t('Save'));
  const org = h('b'); const who = h('span'); const note = h('p'); const see = () => { org.textContent = f.org_name.value || t('Name of your organisation'); who.textContent = f.contact.value || 'it@contoh.id'; note.textContent = f.note.value; note.hidden = !f.note.value; };
  Object.values(f).forEach((el) => el.addEventListener('input', see)); see();
  const four = toggle((s.approval || {}).required, t('A second administrator must approve risky changes'), (v) => put(box, '/api/settings', { approval: { required: v } }, organisation));
  fill(box, card(t('Your organisation'), t('Shown to visitors who are blocked, and at the top of reports.'), null, h('div.card-body', h('div.grid-2', h('div.form', field({ label: t('Name of your organisation'), name: 'org_name', control: f.org_name }), field({ label: t('Who helps blocked visitors?'), name: 'contact', control: f.contact, help: t('An email address or phone number.') }), field({ label: t('Help page'), name: 'support_url', control: f.support_url, optional: true }), field({ label: t('Language of the block page'), name: 'block_page.language', control: f.language }), field({ label: t('Your own sentence'), name: 'block_page.note', control: f.note, optional: true }), h('div', save)),
    h('div', { 'aria-hidden': 'true' }, h('p.small.muted', { style: 'margin-bottom:8px' }, t('This is what a blocked visitor sees')), h('div', { style: 'border:1px solid var(--line);border-radius:16px;background:var(--surface);overflow:hidden' }, h('img', { src: '/assets/img/blocked-' + lang + '.svg', alt: '', style: 'display:block;width:100%' }),
      h('div.stack-s', { style: 'padding:20px 22px' }, h('p.small', org), h('h3', t('Request blocked')), h('p', t('The security system of this site refused your request.')), h('p', t('If you think this request was normal, contact the site owner and mention the reference number below.')), note, h('p.mono', 'a1b2c3d4e5f6'), h('p', who)),
      h('p.small.muted', { style: 'margin:0;padding:10px 22px;border-top:1px solid var(--line)' }, t('Protected by'), ' ', h('b', 'Aerish WAF'))))))),
  card(t('Four-eyes principle'), null, null, h('div.card-body', setting({ title: t('A second administrator must approve risky changes'), help: t('Applies when protection is turned off or reduced, an exception is added or a site is deleted. You need at least two administrators.'), control: four }))));
}
async function forwarding(box) {
  const r = await api('/api/forwarding'); const c = r.config; const st = r.state || {}; const own = c.tls || {}; const fresh = !c.host;
  const f = { protocol: select([['udp', 'UDP'], ['tcp', 'TCP'], ['tls', t('TLS (encrypted)')]], { value: fresh ? 'tls' : c.protocol, onchange: () => { if (['514', '6514'].includes(f.port.value)) f.port.value = f.protocol.value === 'tls' ? 6514 : 514; show(); } }), format: select([['rfc5424', 'Syslog (RFC 5424)'], ['cef', 'CEF (ArcSight, QRadar)'], ['json', 'JSON']], { value: c.format || 'rfc5424' }), host: input({ value: c.host || '', class: 'mono', placeholder: 'siem.kantor.local' }), port: number({ value: fresh ? 6514 : c.port, min: 1, max: 65535 }), ca: textarea({ value: own.ca || '', class: 'mono', rows: 4, placeholder: '-----BEGIN CERTIFICATE-----' }) };
  const kinds = new Set(fresh ? ['blocked', 'detected', 'audit'] : c.kinds); const tls = field({ label: t('Your own certificate authority'), name: 'tls.ca', control: f.ca, optional: true }); const warn = h('div'); const out = h('div');
  const show = () => { tls.hidden = f.protocol.value !== 'tls'; fill(warn, f.protocol.value === 'tls' ? null : notice(t('The events travel readable for everybody in that network. Prefer TLS.'), 'warn')); }; show();
  const body = (enabled) => ({ enabled, protocol: f.protocol.value, format: f.format.value, host: f.host.value.trim(), port: Number(f.port.value), kinds: [...kinds], tls: { ca: f.ca.value.trim() } });
  const test = h('button.btn', { type: 'button', onclick: () => busy(test, async () => { try { const x = await api('/api/forwarding/test', { method: 'POST', body: body(true) }); fill(out, notice(x.confirmed ? t('The other side took the message.') : t('Sent. Please check whether it arrived.'), 'ok')); } catch (e) { if (e.body && e.body.field) showErrors(box, e); else fill(out, notice(e.message, 'danger')); } }) }, icon('send'), t('Send a test message'));
  const save = h('button.btn.btn-primary', { type: 'button', onclick: () => busy(save, () => put(box, '/api/forwarding', body(true), forwarding)) }, c.enabled ? t('Save') : t('Save and turn on')); const off = c.enabled ? h('button.btn', { type: 'button', onclick: () => busy(off, () => put(box, '/api/forwarding', body(false), forwarding)) }, t('Turn off')) : null;
  fill(box, c.enabled && st.last_error ? notice([h('b', t('The events are not arriving.')), h('div', tServer(st.last_error)), h('div.small', st.lost_bytes ? t('The oldest events could not wait any longer and were not sent. They are still in the log here.') : t('Nothing is lost: they are sent as soon as the other side answers.'))], 'danger') : null,
    card(t('Send events to your security monitoring (SIEM)'), t('For Wazuh, Splunk, QRadar, Graylog and others.'), badge(c.enabled ? t('On') : t('Off'), c.enabled ? 'ok' : ''), h('div.card-body.form', h('div.fields', field({ label: t('Server'), name: 'host', control: f.host }), field({ label: t('Port'), name: 'port', control: f.port })), h('div.fields', field({ label: t('Connection'), name: 'protocol', control: f.protocol }), field({ label: t('Format'), name: 'format', control: f.format })), warn, tls,
      h('fieldset', { 'data-field': 'kinds' }, h('legend', t('What is sent')), h('div.stack-s', [['blocked', t('Blocked requests')], ['detected', t('Suspicious requests that were let through')], ['audit', t('Audit trail of this Console')]].map(([k, l]) => check({ label: l, checked: kinds.has(k), onchange: (v) => { if (v) kinds.add(k); else kinds.delete(k); } })))), out, h('div.row', save, test, off),
      c.enabled ? h('p.small.muted', st.sent != null ? t('{n} sent', { n: fmtNum(st.sent) }) + (st.last_sent_at ? ', ' + t('last {time}', { time: fmtDateTime(st.last_sent_at) }) : '') : '') : null)));
}
async function licence(box) {
  const r = await api('/api/license'); const l = r.license || null;
  if (r.enabled === false) { fill(box, card(t('Licence'), null, null, h('div.card-body', h('p', t('This installation needs no licence key.'))))); return; }
  const key = textarea({ rows: 4, class: 'mono', placeholder: 'AERISH-LICENSE-1...' });
  const save = h('button.btn.btn-primary', { type: 'button', onclick: () => busy(save, () => put(box, '/api/license', { key: key.value.trim() }, licence)) }, t('Use this key'));
  const STATE = { valid: ['ok', t('Valid')], expiring: ['warn', t('Expires soon')], expired: ['danger', t('Expired')], exceeded: ['warn', t('Too many sites')], invalid: ['danger', t('Not valid')], none: ['warn', t('None yet')] };
  const [tone, name] = STATE[r.state] || STATE.none;
  const drop = r.key_set ? h('button.btn.btn-danger-quiet', { type: 'button', onclick: () => busy(drop, async () => { if (!await confirmDialog({ title: t('Remove the licence key?'), text: t('Your sites stay protected. You can enter the key again at any time.'), danger: true, confirm: t('Remove') })) return; try { await api('/api/license', { method: 'DELETE' }); await licence(box); } catch (e) { toast(e.message, { danger: true }); } }) }, t('Remove')) : null;
  fill(box, r.blocks_new_sites ? notice(t('New sites cannot be added until there is a valid licence. All present sites stay protected.'), 'warn') : null, r.clock_back ? notice(t('The clock of this server was set back. Correct it, so that the licence can be checked.'), 'warn') : null, card(t('Licence'), t('Your sites stay protected in any case, also when a licence has expired.'), badge(name, tone), h('div.card-body.form', l ? kv([[t('Issued to'), l.customer], [t('Edition'), l.edition], [t('Sites'), l.sites ? t('{n} of {total}', { n: fmtNum(r.sites_used), total: fmtNum(l.sites) }) : t('No limit')], [t('Valid until'), l.valid_until ? fmtDate(l.valid_until) : t('For good')], [t('Number'), l.id]]) : null, field({ label: l ? t('New licence key') : t('Licence key'), name: 'key', control: key }), h('div.row', save, drop))));
}
async function support(box) {
  const r = await api('/api/support'); const list = (items) => h('ul', { style: 'margin:6px 0 0;padding-left:20px' }, items.map((x) => h('li', tServer(x))));
  const mask = { on: true }; const link = h('a.btn.btn-primary', { download: true }, icon('download'), t('Download the support file')); const set = () => { link.href = '/api/support/bundle' + (mask.on ? '?mask=1' : ''); }; set();
  fill(box, card(t('Help from support'), t('One file with everything support needs to find a problem.'), null, h('div.card-body.stack', h('div', h('b', t('It contains')), list(r.contents.map((x) => x.title))), h('div', h('b', t('It never contains')), list(r.left_out)), check({ label: t('Replace domain names and addresses by placeholders'), checked: true, onchange: (v) => { mask.on = v; set(); } }), h('div', link))));
}
tabbed($('#system'), [{ id: 'health', icon: 'server', title: t('State'), render: health }].concat(admin ? [{ id: 'organisation', icon: 'users', title: t('Organisation'), render: organisation }, { id: 'forwarding', icon: 'send', title: t('Log forwarding'), render: forwarding }, { id: 'licence', icon: 'certificate', title: t('Licence'), render: licence }, { id: 'support', icon: 'help', title: t('Support'), render: support }] : []));
