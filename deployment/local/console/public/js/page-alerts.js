// Alerts: pick channels, test them, choose what is worth a message.
import { $, api, badge, busy, card, confirmDialog, copyable, failed, fill, fmtDateTime, guardUnsaved, h, icon, notice, openDialog, sides, t, toast, toggle, tServer, tx } from './ui.js';
import { canon, check, chips, field, input, number, saveBar, select, setting, showErrors, textarea } from './forms.js';

const root = $('#alerts'); const dirty = guardUnsaved();
let conf; let saved; let status = {}; let bar; let waTimer = 0;
const clone = (x) => JSON.parse(JSON.stringify(x));
const changed = () => { const on = JSON.stringify(canon(conf)) !== JSON.stringify(canon(saved)); dirty.set(on); bar.show(on); };

const EVENTS = {
  node_down: [tx('The WAF does not answer'), tx('The most important one: visitors may not reach your sites.')], origin_down: [tx('A server behind the WAF does not answer'), tx('And again when it is back.')],
  engine_outdated: [tx('A WAF server still uses older settings'), tx('Your last change is not active everywhere.')],
  engine_rejected: [tx('The WAF refused settings'), tx('The previous settings stay in use.')], attack_spike: [tx('Many attacks at once'), tx('Far more suspicious requests than usual.')], block_threshold: [tx('Many blocked requests'), tx('A scanner at work, or a rule that stops honest visitors.')],
  cert_expiring: [tx('A certificate expires soon'), tx('In time to replace it.')], cert_failed: [tx('A certificate could not be renewed'), tx('The old one still works until it expires.')], login_failures: [tx('Many failed sign-ins to this Console'), tx('Somebody may be guessing passwords.')],
  disk_full: [tx('The disk is nearly full'), tx('Logs can no longer be written when it is full.')], backup_failed: [tx('The automatic backup failed'), ''], license_expiring: [tx('The licence expires soon'), tx('Protection continues in any case.')], change_pending: [tx('A change waits for approval'), tx('Only used when changes need a second administrator.')],
  approval_off: [tx('Somebody switched the approval off'), tx('From then on one person alone can lower the protection of a site.')],
  admin_given: [tx('Somebody gave an administrator a new sign-in'), tx('Only used when changes need a second administrator: that person could approve their own changes.')],
};
const LIMIT = { attack_spike: ['attack_spike_per_min', tx('Suspicious requests per minute'), tx('per minute')], block_threshold: ['block_rate_per_min', tx('Blocked requests per minute'), tx('per minute')], cert_expiring: ['cert_expiry_days', tx('Days before'), tx('days before')], login_failures: ['failed_logins', tx('Failed sign-ins within 10 minutes'), tx('in 10 minutes')], disk_full: ['disk_percent', tx('Percent of the disk in use'), tx('% used')] };

// ---- Channels ----------------------------------------------------------------------
const OWN_CA = [['tls_verify', tx('Check the certificate of the server'), 'check', '', tx('Leave this on. Without it somebody in the network could read the messages.')], ['ca_pem', tx('Your own certificate authority'), 'pem', '-----BEGIN CERTIFICATE-----', tx('Only for a server with a certificate from your own organisation.')]];
// fields: [key, label, kind, placeholder, help]; kind: text | secret | number | list | select | headers
const hook = (c) => t('Incoming webhook') + (c.webhook_url_hint ? ' (' + c.webhook_url_hint + ')' : '');
const CHANNELS = {
  smtp: { name: tx('Email'), icon: 'mail', main: 'host', text: (c) => (c.to || []).join(', '), fields: [['host', tx('Mail server'), 'text', 'smtp.contoh.id'], ['port', tx('Port'), 'number', '587'], ['secure', tx('Encryption'), 'select'], ['user', tx('Username'), 'text', ''], ['pass', tx('Password'), 'secret', ''], ['from', tx('Sender'), 'text', 'waf@contoh.id'], ['to', tx('Recipients'), 'list', 'admin@contoh.id'], ...OWN_CA] },
  telegram: { name: 'Telegram', icon: 'send', main: 'chat_id', text: (c) => c.chat_id, fields: [['bot_token', tx('Bot token'), 'secret', '123456:ABC...', tx('Write to @BotFather in Telegram and create a bot. It answers with the token.')], ['chat_id', tx('Chat ID'), 'text', '-1001234567890', tx('Add the bot to a group, write something, and ask @userinfobot for the ID.')]] },
  whatsapp: { name: 'WhatsApp', icon: 'send', main: 'target', text: (c) => c.target_label || c.target, fields: [] },
  slack: { name: 'Slack', icon: 'link', main: 'webhook_url', text: hook, fields: [['webhook_url', tx('Webhook address'), 'secret-url', 'https://hooks.slack.com/services/...']] },
  teams: { name: 'Microsoft Teams', icon: 'link', main: 'webhook_url', text: hook, fields: [['webhook_url', tx('Webhook address'), 'secret-url', 'https://...']] },
  discord: { name: 'Discord', icon: 'link', main: 'webhook_url', text: hook, fields: [['webhook_url', tx('Webhook address'), 'secret-url', 'https://discord.com/api/webhooks/...']] },
  webhook: { name: tx('Your own system (webhook)'), icon: 'code', main: 'url', text: (c) => c.url || c.url_hint || t('Stored'), fields: [['url', tx('Address'), 'secret-url', 'https://...', tx('Every alert is sent there as JSON.')], ['secret', tx('Signing key'), 'secret', '', tx('Your system can check with it that the message really comes from here.')], ['headers', tx('Extra headers'), 'headers', 'X-Token: ...'], ...OWN_CA] },
};
const isSet = (id, c) => !!(c[CHANNELS[id].main] || c[CHANNELS[id].main + '_set']);

function control(c, [key, , kind, ph]) {
  const name = (k) => ({ 'data-field': 'channels.' + k });
  if (kind === 'number') { const el = number({ value: c[key] || '', placeholder: ph, min: 1, max: 65535, ...name(key) }); el.read = () => { c[key] = Number(el.value) || undefined; }; return el; }
  if (kind === 'select') { const el = select([['starttls', 'STARTTLS (587)'], ['tls', 'TLS (465)'], ['none', t('None (unsafe)')]], { value: c[key] || 'starttls' }); el.read = () => { c[key] = el.value; }; return el; }
  if (kind === 'pem') { const el = textarea({ rows: 4, class: 'mono', placeholder: ph, value: c[key] || '' }); el.read = () => { c[key] = el.value.trim(); }; return el; }
  if (kind === 'headers') { const el = textarea({ rows: 3, class: 'mono', placeholder: ph, value: Object.entries(c[key] || {}).map(([k, v]) => k + ': ' + v).join('\n') }); el.read = () => { c[key] = Object.fromEntries(el.value.split('\n').map((l) => l.match(/^\s*([\w-]+)\s*:\s*(.*?)\s*$/)).filter(Boolean).map((m) => [m[1], m[2]])); }; return el; }
  const hidden = /^secret/.test(kind); const has = c[key + '_set'];
  const el = input({ type: hidden ? 'password' : 'text', autocomplete: hidden ? 'new-password' : 'off', value: hidden ? '' : c[key] || '', placeholder: hidden && has ? t('Stored. Leave empty to keep it.') : ph });
  if (kind === 'secret-url' && c[key]) { el.type = 'text'; el.value = c[key]; }
  el.read = () => { const v = hidden ? el.value.trim() : el.value.trim(); if (hidden) { if (v) c[key] = v; else if (has) delete c[key]; else c[key] = ''; } else c[key] = v; };
  return el;
}
function editChannel(id) {
  const def = CHANNELS[id]; const c = clone(conf.channels[id] || {}); const reads = [];
  const out = h('div', { 'aria-live': 'polite' }); let body;
  if (id === 'whatsapp') body = whatsapp(c);
  else {
    body = def.fields.map((f) => {
      if (f[2] === 'list') { const el = chips({ label: t(f[1]), name: 'channels.' + id + '.' + f[0], values: (c[f[0]] || []).slice(), placeholder: f[3], check: (v) => (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v) ? '' : t('{value} is not an email address.', { value: v })) }); reads.push(() => { c[f[0]] = el.values(); }); return el; }
      if (f[2] === 'check') return check({ label: t(f[1]), help: t(f[4]), checked: c[f[0]] !== false, onchange: (v) => { c[f[0]] = v; } });
      const el = control(c, f); reads.push(el.read); return field({ label: t(f[1]), name: 'channels.' + id + '.' + f[0], control: el, help: f[4] ? t(f[4]) : '', optional: ['headers', 'secret', 'user', 'pass', 'ca_pem'].includes(f[0]) });
    });
  }
  const take = () => { reads.forEach((r) => r()); return c; };
  const test = h('button.btn', { type: 'button', onclick: () => busy(test, async () => {
    const next = clone(conf); next.channels[id] = { ...take(), enabled: true }; delete next.channels[id].last;
    try { const r = await api('/api/alerts/test', { method: 'POST', body: { channel: id, config: next } }); fill(out, notice([h('b', t('Sent. Please check whether it arrived.')), r.result && r.result.detail ? h('div.small', tServer(r.result.detail)) : null], 'ok')); } catch (e) { fill(out, notice([h('b', t('The message could not be sent.')), h('div.break', (e.body.result && e.body.result.error && tServer(e.body.result.error)) || e.message)], 'danger')); }
  }) }, icon('send'), t('Send a test message'));
  const done = h('button.btn.btn-primary', { type: 'button', onclick: () => { conf.channels[id] = { ...take(), enabled: true }; conf.enabled = true; dlg.close(); draw(); changed(); } }, t('Done'));
  const dlg = openDialog({ title: t(def.name), wide: true, onclose: () => clearTimeout(waTimer), body: h('form.form.cols', { onsubmit: (e) => { e.preventDefault(); done.click(); } }, body, out), actions: [test, done] });
}
function whatsapp(c) {
  const box = h('div.stack'); const say = (e) => fill(box, notice(e.message, 'warn'));
  // The code changes every 20 seconds, and the phone may be done at any moment.
  const showQr = async () => {
    const img = $('img', box); if (!img) return true;
    const q = await api('/api/alerts/whatsapp/qr', { background: true });
    if (q.png) img.src = q.png; else if (q.ended) { fill(img.closest('.stack-s').parentNode, notice(tServer({ error: q.ended }), 'warn')); return false; }
    return true;
  };
  const wait = () => { clearTimeout(waTimer); waTimer = setTimeout(async () => { if (!box.isConnected) return; try { const s = await api('/api/alerts/whatsapp/status', { background: true }); if (s.logged_in) { draw2(); return; } if (!await showQr()) return; } catch (_) { /* try again */ } wait(); }, 2000); };
  async function draw2() {
    let s; try { s = await api('/api/alerts/whatsapp/status'); } catch (e) { say(e); return; }
    if (!s.logged_in) {
      const area = h('div'); const phone = input({ inputmode: 'tel', placeholder: '6281234567890' });
      const qr = h('button.btn.btn-primary', { type: 'button', onclick: () => busy(qr, async () => { try { await api('/api/alerts/whatsapp/login/qr', { method: 'POST' }); fill(area, h('div.stack-s', h('p', t('In WhatsApp open Settings, Linked devices, Link a device, and scan this code.')), h('img', { alt: t('QR code for WhatsApp'), width: 240, height: 240, style: 'background:#fff;border-radius:8px' }))); await showQr(); wait(); } catch (e) { fill(area, notice(e.message, 'warn')); } }) }, t('Show QR code'));
      const pair = h('button.btn', { type: 'button', onclick: () => busy(pair, async () => { try { const r = await api('/api/alerts/whatsapp/pair', { method: 'POST', body: { phone: phone.value.replace(/\D/g, '') } }); fill(area, h('div.stack-s', h('p', t('In WhatsApp open Linked devices, Link with phone number, and enter this code:')), copyable(r.code, t('Code')))); wait(); } catch (e) { fill(area, notice(e.message, 'danger')); } }) }, t('Get a code'));
      fill(box, notice(t('Link a WhatsApp number first. Use a number of the organisation, not your private one.')), h('div', qr), field({ label: t('Or link with the phone number'), control: h('div.input-group', phone, pair), help: t('With country code, for example 6281234567890') }), area);
      return;
    }
    const current = h('p.small.muted', c.target ? t('Messages go to: {name}', { name: c.target_label || c.target }) : t('No recipient yet.'));
    const set = (v, l) => { c.target = v; c.target_label = l; current.textContent = v ? t('Messages go to: {name}', { name: l || v }) : t('No recipient yet.'); };
    const groups = select([['', t('Loading groups...')]], { onchange: () => { if (groups.value) set(groups.value, groups.selectedOptions[0].textContent); } });
    const num = input({ inputmode: 'tel', placeholder: '6281234567890', oninput: () => { const v = num.value.replace(/\D/g, ''); if (v) set(v, v); } });
    const off = h('button.btn.btn-danger-quiet', { type: 'button', onclick: async () => { if (await confirmDialog({ title: t('Disconnect WhatsApp?'), text: t('Alerts are no longer sent through this number.'), confirm: t('Disconnect'), danger: true })) { try { await api('/api/alerts/whatsapp/logout', { method: 'POST' }); set('', ''); draw2(); } catch (e) { say(e); } } } }, t('Disconnect'));
    fill(box, notice(s.name || s.number ? t('Linked: {name}', { name: [s.name, s.number].filter(Boolean).join(' ') }) : t('Linked.'), s.connected === false ? 'warn' : 'ok', off), current, field({ label: t('Send to a group'), control: groups }), field({ label: t('Or to a number'), control: num, help: t('With country code, for example 6281234567890') }));
    try { const g = (await api('/api/alerts/whatsapp/groups')).groups || []; groups.replaceChildren(h('option', { value: '' }, g.length ? t('Choose a group') : t('No group found')), ...g.map((x) => h('option', { value: x.jid }, x.name || x.jid))); groups.value = c.target || ''; } catch (e) { groups.replaceChildren(h('option', { value: '' }, t('The groups could not be loaded'))); }
  }
  draw2(); return box;
}

function channelRow(id) {
  const def = CHANNELS[id]; const c = conf.channels[id] || {}; const ready = isSet(id, c); const last = c.last || (status.channels || {})[id];
  const state = !ready ? null : last && last.ok === false ? badge(t('Last message failed'), 'danger', 'alert') : c.enabled ? badge(t('On'), 'ok', 'check') : badge(t('Off'));
  return h('li', h('span.mark', { class: c.enabled && ready ? 'ok' : '' }, icon(def.icon)), h('div', h('b', t(def.name), ' ', state), ready ? h('p.break', def.text(c)) : null, last && last.ok === false && last.error ? h('p.small', tServer(last.error), last.at ? ' (' + fmtDateTime(last.at) + ')' : '') : null),
    h('div.row', ready ? toggle(c.enabled, t(def.name), (v) => { c.enabled = v; changed(); draw(); }) : null, h('button.btn.btn-s', { type: 'button', 'aria-label': (ready ? t('Edit') : t('Connect')) + ' ' + t(def.name), onclick: () => editChannel(id) }, ready ? t('Edit') : t('Connect'))));
}
function eventRow(key) {
  const [title, text] = EVENTS[key] || [key, '']; const v = conf.events[key]; const on = v && typeof v === 'object' ? v.enabled !== false : !!v; const lim = LIMIT[key];
  const set = (x) => { if (v && typeof v === 'object') v.enabled = x; else conf.events[key] = x; if (el) el.disabled = !x; changed(); };
  const why = (status.unavailable || {})[key];
  const el = lim && conf.thresholds && lim[0] in conf.thresholds ? number({ value: conf.thresholds[lim[0]], min: 1, max: 1000000, disabled: !on || !!why, 'aria-label': t(lim[1]), title: t(lim[1]), oninput: () => { conf.thresholds[lim[0]] = Number(el.value) || 1; changed(); } }) : null;
  return setting({ title: t(title), help: why ? tServer(why) : text ? t(text) : '', control: h('div.with-limit', el ? [h('span', { 'data-field': 'thresholds.' + lim[0] }, el), h('span.unit', t(lim[2]))] : null, toggle(on && !why, t(title), set, !!why)) });
}
let evBox;
const drawEvents = () => fill(evBox, Object.keys(EVENTS).filter((k) => k in conf.events).concat(Object.keys(conf.events).filter((k) => !EVENTS[k])).map(eventRow));
function draw() {
  const some = Object.keys(CHANNELS).some((id) => isSet(id, conf.channels[id] || {}) && conf.channels[id].enabled);
  evBox = h('div.card-body.events'); drawEvents();
  const quiet = conf.quiet_hours; const extra = [];
  if (quiet) {
    const a = input({ type: 'time', value: quiet.from || '22:00', disabled: !quiet.enabled, oninput: () => { quiet.from = a.value; changed(); } }); const b = input({ type: 'time', value: quiet.to || '06:00', disabled: !quiet.enabled, oninput: () => { quiet.to = b.value; changed(); } });
    extra.push(card(t('Quiet hours'), t('Less urgent messages wait until the morning. When the WAF or a server fails, you are told at once.'), null, h('div.card-body', setting({ title: t('Keep quiet at night'), control: toggle(quiet.enabled, t('Keep quiet at night'), (v) => { quiet.enabled = v; a.disabled = !v; b.disabled = !v; changed(); }), body: h('div.fields', field({ label: t('Start'), control: a, name: 'quiet_hours.from' }), field({ label: t('End'), control: b, name: 'quiet_hours.to' })) }))));
  }
  if ('language' in conf) {
    const set = (k, read) => (e) => { conf[k] = read(e.target.value); changed(); };
    extra.push(card(t('The messages'), null, null, h('div.card-body.form', h('div.fields',
      field({ label: t('Language'), name: 'language', control: select([['', t('Default')], ['id', 'Indonesia'], ['en', 'English']], { value: conf.language, onchange: set('language', String) }) }),
      field({ label: t('Repeat while a problem lasts'), name: 'repeat_hours', control: select([[0, t('Do not repeat')], [1, t('Every hour')], [6, t('Every 6 hours')], [24, t('Once a day')]].concat([0, 1, 6, 24].includes(conf.repeat_hours) ? [] : [[conf.repeat_hours, t('Every {n} hours', { n: conf.repeat_hours })]]).map(([v, l]) => [String(v), l]), { value: String(conf.repeat_hours), onchange: set('repeat_hours', Number) }) })),
    field({ label: t('Address of this Console'), name: 'console_url', optional: true, control: input({ value: conf.console_url, placeholder: location.origin, oninput: set('console_url', (v) => v.trim()) }), help: t('Messages then contain a link that opens the right page.') }),
    check({ label: t('Also tell when a problem is over'), checked: conf.send_solved, onchange: (v) => { conf.send_solved = v; changed(); } }))));
  }
  const count = Object.keys(CHANNELS).filter((id) => isSet(id, conf.channels[id] || {}) && conf.channels[id].enabled).length;
  fill(root, some && conf.enabled ? notice(t('Alerts are on. Active channels: {n}.', { n: count }), 'ok', h('button.btn.btn-s', { type: 'button', onclick: () => { conf.enabled = false; changed(); draw(); } }, t('Pause all alerts'))) : notice(some ? t('Alerts are switched off. Nobody is told when something happens.') : t('Nobody is told when something happens. Connect at least one channel.'), 'warn', some ? h('button.btn.btn-s', { type: 'button', onclick: () => { conf.enabled = true; changed(); draw(); } }, t('Switch on')) : null),
    sides([card(t('Channels'), t('Connect one or several. Send a test message before you rely on it.'), null, h('ul.tasks', { style: 'margin-top:10px' }, Object.keys(CHANNELS).filter((id) => id in conf.channels).map(channelRow))), extra],
    [card(t('What is worth a message?'), t('Similar messages are combined, so an attack does not fill your inbox.'), null, evBox)]), bar.el);
  root.removeAttribute('aria-busy');
}
async function save() {
  try { const r = await api('/api/alerts/config', { method: 'PUT', body: conf }); conf = r.config; status = r.status || status; saved = clone(conf); draw(); changed(); toast(t('Saved.')); } catch (e) { showErrors(root, e); }
}
bar = saveBar({ label: t('Save'), onsave: save, ondiscard: () => { conf = clone(saved); draw(); changed(); } });
api('/api/alerts/config').then((r) => { conf = r.config; status = r.status || {}; saved = clone(conf); draw(); }).catch((e) => fill(root, h('section.card', failed(e, () => location.reload()))));
