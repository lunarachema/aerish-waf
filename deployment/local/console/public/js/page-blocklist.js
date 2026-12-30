// Blocked IPs: your own list, the attackers the WAF banned by itself, and public lists.
import { $, api, ApiError, busy, can, confirmDialog, empty, failed, fill, fmtDateTime, fmtNum, h, icon, notice, openDialog, t, table, timeEl, toast, toggle, tServer, card } from './ui.js';
import { chips, endIn, field, input, ipProblem, isIp, number, select, setting, showErrors } from './forms.js';

const root = $('#blocklist'); const edit = can('operator'); const admin = can('admin');
let q = '';
const fail = (e) => toast(e.message, { danger: true });

// Some ranges are dangerous (your own address, half the internet): the server asks back.
async function add(body) {
  try { return await api('/api/blocklist', { method: 'POST', body }); } catch (e) {
    if (!(e instanceof ApiError) || e.body.code !== 'confirm_needed') throw e;
    if (!await confirmDialog({ title: t('Are you sure?'), text: e.message, danger: true, confirm: t('Block anyway') })) return null;
    return api('/api/blocklist', { method: 'POST', body: { ...body, confirm: true } });
  }
}
function addDialog(domains) {
  const list = chips({ label: t('Addresses'), name: 'ip', check: ipProblem, placeholder: '203.0.113.7', help: t('One or many: paste a whole list. A range looks like 203.0.113.0/24.') });
  const scope = select([['global', t('All sites')], ...domains.map((d) => [d, d])]); const until = select([['', t('For good')], ['1', t('1 day')], ['7', t('7 days')], ['30', t('30 days')]]);
  const note = input({ maxlength: 300, placeholder: t('For example: tried many passwords') });
  const go = h('button.btn.btn-danger', { type: 'button', onclick: () => busy(go, async () => {
    const ips = list.values(); if (!ips.length) { $('input', list).focus(); return; }
    let n = 0;
    try { for (const ip of ips) if (await add({ ip, scope: scope.value, note: note.value.trim() || undefined, expires_at: endIn(until.value) })) n += 1; dlg.close(); if (n) toast(t('{n} addresses blocked.', { n })); await load(); } catch (e) { showErrors(dlg.el, e); if (n) load(); }
  }) }, t('Block'));
  const dlg = openDialog({ title: t('Block addresses'), body: h('div.form', list, h('div.fields', field({ label: t('For'), control: scope }), field({ label: t('How long?'), control: until })), field({ label: t('Reason'), control: note, optional: true })), actions: [h('button.btn', { type: 'button', onclick: () => dlg.close() }, t('Cancel')), go] });
  $('input', list).focus();
}
async function remove(x) {
  if (!await confirmDialog({ title: t('Let {ip} in again?', { ip: x.ip }), text: x.scope === 'global' ? t('The address can reach your sites again at once. Attacks from it are still stopped.') : t('The address can reach {domain} again at once. Attacks from it are still stopped.', { domain: x.scope }), confirm: t('Let in') })) return;
  try { if (x.ban) await api('/api/threat/bans/' + encodeURIComponent(x.ip), { method: 'DELETE' }); else if ((await api('/api/blocklist/' + encodeURIComponent(x.ip) + '?scope=' + encodeURIComponent(x.scope), { method: 'DELETE' })).pending) { toast(t('Your change waits for a second administrator. Until then the old settings stay in use.')); return; } toast(t('{ip} can visit again.', { ip: x.ip })); await load(); } catch (e) { fail(e); }
}
const letIn = (x) => (edit ? h('button.btn.btn-s', { type: 'button', onclick: () => remove(x) }, t('Let in')) : '');

function own(r) {
  const box = h('div');
  const rows = () => {
    const s = q.toLowerCase(); const list = (r.entries || []).filter((x) => !s || [x.ip, x.scope, x.note].some((v) => String(v || '').toLowerCase().includes(s)));
    fill(box, list.length ? table([t('Address'), t('For'), t('Until'), t('Added'), ''], list.slice(0, 500).map((x) => [[h('b.mono.break', x.ip), x.note ? h('span.break', x.note) : null], x.scope === 'global' ? t('All sites') : x.scope, x.expires_at ? fmtDateTime(x.expires_at) : t('For good'), x.added_at ? [timeEl(x.added_at), x.added_by ? h('div.small.muted', x.added_by) : null] : '-', letIn(x)]))
      : (r.entries || []).length ? empty('search', t('Nothing found'), '') : empty('ban', t('Your list is empty'), t('Block an address here or straight from an event.')), list.length > 500 ? h('div.pager', t('The first {n} of {total}. Search to find the others.', { n: 500, total: fmtNum(list.length) })) : null);
  };
  rows();
  const find = h('input', { type: 'search', value: q, placeholder: t('Search address or reason'), 'aria-label': t('Search address or reason'), oninput: () => { q = find.value.trim(); rows(); } });
  return h('section.card', h('div.card-head', h('div', h('h2', t('Your list'))), edit ? h('button.btn.btn-primary', { type: 'button', onclick: () => addDialog(r.domains || []) }, icon('plus'), t('Block addresses')) : null),
    (r.entries || []).length > 8 ? h('div.toolbar', { style: 'margin-top:6px' }, h('div.search', icon('search'), find)) : null, h('div', { style: 'margin-top:12px' }, box));
}
function bans(list) {
  return card(t('Banned for a while'), t('Addresses that attacked several times in a short period. They get in again by themselves.'), null, h('div', { style: 'margin-top:12px' },
    list.length ? table([t('Address'), t('Why'), t('Until'), ''], list.map((b) => [h('b.mono.break', b.ip), b.source === 'auto' ? (b.blocks ? t('{n} attacks blocked', { n: fmtNum(b.blocks) }) : t('Repeated attacks')) : tServer(b.reason || '') || '-', b.until ? timeEl(b.until) : t('For good'), letIn({ ip: b.ip, ban: true, scope: 'global' })])) : h('p.card-body.muted', t('Nobody at the moment.'))));
}
function automatic(s) {
  const a = { enabled: false, blocks: 10, window_minutes: 10, ban_minutes: 60, exempt: [], ...(s.auto_ban || {}) };
  const num = (k, max) => number({ value: a[k], min: 1, max });
  const f = { blocks: num('blocks', 1000), window_minutes: num('window_minutes', 1440), ban_minutes: num('ban_minutes', 43200) };
  const exempt = chips({ label: t('Never ban these'), name: 'auto_ban.exempt', optional: true, values: (a.exempt || []).slice(), check: ipProblem, placeholder: '203.0.113.0/24', help: t('For example your office or the monitoring service.') });
  const put = async (body) => { try { await api('/api/threat/settings', { method: 'PUT', body }); toast(t('Saved.')); await load(); } catch (e) { showErrors(root, e); await load().catch(() => {}); } };
  const save = h('button.btn', { type: 'button', onclick: () => busy(save, () => put({ auto_ban: { enabled: true, ...Object.fromEntries(Object.entries(f).map(([k, el]) => [k, Number(el.value)])), exempt: exempt.values() } })) }, t('Save'));
  const feeds = s.feeds || {};
  const refresh = h('button.btn.btn-s', { type: 'button', onclick: () => busy(refresh, async () => { try { const r = await api('/api/threat/refresh', { method: 'POST' }); toast(r.count == null ? t('The lists are up to date.') : t('{n} ranges loaded.', { n: fmtNum(r.count) })); await load(); } catch (e) { fail(e); } }) }, icon('refresh'), t('Refresh now'));
  return card(t('What the WAF does by itself'), null, null, h('div.card-body',
    setting({ title: t('Ban repeat attackers for a while'), help: t('Saves your server from scanners that try one attack after another. Sites in watch mode do not count.'), control: toggle(a.enabled, t('Ban repeat attackers for a while'), (v) => put({ auto_ban: { ...a, enabled: v } }), !admin),
      body: a.enabled && admin ? h('div.form', h('div.fields', field({ label: t('After this many blocked attacks'), name: 'auto_ban.blocks', control: f.blocks }), field({ label: t('Within (minutes)'), name: 'auto_ban.window_minutes', control: f.window_minutes }), field({ label: t('Ban for (minutes)'), name: 'auto_ban.ban_minutes', control: f.ban_minutes })), exempt, h('div', save)) : null }),
    setting({ title: t('Refuse addresses from public attacker lists'), help: t('Lists of networks that are known for nothing but attacks.'), note: [feeds.count ? t('{n} ranges, refreshed {time}.', { n: fmtNum(feeds.count), time: fmtDateTime(feeds.fetched_at) }) : t('No list has been loaded yet.'), feeds.error ? h('span', { title: tServer(feeds.error) }, ' ', t('The last attempt failed.')) : null], control: toggle(s.enforce_feeds, t('Refuse addresses from public attacker lists'), (v) => put({ enforce_feeds: v }), !admin), body: admin ? refresh : null }),
    admin ? null : h('p.help', t('Only an administrator can change this.'))));
}
async function load() {
  const [list, b, s] = await Promise.all([api('/api/blocklist'), api('/api/threat/bans').catch((e) => ({ bans: [], error: e })), api('/api/threat/settings').catch((e) => ({ error: e }))]);
  fill(root, own(list), b.error && b.error.status === 403 ? null : b.error ? h('section.card', failed(b.error, load)) : bans(b.bans || []), s.error ? (s.error.status === 403 ? null : notice(s.error.message, 'warn')) : automatic(s.settings || s));
  root.removeAttribute('aria-busy');
}
load().then(() => { const ip = new URLSearchParams(location.search).get('ip'); if (ip && isIp(ip)) { q = ip; load(); } }).catch((e) => fill(root, h('section.card', failed(e, () => location.reload()))));
