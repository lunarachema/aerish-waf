// Protected sites: one line per site with the one thing that matters most right now.
import { $, $$, ApiError, api, badge, busy, can, confirmDialog, empty, failed, fill, fmtNum, h, icon, notice, openDialog, page, t, timeEl, titled, toast, toastError, tServer, tx } from './ui.js';
import { openWizard } from './site/new.js';
import { changeList, chips, field, ipProblem, input, select } from './forms.js';
import { MODE, MODE_TONE, POLICY, modeNow } from './labels.js';
import { FIELD_KEYS, fieldName, fieldText, loadKinds, serversOf } from './site/fields.js';
import { isClosed } from './site/maintenance.js';

const root = $('#sites');
const edit = can('operator');
const picked = new Set();
let sites = []; let waiting = [];
const filter = { q: '', show: new URLSearchParams(location.search).get('show') || '' };

// Behind another service, for example Cloudflare, only that service sees the certificate.
const behindProxy = (s) => !!(s.dns && s.dns.proxy && s.dns.proxy.reached);

// The worst problem of a site, or null. Order = how badly visitors notice it.
export function problem(s) {
  const o = s.origin_status || []; const c = s.cert || {}; const closed = isClosed(s);
  if (!closed && o.length && o.every((x) => x.state === 'down')) return ['danger', t('Server does not answer'), 'servers'];
  if (s.tls !== 'off' && c.days_left != null && c.days_left < 0) return ['danger', t('Certificate has expired'), 'https'];
  if (s.tls !== 'off' && c.covers_domain === false) return ['danger', t('Certificate for another name'), 'https'];
  if (s.dns && s.dns.proxy && ['certificate', 'unreachable'].includes(s.dns.proxy.problem)) return ['danger', t('{name} cannot get through', { name: s.dns.proxy.name }), 'summary'];
  if (s.dns && s.dns.state === 'mismatch') return ['danger', t('Domain points elsewhere'), 'summary'];
  if (s.status === 'error' || s.engine_error) return ['danger', t('Settings refused by the WAF'), 'summary'];
  if (closed) return ['warn', t('Maintenance page is on'), 'servers']; // a server that is down now is part of the work
  if (s.dns && s.dns.proxy && s.dns.proxy.reached && !s.dns.proxy.visitor_known) return ['warn', t('Visitor addresses unknown'), 'summary'];
  if (o.some((x) => x.state === 'down')) return ['warn', t('One server does not answer'), 'servers'];
  if (s.tls !== 'off' && (!c.source || c.source === 'none')) return ['warn', t('No certificate yet'), 'https'];
  if (s.tls !== 'off' && c.source === 'self_signed') return ['warn', t('Certificate is only temporary'), 'https'];
  if (s.tls !== 'off' && c.trusted === false && !behindProxy(s)) return ['warn', t('Browsers do not know the certificate'), 'https'];
  if (s.tls !== 'off' && c.days_left != null && c.days_left < 15) return ['warn', t('Certificate expires in {n} days', { n: c.days_left }), 'https'];
  return null;
}
const FILTERS = [['', t('All'), () => true], ['attention', t('Needs attention'), (s) => problem(s) || modeNow(s) === 'off'], ...['block', 'monitor', 'off'].map((m) => [m, MODE[m], (s) => modeNow(s) === m])];

function row(s) {
  const p = problem(s); const href = '/sites/' + encodeURIComponent(s.id); const mode = modeNow(s);
  const box = edit ? h('td.check-cell', h('input', { type: 'checkbox', checked: picked.has(s.id), 'aria-label': t('Choose {name}', { name: s.domain }), onchange: (e) => { if (e.target.checked) picked.add(s.id); else picked.delete(s.id); drawBulk(); } })) : null;
  return h('tr', box,
    h('td.main-cell', h('a', { href }, h('b.break', s.domain)), h('span.break', serversOf(s).join(', ') + ((s.aliases || []).length ? ' · ' + t('{n} other names', { n: s.aliases.length }) : ''))),
    h('td', { 'data-l': t('Protection') }, badge(MODE[mode] || mode, MODE_TONE[mode] || '', mode === 'block' ? 'shield-check' : mode === 'off' ? 'shield-off' : 'shield'), mode === 'off' ? null : h('div.small.muted', { style: 'margin-top:3px' }, POLICY[s.policy] || s.policy)),
    h('td', { 'data-l': t('State') }, p ? h('a', { href: href + '#' + p[2] }, badge(p[1], p[0], p[0] === 'danger' ? 'alert' : 'warn')) : badge(t('Everything works'), 'ok', 'check')),
    h('td.nowrap', { 'data-l': t('Last change') }, s.updated_at ? timeEl(s.updated_at) : '-', s.updated_by ? h('div.small.muted', s.updated_by) : null));
}
function drawRows() {
  const q = filter.q.toLowerCase(); const keep = FILTERS.find((f) => f[0] === filter.show) || FILTERS[0];
  const list = sites.filter((s) => keep[2](s) && (!q || [s.domain, ...(s.aliases || []), ...serversOf(s)].some((x) => String(x).toLowerCase().includes(q))));
  const cols = [t('Site'), t('Protection'), t('State'), t('Last change')];
  fill($('#site-rows'), list.length ? h('div.tbl-wrap', h('table.tbl.records', h('thead', h('tr', edit ? h('th.check-cell', h('input', { type: 'checkbox', 'aria-label': t('Choose all'), checked: list.every((s) => picked.has(s.id)), onchange: (e) => { list.forEach((s) => (e.target.checked ? picked.add(s.id) : picked.delete(s.id))); drawRows(); drawBulk(); } })) : null, cols.map((c) => h('th', c)))), h('tbody', list.map(row))))
    : empty('search', t('No site matches'), t('Change the search or the filter.'), h('button.btn', { type: 'button', onclick: () => { filter.q = ''; filter.show = ''; draw(); } }, t('Show all sites'))));
}

// ---- Several sites at once ------------------------------------------------------
async function bulk(change, done) {
  const ids = [...picked];
  try {
    const r = await api('/api/sites/bulk', { method: 'POST', body: { ids, change } });
    const bad = (r.results || []).filter((x) => !x.ok);
    if (r.pending) toast(t('Your change waits for a second administrator. Until then the old settings stay in use.'));
    else toast(bad.length ? t('Not changed: {list}', { list: bad.map((x) => x.domain + (x.error ? ' (' + tServer(x.error) + ')' : '')).join(', ') }) : done, { danger: bad.length > 0 });
    picked.clear(); await load();
  } catch (e) { toast(e.message, { danger: true }); }
}
async function bulkMode(mode) {
  const names = sites.filter((s) => picked.has(s.id)).map((s) => s.domain).join(', ');
  const text = { block: t('Suspicious requests are refused from now on. Look at the recorded events first: a normal visitor may be among them.'), monitor: t('Attacks on these sites are only recorded from now on. They reach your servers.'), off: t('Attacks on these sites are no longer noticed or stopped.') }[mode];
  if (await confirmDialog({ title: t('Change {n} sites to "{mode}"?', { n: picked.size, mode: MODE[mode] }), text, detail: h('p.small.muted.break', names), danger: mode === 'off', confirm: t('Change') })) await bulk({ mode }, t('{n} sites changed.', { n: picked.size }));
}
function bulkAddress() {
  const kind = select([['add_block_ips', t('Always block')], ['add_trusted_ips', t('Trust: no country, VPN, bot or speed limits')]]);
  const ips = chips({ label: t('Addresses'), check: ipProblem, placeholder: '203.0.113.7' });
  const go = h('button.btn.btn-primary', { type: 'button', onclick: () => busy(go, async () => { const v = ips.values(); if (!v.length) { $('input', ips).focus(); return; } const n = picked.size; dlg.close(); await bulk({ [kind.value]: v }, t('{n} sites changed.', { n })); }) }, t('Add'));
  const dlg = openDialog({ title: t('Add addresses to {n} sites', { n: picked.size }), body: h('div.form', field({ label: t('What should happen?'), control: kind }), ips), actions: [h('button.btn', { type: 'button', onclick: () => dlg.close() }, t('Cancel')), go] });
}
function drawBulk() {
  const bar = $('#bulk'); if (!bar) return;
  bar.hidden = !picked.size;
  fill(bar, h('b', t('{n} sites chosen', { n: fmtNum(picked.size) })), h('button.btn.btn-s', { type: 'button', onclick: () => bulkMode('block') }, MODE.block), h('button.btn.btn-s', { type: 'button', onclick: () => bulkMode('monitor') }, MODE.monitor), h('button.btn.btn-s', { type: 'button', onclick: () => bulkMode('off') }, MODE.off), h('button.btn.btn-s', { type: 'button', onclick: bulkAddress }, t('Add addresses')),
    h('button.btn.btn-s.btn-quiet', { type: 'button', onclick: () => { picked.clear(); drawRows(); drawBulk(); } }, t('Cancel')));
}

// ---- Changes that wait for a second administrator ----------------------------------
const WHY = { mode: tx('Protection is reduced or turned off'), bypass: tx('Some pages are no longer checked'), exception: tx('An attack rule stays quiet in more places'), delete: tx('The site is no longer protected here'), name: tx('A name of the site is no longer protected here'),
  attacks: tx('Fewer attacks are recognised'), access: tx('Visitors who were refused can get in'), limits: tx('A limit is higher or gone'), data: tx('Data and connections are protected less') };
function pending(c) {
  const mine = c.requested_by === page.user; const admin = can('admin'); const decidable = c.can_decide === undefined ? admin && !mine : c.can_decide;
  const decide = async (what, reason) => { try { await api('/api/changes/' + encodeURIComponent(c.id) + '/' + what, { method: 'POST', body: reason ? { reason } : {} }); toast(what === 'approve' ? t('Approved. The change is in use now.') : t('Rejected. Nothing was changed.')); await load(); } catch (e) { toast(e.message, { danger: true }); } };
  const yes = h('button.btn.btn-s.btn-primary', { type: 'button', onclick: () => busy(yes, () => decide('approve')) }, icon('check'), t('Approve'));
  const no = h('button.btn.btn-s', { type: 'button', onclick: () => {
    const why = input({ maxlength: 300 });
    const dlg = openDialog({ title: t('Reject this change?'), body: field({ label: t('Reason'), control: why, optional: true }), actions: [h('button.btn', { type: 'button', onclick: () => dlg.close() }, t('Cancel')), h('button.btn.btn-danger', { type: 'button', onclick: () => { dlg.close(); decide('reject', why.value.trim()); } }, mine ? t('Withdraw') : t('Reject'))] });
  } }, mine ? t('Withdraw') : t('Reject'));
  const names = c.domains || []; const gone = (c.reasons || []).some((r) => r.kind === 'delete'); const diffs = (c.diff || []).filter((d) => (d.diff || []).length);
  const title = c.action === 'create' ? t('Add {domain}', { domain: names[0] }) : names.length > 1 ? t('Change {n} sites', { n: names.length }) : gone ? t('Delete {domain}', { domain: names[0] }) : t('Change {domain}', { domain: names[0] || '' });
  return h('li', h('span.mark.warn', icon('clock')), h('div', h('b', title), h('p', [...new Set((c.reasons || []).map((r) => r.kind))].map((k) => (WHY[k] ? t(WHY[k]) : k)).join('. ')), h('p', t('Asked by {name}', { name: c.requested_by }), ' ', timeEl(c.created_at)),
    diffs.length ? h('details', { style: 'margin-top:8px' }, h('summary.small', { style: 'cursor:pointer' }, t('What changes')), h('div.stack-s', { style: 'margin-top:8px' }, diffs.map((d) => [names.length > 1 ? h('b', d.domain) : null, changeList(d.diff, Object.fromEntries(FIELD_KEYS.map((f) => [f, fieldName(f)])), fieldText)]))) : null,
    mine && admin ? h('p.small', t('Somebody else has to approve it.')) : c.why_not ? h('p.small', tServer(c.why_not)) : null), h('div.row', decidable ? yes : null, admin || mine ? no : null));
}

function draw() {
  root.removeAttribute('aria-busy');
  const ask = waiting.length ? h('section.card', { id: 'changes' }, h('div.card-head', titled('h2', t('Waiting for approval'), t('These changes weaken the protection, so a second administrator has to agree.'))), h('ul.tasks', { style: 'margin-top:10px' }, waiting.map(pending))) : null;
  if (!sites.length) {
    fill(root, ask, h('section.card', empty('globe', t('No site yet'), t('Add the first one. You need its domain and the address of the server behind it.'), edit ? h('a.btn.btn-primary', { href: '/sites/new' }, icon('plus'), t('Add a site')) : null)));
    return;
  }
  const q = h('input', { type: 'search', value: filter.q, placeholder: t('Search domain or server'), 'aria-label': t('Search domain or server'), oninput: () => { filter.q = q.value.trim(); drawRows(); } });
  const seg = h('div.seg', { role: 'group', 'aria-label': t('Filter') }, FILTERS.filter((f) => !f[0] || f[0] === filter.show || sites.some(f[2])).map(([id, label, test]) => h('button', { type: 'button', 'aria-pressed': String(id === filter.show), onclick: (e) => { filter.show = id; $$('button', seg).forEach((b) => b.setAttribute('aria-pressed', String(b === e.currentTarget))); drawRows(); } }, label + (id ? ' (' + fmtNum(sites.filter(test).length) + ')' : ''))));
  fill(root, ask, h('section.card', h('div.toolbar', h('div.search', icon('search'), q), seg), h('div.toolbar', { id: 'bulk', hidden: true, role: 'region', 'aria-label': t('Chosen sites') }), h('div', { id: 'site-rows' })));
  drawRows(); drawBulk();
}
async function load() {
  const [a, b] = await Promise.all([api('/api/sites'), can('operator') ? api('/api/changes').catch((e) => { if (e instanceof ApiError) return { changes: [] }; throw e; }) : { changes: [] }]);
  sites = (a.sites || []).slice().sort((x, y) => (problem(y) ? 1 : 0) - (problem(x) ? 1 : 0) || x.domain.localeCompare(y.domain));
  waiting = (b.changes || []).filter((c) => !c.state || c.state === 'pending');
  if (waiting.length) await loadKinds();
  draw();
  if (location.hash === '#changes' && $('#changes')) $('#changes').scrollIntoView();
}
$('#add-site').hidden = !edit;
// The address /sites/new opens the same dialog, so links and bookmarks work.
const add = () => openWizard({ onclose: (created) => { history.replaceState(null, '', '/sites'); if (created) load().catch(toastError); } });
if (edit) {
  document.addEventListener('click', (e) => { const a = e.target.closest('a[href="/sites/new"]'); if (!a || e.metaKey || e.ctrlKey || e.shiftKey) return; e.preventDefault(); history.replaceState(null, '', '/sites/new'); add(); });
  if (location.pathname === '/sites/new') add();
}
const gone = new URLSearchParams(location.search).get('deleted');
if (gone) { toast(t('{domain} was deleted.', { domain: gone })); history.replaceState(null, '', '/sites'); }
load().catch((e) => fill(root, h('section.card', failed(e, () => location.reload()))));
