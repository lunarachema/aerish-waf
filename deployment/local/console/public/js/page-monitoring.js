// Traffic charts: how much came in, what was stopped, how fast the answers were.
// Period and site are kept in the address, so a view can be bookmarked or sent.
import { $, $$, api, badge, can, card, compare, confirmDialog, copyable, debounce, empty, failed, fill, fmtDateTime, fmtNum, h, icon, notice, openDialog, poll, skeletonRows, t, table, timeEl, toast, busy } from './ui.js';
import { field, input, select, showErrors } from './forms.js';
import { bars, columns } from './charts.js';
import { ACTION, ACTION_TONE, threatName } from './labels.js';
import { attacks, byName, latest, place, points } from './traffic.js';

const root = $('#traffic');
const params = new URLSearchParams(location.search);
const RANGES = $$('[data-range]').map((b) => b.dataset.range);
const f = { range: RANGES.includes(params.get('range')) ? params.get('range') : '24h', site: params.get('site') || '', action: '', q: '' };
let sites = []; let data = null; let drawn = '';
const askStats = latest(); const askList = latest();
const PER = { 60: t('per minute'), 1800: t('per half hour'), 21600: t('per 6 hours'), 86400: t('per day') };
const KIND = { browser: t('Browsers'), library: t('Programs and scripts'), bot: t('Search engines and other bots'), tool: t('Attack tools'), unknown: t('Not recognised') };

function sync() {
  const q = new URLSearchParams(); if (f.range !== '24h') q.set('range', f.range); if (f.site) q.set('site', f.site);
  history.replaceState(null, '', location.pathname + (q.size ? '?' + q : ''));
  $$('[data-range]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.range === f.range)));
}
function query(extra) {
  const q = new URLSearchParams({ range: f.range, ...extra }); const s = sites.find((x) => x.domain === f.site);
  for (const host of s ? [s.domain, ...(s.aliases || [])] : f.site ? [f.site] : []) q.append('host', host);
  return q;
}
const eventsHref = (extra) => '/events?' + new URLSearchParams({ range: f.range, ...(f.site ? { site: f.site } : {}), ...extra });

// ---- Figures and charts --------------------------------------------------------
const tile = (k, v, d) => h('div.stat', h('div.k', k), h('div.v', v), d ? h('div.d', d) : null);
const ms = (v) => t('{n} ms', { n: fmtNum(Math.round(v)) });
function figures(d) {
  const x = d.totals; const p = d.previous; const l = d.latency;
  return h('section.stats', { 'aria-label': t('Key figures') },
    tile(t('Requests'), fmtNum(x.requests), compare(x.requests, p.requests)), tile(t('Attacks blocked'), fmtNum(x.blocked), compare(x.blocked, p.blocked)),
    tile(t('Suspicious, let through'), fmtNum(x.detected), compare(x.detected, p.detected)),
    l.measured ? tile(t('Average answer time'), ms(l.avg_ms), t('95 of 100 requests within {n} ms', { n: fmtNum(Math.round(l.p95_ms)) }) + (l.waf_ms ? '. ' + t('The WAF itself: {n} ms', { n: fmtNum(Math.max(1, Math.round(l.waf_ms))) }) : '')) : null);
}
function chart(d, title, series, sub) {
  const at = h('div'); const foot = h('div');
  requestAnimationFrame(() => {
    const c = columns(at, { name: title, points: points(d), series });
    fill(foot, series.length > 1 ? h('div', { style: 'margin-top:12px' }, c.legend()) : null, h('details', { style: 'margin-top:12px' }, h('summary.small', { style: 'cursor:pointer;color:var(--ink-2)' }, t('Show as table')), c.table()));
  });
  return card(title, sub, null, h('div.card-body', at, foot));
}
const rank = (title, text, rows, none) => card(title, text, null, h('div.card-body', rows.length ? bars(rows) : h('p.muted', none)));
function rankings(d) {
  const quiet = t('No attack in this period'); const nothing = t('No request in this period');
  const answers = [['2', t('Answered normally (2xx)')], ['3', t('Sent to another address (3xx)')], ['4', t('Refused or not found (4xx)')], ['5', t('Error on your server (5xx)')]]
    .map(([k, name]) => ({ name, value: d.status_codes.filter((c) => c.code[0] === k).reduce((a, c) => a + c.requests, 0), tone: k === '5' ? 'danger' : '' })).filter((r) => r.value);
  return h('div.grid-2', { style: 'align-items:stretch' },
    rank(t('Most common attacks'), null, byName(d.threats).slice(0, 8).map((r) => ({ name: r.name, value: r.value, href: eventsHref({ threat: r.keys.join(',') }) })), quiet),
    rank(t('Addresses with most attacks'), null, d.attackers.slice(0, 8).map((r) => ({ name: r.ip + ', ' + place(r.country), value: attacks(r), href: eventsHref({ ip: r.ip }) })), quiet),
    rank(t('Most attacked pages'), null, d.attacked_paths.slice(0, 8).map((r) => ({ name: (f.site ? '' : r.host) + r.path, value: attacks(r), href: eventsHref({ q: r.path }) })), quiet),
    rank(t('Most visited pages'), null, d.busiest_paths.slice(0, 8).map((r) => ({ name: (f.site ? '' : r.host) + r.path, value: r.requests })), nothing),
    f.site ? null : card(t('Requests per site'), null, null, h('div.card-body', d.sites.length ? bars(d.sites.slice(0, 10).map((r) => ({ name: r.host, value: r.requests })), { onclick: (r) => { f.site = r.name; drawPick(); change(); } }) : h('p.muted', nothing))),
    rank(t('Requests per country'), null, d.countries.slice(0, 8).map((r) => ({ name: place(r.country), value: r.requests })), nothing),
    rank(t('How requests were answered'), null, answers, nothing),
    rank(t('Who is visiting'), t('Judged by what the visitor says about itself. Attackers can lie about this.'), d.client_kinds.map((r) => ({ name: KIND[r.kind] || KIND.unknown, value: r.requests, tone: r.kind === 'tool' ? 'danger' : '' })), nothing));
}

// ---- Latest requests, allowed ones included --------------------------------------
const listBox = h('div', { 'aria-live': 'off' });
async function loadList(background) {
  try {
    const r = await askList('events?' + query({ limit: '30', ...(f.action ? { action: f.action } : {}), ...(f.q ? { q: f.q } : {}) }), { background });
    fill(listBox, r.events.length ? table([t('What'), t('Time'), t('From'), t('Answer'), t('Result')], r.events.map((e) => [
      [h('b.break', e.method + ' ' + e.path), h('span.break', e.host + (e.threat !== 'none' ? ', ' + threatName(e.threat) : ''))], timeEl(e.ts),
      h('div', h('span.mono', e.ip), h('div.small.muted', [place(e.country), e.client].filter(Boolean).join(', '))), h('span.num', String(e.status || '-')), badge(ACTION[e.action] || e.action, ACTION_TONE[e.action] || '')]))
      : empty('search', t('Nothing found'), t('Try a longer period or fewer filters.')));
  } catch (e) { if (e.name !== 'AbortError' && !background) fill(listBox, failed(e, () => loadList())); }
}
const later = debounce(() => loadList(), 350);
const search = h('input', { type: 'search', placeholder: t('IP, page address or reference number'), 'aria-label': t('Search'), oninput: () => { f.q = search.value.trim(); later(); } });
const listCard = card(t('Latest requests'), t('Everything that came in, also the requests that were let through.'), null,
  h('div.toolbar', h('div.search', icon('search'), search), select([['', t('Every result')], ['attacks', t('Only attacks')], ...['blocked', 'detected', 'challenged', 'maintenance', 'allowed'].map((a) => [a, ACTION[a]])], { 'aria-label': t('Result'), style: 'width:auto', onchange: (e) => { f.action = e.target.value; loadList(); } })), listBox);

// ---- Page ------------------------------------------------------------------------
const pick = h('div'); const body = h('div.stack');
function drawPick() {
  const names = sites.map((s) => s.domain).sort(); if (f.site && !names.includes(f.site)) names.push(f.site);
  fill(pick, names.length > 1 || f.site ? select([['', t('All sites')], ...names.map((n) => [n, n])], { value: f.site, 'aria-label': t('Site'), style: 'width:auto;max-width:100%', onchange: (e) => { f.site = e.target.value; change(); } }) : null);
}
function draw(d) {
  // the picture is replaced only when a number moved, so a tooltip or an open table stays
  const now = JSON.stringify([d.totals, d.trend, d.threats, d.failed, d.range, d.hosts]); if (now === drawn) return; drawn = now;
  const open = $$('details', body).map((x) => x.open);
  if (!d.totals.requests) {
    fill(body, h('section.card', empty('chart', t('No request in this period'), d.last_event_at ? t('The last request came in on {time}.', { time: fmtDateTime(d.last_event_at) }) : t('Numbers appear as soon as visitors reach your sites through the WAF.'))));
    return;
  }
  const per = PER[d.bucket_seconds] || '';
  fill(body, d.failed.length ? notice(t('Some numbers could not be loaded. They are tried again in a moment.'), 'warn') : null, figures(d),
    chart(d, t('Requests over time'), [{ key: 'requests', label: t('Requests'), color: '--c-traffic' }], t('Counted {per}. Busiest: {n} on {time}.', { per, n: fmtNum(d.peak.requests), time: fmtDateTime(d.peak.t) })),
    d.totals.blocked + d.totals.detected ? chart(d, t('Attacks over time'), [{ key: 'blocked', label: ACTION.blocked, color: '--c-blocked' }, { key: 'detected', label: ACTION.detected, color: '--c-detected' }], t('Counted {per}.', { per })) : null,
    rankings(d), listCard);
  requestAnimationFrame(() => $$('details', body).forEach((x, i) => { x.open = !!open[i]; }));
}
// The charts need more memory, so a new installation starts without them.
const turnedOff = (command) => empty('chart', t('Traffic charts are not running'),
  command ? t('They are optional and need about 1 GB more memory. Attacks are recorded without them too: see Events. To start the charts, run this in the Aerish folder on the server:')
    : t('They are optional and need more memory. Attacks are recorded without them too: see Events. If the charts ran before, try again in a minute. If they never ran, ask whoever manages the server to switch them on; the README of the installation explains how.'),
  h('div.stack-s', command ? copyable(command) : null, h('button.btn', { type: 'button', onclick: () => load() }, icon('refresh'), t('Try again'))));
async function load(background) {
  try {
    const d = await askStats('stats?' + query(), { background }); data = d; draw(d);
    root.removeAttribute('aria-busy'); if (d.totals.requests) loadList(background);
  } catch (e) {
    if (e.name === 'AbortError') return;
    root.removeAttribute('aria-busy');
    if (!data && e.body && e.body.code === 'traffic_off') fill(body, h('section.card', turnedOff(e.body.command))); else if (!data) fill(body, h('section.card', failed(e, () => load()))); else if (!background) toast(e.message, { danger: true });
  }
}
function change() { sync(); root.setAttribute('aria-busy', 'true'); load(); }
$$('[data-range]').forEach((b) => b.addEventListener('click', () => { f.range = b.dataset.range; change(); }));

// ---- Wall screen --------------------------------------------------------------------
const tvPath = () => '/monitoring/tv' + (f.range === '1h' ? '' : '?range=' + f.range);
async function wallDialog() {
  const list = h('div', skeletonRows(2)); const name = input({ maxlength: 60, placeholder: t('For example: screen in the server room') });
  const load2 = async () => {
    try {
      const { links } = await api('/api/tv-links');
      fill(list, links.length ? table([t('Screen'), t('Last used'), ''], links.map((x) => [[h('b', x.name), h('span', t('Created by {name}', { name: x.created_by || '-' }))], x.last_used_at ? timeEl(x.last_used_at) : t('Never'),
        h('button.btn.btn-s', { type: 'button', onclick: async () => { if (!await confirmDialog({ title: t('Switch off "{name}"?', { name: x.name }), text: t('That screen stops showing numbers at once.'), danger: true, confirm: t('Switch off') })) return; try { await api('/api/tv-links/' + encodeURIComponent(x.id), { method: 'DELETE' }); load2(); } catch (e) { toast(e.message, { danger: true }); } } }, t('Switch off'))])) : h('p.muted', t('No screen has its own link yet.')));
    } catch (e) { fill(list, failed(e, load2)); }
  };
  const made = h('div');
  const add = h('button.btn.btn-primary', { type: 'button', onclick: () => busy(add, async () => {
    if (!name.value.trim()) { showErrors(dlg.el, Object.assign(new Error(t('Give the screen a name.')), { body: { field: 'name' } })); name.focus(); return; }
    try { const r = await api('/api/tv-links', { method: 'POST', body: { name: name.value.trim() } }); name.value = ''; fill(made, notice(h('div.stack-s', h('b', t('Open this address once on the screen')), h('p', t('It is shown only now. Whoever has it can see the numbers, but cannot change anything.')), copyable(new URL(r.url, location.origin).href)), 'ok')); load2(); } catch (e) { showErrors(dlg.el, e); }
  }) }, t('Create a link'));
  const dlg = openDialog({ title: t('Show on a wall screen'), wide: true, body: h('div.stack',
    h('p', t('Large numbers for a television in the control room. A link of its own keeps the screen running without anybody signed in.')), field({ label: t('Name of the screen'), control: name, name: 'name' }), h('div.row', add, h('a.btn', { href: tvPath(), target: '_blank', rel: 'noopener' }, t('Only open it here'))), made, h('h3', t('Screens with a link')), list),
  actions: [h('button.btn', { type: 'button', onclick: () => dlg.close() }, t('Close'))] });
  load2();
}
$('#wall').addEventListener('click', () => { if (can('admin')) wallDialog(); else window.open(tvPath(), '_blank', 'noopener'); });

fill(root, pick, body); fill(body, h('section.card', skeletonRows(3)), h('section.card', skeletonRows(6)));
sync();
api('/api/sites').then((r) => { sites = r.sites; }, () => { /* the page works without the list */ }).finally(() => { drawPick(); poll(() => load(!!data), 15000); });
