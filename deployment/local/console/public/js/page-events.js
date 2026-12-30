// Security events: find one request, understand why it was stopped, and act on it.
// The address bar always holds the current filter, so a view can be bookmarked or sent.
import { $, api, ApiError, badge, busy, can, confirmDialog, copyable, debounce, empty, failed, fill, fmtExact, fmtNum, h, icon, kv, notice, openDialog, skeletonRows, t, timeEl, toast, tServer } from './ui.js';
import { choices, endIn, field, input, pagedList, select, showErrors } from './forms.js';
import { ACTION, ACTION_TONE, countryName, threatName, threatOptions } from './labels.js';
import { localTime } from './site/exceptions.js';

const root = $('#events');
const KEYS = ['range', 'from', 'to', 'q', 'site', 'action', 'threat', 'rule', 'ip', 'country', 'method'];
const params = new URLSearchParams(location.search);
const f = Object.fromEntries(KEYS.map((k) => [k, params.get(k) || '']));
if (!f.range && !f.from) f.range = '24h';
const SEVERITY = { critical: t('Critical'), error: t('High'), warning: t('Medium'), notice: t('Low') };
const query = (extra = {}) => { const q = new URLSearchParams(); for (const [k, v] of Object.entries({ ...f, ...extra })) if (v) q.set(k, k === 'from' || k === 'to' ? new Date(v).toISOString() : v); return q; };

let list; let facets = null; let shown = 0;

function sync() {
  const q = new URLSearchParams(); for (const k of KEYS) if (f[k] && !(k === 'range' && f[k] === '24h')) q.set(k, f[k]);
  history.replaceState(null, '', location.pathname + (q.size ? '?' + q : ''));
  $('#export').href = '/api/events/export?' + query();
}
const refresh = () => { sync(); drawActive(); $('#ev-list').setAttribute('aria-busy', 'true'); return list.reset(); };
const later = debounce(refresh, 350);
const set = (k, v) => { f[k] = v; const el = $('[data-f="' + k + '"]'); if (el) el.value = v; return refresh(); };

// ---- One event ---------------------------------------------------------------
function exceptionDialog(e, d, after) {
  const title = (id) => tServer((e.matched || []).concat({ rule_id: e.rule_id, rule_title: e.rule_title }).find((m) => Number(m.rule_id) === id)?.rule_title || '');
  const box = (r, checked) => h('label.check', h('input', { type: 'checkbox', checked, value: r.rule_id, 'data-var': r.param || '' }),
    h('span', tServer(r.rule_title || '') || title(r.rule_id) || t('Rule {id}', { id: r.rule_id }), h('span.help', t('Rule {id}', { id: r.rule_id }) + ' · ' + (r.param || t('the whole rule on this page')))));
  const boxes = d.exception.rules.map((r) => box(r, true)); const next = (d.companions || []).map((r) => box(r, r.likely));
  const others = next.length ? h('fieldset', h('legend', t('Rules that would probably stop it next')), h('p.help', { style: 'margin-bottom:8px' }, t('They look for the same kind of attack at the same place.')), h('div.stack-s', next)) : null;
  const until = select([['', t('For good')], ['7', t('7 days')], ['30', t('30 days')], ['90', t('90 days')]]);
  const reason = input({ maxlength: 300, placeholder: t('For example: search field with quotation marks') });
  let where = 'page';
  const go = h('button.btn.btn-primary', { type: 'button', onclick: () => busy(go, async () => {
    const chosen = boxes.concat(where === 'site' ? [] : next).map((b) => $('input', b)).filter((i) => i.checked);
    if (!chosen.length) { toast(t('Choose at least one rule.'), { danger: true }); return; }
    if (where === 'site' && !await confirmDialog({ title: t('Switch the rule off for the whole site?'), text: t('This attack is no longer recognised anywhere on this site.'), confirm: t('Switch off'), danger: true })) return;
    const body = { event_id: e.id, reason: reason.value.trim() || undefined, expires_at: endIn(until.value),
      rules: chosen.map((i) => ({ rule_id: Number(i.value), param: where === 'page' && i.dataset.var ? i.dataset.var : undefined })) };
    if (where !== 'site') Object.assign(body, { path: e.path, path_match: 'exact' });
    try {
      const r = await api('/api/sites/' + encodeURIComponent(d.site.id) + '/exceptions', { method: 'POST', body });
      dlg.close(); after();
      toast(r.pending ? t('Your change waits for a second administrator. Until then the old settings stay in use.') : t('Try it again. If it is stopped once more, another check noticed it: press the button there too.'));
    } catch (x) { showErrors(dlg.el, x); }
  }) }, t('Let it through'));
  const dlg = openDialog({ title: t('Blocked by mistake?'), wide: true, body: h('div.form',
    h('p', t('Only do this when you know the request was harmless. Everything else on {domain} stays protected.', { domain: e.host })),
    h('fieldset', h('legend', t('Rules that stopped it')), h('div.stack-s', boxes)), others,
    choices({ legend: t('Where should they stay quiet?'), value: 'page', onchange: (v) => { where = v; if (others) others.hidden = v === 'site'; }, options: [
      { value: 'page', title: t('Only this field on this page'), text: t('Recommended') + '. ' + e.path }, { value: 'path', title: t('Everything on this page'), text: e.path }, { value: 'site', title: t('For the whole site'), text: t('This attack is no longer recognised anywhere on this site.') }] }),
    h('div.fields', field({ label: t('How long?'), control: until }), field({ label: t('Reason'), control: reason, optional: true }))),
  actions: [h('button.btn', { type: 'button', onclick: () => dlg.close() }, t('Cancel')), go] });
}
async function blockIp(e, after) {
  const until = select([['1', t('1 day')], ['7', t('7 days')], ['30', t('30 days')], ['', t('For good')]], { value: '7' });
  if (!await confirmDialog({ title: t('Block {ip}?', { ip: e.ip }), danger: true, confirm: t('Block'), detail: h('div.stack', h('p', t('This address can no longer reach any of your sites. A company or mobile network can share one address among many people.')), field({ label: t('How long?'), control: until })) })) return;
  const send = async (confirm) => api('/api/blocklist', { method: 'POST', body: { ip: e.ip, note: threatName(e.threat) + ', ' + e.host, expires_at: endIn(until.value), confirm } });
  try {
    try { await send(); } catch (x) { if (!(x instanceof ApiError) || x.body.code !== 'confirm_needed' || !await confirmDialog({ title: t('Are you sure?'), text: x.message, danger: true, confirm: t('Block anyway') })) throw x; await send(true); }
    toast(t('{ip} is blocked.', { ip: e.ip })); after();
  } catch (x) { if (!(x instanceof ApiError && x.body.code === 'confirm_needed')) toast(x.message, { danger: true }); }
}
async function openEvent(id) {
  const body = h('div', skeletonRows(6));
  const dlg = openDialog({ title: t('Event'), drawer: true, body, onclose: () => { if (new URLSearchParams(location.search).has('id')) sync(); } });
  const load = async () => {
    try {
      const d = await api('/api/events/' + encodeURIComponent(id)); const e = d.event; const st = d.ip_state || {}; const rel = d.related || {}; const x = d.explain || {};
      const jump = (label, n, patch) => (n > 1 ? h('button.link-btn', { type: 'button', onclick: () => { dlg.close(); KEYS.forEach((k) => { f[k] = ''; }); Object.assign(f, { range: '24h' }, patch); drawFilters(); refresh(); } }, label) : null);
      const some = (n) => fmtNum(n) + (rel.partial ? '+' : ''); // older lines are still being read
      const links = [jump(t('{n} events from this address', { n: some(rel.same_ip_24h) }), rel.same_ip_24h, { ip: e.ip }), jump(t('{n} events by this rule', { n: some(rel.same_rule_24h) }), rel.same_rule_24h, { rule: e.rule_id }), jump(t('{n} events on this page', { n: some(rel.same_path_24h) }), rel.same_path_24h, { q: e.path })].filter(Boolean);
      const act = can('operator') ? h('div.row', { style: 'flex-wrap:wrap' },
        d.can_except && d.site ? h('button.btn', { type: 'button', onclick: () => exceptionDialog(e, d, () => dlg.close()) }, icon('check'), t('This was a mistake')) : null,
        st.blocked || st.banned ? badge(t('Address is blocked'), 'danger', 'ban') : e.threat === 'app_error' ? null : h('button.btn.btn-danger-quiet', { type: 'button', onclick: () => blockIp(e, load) }, icon('ban'), t('Block this address'))) : null;
      fill(body, h('div.stack',
        h('div.stack-s', h('div.row', badge(ACTION[e.action] || e.action, ACTION_TONE[e.action] || ''), e.threat !== 'app_error' && e.severity && SEVERITY[e.severity] ? h('span.muted.small', t('Severity: {level}', { level: SEVERITY[e.severity] })) : null), h('h3', x.title ? tServer(x.title) : threatName(e.threat)), x.text ? h('p', tServer(x.text.params && x.text.params.country ? { ...x.text, params: { ...x.text.params, country: countryName(x.text.params.country) } } : x.text)) : null, (x.also || []).map((s) => h('p', tServer(s))), x.warning ? notice(tServer(x.warning), 'warn') : null, x.normal ? h('p.small.muted', tServer(x.normal)) : null, x.advice ? notice(tServer(x.advice)) : null),
        act,
        kv([[t('Time'), fmtExact(e.ts)], [t('Site'), d.site ? h('a', { href: '/sites/' + encodeURIComponent(d.site.id) }, e.host) : e.host], [t('Request'), h('span.mono.break', e.method + ' ' + e.path)], [t('From'), h('span', h('span.mono', e.ip), e.country ? ' · ' + countryName(e.country) : '')], e.status ? [t('Answer sent'), String(e.status)] : null, e.request_id ? [t('Reference'), copyable(e.request_id, t('Reference'))] : null, e.node ? [t('WAF server'), e.node] : null]),
        (e.matched || []).length ? h('div', h('h3', { style: 'margin-bottom:8px' }, t('What the WAF noticed')), h('div.rule-list', e.matched.map((m) => h('div.rule', h('div.rule-head', { style: 'cursor:default' }, h('div.rule-title', h('b', tServer(m.rule_title || '') || t('Rule {id}', { id: m.rule_id })), h('span', t('Rule {id}', { id: m.rule_id }) + (m.variable ? ' · ' + t('found in {name}', { name: m.variable }) : '')))))))) : null,
        links.length ? h('div', h('h3', { style: 'margin-bottom:8px' }, t('In the last 24 hours')), h('div.stack-s', links)) : null));
    } catch (e) { fill(body, failed(e, load)); }
  };
  load();
}

// ---- List ---------------------------------------------------------------------
const row = (e) => { shown += 1; return h('tr', { style: 'cursor:pointer', onclick: (x) => { if (!x.target.closest('a,button') && !String(getSelection())) openEvent(e.id); } },
  h('td.nowrap', { 'data-l': t('Time') }, timeEl(e.ts)),
  h('td.main-cell', h('button.link-btn', { type: 'button', onclick: () => openEvent(e.id) }, h('b', threatName(e.threat))), h('span.break', e.method + ' ' + e.path)),
  h('td', { 'data-l': t('Site') }, h('span', { style: 'overflow-wrap:break-word' }, e.host)),
  h('td.nowrap', { 'data-l': t('From') }, h('button.link-btn.mono', { type: 'button', title: t('Only this address'), onclick: () => set('ip', e.ip) }, e.ip), e.country ? h('div.small.muted', countryName(e.country)) : null),
  h('td', { 'data-l': t('Result') }, badge(ACTION[e.action] || e.action, ACTION_TONE[e.action] || ''))); };

function drawActive() {
  const box = $('#ev-active'); const names = { ip: t('Address'), rule: t('Rule'), country: t('Country'), method: t('Method') };
  const on = Object.keys(names).filter((k) => f[k]);
  fill(box, on.length ? h('div.toolbar', h('div.chips', on.map((k) => h('span.chip', names[k] + ': ' + (k === 'country' ? countryName(f[k]) : f[k]), h('button', { type: 'button', 'aria-label': t('Remove {name}', { name: names[k] }), onclick: () => { f[k] = ''; refresh(); } }, icon('x', 'icon-s')))))) : null);
}
function drawFacets() {
  const box = $('#ev-facets'); if (!facets) { fill(box); return; }
  const block = (title, rows, key, name) => (rows && rows.length ? h('div', h('b.small', title), h('ul', { style: 'margin-top:6px' }, rows.slice(0, 5).map((r) => h('li.row-between.small', { style: 'padding:3px 0' }, h('button.link-btn.break', { type: 'button', onclick: () => set(key, r.key) }, name ? name(r.key) : r.key), h('span.muted', fmtNum(r.count)))))) : null);
  const parts = [block(t('Attack'), facets.threats, 'threat', threatName), block(t('Address'), facets.ips, 'ip'), block(t('Site'), facets.sites, 'site'), block(t('Country'), facets.countries, 'country', countryName)].filter(Boolean);
  fill(box, parts.length ? h('details.card', { open: innerWidth > 1080 }, h('summary.card-head', { style: 'cursor:pointer;padding-bottom:16px' }, h('div', h('h2', t('Most often in this selection')))), h('div.card-body', h('div', { style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:18px 28px' }, parts))) : null);
}
let siteNames = [];
function drawFilters() {
  const pick = (k, options, label) => { const all = options.some(([v]) => v === f[k]) || !f[k] ? options : options.concat([[f[k], k === 'threat' ? threatName(f[k]) : f[k]]]); return select(all, { value: f[k], 'aria-label': label, 'data-f': k, style: 'width:auto;max-width:220px', onchange: (e) => { f[k] = e.target.value; refresh(); } }); };
  const range = select([['1h', t('Last hour')], ['24h', t('Last 24 hours')], ['7d', t('Last 7 days')], ['30d', t('Last 30 days')], ['own', t('Own period')]], { value: f.from ? 'own' : f.range, 'aria-label': t('Period'), style: 'width:auto', onchange: () => {
    if (range.value === 'own') { f.range = ''; f.from = f.from || localTime(new Date(Date.now() - 864e5).toISOString()); f.to = f.to || localTime(new Date().toISOString()); drawFilters(); } else { f.range = range.value; f.from = f.to = ''; drawFilters(); }
    refresh();
  } });
  const day = (k, label) => input({ type: 'datetime-local', value: localTime(f[k]), 'aria-label': label, style: 'width:auto', onchange: (e) => { f[k] = e.target.value; refresh(); } });
  const q = h('input', { type: 'search', value: f.q, placeholder: t('IP, page address or reference number'), 'aria-label': t('Search'), oninput: () => { f.q = q.value.trim(); later(); } });
  fill($('#ev-filters'), h('div.search', icon('search'), q), range, f.from ? [day('from', t('Start')), day('to', t('End'))] : null,
    pick('site', [['', t('All sites')], ...siteNames.map((n) => [n, n])], t('Site')), pick('action', [['', t('Every result')], ...['blocked', 'detected'].map((a) => [a, ACTION[a]])], t('Result')), pick('threat', [['', t('Every attack')], ...threatOptions().map((o) => [o.value, o.label])], t('Attack')));
}

fill(root, h('div', { id: 'ev-facets' }), h('section.card', h('div.toolbar', { id: 'ev-filters' }), h('div', { id: 'ev-active' }), h('div', { id: 'ev-list', 'aria-live': 'polite' })));
const tbody = h('tbody'); const more = h('button.btn', { type: 'button', hidden: true }, t('Show older events'));
const table = h('div', h('div.tbl-wrap', h('table.tbl.records', h('thead', h('tr', [t('Time'), t('What'), t('Site'), t('From'), t('Result')].map((c) => h('th', c)))), tbody)), h('div.pager', h('span', { id: 'ev-count' }), more));
const box = $('#ev-list');
fill(box, skeletonRows(8));
list = pagedList({ body: tbody, more, row,
  async load(cursor) {
    const r = await api('/api/events?limit=50&' + query(cursor ? { cursor } : {}));
    root.removeAttribute('aria-busy'); box.removeAttribute('aria-busy');
    if (r.available === false) { fill(box, empty('alert', t('The event log cannot be read right now.'), r.reason ? tServer(r.reason) : '')); return { items: [], next_cursor: null }; }
    if (!cursor) {
      shown = 0; facets = r.facets && r.facets.total ? r.facets : null; drawFacets();
      const filtered = KEYS.some((k) => f[k] && k !== 'range' && k !== 'from' && k !== 'to');
      if (!r.events.length) fill(box, empty(filtered ? 'search' : 'shield-check', filtered ? t('Nothing found') : t('No event in this period'), filtered ? t('Try a longer period or fewer filters.') : t('Blocked and suspicious requests appear here within a few seconds.'), filtered ? h('button.btn', { type: 'button', onclick: () => { KEYS.forEach((k) => { if (k !== 'range') f[k] = ''; }); f.range = f.range || '24h'; drawFilters(); refresh(); } }, t('Clear the filters')) : null));
      else fill(box, table);
    }
    // After the rows of this answer are in the table, so that they are counted.
    setTimeout(() => { const c = $('#ev-count'); if (c) c.textContent = facets ? t('{n} of {total} events', { n: fmtNum(shown), total: fmtNum(Math.max(facets.total, shown)) }) + (r.truncated ? ' ' + t('(only the newest were searched)') : '') : ''; });
    return { items: r.events, next_cursor: r.next_cursor };
  },
  onerror: (e, first) => { box.removeAttribute('aria-busy'); if (first) fill(box, failed(e, refresh)); else toast(e.message, { danger: true }); } });
drawFilters();
const wanted = params.get('id');
refresh();
if (wanted) openEvent(wanted);
api('/api/sites').then((r) => { siteNames = r.sites.map((s) => s.domain).sort(); if (!$('#ev-filters').contains(document.activeElement)) drawFilters(); }, () => { /* the filter still works by typing */ });
