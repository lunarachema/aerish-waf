// Audit trail: every action with person, time and address, and proof that nobody edited it.
import { $, api, badge, debounce, empty, failed, fill, fmtExact, fmtNum, h, icon, kv, notice, openDialog, skeletonRows, t, timeEl, toast, tServer } from './ui.js';
import { input, pagedList, select } from './forms.js';
import { auditName } from './audit-names.js';

const root = $('#audit'); const f = { q: '', action: '', actor: '', result: '', from: '', to: '' };
const params = () => { const q = new URLSearchParams(); for (const [k, v] of Object.entries(f)) if (v) q.set(k, v); return q; };
const good = (r) => !r || r === 'ok' || r === 'success';
const detail = (e) => openDialog({ title: auditName(e.action), wide: true, body: h('div.stack', good(e.result) ? null : notice(t('This attempt did not succeed.'), 'warn'), kv([[t('Time'), fmtExact(e.ts)], [t('Person'), e.actor], [t('Address'), e.ip], [t('Concerns'), e.target], [t('Details'), e.detail ? h('span.break', e.detail) : ''], [t('Recorded as'), h('span.mono', e.action)]])) });
const row = (e) => h('tr', { style: 'cursor:pointer', onclick: (x) => { if (!x.target.closest('button') && !String(getSelection())) detail(e); } }, h('td.nowrap', { 'data-l': t('Time') }, timeEl(e.ts)), h('td.main-cell', h('button.link-btn', { type: 'button', onclick: () => detail(e) }, h('b', auditName(e.action))), e.target ? h('span.break', e.target) : null), h('td', { 'data-l': t('Person') }, e.actor || '-'), h('td.mono', { 'data-l': t('Address') }, e.ip || '-'), h('td', { 'data-l': t('Result') }, good(e.result) ? badge(t('Done'), 'ok') : badge(t('Refused or failed'), 'warn', 'warn')));

const proof = h('div');
api('/api/audit/verify').then((r) => { const x = r.integrity || r; fill(proof, x.ok ? notice(t('Checked: all {n} entries are complete and unchanged.', { n: fmtNum(x.verified == null ? x.total : x.verified) }), 'ok') : notice([h('b', t('The audit trail was changed from outside or is damaged.')), h('div', x.problem ? [x.problem.message ? h('div', tServer(x.problem.message)) : null, x.problem.seq != null ? t('The first problem is at entry {n}. Keep a copy of the log files and find out who had access to the server.', { n: fmtNum(x.problem.seq) }) : t('Keep a copy of the log files and find out who had access to the server.')] : t('Keep a copy of the log files and find out who had access to the server.'))], 'danger')); }, () => { /* the list below reports the failure */ });

const tbody = h('tbody'); const more = h('button.btn', { type: 'button', hidden: true }, t('Show older entries'));
const tbl = h('div', h('div.tbl-wrap', h('table.tbl.records', h('thead', h('tr', [t('Time'), t('Action'), t('Person'), t('Address'), t('Result')].map((c) => h('th', c)))), tbody)), h('div.pager', h('span'), more));
const box = h('div', skeletonRows(8)); let known = false;
const refresh = () => { $('#export').href = '/api/audit?format=csv&' + params(); return list.reset(); };
const action = select([['', t('Every action')]], { 'aria-label': t('Action'), style: 'width:auto;max-width:240px', onchange: () => { f.action = action.value; refresh(); } });
const result = select([['', t('Every result')], ['ok', t('Done')], ['fail', t('Refused or failed')]], { 'aria-label': t('Result'), style: 'width:auto', onchange: () => { f.result = result.value; refresh(); } });
const date = (k, label) => input({ type: 'date', 'aria-label': label, title: label, style: 'width:auto', onchange: (e) => { f[k] = e.target.value; refresh(); } });
const q = h('input', { type: 'search', placeholder: t('Search person, site or address'), 'aria-label': t('Search'), oninput: debounce(() => { f.q = q.value.trim(); refresh(); }, 350) });
const list = pagedList({ body: tbody, more, row, onerror: (e, first) => { if (first) fill(box, failed(e, refresh)); else toast(e.message, { danger: true }); },
  async load(cursor) {
    const p = params(); p.set('limit', '50'); if (cursor) p.set('cursor', cursor);
    const r = await api('/api/audit?' + p); root.removeAttribute('aria-busy');
    if (!known && (r.actions || []).length) { known = true; action.append(...r.actions.map((a) => [a, auditName(a)]).sort((a, b) => a[1].localeCompare(b[1])).map(([v, l]) => h('option', { value: v }, l))); }
    if (!cursor) fill(box, r.entries.length ? tbl : empty('history', t('Nothing found'), t('Try a longer period or fewer filters.')));
    return { items: r.entries, next_cursor: r.next_cursor };
  } });
fill(root, proof, h('section.card', h('div.toolbar', h('div.search', icon('search'), q), action, result, h('span.date-range', t('Start'), date('from', t('Start')), t('End'), date('to', t('End')))), box));
refresh();
