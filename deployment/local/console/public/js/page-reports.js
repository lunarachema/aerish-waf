// Report for management and auditors: one printable page, plain words first, numbers after.
import { $, api, badge, failed, fill, fmtDate, fmtDateTime, fmtNum, h, icon, notice, page, skeletonRows, t, tServer } from './ui.js';
import { input, select } from './forms.js';
import { bars, columns } from './charts.js';
import { ACTION, MODE, POLICY, countryName, threatName } from './labels.js';

const box = $('#report'); const form = $('#report-form');
const day = (d) => new Date(d - d.getTimezoneOffset() * 6e4).toISOString().slice(0, 10);
const now = new Date();
const PERIOD = { month: [new Date(now.getFullYear(), now.getMonth(), 1), now], last: [new Date(now.getFullYear(), now.getMonth() - 1, 1), new Date(now.getFullYear(), now.getMonth(), 0)], d7: [new Date(now - 6 * 864e5), now], d30: [new Date(now - 29 * 864e5), now] };
const name = (c) => countryName(c) || t('Unknown');
const from = input({ type: 'date', max: day(now), 'aria-label': t('Start'), style: 'width:auto' }); const to = input({ type: 'date', max: day(now), 'aria-label': t('End'), style: 'width:auto' });
const site = select([['', t('All sites')]], { 'aria-label': t('Site'), style: 'width:auto;max-width:260px', onchange: () => load() });
const preset = select([['month', t('This month')], ['last', t('Last month')], ['d7', t('Last 7 days')], ['d30', t('Last 30 days')], ['own', t('Own period')]], { value: 'd30', 'aria-label': t('Period'), style: 'width:auto', onchange: () => { if (preset.value !== 'own') { apply(); load(); } } });
const apply = () => { const [a, b] = PERIOD[preset.value]; from.value = day(a); to.value = day(b); };
[from, to].forEach((el) => el.addEventListener('change', () => { preset.value = 'own'; load(); }));
fill(form, preset, from, to, site); form.addEventListener('submit', (e) => e.preventDefault());

const part = (title, text, ...body) => h('section', h('h2', title), text ? h('p.muted', { style: 'margin:4px 0 14px' }, text) : h('div', { style: 'height:12px' }), body);
const table = (cols, rows) => h('div.tbl-wrap', h('table.tbl.records', h('thead', h('tr', cols.map((c) => h('th', c)))), h('tbody', rows.map((r) => h('tr', r.map((c, i) => h(i ? 'td' : 'td.main-cell', i ? { 'data-l': cols[i] } : null, i ? c : h('b.break', c))))))));
const CONTROL = { met: ['ok', t('In place'), 'check'], partial: ['warn', t('Partly'), 'warn'], todo: ['danger', t('Not in place'), 'alert'] };
const ACTIONS = { site: t('Sites and protection'), certificate: t('Certificates'), cert: t('Certificates'), blocklist: t('Blocked IPs'), threat: t('Blocked IPs'), user: t('Users'), users: t('Users'), auth: t('Sign-in'), login: t('Sign-in'), backup: t('Backup'), alerts: t('Alerts'), token: t('Access keys'), sso: t('Company sign-in'), forwarding: t('Log forwarding') };

// The whole report in three sentences, for readers who stop here.
function summary(r) {
  const x = r.traffic; const n = (r.coverage || []).length; const on = (r.coverage || []).filter((c) => c.mode === 'block').length; const top = (r.top_threats || [])[0];
  return h('div.stack-s', h('p', x.blocked ? t('In this period {n} attacks were stopped before they reached your servers.', { n: fmtNum(x.blocked) }) : t('No attack had to be stopped in this period.'), ' ', x.detected ? t('{n} more requests looked suspicious and were recorded.', { n: fmtNum(x.detected) }) : ''),
    top ? h('p', t('The most frequent kind was {threat} ({n} times).', { threat: threatName(top.threat), n: fmtNum(top.count) })) : null,
    n ? h('p', on === n ? t('All {n} sites block attacks.', { n }) : t('{on} of {n} sites block attacks. The others only record them or are not protected.', { on, n })) : null);
}
function group(list) { const m = new Map(); for (const { action: k, count: v } of list || []) { const l = ACTIONS[k.split('.')[0]] || t('Other settings'); m.set(l, (m.get(l) || 0) + v); } return [...m].sort((a, b) => b[1] - a[1]); }

function draw(r) {
  const x = r.traffic; const short = new Intl.DateTimeFormat(document.documentElement.lang === 'id' ? 'id-ID' : 'en-GB', { day: 'numeric', month: 'short' });
  const chartBox = h('div'); const legend = h('div', { style: 'margin-top:12px' }); const days = r.by_day || [];
  const tile = (k, v) => h('div.stat', h('div.k', k), h('div.v', fmtNum(v)));
  const rank = (title, rows) => (rows.length ? h('div', h('h3', { style: 'margin-bottom:10px' }, title), bars(rows)) : null);
  fill(box, h('article.report',
    h('header.row-between', { style: 'align-items:flex-start;margin-bottom:26px' }, h('div', h('p.muted.small', r.org_name || t('Control panel')), h('h1', t('Web security report')), h('p.muted', fmtDate(from.value) + ' - ' + fmtDate(to.value) + (site.value ? ' · ' + site.selectedOptions[0].textContent : ''))), h('div.row', icon('shield-check', 'icon-l'), h('b', 'Aerish WAF'))),
    r.source === 'none' ? notice(t('The Console cannot read the events of the WAF, so the figures are missing.'), 'warn') : r.partial ? notice(t('Some older events are still being read. The figures can still rise.'), 'warn') : null,
    part(t('In short'), null, summary(r)),
    h('section.stats', x.requests == null ? null : tile(t('Requests checked'), x.requests), tile(t('Attacks blocked'), x.blocked), tile(t('Suspicious, let through'), x.detected), x.source_ips == null ? null : tile(t('Attacking addresses'), x.source_ips)),
    days.length > 1 && (x.blocked || x.detected) ? part(t('Attacks per day'), null, chartBox, legend) : null,
    part(t('Protected sites'), t('State at the end of the report.'), table([t('Site'), t('Protection'), t('Strictness'), 'HTTPS', t('Certificate')], (r.coverage || []).map((c) => [c.domain, badge(MODE[c.mode] || c.mode, c.mode === 'block' ? 'ok' : c.mode === 'off' ? 'danger' : 'warn'), c.mode === 'off' ? '-' : POLICY[c.policy] || c.policy, c.tls && c.tls !== 'off' ? t('Yes') : t('No'), c.cert_days_left == null ? '-' : c.cert_trusted === false ? badge(t('Not trusted by browsers'), 'warn') : t('{n} days left', { n: c.cert_days_left })]))),
    (r.top_threats || []).length ? part(t('What was attacked, and from where'), null, h('div.grid-2', rank(t('Most common attacks'), r.top_threats.slice(0, 8).map((q) => ({ name: threatName(q.threat), value: q.count }))), rank(t('Most attacked sites'), (r.by_site || []).filter((q) => q.blocked || q.detected || q.count).slice(0, 8).map((q) => ({ name: q.host || q.domain, value: q.count == null ? (q.blocked || 0) + (q.detected || 0) : q.count }))), rank(t('Attacking addresses'), (r.top_ips || []).slice(0, 8).map((q) => ({ name: q.ip, value: q.count }))), rank(t('Countries'), (r.top_countries || []).slice(0, 8).map((q) => ({ name: name(q.country), value: q.count }))))) : null,
    (r.controls || []).length ? part(t('Security measures'), t('What an auditor usually asks for, checked against the current settings.'), table([t('Measure'), t('State'), t('Evidence')], r.controls.map((c) => { const [tone, label, ic] = CONTROL[c.state] || CONTROL.todo; return [tServer(c.title), badge(label, tone, ic), tServer({ key: c.key, params: c.params, message: c.evidence })]; }))) : null,
    r.admin_changes && r.admin_changes.total ? part(t('Changes by administrators'), t('Every change is kept in the audit trail with name and time.'), table([t('Area'), t('Changes')], group(r.admin_changes.by_action).map(([a, b]) => [a, fmtNum(b)]))) : null,
    h('footer.muted.small', { style: 'margin-top:30px;padding-top:14px;border-top:1px solid var(--line)' }, t('Created on {date} by {name}.', { date: fmtDateTime(new Date()), name: page.user }), ' ', t('Page contents, passwords and cookies of visitors are never stored.'))));
  box.removeAttribute('aria-busy');
  if (chartBox.isConnected) {
    const c = columns(chartBox, { name: t('Attacks per day'), points: days.map((d) => { const noon = new Date(d.date + 'T12:00'); return { ...d, t: d.date, label: short.format(noon), title: fmtDate(noon) }; }), series: [{ key: 'blocked', label: ACTION.blocked, color: '--c-blocked' }, { key: 'detected', label: ACTION.detected, color: '--c-detected' }] });
    legend.append(c.legend(), h('details.no-print', { style: 'margin-top:12px' }, h('summary.small', { style: 'cursor:pointer;color:var(--ink-2)' }, t('Show as table')), c.table()));
  }
}
let ticket = 0;
async function load() {
  const mine = (ticket += 1);
  if (!from.value || !to.value) return;
  if (from.value > to.value) [from.value, to.value] = [to.value, from.value];
  box.setAttribute('aria-busy', 'true');
  try { const r = await api('/api/reports/summary?from=' + from.value + '&to=' + to.value + (site.value ? '&site=' + encodeURIComponent(site.value) : '')); if (mine === ticket) draw(r); } catch (e) { if (mine === ticket) fill(box, h('section.card', failed(e, load))); }
}
$('#print').addEventListener('click', () => window.print());
apply(); load();
api('/api/sites').then((r) => r.sites.forEach((s) => site.append(h('option', { value: s.domain }, s.domain))), () => { /* the report over all sites still works */ });
