// Overview: is everything protected, what happened, what needs doing next.
import { $, $$, api, badge, can, compare, empty, failed, fill, fmtDateTime, fmtNum, h, icon, poll, t, tServer, timeEl, titled, tx } from './ui.js';
import { bars, columns } from './charts.js';
import { ACTION, threatName } from './labels.js';
import { settingHref, settingName } from './setting-place.js';

const box = $('#overview');
let range = '24h';
let last = null;

// ---- Posture: one sentence that answers "am I safe right now?" -------------
function posture(o) {
  const p = o.posture;
  if (!p.sites) return null;
  const all = p.blocking === p.sites; const forced = p.override && ['off', 'monitor'].includes(p.override.mode);
  const down = p.engine === 'down';
  const tone = down || forced ? 'danger' : all ? 'ok' : 'warn';
  const title = down ? t('The WAF is not responding') : forced ? tServer(p.override.title)
    : all ? (p.sites === 1 ? t('Your site is protected') : t('All {n} sites are protected', { n: p.sites }))
      : t('{n} of {total} sites are not blocking attacks yet', { n: p.sites - p.blocking, total: p.sites });
  const text = down ? t('Visitors may not be able to reach your sites. Check the server first.') : forced ? t('Attacks reach your servers until the emergency setting is taken out.')
    : all ? t('Attacks are blocked before they reach your servers.')
      : t('Those sites only record attacks. Switch them to blocking when the records look right.');
  return h('section.posture', { class: tone },
    h('div.mark', icon(tone === 'ok' ? 'shield-check' : tone === 'warn' ? 'shield' : 'shield-off', 'icon-l')),
    h('div.grow', h('h2', title), h('p', text)),
    down || forced ? h('a.btn', { href: '/system' }, t('Open system status')) : all ? null : h('a.btn.btn-primary', { href: '/sites' }, t('Review sites')));
}

function stats(o) {
  const x = o.traffic;
  const tile = (k, v, d) => h('div.stat', h('div.k', k), h('div.v', fmtNum(v)), d ? h('div.d', d) : null);
  return h('section.stats', { 'aria-label': t('Key figures') },
    x.requests == null ? null : tile(t('Requests checked'), x.requests),
    tile(t('Attacks blocked'), x.blocked, compare(x.blocked, x.blocked_prev)),
    tile(t('Suspicious, let through'), x.detected, compare(x.detected, x.detected_prev)),
    tile(t('Attacking addresses'), x.source_ips));
}

// ---- What to do next -------------------------------------------------------
const TASKS = {
  site_monitoring: (p) => [t('{domain} only records attacks', p), t('It has been in watch mode for {days} days. Switch to blocking when the events look right.', p), t('Open site')],
  site_off: (p) => [t('{domain} is not protected', p), t('Protection is turned off for this site.'), t('Open site')],
  cert_expiring: (p) => [t('The certificate of {domain} expires in {days} days', p), t('Visitors will see a security warning after that date.'), t('Open certificates')],
  cert_expired: (p) => [t('The certificate of {domain} has expired', p), t('Visitors see a security warning right now.'), t('Open certificates')],
  dns_mismatch: (p) => [t('{domain} does not point to this WAF', p), t('Traffic goes around the WAF until the DNS record is changed.'), t('Open site')],
  origin_down: (p) => [t('The server behind {domain} does not answer', p), t('The WAF is fine, but visitors see an error.'), t('Open site')],
  engine_error: (p) => [t('The WAF refused the settings of {domain}', p), t('The previous settings are still in use.'), t('Open site')],
  engine_out_of_sync: () => [t('The WAF has not loaded the latest settings'), t('This normally takes a few seconds. Check the system page if it stays.'), t('Open system')],
  alerts_off: () => [t('Nobody is told when something happens'), t('Connect email, Telegram or WhatsApp so an attack does not go unnoticed.'), t('Set up alerts')],
  backup_old: (p) => (p.error ? [t('The last automatic copy failed.'), tServer(p.error), t('Open backup')] : [p.days == null ? t('There is no backup yet') : t('The last backup is {days} days old', p), t('Download one so you can restore everything on a new server.'), t('Open backup')]),
  default_password: () => [t('The first password is still in use'), t('It stands readable in the settings file of the server. Choose your own.'), t('Change password')],
  cert_mismatch: (p) => [t('The certificate of {domain} is for another name', p), t('Visitors see a security warning right now.'), t('Open certificates')],
  engine_down: () => [t('The WAF does not answer'), t('Visitors may not reach your sites.'), t('Open system')],
  setting_warning: (p) => [t('{domain}: a setting does not work as written', p), (p.field ? settingName(p.field) + ': ' : '') + tServer(p.message), t('Open setting')],
  settings_warnings: (p) => [t('{n} settings do not work as written', p), p.more ? t('On {sites} and {more} more.', p) : t('On {sites}.', p), t('See the list')],
  backup_target: (p) => [t('The last copy did not reach the storage outside this server'), tServer(p.error), t('Open backup')],
  virtual_patches: (p) => [t('The virtual patches need attention'), tServer(p.error), t('Open system')],
  log_unavailable: () => [t('The Console cannot read the events'), t('Attacks are still stopped, but you cannot see them here.'), t('Open system')],
};
function attention(o) {
  const items = (o.attention || []).filter((a) => TASKS[a.kind]);
  return h('section.card', h('div.card-head', h('div', h('h2', t('Needs attention')))),
    items.length ? h('ul.tasks', { style: 'margin-top:10px' }, items.map((a) => {
      const [title, text, action] = TASKS[a.kind](a.params || {});
      const go = may(a.href) ? h('a.btn.btn-s', { href: a.href }, action) : null;
      if (go && a.kind === 'setting_warning' && a.params.site_id) settingHref(a.params.site_id, a.params.field).then((href) => { go.href = href; });
      return h('li', h('span.mark', { class: a.tone }, icon(a.tone === 'danger' ? 'alert' : 'warn')), h('div', titled('b', title, text)), go);
    })) : h('div.card-body', h('div.row', h('span', { style: 'color:var(--ok)' }, icon('check-circle')), h('span', t('Nothing right now. Everything is in order.')))));
}
// Only what the role of this person allows (need in lib/pages.js; adding and testing a site: operator).
const NEEDS = { '/alerts': 'admin', '/backup': 'admin', '/sites/new': 'operator' };
const may = (href) => can(NEEDS[href] || 'viewer');
const STEPS = {
  site: [t('Add your first site'), t('Enter the domain and the address of the server behind it.'), '/sites/new', t('Add a site')],
  dns: [t('Point the domain to this WAF'), t('Change one DNS record so visitors pass through the WAF.'), '/sites', t('See the record')],
  selftest: [t('Test the protection'), t('Send harmless test attacks and see them blocked.'), '/sites', t('Run the test')],
  alerts: [t('Get told when something happens'), t('Connect email, Telegram, WhatsApp or another channel.'), '/alerts', t('Set up alerts')],
  mfa: [t('Turn on 2-step sign-in'), t('A leaked password alone will not be enough to get in.'), '/security', t('Turn on')],
  backup: [t('Download a backup'), t('One file is enough to rebuild this WAF on a new server.'), '/backup', t('Open backup')],
};
function setup(o) {
  if (!o.setup || o.setup.done) return null;
  const steps = o.setup.steps.filter((x) => STEPS[x.id] && may(STEPS[x.id][2]) && (x.id !== 'selftest' || can('operator')));
  if (steps.every((x) => x.done)) return null;
  const done = steps.filter((x) => x.done).length;
  const next = steps.find((x) => !x.done);
  return h('section.card', h('div.card-head', h('h2', t('Finish setting up')), badge(t('{done} of {total} steps done', { done, total: steps.length }))),
    h('ul.tasks', { style: 'margin-top:10px' }, steps.map((x) => {
      const [title, text, href, action] = STEPS[x.id];
      return h('li', { class: x.done ? 'done' : '' }, h('span.mark', { class: x.done ? 'ok' : '' }, icon(x.done ? 'check-circle' : 'target')),
        h('div', titled('b', title, x.done ? '' : text)), x.done ? null : h('a.btn.btn-s', { href, class: x === next ? 'btn-primary' : '' }, action));
    })));
}

// ---- Trend and rankings -----------------------------------------------------
function trend(o) {
  const card = h('section.card');
  const body = h('div.card-body');
  if (!o.traffic.blocked && !o.traffic.detected) {
    return h('section.card', h('div.card-head', h('div', h('h2', t('Attacks over time')))), empty('shield-check', t('No attack in this period'), t('This chart fills up as soon as the WAF stops something.')));
  }
  const hour = new Intl.DateTimeFormat(document.documentElement.lang === 'id' ? 'id-ID' : 'en-GB', range === '24h' ? { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' } : { day: 'numeric', month: 'short' });
  const points = o.series.map((p) => ({ ...p, label: hour.format(new Date(p.t)), title: range === '24h' ? fmtDateTime(p.t) : hour.format(new Date(p.t)) }));
  card.append(h('div.card-head', h('div', h('h2', t('Attacks over time')))), body);
  const chartBox = h('div');
  body.append(chartBox);
  requestAnimationFrame(() => {
    const c = columns(chartBox, { name: t('Attacks over time'), points, series: [{ key: 'blocked', label: ACTION.blocked, color: '--c-blocked' }, { key: 'detected', label: ACTION.detected, color: '--c-detected' }] });
    const table = h('details', { style: 'margin-top:12px' }, h('summary.small', { style: 'cursor:pointer;color:var(--ink-2)' }, t('Show as table')), c.table());
    body.append(h('div', { style: 'margin-top:12px' }, c.legend()), table);
  });
  return card;
}
function ranking(title, rows, onEmpty) {
  return h('section.card', h('div.card-head', h('h2', title)), h('div.card-body', rows.length ? bars(rows) : h('p.muted', onEmpty)));
}
function recentRow(e) {
  return h('tr',
    h('td.nowrap', { 'data-l': t('Time') }, timeEl(e.ts)),
    h('td.main-cell', h('a', { href: '/events?id=' + encodeURIComponent(e.id) }, h('b', threatName(e.threat))), h('span.break', e.method + ' ' + e.path)),
    h('td.break', { 'data-l': t('Site') }, e.host),
    h('td.mono.nowrap', { 'data-l': t('From') }, e.ip),
    h('td', { 'data-l': t('Result') }, badge(ACTION[e.action] || e.action, e.action === 'blocked' ? 'danger' : 'warn')));
}
function recent(o) {
  const rows = o.recent || [];
  const head = h('div.card-head', h('div', h('h2', t('Latest events'))), h('a.btn.btn-s', { href: '/events' }, t('See all events')));
  if (!rows.length) return h('section.card', head, empty('events', t('No event yet'), t('Blocked and suspicious requests appear here within a few seconds.')));
  const cols = [t('Time'), t('What'), t('Site'), t('From'), t('Result')];
  return h('section.card', head, h('div.tbl-wrap', h('table.tbl.records', h('thead', h('tr', cols.map((c) => h('th', c)))), h('tbody', rows.map(recentRow)))));
}

function render(o) {
  last = o;
  const wide = o.posture.sites > 0;
  fill(box, wide ? posture(o) : null,
    wide ? null : setup(o),
    wide ? stats(o) : null,
    wide ? h('div.grid-main', h('div.stack', trend(o), recent(o)),
      h('div.stack', attention(o), setup(o),
        ranking(t('Most common attacks'), (o.top_threats || []).map((x) => ({ name: threatName(x.threat), value: x.count, href: '/events?threat=' + encodeURIComponent(x.threat) + '&range=' + range })), t('No attack in this period')),
        ranking(t('Most attacked sites'), (o.top_sites || []).map((x) => ({ name: x.host, value: x.count, href: '/events?site=' + encodeURIComponent(x.host) + '&range=' + range })), t('No attack in this period')))) : null);
  box.removeAttribute('aria-busy');
}
async function load(first) {
  try {
    const o = await api('/api/overview?range=' + range, { background: !first });
    if (!first && last && JSON.stringify(o.series) === JSON.stringify(last.series) && JSON.stringify(o.attention) === JSON.stringify(last.attention) && JSON.stringify(o.setup) === JSON.stringify(last.setup)) return;
    render(o);
  } catch (e) { if (!last) fill(box, h('section.card', failed(e, () => load(true)))); }
}
$$('[data-range]').forEach((b) => b.addEventListener('click', () => {
  range = b.dataset.range;
  $$('[data-range]').forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
  box.setAttribute('aria-busy', 'true');
  load(true);
}));
poll(() => load(!last), 30000);
