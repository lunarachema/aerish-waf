// Wall screen: a few large numbers that can be read from across the room. It keeps running
// on its own: it says when the numbers are old, and never shows old numbers as current.
import { $, fill, fmtNum, h, icon, t, lang } from './ui.js';
import { bars, columns } from './charts.js';
import { ACTION, threatName } from './labels.js';
import { attacks, BASE, byName, place, points } from './traffic.js';

const root = $('#tv'); const state = $('#tv-state');
const params = new URLSearchParams(location.search);
const range = ['15m', '1h', '24h', '7d'].includes(params.get('range')) ? params.get('range') : '1h';
const WHEN = { '15m': t('Last 15 minutes'), '1h': t('Last hour'), '24h': t('Last 24 hours'), '7d': t('Last 7 days') };
const time = new Intl.DateTimeFormat(lang === 'id' ? 'id-ID' : 'en-GB', { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
let seen = 0; let drawn = '';

async function get(path) {
  const res = await fetch(BASE + path, { credentials: 'same-origin', cache: 'no-store', headers: { Accept: 'application/json', 'X-Aerish-Poll': '1' }, signal: AbortSignal.timeout(12000) });
  if (res.status === 401 || res.status === 403) throw Object.assign(new Error('signed out'), { out: true });
  const d = await res.json(); if (!res.ok || d.ok === false) throw new Error('no data'); return d;
}
const say = (tone, text) => { state.className = 'tv-state ' + tone; fill(state, icon(tone === 'ok' ? 'check-circle' : 'alert'), text); root.classList.toggle('old', tone !== 'ok'); };
const tile = (k, v, d, tone) => h('div.tv-tile', { class: tone }, h('span', k), h('b', v), h('small', d || ''));
const list = (title, rows, none) => h('section', h('h2', title), rows.length ? bars(rows.slice(0, 4)) : h('p', none));

function draw(d, events) {
  const key = JSON.stringify([d.totals, d.trend, events.map((e) => e.id)]); if (key === drawn) return; drawn = key;
  const x = d.totals; const share = x.requests ? (100 * x.blocked) / x.requests : 0; const plot = h('div.tv-plot');
  fill(root,
    h('div.tv-tiles', tile(t('Requests'), fmtNum(x.requests), WHEN[range]), tile(t('Attacks blocked'), fmtNum(x.blocked), share >= 0.1 ? t('{n}% of all requests', { n: fmtNum(Math.round(share * 10) / 10) }) : '', x.blocked ? 'bad' : ''),
      tile(t('Suspicious, let through'), fmtNum(x.detected), '', x.detected ? 'warn' : ''), d.latency.measured ? tile(t('Average answer time'), t('{n} ms', { n: fmtNum(Math.round(d.latency.avg_ms)) }), '') : tile(t('Visitors'), fmtNum(x.addresses), t('different addresses'))),
    h('div.tv-grid', h('section', h('h2', t('Attacks over time')), plot),
      h('div.tv-lists', list(t('Most common attacks'), byName(d.threats), t('No attack in this period')), list(t('Addresses with most attacks'), d.attackers.map((r) => ({ name: r.ip + ', ' + place(r.country), value: attacks(r) })), t('No attack in this period')))),
    h('section.tv-latest', h('h2', t('Latest attacks')), events.length ? h('ol', events.map((e) => h('li', h('time', time.format(new Date(e.ts))), h('b', threatName(e.threat)), h('span', e.host + e.path), h('i', { class: e.action === 'blocked' ? 'bad' : 'warn' }, ACTION[e.action])))) : h('p', t('No attack in this period'))));
  requestAnimationFrame(() => { const text = Math.max(12.5, parseFloat(getComputedStyle(document.body).fontSize) * 0.85);
    const c = columns(plot, { name: t('Attacks over time'), text, height: Math.max(170, plot.clientHeight - text * 2.6), points: points(d), series: [{ key: 'blocked', label: ACTION.blocked, color: '--c-blocked' }, { key: 'detected', label: ACTION.detected, color: '--c-detected' }] }); plot.before(c.legend()); });
}
async function refresh() {
  try {
    const [d, e] = await Promise.all([get('stats?range=' + range), get('events?limit=3&action=attacks&range=' + range).catch((x) => { if (x.out) throw x; return { events: [] }; })]);
    seen = Date.now(); draw(d, e.events); say('ok', t('Live'));
  } catch (e) {
    const since = seen ? ' ' + t('These numbers are from {time}.', { time: time.format(new Date(seen)) }) : '';
    say('bad', (e.out ? t('This screen is signed out. Open its link again or sign in.') : t('No fresh numbers.')) + since);
    if (!seen) fill(root, h('p.tv-wait', e.out ? h('a.btn.btn-primary', { href: '/login?next=' + encodeURIComponent(location.pathname + location.search) }, t('Sign in')) : t('Trying again every few seconds.')));
  }
  root.removeAttribute('aria-busy'); setTimeout(refresh, seen && Date.now() - seen < 60000 ? 5000 : 15000);
}
const tick = () => { $('#tv-clock').textContent = time.format(new Date()); };
addEventListener('resize', () => { drawn = ''; });
tick(); setInterval(tick, 5000); refresh();
// Browsers that can, keep the display awake.
const awake = () => { if (navigator.wakeLock && !document.hidden) navigator.wakeLock.request('screen').catch(() => { /* not allowed here */ }); };
document.addEventListener('visibilitychange', awake); awake();
