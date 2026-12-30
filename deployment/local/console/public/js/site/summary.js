// Topic "Summary": is this site protected, does everything around it work, what happened.
// Nothing is edited here; every line leads to the topic where it can be changed.
import { api, badge, busy, copyable, empty, failed, fill, fmtDateTime, fmtNum, h, icon, kv, notice, sides, skeletonRows, t, timeEl, toast, tServer, tx, titled } from '../ui.js';
import { ACTION, ACTION_TONE, POLICY, modeNow, threatName } from '../labels.js';
import { CATEGORIES, fieldText } from './fields.js';
import { isClosed } from './maintenance.js';

const card = (title, text, action, ...body) => h('section.card', h('div.card-head', titled('h2', title, text), action || null), body);

const POSTURE = {
  block: ['ok', 'shield-check', tx('Attacks on this site are blocked'), tx('Requests that look like an attack never reach your server.')],
  monitor: ['warn', 'shield', tx('Attacks are recorded but still let through'), tx('Look at the events for a few days. If no honest visitor is among them, switch to blocking.')],
  off: ['danger', 'shield-off', tx('This site is not protected against attacks'), tx('Requests are passed on without inspection. Only your own rules and limits still apply.')],
};

// One line of the "does everything work" list.
const line = (tone, title, text, action) => h('li', h('span.mark', { class: tone }, icon({ ok: 'check-circle', warn: 'warn', danger: 'alert' }[tone] || 'info')),
  h('div', titled('b', title, text)), action || null);

function dnsLine(ctx) {
  const dns = ctx.site.dns || {};
  const again = ctx.readonly ? null : h('button.btn.btn-s', { type: 'button', onclick: () => busy(again, async () => {
    try { await api('/api/sites/' + encodeURIComponent(ctx.site.id) + '/verify-dns', { method: 'POST' }); await ctx.reload(); } catch (e) { toast(e.message, { danger: true }); }
  }) }, t('Check again'));
  const list = (v) => (Array.isArray(v) ? v : v ? [v] : []);
  const wanted = list(dns.expected); const found = list(dns.records);
  const px = dns.proxy; const name = (px && px.name) || t('another service');
  if (px && px.problem === 'certificate') return line('danger', t('{name} does not accept the certificate of this WAF', { name }), t('Visitors see error 525 or 526. Install a certificate for this domain: a free one from Let\'s Encrypt, or an origin certificate made in Cloudflare.'), h('div.row', again, h('a.btn.btn-s', { href: '#https' }, t('Open'))));
  if (px && px.problem === 'unreachable') return line('danger', t('{name} cannot reach this WAF', { name }), t('Visitors see an error page of {name}. Check that it has the right server address and that ports 80 and 443 of this server are open.', { name }), again);
  if (px && px.reached && !px.visitor_known) return line('warn', t('The domain reaches this WAF through {name}', { name }), h('div.stack-s', h('span', t('But the WAF sees the address of {name} instead of the visitor. Blocking an address or limiting requests then hits everybody. Add this to the file .env on the server and start the WAF again:', { name })), copyable('HTTP_TRUSTED_PROXIES=' + (px.name || t('address of the service')).toLowerCase())), again);
  if (px && px.reached) return line('ok', t('The domain reaches this WAF through {name}', { name }), t('The address of the visitor is known. Checked {time}', { time: fmtDateTime(dns.checked_at) }), again);
  if (px && dns.state === 'mismatch') return line('danger', t('{name} does not send this domain to this WAF', { name }), h('div.stack-s', h('span', t('Visitors arrive at another server, without protection. Open the DNS settings at {name} and change the server address of this domain to:', { name })), wanted.length ? copyable(wanted[0], t('Address')) : t('the public address of this WAF')), again);
  if (px && dns.state === 'unknown') return line('', t('The domain goes through {name}', { name }), t('The test was stopped on the way, so it is not certain that visitors arrive here. Look at the events or the charts to see whether requests come in.'), again);
  if (dns.state === 'ok') return line('ok', t('The domain points to this WAF'), dns.checked_at ? t('Checked {time}', { time: fmtDateTime(dns.checked_at) }) : '', again);
  if (dns.state === 'mismatch') {
    return line('danger', t('The domain does not point to this WAF'), h('div.stack-s',
      h('span', found.length ? t('It now points to {list}. Visitors go around the WAF.', { list: found.join(', ') }) : t('The domain has no address yet.')),
      wanted.length ? h('div', h('span', t('Set the DNS record of the domain to this address:')), copyable(wanted[0], t('Address'))) : null), again);
  }
  return line('', t('It is not known whether the domain points to this WAF'), dns.record && !dns.record.configured ? tServer(dns.record.text) : t('Run the check after you changed the DNS record.'), again);
}
function closedLine(site) {
  if (!isClosed(site)) return null;
  const { until } = site.maintenance;
  return line('warn', t('Visitors see the maintenance page'), until ? t('The site opens again by itself at {date}.', { date: fmtDateTime(until) }) : t('The site stays closed until you switch it off.'), h('a.btn.btn-s', { href: '#servers' }, t('Open')));
}
function serverLine(site) {
  const all = site.origin_status || [];
  const down = all.filter((o) => o.state === 'down');
  const go = h('a.btn.btn-s', { href: '#servers' }, t('Open'));
  // After the servers of the site come those of its paths, in the order of the list.
  let at = site.origins.length;
  const dark = (site.routes || []).filter((r) => { const n = (r.origins || []).length; const mine = all.slice(at, at += n); return n && mine.length === n && mine.every((o) => o.state === 'down'); });
  if (dark.length && !all.slice(0, site.origins.length).every((o) => o.state === 'down')) return line('danger', t('The server for {list} does not answer', { list: dark.map((r) => r.path).join(', ') }), t('Visitors see an error page there. The rest of the site is not affected.'), h('a.btn.btn-s', { href: '#paths' }, t('Open')));
  if (!all.length) return line('', t('No information about your server yet'), t('It appears as soon as the WAF has sent the first request to it.'), go);
  if (!down.length) return line('ok', all.length === 1 ? t('Your server answers') : t('All {n} servers answer', { n: all.length }), '', go);
  return line('danger', down.length === all.length ? t('Your server does not answer') : t('{n} of {total} servers do not answer', { n: down.length, total: all.length }),
    down.length === all.length ? t('Visitors see an error page. Check whether the server is running and lets the WAF in.') : t('Visitors are sent to the other servers meanwhile.'), go);
}
function certLine(site) {
  const go = h('a.btn.btn-s', { href: '#https' }, t('Open'));
  if (site.tls === 'off') return line('warn', t('This site has no HTTPS'), t('Passwords and forms travel unprotected.'), go);
  const c = site.cert || {};
  if (!c.source || c.source === 'none') return line('warn', t('There is no certificate yet'), t('Visitors cannot open the site with https:// until there is one.'), go);
  if (c.days_left != null && c.days_left < 0) return line('danger', t('The certificate has expired'), t('Visitors see a security warning right now.'), go);
  if (c.covers_domain === false) return line('danger', t('The certificate belongs to another name'), t('Visitors see a security warning right now.'), go);
  if (c.source === 'self_signed') return line('warn', t('The certificate is only temporary'), t('Browsers show a warning until a trusted certificate is in place.'), go);
  if (c.trusted === false && !(site.dns && site.dns.proxy && site.dns.proxy.reached)) return line('warn', t('Browsers do not know the issuer of the certificate'), t('That is right behind a service such as Cloudflare, or when the computers of your company know the issuer. All other visitors see a warning.'), go);
  if (c.days_left != null && c.days_left < 15) return line('warn', t('The certificate expires in {n} days', { n: c.days_left }), c.source === 'acme' || (c.renewal && c.renewal.auto) ? t('It is renewed automatically.') : t('Upload the new one before that.'), go);
  return line('ok', t('The certificate is valid'), c.not_after ? t('Until {date}', { date: fmtDateTime(c.not_after) }) : '', go);
}
// Behind a service such as Cloudflare that service moves the visitors, and the WAF could send them in circles.
function httpLine(site) {
  const c = site.cert || {};
  if (site.tls === 'off' || site.redirect || c.trusted !== true || c.covers_domain === false || c.days_left < 0 || (site.dns && site.dns.proxy)) return null;
  return line('warn', t('Visitors can still use http://'), t('What they send there travels unprotected. The certificate is good, so you can switch on "Move visitors to HTTPS".'), h('a.btn.btn-s', { href: '#https' }, t('Open')));
}

// ---- Deep security test -----------------------------------------------------------
const KIND = { attack: tx('Attack'), normal: tx('Ordinary visit') };
const RESULT = { blocked: tx('Blocked'), detected: tx('Recorded only'), allowed: tx('Let through'), no_answer: tx('No answer') };
const SEV = { critical: tx('Critical'), high: tx('High'), medium: tx('Medium'), low: tx('Low') };
const SEV_TONE = { critical: 'danger', high: 'danger', medium: 'warn', low: '' };
const word = (a) => t(RESULT[a] || a || '-');
const sevBadge = (s) => badge(t(SEV[s] || s), SEV_TONE[s] || '', s === 'medium' ? 'warn' : s === 'low' ? 'info' : 'alert');

// The exact request a probe sent, as plain text. h() sets text, never HTML.
function rawText(req) {
  if (!req) return '';
  const lines = [(req.method || 'GET') + ' ' + (req.path || '/')];
  for (const [k, v] of Object.entries(req.headers || {})) lines.push(k + ': ' + v);
  if (req.type) lines.push('Content-Type: ' + req.type);
  if (req.body != null) { lines.push(''); lines.push(String(req.body)); }
  return lines.join('\n');
}

function leakItem(x) {
  return h('details.rec-item', { style: 'border:1px solid var(--line);border-radius:8px;padding:8px 12px' },
    h('summary', { style: 'cursor:pointer;display:flex;gap:8px;align-items:center;flex-wrap:wrap' },
      sevBadge(x.severity), h('b', t(x.title)), h('span.muted.small', x.technique + ' · ' + x.placement), x.actual === 'detected' ? badge(word(x.actual), 'warn') : null),
    h('div.stack-s', { style: 'margin-top:10px' },
      h('pre.mono', { style: 'white-space:pre-wrap;word-break:break-all;background:var(--surface-2);border:1px solid var(--line);border-radius:6px;padding:8px;font-size:12px;margin:0' }, rawText(x.request)),
      x.fix ? notice(tServer(x.fix), 'warn') : null));
}

function allTable(r) {
  return h('div.tbl-wrap', h('table.tbl.records',
    h('thead', h('tr', [t('Category'), t('Technique'), t('Where'), t('Kind'), t('Result'), t('Rule')].map((x) => h('th', x)))),
    h('tbody', r.results.map((x) => h('tr',
      h('td.main-cell', { 'data-l': t('Category') }, h('b', t(x.title))),
      h('td', { 'data-l': t('Technique') }, x.technique), h('td', { 'data-l': t('Where') }, x.placement),
      h('td', { 'data-l': t('Kind') }, t(KIND[x.kind] || KIND.attack)),
      h('td', { 'data-l': t('Result') }, (x.leaked || (x.kind === 'normal' && x.actual !== 'allowed')) ? badge(word(x.actual), 'danger') : word(x.actual)),
      h('td.mono', { 'data-l': t('Rule') }, x.rule_id || '-'))))));
}

function catTable(s) {
  return h('div.tbl-wrap', h('table.tbl.records',
    h('thead', h('tr', [t('Category'), t('Severity'), t('Caught'), t('Got through')].map((x) => h('th', x)))),
    h('tbody', (s.by_category || []).map((c) => h('tr',
      h('td.main-cell', { 'data-l': t('Category') }, h('b', t(c.title))),
      h('td', { 'data-l': t('Severity') }, sevBadge(c.severity)),
      h('td', { 'data-l': t('Caught') }, c.caught + ' / ' + c.total),
      h('td', { 'data-l': t('Got through') }, c.leaked ? badge(String(c.leaked), 'danger') : '0'))))));
}

function testResult(r, downloads) {
  const s = r.summary || { attacks: 0, caught: 0, leaked: 0, false_positives: 0, score: 0, by_category: [] };
  const good = s.leaked === 0 && !s.no_answer && s.false_positives === 0;
  const leaks = r.results.filter((x) => x.leaked).sort((a, b) => (({ critical: 4, high: 3, medium: 2, low: 1, none: 0 }[b.severity]) - ({ critical: 4, high: 3, medium: 2, low: 1, none: 0 }[a.severity])));
  const head = s.leaked ? t('{n} attacks got through', { n: s.leaked })
    : s.no_answer ? t('{n} attacks got no answer, so the test is not complete', { n: s.no_answer })
      : r.mode === 'monitor' ? t('All {n} attacks were recorded', { n: s.attacks }) : t('All {n} attacks were blocked', { n: s.attacks });
  const fpLine = s.false_positives ? t('{n} ordinary requests were blocked by mistake', { n: s.false_positives }) : t('No ordinary request was blocked by mistake.');
  const modeLine = r.mode === 'off' ? t('Protection is off, so attacks get through.') : r.mode === 'monitor' ? t('In watch mode attacks are recorded, not stopped.') : '';
  return h('div.card-body.stack',
    notice([h('b', head),
      s.leaked_recorded ? h('div', t('{n} of them were noticed and recorded, but not stopped.', { n: s.leaked_recorded })) : null,
      h('div', t('Caught {caught} of {attacks}, score {score}%.', { caught: s.caught, attacks: s.attacks, score: s.score })),
      h('div', fpLine), modeLine ? h('div', modeLine) : null, r.ran_at ? h('div.small', t('Tested {time}', { time: fmtDateTime(r.ran_at) })) : null], good ? 'ok' : 'danger'),
    downloads,
    leaks.length ? h('div.stack-s', h('h3.small', t('Attacks that got through')), ...leaks.map(leakItem)) : null,
    h('details', h('summary.small', { style: 'cursor:pointer' }, t('By attack type')), h('div', { style: 'margin-top:12px' }, catTable(s))),
    h('details', h('summary.small', { style: 'cursor:pointer' }, t('Show all tests')), h('div', { style: 'margin-top:12px' }, allTable(r))));
}

function selftest(site, readonly) {
  const url = '/api/sites/' + encodeURIComponent(site.id) + '/selftest';
  const body = h('div', h('div.card-body', h('p.muted', t('Not tested yet.'))));
  const downloads = h('div.row', { style: 'gap:8px' },
    h('a.btn.btn-s', { href: url + '/report?format=html', download: '' }, icon('download'), t('Download report')),
    h('a.btn.btn-s', { href: url + '/report?format=json', download: '' }, icon('download'), t('JSON')));
  const show = (r) => { if (r && Array.isArray(r.results) && r.results.length) fill(body, testResult(r, downloads)); };
  const go = readonly ? null : h('button.btn', { type: 'button', onclick: () => busy(go, async () => {
    try { show(await api(url, { method: 'POST' })); } catch (e) { fill(body, h('div.card-body', notice(e.message, 'danger'))); }
  }) }, icon('play'), t('Run the test'));
  api(url).then(show, () => { /* no result yet is not an error worth showing */ });
  return card(t('Deep security test'), t('Sends many attack variants through the WAF and shows which ones get through. Your server and your statistics do not notice them.'), go, body);
}

// ---- Latest events ----------------------------------------------------------------
function events(site) {
  const box = h('div', skeletonRows(3));
  const load = async () => {
    try {
      const r = await api('/api/events?range=24h&limit=5&site=' + encodeURIComponent(site.domain));
      if (r.available === false) { fill(box, h('div.card-body', notice(r.reason ? tServer(r.reason) : t('The event log cannot be read right now.'), 'warn'))); return; }
      fill(box, r.events.length ? h('div.tbl-wrap', h('table.tbl.records', h('thead', h('tr', [t('Time'), t('What'), t('From'), t('Result')].map((x) => h('th', x)))), h('tbody', r.events.map((e) => h('tr',
        h('td.nowrap', { 'data-l': t('Time') }, timeEl(e.ts)), h('td.main-cell', h('a', { href: '/events?id=' + encodeURIComponent(e.id) }, h('b', threatName(e.threat))), h('span.break', e.method + ' ' + e.path)),
        h('td.mono.nowrap', { 'data-l': t('From') }, e.ip), h('td', { 'data-l': t('Result') }, badge(ACTION[e.action] || e.action, ACTION_TONE[e.action] || ''))))))) : empty('events', t('No event in the last 24 hours'), t('Blocked and suspicious requests appear here within a few seconds.')));
    } catch (e) { fill(box, failed(e, load)); }
  };
  load();
  return card(t('Latest events'), null, h('a.btn.btn-s', { href: '/events?site=' + encodeURIComponent(site.domain) }, t('See all events')), box);
}

export default {
  id: 'summary', icon: 'overview', title: tx('Summary'), fields: [],
  render(ctx) {
    const s = ctx.site; const mode = modeNow(s); const [tone, ic, title, text] = POSTURE[mode] || POSTURE.off;
    const rows = [
      [t('Strictness'), POLICY[s.policy] || s.policy, 'protection'], [t('Attack types'), fieldText('protection', s.protection), 'protection'],
      [t('Exceptions'), s.rule_exceptions.length ? fmtNum(s.rule_exceptions.length) : t('None'), 'protection'],
      [t('Paths and sign-in'), s.routes.length ? t('{n} paths of their own, {k} with a sign-in', { n: fmtNum(s.routes.length), k: fmtNum(s.routes.filter((r) => r.auth).length) }) : t('None'), 'paths'],
      [t('Countries'), fieldText('geo_block', s.geo_block), 'access'], [t('VPN, proxy and Tor'), fieldText('vpn_block', s.vpn_block), 'access'],
      [t('Request limit'), fieldText('rate_limit', s.rate_limit), 'limits'], [t('Browser check'), fieldText('challenge', s.challenge), 'limits'],
      [t('Uploaded files'), fieldText('upload_check', s.upload_check), 'protection'], [t('Messages in WebSockets'), fieldText('websocket', s.websocket), 'protection'],
      [t('Answers from memory'), fieldText('cache', s.cache), 'speed'], [t('Packed answers'), fieldText('compression', s.compression), 'speed'],
      [t('Personal data in responses'), fieldText('dlp', s.dlp), 'data'], [t('Client certificates'), fieldText('mtls', s.mtls), 'https'],
    ];
    const all = Object.keys(CATEGORIES).every((k) => s.protection[k] !== false);
    return h('div.cards',
      h('section.posture', { class: tone }, h('div.mark', icon(ic, 'icon-l')), h('div.grow', h('h2', t(title)), h('p', mode !== s.mode ? t('The emergency setting ENGINE_OVERRIDE of the server decides this at the moment, not this site.') : all || mode === 'off' ? t(text) : t(text) + ' ' + t('Some attack types are not checked.'))),
        mode === 'block' || mode !== s.mode ? null : h('a.btn', { href: '#protection' }, t('Change'))),
      sides([
      card(t('Does everything work?'), null, null, h('ul.tasks', { style: 'margin-top:10px' }, closedLine(s), dnsLine(ctx), serverLine(s), certLine(s), httpLine(s))),
      selftest(s, ctx.readonly), events(s)], [
      card(t('What is switched on'), null, null, h('div.card-body', kv(rows.map(([k, v, topic]) => [k, h('a', { href: '#' + topic, style: 'white-space:pre-line' }, v)]))))]));
  },
};
