// Topic "Summary": is this site protected, does everything around it work, what happened.
// Nothing is edited here; every line leads to the topic where it can be changed.
import { api, badge, busy, copyable, empty, failed, fill, fmtDateTime, fmtNum, h, icon, kv, notice, sides, skeletonRows, t, timeEl, toast, tServer, tx, titled } from '../ui.js';
import { ACTION, ACTION_TONE, POLICY, threatName } from '../labels.js';
import { CATEGORIES, fieldText } from './fields.js';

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
  return line('', t('It is not known whether the domain points to this WAF'), t('Run the check after you changed the DNS record.'), again);
}
function serverLine(site) {
  const all = site.origin_status || [];
  const down = all.filter((o) => o.state === 'down');
  const go = h('a.btn.btn-s', { href: '#servers' }, t('Open'));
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
  if (c.source === 'self_signed' || c.trusted === false) return line('warn', t('The certificate is only temporary'), t('Browsers show a warning until a trusted certificate is in place.'), go);
  if (c.days_left != null && c.days_left < 15) return line('warn', t('The certificate expires in {n} days', { n: c.days_left }), c.source === 'acme' ? t('It is renewed automatically.') : t('Upload the new one before that.'), go);
  return line('ok', t('The certificate is valid'), c.not_after ? t('Until {date}', { date: fmtDateTime(c.not_after) }) : '', go);
}

// ---- Self-test ------------------------------------------------------------------
const KIND = { attack: tx('Attack'), normal: tx('Ordinary visit') };
function testTable(r) {
  const word = (a) => ({ blocked: t('Blocked'), detected: t('Recorded only'), allowed: t('Let through') }[a] || a || '-');
  return h('div.tbl-wrap', h('table.tbl.records', h('thead', h('tr', [t('Test'), t('Kind'), t('Result'), t('Verdict')].map((x) => h('th', x)))),
    h('tbody', r.results.map((x) => h('tr', h('td.main-cell', h('b', tServer(x.title))), h('td', { 'data-l': t('Kind') }, t(KIND[x.kind] || KIND.attack)),
      h('td', { 'data-l': t('Result') }, word(x.actual)), h('td', { 'data-l': t('Verdict') }, x.passed ? badge(t('As it should be'), 'ok', 'check') : badge(t('Not as expected'), 'danger', 'alert')))))));
}
function testResult(r) {
  const good = r.passed === r.total;
  const text = good ? (r.mode === 'monitor' ? t('Every attack was recognised. In watch mode it is recorded, not stopped.') : t('Every attack was stopped and ordinary visits got through.'))
    : r.mode === 'off' ? t('Protection is turned off, so attacks get through.') : t('Look at the lines marked as not expected below.');
  return h('div.card-body.stack', notice([h('b', t('{n} of {total} tests went as they should', { n: r.passed, total: r.total })), h('div', text), r.ran_at ? h('div.small', t('Tested {time}', { time: fmtDateTime(r.ran_at) })) : null], good ? 'ok' : 'warn'),
    h('details', { open: !good }, h('summary.small', { style: 'cursor:pointer' }, t('Show every test')), h('div', { style: 'margin-top:12px' }, testTable(r))));
}
function selftest(site, readonly) {
  const url = '/api/sites/' + encodeURIComponent(site.id) + '/selftest';
  const body = h('div', h('div.card-body', h('p.muted', t('Not tested yet.'))));
  const show = (r) => { if (r && Array.isArray(r.results) && r.results.length) fill(body, testResult(r)); };
  const go = readonly ? null : h('button.btn', { type: 'button', onclick: () => busy(go, async () => {
    try { show(await api(url, { method: 'POST' })); } catch (e) { fill(body, h('div.card-body', notice(e.message, 'danger'))); }
  }) }, icon('play'), t('Run the test'));
  api(url).then(show, () => { /* no result yet is not an error worth showing */ });
  return card(t('Test the protection'), t('Sends harmless test attacks through the WAF. Your server and your statistics do not notice them.'), go, body);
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
    const s = ctx.site; const [tone, ic, title, text] = POSTURE[s.mode] || POSTURE.off;
    const rows = [
      [t('Strictness'), POLICY[s.policy] || s.policy, 'protection'], [t('Attack types'), fieldText('protection', s.protection), 'protection'],
      [t('Exceptions'), s.rule_exceptions.length ? fmtNum(s.rule_exceptions.length) : t('None'), 'protection'],
      [t('Countries'), fieldText('geo_block', s.geo_block), 'access'], [t('VPN, proxy and Tor'), fieldText('vpn_block', s.vpn_block), 'access'],
      [t('Request limit'), fieldText('rate_limit', s.rate_limit), 'limits'], [t('Browser check'), fieldText('challenge', s.challenge), 'limits'],
      [t('Uploaded files'), fieldText('upload_check', s.upload_check), 'protection'],
      [t('Personal data in responses'), fieldText('dlp', s.dlp), 'data'], [t('Client certificates'), fieldText('mtls', s.mtls), 'https'],
    ];
    const all = Object.keys(CATEGORIES).every((k) => s.protection[k] !== false);
    return h('div.cards',
      h('section.posture', { class: tone }, h('div.mark', icon(ic, 'icon-l')), h('div.grow', h('h2', t(title)), h('p', all || s.mode === 'off' ? t(text) : t(text) + ' ' + t('Some attack types are not checked.'))),
        s.mode === 'block' ? null : h('a.btn', { href: '#protection' }, t('Change'))),
      sides([
      card(t('Does everything work?'), null, null, h('ul.tasks', { style: 'margin-top:10px' }, dnsLine(ctx), serverLine(s), certLine(s))),
      selftest(s, ctx.readonly), events(s)], [
      card(t('What is switched on'), null, null, h('div.card-body', kv(rows.map(([k, v, topic]) => [k, h('a', { href: '#' + topic, style: 'white-space:pre-line' }, v)]))))]));
  },
};
