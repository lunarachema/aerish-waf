// Topic "Address and server": the names of the site and the server behind it.
import { api, badge, busy, fieldError, h, icon, notice, sides, t, toggle, tServer, tx, titled } from '../ui.js';
import { check, chips, field, input, number, select, setting, textarea } from '../forms.js';
import { maintenanceCard, maintenanceRisks } from './maintenance.js';

const card = (title, text, ...body) => h('section.card', h('div.card-head', titled('h2', title, text)), h('div.card-body', body));
const NAME = /^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/i;

// Result of a connection test, in words.
export function testResult(r) {
  if (r.reachable) {
    return notice([h('b', t('The server answers.')), h('div', t('Status {code} in {ms} ms', { code: r.status || '-', ms: r.time_ms })), r.hint ? h('div', tServer(r.hint)) : null], r.hint ? 'warn' : 'ok');
  }
  return notice([h('b', t('The server does not answer.')), h('div', r.hint ? tServer(r.hint) : t('Check the address, the port and the firewall of that server.'))], 'danger');
}

export function originRow(o, { i, count, domain, changed, remove, readonly, multi }) {
  const out = h('div', { 'aria-live': 'polite' });
  const host = input({ value: o.host || '', placeholder: '10.0.0.5', class: 'mono', disabled: readonly, 'data-field': 'origins[' + i + '].host', 'aria-label': t('Server address'), oninput: () => { o.host = host.value.trim(); changed(); } });
  const port = number({ value: o.port || '', min: 1, max: 65535, disabled: readonly, 'aria-label': t('Port'), 'data-field': 'origins[' + i + '].port', style: 'max-width:110px', oninput: () => { o.port = port.value; changed(); } });
  const scheme = select([['http', 'http://'], ['https', 'https://']], { value: o.scheme || 'http', disabled: readonly, 'aria-label': t('Protocol'), onchange: () => {
    if ((o.scheme || 'http') === 'http' && port.value === '80') port.value = 443; else if (o.scheme === 'https' && port.value === '443') port.value = 80;
    o.scheme = scheme.value; o.port = port.value; changed();
  } });
  // People paste whole addresses; take them apart.
  host.addEventListener('change', () => {
    const m = host.value.trim().match(/^(?:(https?):\/\/)?(\[[^\]]+\]|[^/:]+)(?::(\d+))?(?:\/.*)?$/i);
    if (!m) return;
    if (m[1]) { scheme.value = m[1].toLowerCase(); o.scheme = scheme.value; if (!m[3]) port.value = o.scheme === 'https' ? 443 : 80; }
    if (m[3]) port.value = m[3];
    host.value = m[2]; o.host = m[2]; o.port = port.value; changed();
  });
  const test = h('button.btn', { type: 'button', onclick: () => busy(test, async () => {
    if (!host.value.trim()) { fieldError(host, t('Enter the address of the server.')); return; }
    try { out.replaceChildren(testResult(await api('/api/tools/test-origin', { method: 'POST', body: { scheme: scheme.value, host: host.value.trim(), port: Number(port.value), domain: typeof domain === 'function' ? domain() : domain } }))); } catch (e) { out.replaceChildren(notice(e.message, 'danger')); }
  }) }, icon('play'), t('Test'));
  return h('div.stack-s', h('div.row', { style: 'align-items:flex-start;flex-wrap:wrap' }, h('div.field', { style: 'flex:1 1 320px' }, h('div.input-group', scheme, host, port)), readonly ? null : test,
    count > 1 && !readonly ? h('button.icon-btn', { type: 'button', title: t('Remove'), 'aria-label': t('Remove server {n}', { n: i + 1 }), onclick: remove }, icon('trash')) : null),
  multi ? h('div.row.small', check({ label: t('Spare: only used when the others do not answer'), checked: !!o.is_backup, disabled: readonly, onchange: (v) => { o.is_backup = v; changed(); } })) : null, out);
}

// The same visitor always comes to the same server. With one server there is nothing to choose.
export function stickySetting({ draft: d, changed, readonly }) {
  return setting({ title: t('Keep a visitor on the same server'), help: t('For applications that remember the sign-in or the shopping cart only on the server that made it. The WAF sets a cookie for that. When the server fails, the visitor goes to another one.'),
    control: toggle(!!d.sticky && d.sticky.mode === 'cookie', t('Keep a visitor on the same server'), (v) => { d.sticky = v ? { mode: 'cookie' } : {}; changed(); }, readonly) });
}
// On unless somebody switched it off; only the off is stored.
export function ejectSetting({ draft: d, changed, readonly }) {
  const hc = d.health_check = d.health_check || {};
  return setting({ title: t('Leave out a server that mostly answers with errors'), help: t('When a server answers most requests with an error such as 502 or 500, visitors go to the others for a while. The last server that works is never left out.'),
    control: toggle(hc.eject_errors !== false, t('Leave out a server that mostly answers with errors'), (v) => { if (v) delete hc.eject_errors; else hc.eject_errors = false; changed(); }, readonly) });
}

export default {
  id: 'servers', icon: 'server', title: tx('Address and server'),
  fields: ['domain', 'aliases', 'origins', 'origin_options', 'health_check', 'sticky', 'maintenance'],
  risks(a, b) {
    const out = maintenanceRisks(a, b);
    if (a.domain !== b.domain) out.push(t('The site answers to {domain} from now on and no longer to {old}. A certificate for the new name is needed.', { domain: b.domain, old: a.domain }));
    if (b.origin_options && b.origin_options.tls_verify === false && !(a.origin_options && a.origin_options.tls_verify === false)) out.push(t('The WAF no longer checks whether it is really talking to your server.'));
    return out;
  },
  render(ctx) {
    const { site, draft: d, changed, redraw, readonly } = ctx; const several = d.origins.length > 1;
    const oo = d.origin_options; const hc = d.health_check;
    // An empty value means "use the standard" and is left out.
    const put = (obj, k, v) => { if (v === undefined || v === '') delete obj[k]; else obj[k] = v; changed(); };
    const domain = input({ value: d.domain, class: 'mono', disabled: readonly, oninput: () => { d.domain = domain.value.trim().toLowerCase(); changed(); } });
    const num = (obj, k, attrs) => { const el = number({ value: obj[k] === undefined ? '' : obj[k], disabled: readonly, ...attrs, oninput: () => put(obj, k, el.value === '' ? undefined : Number(el.value)) }); return el; };
    const text = (obj, k, attrs) => { const el = input({ value: obj[k] || '', disabled: readonly, class: 'mono', ...attrs, oninput: () => put(obj, k, el.value.trim()) }); return el; };
    const ca = textarea({ value: oo.ca_pem || '', class: 'mono', disabled: readonly, placeholder: '-----BEGIN CERTIFICATE-----', oninput: () => put(oo, 'ca_pem', ca.value.trim()) });
    const https = d.origins.some((o) => o.scheme === 'https');
    const status = site.origin_status || [];
    return h('div.cards',
      sides([
      card(t('Name of the site'), null, h('div.form', field({ label: t('Domain'), control: domain, name: 'domain', help: t('The name visitors type, without https://') }),
        chips({ label: t('Other names of this site'), name: 'aliases', optional: true, disabled: readonly, values: d.aliases, placeholder: 'www.' + site.domain, onchange: changed, help: t('They open the same site with the same protection. *.{domain} covers every name directly below it.', { domain: site.domain }), check: (v) => (NAME.test(v) ? '' : t('{value} is not a valid name.', { value: v })) }))),
      h('details.card', h('summary.card-head', { style: 'cursor:pointer;padding-bottom:18px' }, h('h2', t('Connection details')), badge(t('Optional'))), h('div.card-body.form',
        field({ label: t('Host name sent to the server'), name: 'origin_options.host_header', help: t('Choose the site name when your server hosts several sites or builds links itself.'), control: select([['', t('Standard')], ['site', t('Name of this site')], ['origin', t('Address of the server')]], { value: oo.host_header || '', disabled: readonly, onchange: (e) => put(oo, 'host_header', e.target.value) }) }),
        h('div.fields', field({ label: t('Wait for an answer (seconds)'), name: 'origin_options.response_timeout', control: num(oo, 'response_timeout', { min: 0, max: 3600, placeholder: '60' }), help: t('Raise it for long reports. 0 means no limit.') }), field({ label: t('Wait for a connection (seconds)'), name: 'origin_options.connect_timeout', control: num(oo, 'connect_timeout', { min: 1, max: 60, placeholder: '5' }) })),
        h('div.fields', field({ label: t('Page for the health check'), name: 'health_check.path', optional: true, control: text(hc, 'path', { placeholder: '/health' }), help: t('Opened regularly. If it fails, visitors go to another server.') }), field({ label: t('Every (seconds)'), name: 'health_check.interval', control: num(hc, 'interval', { min: 5, max: 3600, placeholder: '15' }) })),
        several || hc.eject_errors === false ? h('div', { 'data-field': 'health_check.eject_errors' }, ejectSetting(ctx)) : null,
        https ? h('div', setting({ title: t('Check the certificate of the server'), help: t('Turn off only if the server uses a certificate you made yourself and you cannot add its authority below.'), control: toggle(oo.tls_verify !== false, t('Check the certificate of the server'), (v) => put(oo, 'tls_verify', v ? undefined : false), readonly) }),
          h('div.form', field({ label: t('Name in the certificate of the server'), name: 'origin_options.server_name', optional: true, control: text(oo, 'server_name', { placeholder: d.domain }) }), field({ label: t('Your own certificate authority'), name: 'origin_options.ca_pem', optional: true, control: ca, help: t('Paste the PEM text if the certificate of the server was issued inside your organisation.') }))) : null))], [
      card(t('Server behind the WAF'), t('Where the WAF sends visitors after checking them. With several servers the load is shared.'),
        h('div.stack', { 'data-field': 'origins' }, d.origins.map((o, i) => h('div', status[i] && status[i].state === 'down' ? h('div', { style: 'margin-bottom:8px' }, badge(t('Does not answer'), 'danger', 'alert')) : null,
          originRow(o, { i, count: d.origins.length, domain: () => d.domain, changed, readonly, multi: d.origins.length > 1, remove: () => { d.origins.splice(i, 1); changed(); redraw(); } }))),
        readonly ? null : h('div', h('button.btn.btn-s', { type: 'button', onclick: () => { const last = d.origins[d.origins.length - 1] || {}; d.origins.push({ scheme: last.scheme || 'http', host: '', port: last.port || 80 }); changed(); redraw(); } }, icon('plus'), t('Add a server')))),
        several || (d.sticky && d.sticky.mode === 'cookie') ? h('div', { 'data-field': 'sticky', style: 'margin-top:18px;padding-top:12px;border-top:1px solid var(--line)' }, stickySetting(ctx)) : null),
      maintenanceCard(ctx)]));
  },
};
