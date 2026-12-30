// Certificates: which ones exist, until when they are valid, and who renews them.
import { $, api, badge, busy, can, card, confirmDialog, empty, failed, fill, fmtDate, h, icon, kv, notice, openDialog, t, table, toast, tServer, menuButton } from './ui.js';
import { field, input, select, showErrors } from './forms.js';
import { certState, pemField, SOURCE } from './site/https.js';

const root = $('#certs'); const edit = can('operator');

function upload(domain = '') {
  const v = { cert_pem: '', key_pem: '' };
  const name = input({ value: domain, class: 'mono', placeholder: 'www.contoh.id' });
  const go = h('button.btn.btn-primary', { type: 'button', onclick: () => busy(go, async () => {
    try { await api('/api/certificates/upload', { method: 'POST', body: { domain: name.value.trim().toLowerCase(), ...v } }); dlg.close(); toast(t('The certificate is stored and in use.')); await load(); } catch (e) { showErrors(dlg.el, e); }
  }) }, t('Save'));
  const dlg = openDialog({ title: domain ? t('Replace the certificate of {name}', { name: domain }) : t('Upload a certificate'), wide: true, body: h('form.form', { onsubmit: (e) => { e.preventDefault(); go.click(); } },
    field({ label: t('Domain'), name: 'domain', control: name, help: t('For a wildcard certificate enter *.contoh.id. It then serves every site directly below it.') }),
    pemField({ label: t('Certificate'), name: 'cert_pem', placeholder: '-----BEGIN CERTIFICATE-----', help: t('Your certificate first, followed by the intermediate certificates of the issuer.'), oninput: (x) => { v.cert_pem = x; } }),
    pemField({ label: t('Private key'), name: 'key_pem', placeholder: '-----BEGIN PRIVATE KEY-----', help: t('It is stored on this server only and never shown again.'), oninput: (x) => { v.key_pem = x; } })),
  actions: [h('button.btn', { type: 'button', onclick: () => dlg.close() }, t('Cancel')), go] });
}
async function renew(c) {
  try { await api('/api/certificates/acme', { method: 'POST', body: { domain: c.domain } }); toast(t('The certificate has been requested. This takes a minute or two.')); await load(); } catch (e) { toast(e.message, { danger: true }); }
}
async function remove(c) {
  if (!await confirmDialog({ title: t('Delete the certificate of {name}?', { name: c.domain }), text: t('It is not used by any site. The certificate and its key are deleted from this server.'), danger: true, confirm: t('Delete') })) return;
  try { await api('/api/certificates/' + encodeURIComponent(c.domain), { method: 'DELETE' }); toast(t('Deleted.')); await load(); } catch (e) { toast(e.message, { danger: true }); }
}
// ---- Certificates over DNS (administrators) --------------------------------------------------
const LEGO = 'https://go-acme.github.io/lego/dns/';
const out = (href, text) => h('a', { href, target: '_blank', rel: 'noopener noreferrer' }, text);
function dnsForm(r) {
  const s = r.settings; const known = r.providers; const own = s.provider && !known.some((p) => p.code === s.provider);
  const which = select([['', t('Choose…')], ...known.map((p) => [p.code, p.name]), ['other', t('Another provider')]], { value: own ? 'other' : s.provider });
  const code = input({ value: own ? s.provider : '', class: 'mono', placeholder: 'netcup' }); const box = h('div.form'); let rows = [];
  const secret = (stored) => input({ type: 'password', autocomplete: 'new-password', placeholder: stored ? t('Stored. Leave empty to keep it.') : '' });
  // One free value: name and content. Removing a stored one is only sent with Save.
  const free = (name = '', stored = false) => {
    const n = input({ value: name, class: 'mono', readonly: stored, placeholder: 'PROVIDER_TOKEN' }); const v = secret(stored); const row = { name: () => n.value.trim(), value: v, stored, gone: false };
    row.el = h('div.fields', field({ label: t('Name'), control: n }), field({ label: t('Value'), name: 'values.' + name, control: v }), h('div', { style: 'align-self:end;padding-bottom:3px' }, h('button.btn.btn-s', { type: 'button', onclick: () => { row.gone = true; row.el.remove(); } }, icon('trash'), t('Remove'))));
    n.addEventListener('input', () => { v.dataset.field = 'values.' + n.value.trim(); }); return row;
  };
  function draw() {
    const p = known.find((x) => x.code === which.value); const here = s.provider === (p ? p.code : code.value.trim()); const has = (n) => here && s.set.includes(n);
    if (!which.value) { rows = []; fill(box); return; }
    const fixed = (p ? p.values : []).filter((v) => !(v.optional && has(v.name))).map((v) => { const c = secret(has(v.name)); return { name: () => v.name, value: c, stored: has(v.name), el: field({ label: h('span.mono', v.name), name: 'values.' + v.name, control: c, optional: v.optional }) }; });
    const more = s.set.filter((n) => here && !fixed.some((x) => x.name() === n)).map((n) => free(n, true)); rows = [...fixed, ...more]; const list = h('div.form', more.map((x) => x.el));
    if (!p && !more.length) { const first = free(); rows.push(first); list.append(first.el); }
    fill(box, p ? h('div.fields', { style: 'grid-template-columns:repeat(auto-fit,minmax(min(100%,300px),1fr))' }, fixed.map((x) => x.el)) : field({ label: t('Code of the provider'), name: 'provider', control: code, help: t('The code from the list of lego, the program that requests the certificates.') }),
      h('p.small.muted', t('These are the names that lego uses for this provider.'), ' ', out(LEGO + (p ? p.code + '/' : ''), p ? t('What they mean and where to get them') : t('All providers and their names'))), list,
      h('div', h('button.btn.btn-s', { type: 'button', onclick: () => { const x = free(); rows.push(x); list.append(x.el); x.el.querySelector('input').focus(); } }, icon('plus'), t('Add a value'))));
  }
  which.addEventListener('change', draw); draw();
  const save = h('button.btn.btn-primary', { type: 'button', onclick: () => busy(save, async () => {
    const provider = which.value === 'other' ? code.value.trim() : which.value; const values = {};
    for (const x of rows) { const n = x.name(); if (x.gone) { if (x.stored) values[n] = null; } else if (n) values[n] = x.value.value; }
    try {
      const a = await api('/api/certificates/dns', { method: 'PUT', body: { provider, values } }); dlg.close();
      if (a.warnings.length) openDialog({ title: t('Saved, with a remark'), body: h('div.stack', a.warnings.map((w) => notice(tServer(w), 'warn'))) }); else toast(t('Saved. Certificates that are missing are requested now.')); await load();
    } catch (e) { showErrors(dlg.el, e); }
  }) }, t('Save'));
  const dlg = openDialog({ title: t('Certificates over DNS'), wide: true, body: h('form.form', { onsubmit: (e) => { e.preventDefault(); save.click(); } },
    h('p', t('Choose where the DNS records of your domains are kept. That is often the company where you bought the domain, or Cloudflare.')), field({ label: t('DNS provider'), name: 'provider', control: which }), box,
    notice(t('Whoever has this key can change your domains. Create one that may only edit DNS records, if possible only for the domains of this WAF. It is stored on this server and never shown again.'), 'warn')),
  actions: [h('button.btn', { type: 'button', onclick: () => dlg.close() }, t('Cancel')), save] });
  which.focus();
}
function dnsCard(r) {
  const s = r.settings; const on = !!s.provider;
  const edit = h('button.btn', { type: 'button', onclick: () => dnsForm(r) }, on ? t('Change') : t('Set up'));
  const drop = on ? h('button.btn.btn-danger-quiet', { type: 'button', onclick: () => busy(drop, async () => {
    if (!await confirmDialog({ title: t('Remove the DNS provider?'), text: t('Certificates are then requested over port 80 again. Names such as *.example.com get no new certificate, and neither does a server whose port 80 is closed.'), danger: true, confirm: t('Remove') })) return;
    try { await api('/api/certificates/dns', { method: 'DELETE' }); toast(t('Removed.')); await load(); } catch (e) { toast(e.message, { danger: true }); }
  }) }, t('Remove')) : null;
  return card(t('Certificates over DNS'), t('Normally the certificate authority looks at port 80 of this server. Over DNS it looks for a short record in the DNS of your domain instead, which this WAF writes and removes by itself.'), edit, h('div.card-body.stack',
    s.error ? notice(tServer(s.error), 'danger') : null, on && s.missing.length ? notice(t('The values {names} are missing. Enter them, or certificates still go over port 80.', { names: s.missing.join(', ') }), 'warn') : null,
    r.problem && on ? notice(tServer(r.problem_text), 'warn') : null,
    on ? kv([[t('DNS provider'), s.name], [t('Stored values'), s.set.length ? h('span.mono.break', s.set.join(', ')) : t('None')]])
      : h('p.muted', t('Not set up. You need it when port 80 of this server is closed, for example at home or behind the router of an office, and for names such as *.example.com. The domain does not have to lead to this server yet.')),
    r.problems.map((p) => notice([h('b.break', t('{domain}: over DNS it did not work', { domain: p.domain })), p.hint ? h('div', tServer(p.hint)) : null, h('details', h('summary.small', { style: 'cursor:pointer' }, t('Exact message')), h('p.small.mono.break', p.error))], 'warn')),
    drop ? h('div', drop) : null));
}
const rank = (c) => (c.error ? -1000 : c.days_left == null ? 0 : c.days_left);
function row(c) {
  const used = c.used_by || []; const acme = c.source === 'acme';
  return [[h('b.break', c.domain), h('span.break', (c.names || []).filter((n) => n !== c.domain).slice(0, 4).join(', '))], [certState(c), c.error ? h('div.small', tServer(c.error)) : null],
    c.not_after ? [fmtDate(c.not_after), c.days_left > 0 ? h('div.small.muted', t('{n} days left', { n: c.days_left })) : null] : '-',
    [h('span', t(SOURCE[c.source] || SOURCE.custom)), acme && c.renewal && c.renewal.via === 'dns' ? h('div.small.muted', t('over DNS')) : null, c.issuer && !acme ? h('div.small.muted.break', c.issuer) : null, !c.shared && c.source === 'custom' && c.renewal && c.renewal.auto && c.renewal.state === 'ok' ? h('div.small.muted', t('Automatic from {date}', { date: fmtDate(c.renewal.next_attempt) })) : null],
    used.length ? used.map((s) => h('div', h('a.break', { href: '/sites/' + encodeURIComponent(s.id) + '#https' }, s.domain))) : h('span.muted', t('No site')),
    edit ? menuButton(t('Actions for {name}', { name: c.domain }), [
      acme ? { label: t('Renew now'), icon: 'refresh', onclick: () => renew(c) } : { label: t('Replace'), icon: 'upload', onclick: () => upload(c.domain) },
      used.length ? null : { label: t('Delete'), icon: 'trash', danger: true, onclick: () => remove(c) }].filter(Boolean), { iconOnly: true }) : ''];
}
async function load() {
  const [r, dns] = await Promise.all([api('/api/certificates'), can('admin') ? api('/api/certificates/dns') : null]); const all = (r.certificates || []).slice().sort((a, b) => rank(a) - rank(b));
  const staging = r.acme && r.acme.enabled && r.acme.staging;
  fill(root, r.acme && !r.acme.enabled ? notice(t('Automatic certificates are turned off in this installation. Upload your own instead.'), 'warn') : null,
    staging ? notice(t('This installation requests test certificates. Browsers do not trust them. An administrator can change this in the installation settings.'), 'warn') : null,
    (r.warnings || []).map((w) => notice(tServer(w), 'warn')),
    h('section.card', all.length ? table([t('Domain'), t('State'), t('Valid until'), t('From'), t('Used by'), ''], all.map(row)) : empty('certificate', t('No certificate yet'), t('Add a site with an automatic certificate, or upload your own.'))), dns ? dnsCard(dns) : null);
  root.removeAttribute('aria-busy');
}
const btn = $('#upload'); btn.hidden = !edit; btn.prepend(icon('upload')); btn.addEventListener('click', () => upload());
load().catch((e) => fill(root, h('section.card', failed(e, () => location.reload()))));
