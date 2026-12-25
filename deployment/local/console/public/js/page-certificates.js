// Certificates: which ones exist, until when they are valid, and who renews them.
import { $, api, badge, busy, can, confirmDialog, empty, failed, fill, fmtDate, h, icon, notice, openDialog, t, table, toast, tServer, menuButton } from './ui.js';
import { field, input, showErrors } from './forms.js';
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
const rank = (c) => (c.error ? -1000 : c.days_left == null ? 0 : c.days_left);
function row(c) {
  const used = c.used_by || []; const acme = c.source === 'acme';
  return [[h('b.break', c.domain), h('span.break', (c.names || []).filter((n) => n !== c.domain).slice(0, 4).join(', '))], [certState(c), c.error ? h('div.small', tServer(c.error)) : null],
    c.not_after ? [fmtDate(c.not_after), c.days_left > 0 ? h('div.small.muted', t('{n} days left', { n: c.days_left })) : null] : '-',
    [h('span', t(SOURCE[c.source] || SOURCE.custom)), c.issuer && !acme ? h('div.small.muted.break', c.issuer) : null],
    used.length ? used.map((s) => h('div', h('a.break', { href: '/sites/' + encodeURIComponent(s.id) + '#https' }, s.domain))) : h('span.muted', t('No site')),
    edit ? menuButton(t('Actions for {name}', { name: c.domain }), [
      acme ? { label: t('Renew now'), icon: 'refresh', onclick: () => renew(c) } : { label: t('Replace'), icon: 'upload', onclick: () => upload(c.domain) },
      used.length ? null : { label: t('Delete'), icon: 'trash', danger: true, onclick: () => remove(c) }].filter(Boolean), { iconOnly: true }) : ''];
}
async function load() {
  const r = await api('/api/certificates'); const all = (r.certificates || []).slice().sort((a, b) => rank(a) - rank(b));
  const staging = r.acme && r.acme.enabled && r.acme.staging;
  fill(root, r.acme && !r.acme.enabled ? notice(t('Automatic certificates are turned off in this installation. Upload your own instead.'), 'warn') : null,
    staging ? notice(t('This installation requests test certificates. Browsers do not trust them. An administrator can change this in the installation settings.'), 'warn') : null,
    (r.warnings || []).map((w) => notice(tServer(w), 'warn')),
    h('section.card', all.length ? table([t('Domain'), t('State'), t('Valid until'), t('From'), t('Used by'), ''], all.map(row)) : empty('certificate', t('No certificate yet'), t('Add a site with an automatic certificate, or upload your own.'))));
  root.removeAttribute('aria-busy');
}
const btn = $('#upload'); btn.hidden = !edit; btn.prepend(icon('upload')); btn.addEventListener('click', () => upload());
load().catch((e) => fill(root, h('section.card', failed(e, () => location.reload()))));
