// Topic "HTTPS and certificate": the certificate visitors see and how strict the
// connection is. A pasted key only travels with the next save; it is never shown again.
import { api, badge, busy, confirmDialog, fmtDate, h, icon, kv, notice, sides, t, toast, toggle, tServer, tx, titled } from '../ui.js';
import { choices, field, filePick, select, setting, textarea } from '../forms.js';

const card = (title, text, ...body) => h('section.card', h('div.card-head', titled('h2', title, text)), h('div.card-body', body));
export const SOURCE = { custom: tx('Uploaded by you'), acme: tx('Let\'s Encrypt, renewed automatically'), self_signed: tx('Temporary, made by the WAF'), none: tx('None') };

export function certState(c) {
  if (!c || !c.source || c.source === 'none') return badge(t('No certificate yet'), 'warn', 'warn');
  if (c.error) return badge(t('Cannot be read'), 'danger', 'alert');
  if (c.days_left != null && c.days_left < 0) return badge(t('Expired'), 'danger', 'alert');
  if (c.covers_domain === false) return badge(t('Wrong name'), 'danger', 'alert');
  if (c.source === 'self_signed' || c.trusted === false) return badge(t('Browsers show a warning'), 'warn', 'warn');
  if (c.days_left != null && c.days_left < 15) return badge(t('Expires in {n} days', { n: c.days_left }), 'warn', 'clock');
  return badge(t('Valid'), 'ok', 'check');
}
// What the automatic request is doing, when it is not simply done.
function progress(a) {
  if (!a || a.state === 'ok') return null;
  const next = a.next_attempt ? ' ' + t('Next attempt: {date}.', { date: fmtDate(a.next_attempt) }) : '';
  const TEXT = { waiting_dns: t('The certificate is requested as soon as the domain points to this WAF.'), requesting: t('The certificate is being requested. This takes a minute or two.'), failed: (a.hint ? tServer(a.hint) : a.error ? tServer(a.error) : t('The last request did not succeed.')) + next };
  return TEXT[a.state] ? notice(TEXT[a.state], a.state === 'failed' ? 'danger' : a.state === 'waiting_dns' ? 'warn' : '') : null;
}

// An uploaded certificate on a site that is set to automatic: who looks after it from now on?
function uploadedStays(c) {
  const r = c.renewal || {};
  if (c.source !== 'custom' || !['ok', 'manual'].includes(r.state)) return null;
  return r.auto ? notice(t('You uploaded this certificate. It stays in use until {date}, then an automatic one takes its place.', { date: fmtDate(r.next_attempt) })) : r.reason ? notice(tServer(r.reason), 'warn') : null;
}

// A PEM can be pasted, chosen as a file or dropped on the field.
export function pemField({ label, help, name, placeholder, value, oninput }) {
  const area = textarea({ value, class: 'mono', rows: 5, placeholder, oninput: () => oninput(area.value.trim()) });
  const take = async (file) => {
    if (file.size > 200000) { toast(t('This file is too large for a certificate.'), { danger: true }); return; }
    area.value = await file.text(); area.dispatchEvent(new Event('input'));
  };
  area.addEventListener('dragover', (e) => e.preventDefault());
  area.addEventListener('drop', (e) => { if (e.dataTransfer.files.length) { e.preventDefault(); take(e.dataTransfer.files[0]); } });
  return h('div.stack-s', field({ label, help, name, control: area }), filePick(t('Choose a file'), '.pem,.crt,.cer,.key,.txt', take));
}

export default {
  id: 'https', icon: 'certificate', title: tx('HTTPS and certificate'),
  fields: ['tls', 'redirect', 'tls_min', 'mtls', 'cert_pem', 'key_pem'],
  risks(a, b) {
    const out = [];
    if (a.tls !== 'off' && b.tls === 'off') out.push(t('Visitors can no longer open the site with https://. Everything they send travels unprotected.'));
    if (b.redirect && !a.redirect && (!a.cert || !a.cert.source || a.cert.source === 'none' || a.cert.source === 'self_signed') && !b.cert_pem) out.push(t('Everybody is moved to https://, but there is no trusted certificate yet. Visitors would see a security warning.'));
    if (b.mtls.enabled && b.mtls.mode !== 'optional' && !(a.mtls.enabled && a.mtls.mode !== 'optional')) out.push(t('Only devices with a client certificate from your authority can open the site from now on.'));
    if (b.tls_min === '1.3' && a.tls_min !== '1.3') out.push(t('Very old browsers and devices can no longer connect.'));
    return out;
  },
  render(ctx) {
    const { site, draft: d, changed, redraw, readonly } = ctx;
    const c = site.cert || {};
    const has = c.source && c.source !== 'none';
    const fine = c.source === 'acme' && !c.error && c.covers_domain !== false && !(c.days_left < 30);
    const request = readonly || fine || site.tls !== 'automatic' ? null : h('button.btn', { type: 'button', onclick: () => busy(request, async () => {
      if (c.source === 'custom' && !await confirmDialog({ title: t('Replace the certificate you uploaded?'), text: t('As soon as the automatic certificate is there, it takes the place of yours. Your files stay on this server for 30 more days, in the folder removed-certs.'), confirm: t('Request a certificate now') })) return;
      try { await api('/api/sites/' + encodeURIComponent(site.id) + '/issue-cert', { method: 'POST' }); toast(t('The certificate has been requested. This takes a minute or two.')); await ctx.reload(); } catch (e) { toast(e.message, { danger: true }); }
    }) }, icon('refresh'), t('Request a certificate now'));
    const now = card(t('Certificate in use'), null, h('div.stack', h('div', certState(c)), c.error ? notice(tServer(c.error), 'danger') : null,
      has ? kv([[t('From'), t(SOURCE[c.source] || SOURCE.custom)], [t('Issued by'), c.issuer], [t('Valid for'), (c.names || []).join(', ')], [t('Valid until'), c.not_after ? fmtDate(c.not_after) : '']]) : null,
      progress(c.acme), site.tls === 'automatic' && d.tls === 'automatic' ? uploadedStays(c) : null, request ? h('div', request) : null));
    const own = h('div.form', { style: 'margin-top:18px' },
      has && c.source === 'custom' ? h('p.muted', t('Your certificate is stored. Fill in both fields only to replace it.')) : null,
      pemField({ label: t('Certificate'), name: 'cert_pem', value: d.cert_pem, placeholder: '-----BEGIN CERTIFICATE-----', help: t('Your certificate first, followed by the intermediate certificates of the issuer.'), oninput: (v) => { if (v) d.cert_pem = v; else delete d.cert_pem; changed(); } }),
      pemField({ label: t('Private key'), name: 'key_pem', value: d.key_pem, placeholder: '-----BEGIN PRIVATE KEY-----', help: t('It is stored on this server only and never shown again.'), oninput: (v) => { if (v) d.key_pem = v; else delete d.key_pem; changed(); } }));
    const m = d.mtls;
    const ca = textarea({ value: m.ca_pem || '', class: 'mono', rows: 5, disabled: readonly, placeholder: '-----BEGIN CERTIFICATE-----', oninput: () => { m.ca_pem = ca.value.trim(); changed(); } });
    return h('div.cards',
      sides([
      card(t('How visitors connect'), null, choices({ legend: t('HTTPS'), name: 'tls', value: d.tls || 'automatic', disabled: readonly, onchange: (v) => { d.tls = v; if (v !== 'custom') { delete d.cert_pem; delete d.key_pem; } changed(); redraw(); }, options: [
        { value: 'automatic', title: t('Automatic certificate'), text: t('Free from Let\'s Encrypt and renewed by itself. The domain must point to this WAF.') },
        { value: 'custom', title: t('Your own certificate'), text: t('For certificates you bought or that your organisation issued.') },
        { value: 'off', title: t('No HTTPS'), text: t('Only for tests or when something in front of the WAF takes care of HTTPS.') }] }),
      d.tls === 'custom' && !readonly ? own : null,
      d.tls === 'automatic' && site.tls === 'custom' && c.source === 'custom' ? h('p.muted', { style: 'margin-top:18px' }, t('The certificate you uploaded stays in use at first. After saving you see here when an automatic one takes its place.')) : null,
      d.tls === 'off' ? null : h('div', { style: 'margin-top:18px' }, setting({ title: t('Move visitors to HTTPS'), help: t('Whoever opens http:// is sent to https:// automatically.'), control: toggle(d.redirect, t('Move visitors to HTTPS'), (v) => { d.redirect = v; changed(); }, readonly) }),
        field({ label: t('Oldest TLS version'), name: 'tls_min', control: select([['1.2', t('TLS 1.2 (recommended)')], ['1.3', t('TLS 1.3 only')]].concat(['1.0', '1.1'].includes(site.tls_min) ? [[site.tls_min, t('TLS {v} (unsafe)', { v: site.tls_min })]] : []), { value: d.tls_min || '1.2', disabled: readonly, onchange: (e) => { d.tls_min = e.target.value; changed(); } }) })))], [
      site.tls === 'off' ? null : now,
      d.tls === 'off' ? null : card(t('Client certificates (mTLS)'), t('Only devices that carry a certificate from your own authority get in. For partner systems and internal applications, not for public sites.'),
        setting({ title: t('Ask for a client certificate'), control: toggle(m.enabled, t('Ask for a client certificate'), (v) => { m.enabled = v; changed(); redraw(); }, readonly),
          body: m.enabled ? h('div.form', choices({ legend: t('Visitors without a certificate'), name: 'mtls.mode', value: m.mode === 'optional' ? 'optional' : 'require', disabled: readonly, onchange: (v) => { m.mode = v; changed(); }, options: [{ value: 'require', title: t('Are refused') }, { value: 'optional', title: t('May still enter'), text: t('Your server is told whether there was a valid certificate.') }] }),
            field({ label: t('Certificate of your authority'), name: 'mtls.ca_pem', control: ca, help: t('PEM text of the authority that issued the certificates of the devices.') })) : null }))]));
  },
};
