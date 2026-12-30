// Add a site in three steps, in a dialog: address, kind of application, connect the domain.
// Everything else has a sensible standard and can be changed later on the site page.
import { $, api, busy, clearErrors, confirmDialog, copyable, fieldError, fill, guardUnsaved, h, hint, icon, notice, openDialog, t, toast, tServer } from '../ui.js';
import { choices, chips, field, input, showErrors } from '../forms.js';
import { originRow } from './servers.js';
import { tryOutPart } from './try-out.js';

const dirty = guardUnsaved();
const NAME = /^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/i;
const blank = () => ({ domain: '', aliases: [], origins: [{ scheme: 'http', host: '', port: 80 }], preset: 'generic', tls: 'automatic', mode: 'monitor', policy: 'standard' });
let draft = blank(); let root = null; let feet = null; let leave = () => {};
let presets = [{ id: 'generic', name: 'Any application', description: 'Good defaults for every kind of site.', changes: [] }];
let step = 0; let created = null;
const STEPS = [t('Address'), t('Protection'), t('Connect the domain')];

const steps = () => h('ol.wizard-steps', { 'aria-label': t('Steps') }, STEPS.map((x, i) => h('li', { class: i < step ? 'done' : '', 'aria-current': i === step ? 'step' : null }, (i + 1) + '. ' + x)));
const go = (n) => { step = n; draw(); root.parentElement.scrollTop = 0; const f = $('input', $('#step')); if (f) f.focus({ preventScroll: true }); };

function cleanDomain(v) { return v.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/[/?#].*$/, '').replace(/:\d+$/, '').replace(/\.$/, ''); }

function stepAddress() {
  const found = h('div', { 'aria-live': 'polite' });
  const domain = input({ value: draft.domain, class: 'mono', placeholder: 'www.contoh.id', inputmode: 'url', oninput: () => { draft.domain = cleanDomain(domain.value); dirty.set(!!draft.domain); found.replaceChildren(); } });
  domain.addEventListener('change', async () => {
    domain.value = draft.domain = cleanDomain(domain.value);
    if (!NAME.test(draft.domain)) return;
    try {
      const r = await api('/api/tools/check-domain', { method: 'POST', body: { domain: draft.domain }, background: true });
      if (r.existing_site) fill(found, notice(t('This domain is already protected here.'), 'warn', h('a.btn.btn-s', { href: '/sites/' + encodeURIComponent(r.existing_site.id || r.existing_site) }, t('Open site'))));
      else if (r.hint) fill(found, notice(tServer(r.hint)));
    } catch (_) { /* only a convenience: the server checks again when saving */ }
  });
  const servers = h('div.stack', { 'data-field': 'origins' });
  const drawServers = () => fill(servers, draft.origins.map((o, i) => originRow(o, { i, count: draft.origins.length, domain: () => draft.domain, changed: () => dirty.set(true), remove: () => { draft.origins.splice(i, 1); drawServers(); }, readonly: false, multi: draft.origins.length > 1 })));
  drawServers();
  const form = h('form.form', { novalidate: true, onsubmit: (e) => {
    e.preventDefault(); clearErrors(e.target);
    if (!NAME.test(draft.domain)) { fieldError(domain, t('Enter a domain such as www.contoh.id, without https://')); domain.focus(); return; }
    const i = draft.origins.findIndex((o) => !o.host || !(Number(o.port) > 0 && Number(o.port) < 65536));
    if (i >= 0) { const f = $('[data-field="origins[' + i + '].' + (draft.origins[i].host ? 'port' : 'host') + '"]', servers); fieldError(f, draft.origins[i].host ? t('Enter a port between 1 and 65535.') : t('Enter the address of the server.')); f.focus(); return; }
    go(1);
  } },
    field({ label: t('Domain'), name: 'domain', control: domain, help: t('The name visitors type, without https://') }), found,
    chips({ label: t('Other names of this site'), name: 'aliases', optional: true, values: draft.aliases, placeholder: 'contoh.id', help: t('They open the same site with the same protection.'), check: (v) => (NAME.test(v) ? '' : t('{value} is not a valid name.', { value: v })) }),
    h('fieldset', { 'aria-label': t('Server behind the WAF') }, h('div.label-row', { style: 'margin-bottom:6px' }, h('b.small', t('Server behind the WAF')), hint(t('Where the site runs today. The WAF passes checked visitors on to it.'), t('Server behind the WAF'))), servers),
    h('button', { type: 'submit', hidden: true }));
  return [form, [h('button.btn', { type: 'button', onclick: () => leave() }, t('Cancel')), h('button.btn.btn-primary', { type: 'button', onclick: () => form.requestSubmit() }, t('Next'), icon('arrow-right'))]];
}

function stepProtection() {
  const info = h('div');
  const describe = () => { const p = presets.find((x) => x.id === draft.preset); fill(info, p && p.id !== 'generic' && (p.changes || []).length ? notice([h('b', t('Set for you')), h('ul', { style: 'margin:6px 0 0 18px;list-style:disc' }, p.changes.map((c) => h('li', tServer(c))))]) : null); };
  describe();
  const save = h('button.btn.btn-primary', { type: 'button', onclick: () => busy(save, async () => {
    try {
      const r = await api('/api/sites', { method: 'POST', body: { ...draft, redirect: false } });
      dirty.set(false);
      // Until now a better protected site answered for this name, so somebody else has to agree.
      if (r.pending) { created = r; leave(); toast(t('Your change waits for a second administrator. Until then the old settings stay in use.')); return; }
      created = r.site; go(2);
      if (r.engine && r.engine.checked === false) toast(t('Saved, but the WAF cannot be reached. It loads the settings as soon as it runs again.'), { danger: true });
    } catch (e) {
      const f = (e.body && (e.body.field || ((e.body.errors || [])[0] || {}).field)) || '';
      if (/^(domain|aliases|origins)/.test(f)) go(0);
      showErrors($('#step'), e);
    }
  }) }, t('Add the site'));
  return [h('div.form',
    choices({ legend: t('What runs on this site?'), name: 'preset', value: draft.preset, onchange: (v) => { draft.preset = v; describe(); }, options: presets.map((p) => ({ value: p.id, title: tServer(p.name), text: tServer(p.description) })) }), info,
    choices({ legend: t('How should it start?'), name: 'mode', value: draft.mode, onchange: (v) => { draft.mode = v; }, options: [
      { value: 'monitor', title: t('Watch first'), text: t('Recommended. Attacks are recorded for a few days, nobody is blocked. Then you switch to blocking.') },
      { value: 'block', title: t('Block at once'), text: t('For a new site without visitors, or while it is being attacked.') }] }),
    choices({ legend: t('Certificate for HTTPS'), name: 'tls', value: draft.tls, onchange: (v) => { draft.tls = v; }, options: [
      { value: 'automatic', title: t('Automatic certificate'), text: t('Free from Let\'s Encrypt and renewed by itself. The domain must point to this WAF.') },
      { value: 'custom', title: t('Your own certificate'), text: t('You upload it after this. Until then a temporary one is used.') },
      { value: 'off', title: t('No HTTPS'), text: t('Only for tests or when something in front of the WAF takes care of HTTPS.') }] })),
  [h('button.btn', { type: 'button', onclick: () => go(0) }, t('Back')), save]];
}

function stepConnect() {
  const s = created; const url = '/sites/' + encodeURIComponent(s.id); const box = h('div'); const trial = h('div');
  const show = (dns) => {
    const want = [].concat((dns && dns.expected) || []); const have = [].concat((dns && dns.records) || []);
    if (dns && dns.state === 'ok') trial.replaceChildren(); else if (!trial.firstChild) fill(trial, tryOutPart(s, want));
    fill(box, dns && dns.state === 'ok' ? notice([h('b', t('The domain points to this WAF')), h('div', t('Visitors are protected from now on.'))], 'ok')
      : h('div.stack', want.length ? h('div', h('p', t('Open the DNS settings where you bought the domain and set this record:')), h('div.stack-s', { style: 'margin-top:10px' }, want.map((x) => h('div.row', h('span.badge', x.includes(':') ? 'AAAA' : /^[\d.]+$/.test(x) ? 'A' : 'CNAME'), copyable(x, t('Address')))))) : notice([h('div', t('Point the domain to the public address of this WAF.')), dns && dns.record && dns.record.text ? h('div', tServer(dns.record.text)) : null], 'warn'),
        have.length ? h('p.small.muted', t('The domain points to {list} at the moment.', { list: have.join(', ') })) : null, h('p.small.muted', t('A change can take from a few minutes to a day to be visible everywhere.'))));
  };
  show(s.dns);
  const check = h('button.btn', { type: 'button', onclick: () => busy(check, async () => { try { const r = await api('/api/sites/' + encodeURIComponent(s.id) + '/verify-dns', { method: 'POST' }); show(r.dns || (r.site && r.site.dns)); } catch (e) { toast(e.message, { danger: true }); } }) }, icon('refresh'), t('Check now'));
  return [h('div.stack', h('div.row-between', h('h3', t('{domain} was added', { domain: s.domain })), check), box,
    s.tls === 'custom' ? notice(t('Upload your certificate next.'), 'warn', h('a.btn.btn-s', { href: url + '#https' }, t('Upload a certificate'))) : null, trial),
  [h('button.btn', { type: 'button', onclick: () => leave() }, t('To the list of sites')), h('a.btn.btn-primary', { href: url }, t('Open the site settings'))]];
}
const VIEWS = [stepAddress, stepProtection, stepConnect];
function draw() { const [view, buttons] = VIEWS[step](); fill(root, steps(), h('div', { id: 'step' }, view)); fill(feet, buttons); }

// onclose(created) runs after the dialog is gone; created is the new site, the request that
// waits for approval, or null.
export function openWizard({ onclose } = {}) {
  draft = blank(); step = 0; created = null; dirty.set(false);
  root = h('div');
  const dlg = openDialog({ title: t('Add a site'), wide: true, body: root, actions: [h('span')], onclose: () => { dirty.set(false); if (onclose) onclose(created); },
    guard: async () => !dirty.get() || confirmDialog({ title: t('Stop adding this site?'), text: t('What you entered is not saved.'), confirm: t('Discard'), cancel: t('Back to the page'), danger: true }) });
  feet = $('.dialog-foot', dlg.el); leave = dlg.leave;
  go(0);
  api('/api/sites/presets').then((r) => { const list = Array.isArray(r) ? r : r.presets; if (list && list.length) { presets = list; if (step === 1 && !created) draw(); } }, () => { /* the general preset is enough */ });
}
