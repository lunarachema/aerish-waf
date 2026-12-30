// Your own account: password, 2-step sign-in with recovery codes, signed-in devices.
import { $, api, badge, busy, card, confirmDialog, copyable, device, failed, fieldError, fill, h, icon, notice, openDialog, page, t, table, timeEl, toast } from './ui.js';
import { field, input, showErrors } from './forms.js';
import { qrSvg } from './qrcode.js';

const root = $('#security');
const codeInput = () => input({ inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 11, class: 'mono', placeholder: '123456', style: 'max-width:180px' });

function showCodes(codes) {
  const text = codes.join('\n'); const ok = h('button.btn.btn-primary', { type: 'button', onclick: () => { dlg.close(); load(); } }, t('I have stored them'));
  const file = h('button.btn', { type: 'button', onclick: () => { const a = h('a', { href: URL.createObjectURL(new Blob(['Aerish WAF - ' + page.user + '\n\n' + text + '\n'], { type: 'text/plain' })), download: 'aerish-recovery-codes.txt' }); a.click(); } }, icon('download'), t('Save as file'));
  const dlg = openDialog({ title: t('Your recovery codes'), dismissible: false, body: h('div.stack', h('p', t('If you lose your phone, each of these codes lets you in once. They are shown only now.')), h('pre.mono', { style: 'columns:2;padding:14px 16px;border-radius:8px;background:var(--surface-2);margin:0' }, text), copyable(text.replace(/\n/g, ' '), t('Recovery codes'))), actions: [file, ok] });
}
async function setup() {
  let s; try { s = await api('/api/mfa/setup', { method: 'POST' }); } catch (e) { toast(e.message, { danger: true }); return; }
  const code = codeInput(); const pic = h('div', { style: 'width:200px;padding:10px;background:#fff;border-radius:8px' });
  const img = h('img', { alt: t('QR code for the authenticator app'), width: 180, height: 180, src: 'data:image/svg+xml;utf8,' + encodeURIComponent(qrSvg(s.otpauth)) }); pic.append(img);
  const go = h('button.btn.btn-primary', { type: 'button', onclick: () => busy(go, async () => { try { const r = await api('/api/mfa/enable', { method: 'POST', body: { code: code.value.replace(/\s/g, '') } }); dlg.close(); showCodes(r.recovery_codes || []); } catch (e) { fieldError(code, e.message); code.focus(); } }) }, t('Turn on'));
  const dlg = openDialog({ title: t('Turn on 2-step sign-in'), wide: true, body: h('form.form', { onsubmit: (e) => { e.preventDefault(); go.click(); } }, h('p', t('1. Open an authenticator app on your phone, such as Google Authenticator, Microsoft Authenticator or Aegis, and scan this code.')), pic, h('details', h('summary.small', { style: 'cursor:pointer' }, t('Cannot scan? Enter this key by hand')), h('div', { style: 'margin-top:8px' }, copyable(s.secret, t('Key')))), field({ label: t('2. Enter the 6 numbers the app shows'), control: code })), actions: [h('button.btn', { type: 'button', onclick: () => dlg.close() }, t('Cancel')), go] });
  code.focus();
}
function withCode(title, text, action, danger, run) {
  const code = codeInput(); const go = h('button.btn', { type: 'button', class: danger ? 'btn-danger' : 'btn-primary', onclick: () => busy(go, async () => { try { await run(code.value.replace(/\s/g, ''), () => dlg.close()); } catch (e) { fieldError(code, e.message); code.focus(); } }) }, action);
  const dlg = openDialog({ title, body: h('form.form', { onsubmit: (e) => { e.preventDefault(); go.click(); } }, h('p', text), field({ label: t('Code from your authenticator app'), control: code })), actions: [h('button.btn', { type: 'button', onclick: () => dlg.close() }, t('Cancel')), go] });
  code.focus();
}
function changePassword() {
  const f = { current: input({ type: 'password', autocomplete: 'current-password' }), new: input({ type: 'password', autocomplete: 'new-password' }), again: input({ type: 'password', autocomplete: 'new-password' }) };
  const go = h('button.btn.btn-primary', { type: 'button', onclick: () => form.requestSubmit() }, t('Change password'));
  const form = h('form.form', { onsubmit: (e) => { e.preventDefault(); busy(go, async () => {
    if (f.new.value !== f.again.value) { fieldError(f.again, t('The two entries are different.')); f.again.focus(); return; }
    try { await api('/api/account/password', { method: 'POST', body: { current: f.current.value, new: f.new.value } }); toast(t('Your password was changed. Other devices were signed out.')); dlg.close(); await load(); } catch (x) { showErrors(form, x); }
  }); } }, h('input', { type: 'text', name: 'username', autocomplete: 'username', value: page.user, hidden: true }), field({ label: t('Current password'), name: 'current', control: f.current }), h('div.fields', field({ label: t('New password'), name: 'new', control: f.new, help: t('A sentence of several words is strong and easy to remember.') }), field({ label: t('Repeat it'), control: f.again })), h('button', { type: 'submit', hidden: true }));
  const dlg = openDialog({ title: t('Change password'), body: form, actions: [h('button.btn', { type: 'button', onclick: () => dlg.close() }, t('Cancel')), go] });
  f.current.focus();
}
const password = () => card(t('Password'), t('A sentence of several words is strong and easy to remember.'), null, h('div.card-body', h('button.btn', { type: 'button', onclick: changePassword }, icon('lock'), t('Change password'))));
let must = null; // what has to be done before anything else opens
async function load() {
  const [m, s, a] = await Promise.all([api('/api/mfa/status'), api('/api/account/sessions'), api('/api/account')]);
  if (must && !a.must) dispatchEvent(new Event('aerish-may-ask')); must = a.must;
  const left = m.recovery_codes_remaining; const cur = s.current_jti; const list = s.sessions || [];
  const end = async (x) => { try { await api('/api/account/sessions/' + encodeURIComponent(x.jti), { method: 'DELETE' }); toast(t('Signed out.')); load(); } catch (e) { toast(e.message, { danger: true }); } };
  const others = h('button.btn', { type: 'button', onclick: () => busy(others, async () => { if (!await confirmDialog({ title: t('Sign out all other devices?'), confirm: t('Sign out') })) return; try { await api('/api/account/sessions/revoke-others', { method: 'POST' }); toast(t('All other devices were signed out.')); load(); } catch (e) { toast(e.message, { danger: true }); } }) }, t('Sign out all others'));
  const first = a.must === 'password' ? notice([h('b', t('Choose your own password first.')), h('div', t('The present one was given to you by somebody else. Then all other pages open.'))], 'warn') : a.must === 'mfa' ? notice([h('b', t('Turn on 2-step sign-in first.')), h('div', t('Your organisation requires it. Then all other pages open.'))], 'warn') : null;
  const own = (a.account || {}).source; const pass = own && own !== 'local' ? notice(t('You sign in with your company account. Change the password there.')) : password();
  fill(root, first, a.must === 'password' ? pass : null, card(t('2-step sign-in'), t('After the password you enter a code from your phone. A stolen password alone is then useless.'), badge(m.enabled ? t('On') : t('Off'), m.enabled ? 'ok' : 'warn', m.enabled ? 'shield-check' : 'shield'), h('div.card-body.stack',
    m.enabled ? [left != null && left < 4 ? notice(t('Only {n} recovery codes are left. Make new ones.', { n: left }), 'warn') : h('p', t('{n} recovery codes are left.', { n: left == null ? '-' : left })),
      h('div.row', h('button.btn', { type: 'button', onclick: () => withCode(t('Make new recovery codes'), t('The old codes stop working.'), t('Make new codes'), false, async (code, close) => { const r = await api('/api/mfa/recovery-codes', { method: 'POST', body: { code } }); close(); showCodes(r.recovery_codes); }) }, t('New recovery codes')),
        h('button.btn.btn-danger-quiet', { type: 'button', onclick: () => withCode(t('Turn off 2-step sign-in?'), t('After that your password alone is enough to get in.'), t('Turn off'), true, async (code, close) => { await api('/api/mfa/disable', { method: 'POST', body: { code } }); close(); toast(t('2-step sign-in is off.')); load(); }) }, t('Turn off')))]
      : h('div', h('button.btn.btn-primary', { type: 'button', onclick: setup }, icon('key'), t('Turn on'))))),
  a.must === 'password' ? null : pass,
  card(t('Signed-in devices'), t('Do you see one that is not yours? Sign it out and change your password.'), list.length > 1 ? others : null, h('div', { style: 'margin-top:12px' }, table([t('Device'), t('Address'), t('Last active'), ''], list.map((x) => [h('b', device(x.ua)), h('span.mono', x.ip || '-'), timeEl(x.last_seen_at || x.created_at), x.jti === cur || x.current ? badge(t('This device'), 'ok') : h('button.btn.btn-s', { type: 'button', onclick: () => end(x) }, t('Sign out'))])))));
  root.removeAttribute('aria-busy');
}
load().catch((e) => fill(root, h('section.card', failed(e, () => location.reload()))));
