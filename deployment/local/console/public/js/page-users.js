// Users: accounts, rules for signing in, company sign-in (SSO), access keys for programs.
import { $, api, badge, busy, card, confirmDialog, copyable, device, empty, fill, h, icon, menuButton, notice, openDialog, page, t, tabbed, table, timeEl, toast, toggle, fmtDate, tServer } from './ui.js';
import { check, chips, choices, field, input, ipProblem, listEditor, number, select, setting, showErrors, FormProblem } from './forms.js';

const ROLES = [
  { value: 'viewer', title: t('Viewer'), text: t('Sees events, reports and settings. Changes nothing.') },
  { value: 'operator', title: t('Operator'), text: t('Runs the sites: settings, certificates, blocked addresses.') },
  { value: 'admin', title: t('Administrator'), text: t('Everything, including users, alerts and backups.') }];
const roleName = (r) => (ROLES.find((x) => x.value === r) || { title: r }).title;
const roleSelect = (value, onchange) => select(ROLES.map((r) => [r.value, r.title]), { value: value || 'viewer', onchange });
const cancel = (dlg) => h('button.btn', { type: 'button', onclick: () => dlg().close() }, t('Cancel'));

// ---- Accounts --------------------------------------------------------------------
function policyText(p) {
  if (!p) return '';
  const parts = [t('at least {n} characters', { n: p.min_length }), p.require_upper ? t('a capital letter') : '', p.require_lower ? t('a small letter') : '', p.require_digit ? t('a number') : '', p.require_symbol ? t('a symbol') : ''].filter(Boolean);
  return t('Needed: {list}.', { list: parts.join(', ') });
}
// 16 characters without look-alikes, always with all four kinds.
function strongPassword(min = 12) {
  const sets = ['ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnpqrstuvwxyz', '23456789', '-_+=!?']; const all = sets.join('');
  const pick = (s) => { const x = new Uint32Array(1); do crypto.getRandomValues(x); while (x[0] >= 4294967296 - (4294967296 % s.length)); return s[x[0] % s.length]; };
  const out = sets.map(pick); while (out.length < Math.max(16, min)) out.push(pick(all));
  const order = crypto.getRandomValues(new Uint32Array(out.length));
  return out.map((c, i) => [order[i], c]).sort((a, b) => a[0] - b[0]).map((x) => x[1]).join('');
}
function passwordField(policy) {
  const pw = input({ type: 'text', class: 'mono', autocomplete: 'new-password', name: 'new-password' });
  const make = h('button.btn', { type: 'button', onclick: () => { pw.value = strongPassword(policy && policy.min_length); pw.dispatchEvent(new Event('input')); } }, t('Suggest one'));
  return { pw, el: field({ label: t('First password'), name: 'password', control: h('div.input-group', pw, make), help: policyText(policy) + ' ' + t('Give it to the person privately; they change it after signing in.') }) };
}
async function accounts(box) {
  const r = await api('/api/users'); const reload = () => accounts(box);
  const put = async (u, body, done) => { try { await api('/api/users/' + encodeURIComponent(u.username), { method: 'PATCH', body }); toast(done); await reload(); } catch (e) { toast(e.message, { danger: true }); } };
  const add = () => {
    const name = input({ autocomplete: 'off', placeholder: 'budi' }); const p = passwordField(r.password_policy); let role = 'viewer';
    const go = h('button.btn.btn-primary', { type: 'button', onclick: () => busy(go, async () => { try { await api('/api/users', { method: 'POST', body: { username: name.value.trim(), password: p.pw.value, role, must_change: true } }); dlg.close(); toast(t('{name} can sign in now.', { name: name.value.trim() })); await reload(); } catch (e) { showErrors(dlg.el, e); } }) }, t('Add user'));
    const dlg = openDialog({ title: t('Add a user'), wide: true, body: h('form.form', { onsubmit: (e) => { e.preventDefault(); go.click(); } }, field({ label: t('Username'), name: 'username', control: name }), p.el, choices({ legend: t('What may this person do?'), name: 'role', value: role, options: ROLES, onchange: (v) => { role = v; } })), actions: [cancel(() => dlg), go] });
    name.focus();
  };
  const changeRole = (u) => {
    let role = u.role; const go = h('button.btn.btn-primary', { type: 'button', onclick: () => { dlg.close(); if (role !== u.role) put(u, { role }, t('{name} is now: {role}. They have to sign in again.', { name: u.username, role: roleName(role) })); } }, t('Save'));
    const dlg = openDialog({ title: t('Role of {name}', { name: u.username }), wide: true, body: choices({ legend: t('What may this person do?'), value: u.role, options: ROLES, onchange: (v) => { role = v; } }), actions: [cancel(() => dlg), go] });
  };
  const reset = (u) => {
    const p = passwordField(r.password_policy);
    const go = h('button.btn.btn-primary', { type: 'button', onclick: () => busy(go, async () => { try { await api('/api/users/' + encodeURIComponent(u.username), { method: 'PATCH', body: { password: p.pw.value, must_change: true } }); dlg.close(); toast(t('New password set. All sessions of {name} have ended.', { name: u.username })); await reload(); } catch (e) { showErrors(dlg.el, e); } }) }, t('Set password'));
    const dlg = openDialog({ title: t('New password for {name}', { name: u.username }), body: p.el, actions: [cancel(() => dlg), go] });
  };
  const mfaOff = async (u) => { if (await confirmDialog({ title: t('Reset 2-step sign-in of {name}?', { name: u.username }), text: t('For someone who lost their phone. Until they set it up again, the password alone is enough. First make sure it is really them who asks.'), confirm: t('Reset'), danger: true })) await put(u, { reset_mfa: true }, t('2-step sign-in was reset.')); };
  const lock = async (u) => { if (u.disabled || await confirmDialog({ title: t('Lock the account of {name}?', { name: u.username }), text: t('They are signed out at once and cannot sign in until you unlock the account.'), confirm: t('Lock') })) await put(u, { disabled: !u.disabled }, u.disabled ? t('The account is unlocked.') : t('The account is locked.')); };
  const del = async (u) => { if (!await confirmDialog({ title: t('Delete the account of {name}?', { name: u.username }), text: t('Their entries in the audit trail stay.'), danger: true, confirm: t('Delete') })) return; try { await api('/api/users/' + encodeURIComponent(u.username), { method: 'DELETE' }); toast(t('Deleted.')); await reload(); } catch (e) { toast(e.message, { danger: true }); } };
  const rows = r.users.map((u) => { const me = u.username === (r.me || page.user); const local = !u.source || u.source === 'local'; return [[h('b', u.username, me ? h('span.muted', ' (' + t('you') + ')') : ''), u.last_login_at ? h('span', t('Last sign-in'), ' ', timeEl(u.last_login_at)) : local ? null : h('span', t('Company sign-in'))], roleName(u.role),
    u.mfa_enabled ? badge(t('On'), 'ok', 'check') : badge(t('Off'), 'warn'), u.disabled ? badge(t('Locked'), 'danger', 'lock') : u.locked_minutes ? badge(t('Too many wrong passwords'), 'warn', 'lock') : u.must_change ? badge(t('Must choose a password'), 'warn') : badge(t('Active'), 'ok'),
    me ? h('a.btn.btn-s', { href: '/security' }, t('My account')) : menuButton(t('Actions for {name}', { name: u.username }), [{ label: t('Change role'), icon: 'user', onclick: () => changeRole(u) }, local ? { label: t('Set a new password'), icon: 'key', onclick: () => reset(u) } : null, u.mfa_enabled ? { label: t('Reset 2-step sign-in'), icon: 'undo', onclick: () => mfaOff(u) } : null, u.locked_minutes ? { label: t('Allow signing in again'), icon: 'undo', onclick: () => put(u, { unlock: true }, t('{name} can sign in now.', { name: u.username })) } : null, { label: u.disabled ? t('Unlock') : t('Lock'), icon: 'lock', onclick: () => lock(u) }, u.protected ? null : { label: t('Delete'), icon: 'trash', danger: true, onclick: () => del(u) }], { iconOnly: true })]; });
  fill(box, card(t('Accounts'), t('One account per person, so the audit trail shows who did what.'), h('button.btn.btn-primary', { type: 'button', onclick: add }, icon('plus'), t('Add a user')), h('div', { style: 'margin-top:12px' }, table([t('Name'), t('Role'), t('2-step sign-in'), t('State'), ''], rows))));
}

// ---- Rules for signing in ------------------------------------------------------------
async function rules(box) {
  const [p, a, s] = await Promise.all([api('/api/password-policy'), api('/api/console-access'), api('/api/settings')]);
  const pol = { ...p.policy }; const conf = s.settings || s; const reload = () => rules(box);
  const save = async (path, body, method = 'PUT') => { try { await api(path, { method, body }); toast(t('Saved.')); await reload(); } catch (e) { showErrors(box, e); } };
  const min = number({ value: pol.min_length, min: 8, max: 128 }); const need = [['require_upper', t('A capital letter')], ['require_lower', t('A small letter')], ['require_digit', t('A number')], ['require_symbol', t('A symbol')]];
  const idle = number({ value: (conf.session || {}).idle_minutes || '', min: 5, max: 1440, placeholder: '30' });
  const mfa = toggle(conf.require_mfa, t('Everyone must use 2-step sign-in'), async (v) => { if (v && !await confirmDialog({ title: t('Require 2-step sign-in for everyone?'), text: t('Whoever does not use it yet sets it up at the next sign-in. They need an authenticator app on their phone.'), confirm: t('Require') })) { await reload(); return; } await save('/api/settings', { require_mfa: v }); });
  const allow = chips({ label: t('Allowed addresses'), name: 'ip_allowlist', optional: true, values: (a.ip_allowlist || []).slice(), check: ipProblem, placeholder: a.your_ip || '203.0.113.7', help: t('Your own address is {ip}. It has to be in the list. An empty list allows every address.', { ip: a.your_ip }) });
  const b1 = h('button.btn', { type: 'button', onclick: () => busy(b1, () => save('/api/password-policy', { policy: { ...pol, min_length: Number(min.value) } })) }, t('Save'));
  const b2 = h('button.btn', { type: 'button', onclick: () => busy(b2, () => save('/api/settings', { session: { ...(conf.session || {}), idle_minutes: Number(idle.value) || 30 } })) }, t('Save'));
  const b3 = h('button.btn', { type: 'button', onclick: () => busy(b3, () => save('/api/console-access', { ip_allowlist: allow.values() })) }, t('Save'));
  fill(box, card(t('2-step sign-in'), null, null, h('div.card-body', setting({ title: t('Everyone must use 2-step sign-in'), help: t('A code from the phone in addition to the password. The strongest protection against stolen passwords.'), control: mfa }))),
    card(t('Passwords'), t('Applies to new passwords. Very common passwords are always refused.'), null, h('div.card-body.form', field({ label: t('At least this many characters'), name: 'min_length', control: min }), h('fieldset', h('legend', t('Must also contain')), h('div.stack-s', need.map(([k, l]) => check({ label: l, checked: !!pol[k], onchange: (v) => { pol[k] = v; } })))), h('div', b1))),
    card(t('Signed out by itself'), t('Protects an unattended screen.'), null, h('div.card-body.form', field({ label: t('After this many minutes without use'), name: 'session.idle_minutes', control: idle }), h('div', b2))),
    card(t('Where the Console can be opened from'), t('For example only from the office network. The protected sites are not affected.'), null, h('div.card-body.form', allow, h('div', b3))));
}

// ---- Company sign-in ------------------------------------------------------------------
function roleMap(map, noun) {
  const items = Object.entries(map || {}).map(([k, v]) => ({ k, v }));
  const ed = listEditor({ items, title: (x) => x.k, sub: (x) => roleName(x.v), blank: () => ({ k: '', v: 'viewer' }), add: t('Add a group'), dialogTitle: (n) => (n ? t('Add a group') : t('Change the group')), emptyText: t('No group yet. Everybody gets what is chosen below.'),
    form: (x) => { const k = input({ value: x.k, placeholder: noun }); const v = roleSelect(x.v); return { body: h('div.form', field({ label: t('Name of the group'), control: k }), field({ label: t('Role'), control: v })), read() { if (!k.value.trim()) throw new FormProblem(k, t('Enter the name.')); return { k: k.value.trim(), v: v.value }; } }; } });
  return { el: ed.el, value: () => Object.fromEntries(items.map((x) => [x.k, x.v])) };
}
async function sso(box) {
  const r = await api('/api/sso/config'); const c = r.config; const o = c.oidc || {}; const l = c.ldap || {};
  const notes = (part) => (r.warnings || []).filter((w) => w.field.startsWith(part + '.')).map((w) => notice(tServer(w), 'warn'));
  const everybodyElse = (value) => select([['none', t('No access')], ...ROLES.map((x) => [x.value, x.title])], { value: value || 'none' });
  const txt = (v, ph, extra = {}) => input({ value: v || '', placeholder: ph, class: 'mono', ...extra });
  const f = { issuer: txt(o.issuer, 'https://login.contoh.id/realms/kantor'), client_id: txt(o.client_id, 'aerish-console'), secret: txt('', o.client_secret_set ? t('Stored. Leave empty to keep it.') : '', { type: 'password', autocomplete: 'new-password' }), redirect: txt(o.redirect_uri, location.origin + '/auth/sso/callback'), claim: txt(o.role_claim || 'groups', 'groups'), domains: txt((o.allowed_domains || []).join(', '), 'kantor.example.id'), url: txt(l.url, 'ldaps://dc1.kantor.local:636'), dn: txt(l.bind_dn_template, 'uid=%s,ou=people,dc=kantor,dc=local'), base: txt(l.base_dn, 'dc=kantor,dc=local'), attr: txt(l.role_attribute, 'memberOf') };
  const om = roleMap(o.role_map, 'waf-admin'); const lm = roleMap(l.role_map, 'cn=waf-admin,ou=groups,dc=kantor,dc=local'); const od = everybodyElse(o.default_role); const ld = everybodyElse(l.default_role);
  let startTls = !!l.start_tls; let verify = l.tls_reject_unauthorized !== false;
  const send = async (body) => { try { await api('/api/sso/config', { method: 'PUT', body }); toast(t('Saved. Try it in a private window before you sign out here.')); await sso(box); } catch (e) { showErrors(box, e); } };
  const oidc = (enabled) => ({ oidc: { enabled, issuer: f.issuer.value.trim(), client_id: f.client_id.value.trim(), ...(f.secret.value ? { client_secret: f.secret.value } : {}), redirect_uri: f.redirect.value.trim() || f.redirect.placeholder, role_claim: f.claim.value.trim() || 'groups', role_map: om.value(), default_role: od.value, allowed_domains: f.domains.value } });
  const ldap = (enabled) => ({ ldap: { enabled, url: f.url.value.trim(), bind_dn_template: f.dn.value.trim(), base_dn: f.base.value.trim(), start_tls: startTls, tls_reject_unauthorized: verify, role_attribute: f.attr.value.trim(), role_map: lm.value(), default_role: ld.value } });
  const buttons = (on, make) => { const a = h('button.btn.btn-primary', { type: 'button', onclick: () => busy(a, () => send(make(true))) }, on ? t('Save') : t('Save and turn on')); const b = on ? h('button.btn', { type: 'button', onclick: () => busy(b, () => send(make(false))) }, t('Turn off')) : null; return h('div.row', a, b); };
  const plain = () => /^ldap:/i.test(f.url.value.trim()) && !startTls;
  const warn = h('div'); const see = () => fill(warn, plain() ? notice(t('Passwords would travel unprotected. Use ldaps:// or turn on STARTTLS.'), 'warn') : null); f.url.addEventListener('input', see); see();
  fill(box, notice(t('With company sign-in people use the account they already have. The accounts here keep working, so you are never locked out.')),
    card(t('OpenID Connect'), t('For Google Workspace, Microsoft Entra ID, Keycloak and similar services.'), badge(o.enabled ? t('On') : t('Off'), o.enabled ? 'ok' : ''), h('div.card-body.form', notes('oidc'), field({ label: t('Address of the service (issuer)'), name: 'oidc.issuer', control: f.issuer }), h('div.fields', field({ label: 'Client ID', name: 'oidc.client_id', control: f.client_id }), field({ label: 'Client secret', name: 'oidc.client_secret', control: f.secret })), field({ label: t('Return address'), name: 'oidc.redirect_uri', control: f.redirect, help: t('Enter exactly this address at the service.') }),
      h('details', h('summary', { style: 'cursor:pointer' }, t('Roles')), h('div.form', { style: 'margin-top:14px' }, field({ label: t('Field with the groups of a person'), name: 'oidc.role_claim', control: f.claim }), h('div', { 'data-field': 'oidc.role_map' }, om.el), field({ label: t('Role of everybody else'), name: 'oidc.default_role', control: od }), field({ label: t('Only these e-mail domains'), name: 'oidc.allowed_domains', control: f.domains, optional: true, help: t('Needed for a service where anybody can get an account, such as Google. The service has to confirm the e-mail address.') }))), buttons(o.enabled, oidc))),
    card('LDAP / Active Directory', t('Checks name and password against the directory of your organisation.'), badge(l.enabled ? t('On') : t('Off'), l.enabled ? 'ok' : ''), h('div.card-body.form', notes('ldap'), field({ label: t('Address of the directory'), name: 'ldap.url', control: f.url }), warn, field({ label: t('Name of a person in the directory'), name: 'ldap.bind_dn_template', control: f.dn, help: t('%s is replaced by the name typed at sign-in.') }), field({ label: t('Where to search'), name: 'ldap.base_dn', control: f.base, optional: true }),
      check({ label: t('Encrypt with STARTTLS'), checked: startTls, onchange: (v) => { startTls = v; see(); } }), check({ label: t('Check the certificate of the directory'), help: t('Leave this on. Without it somebody in the network could read the passwords.'), checked: verify, onchange: (v) => { verify = v; } }),
      h('details', h('summary', { style: 'cursor:pointer' }, t('Roles')), h('div.form', { style: 'margin-top:14px' }, field({ label: t('Field with the groups of a person'), name: 'ldap.role_attribute', control: f.attr, optional: true, help: t('Usually memberOf. When it is empty, groups give nobody a role.') }), h('div', { 'data-field': 'ldap.role_map' }, lm.el), field({ label: t('Role of everybody else'), name: 'ldap.default_role', control: ld }))), buttons(l.enabled, ldap))));
}

// ---- Access keys and sessions ---------------------------------------------------------
async function tokens(box) {
  const r = await api('/api/tokens'); const reload = () => tokens(box);
  const add = () => {
    const name = input({ placeholder: t('For example: monitoring server') }); const role = roleSelect('viewer'); const ttl = select([['30', t('30 days')], ['90', t('90 days')], ['365', t('1 year')], ['0', t('For good')]], { value: '90' });
    const go = h('button.btn.btn-primary', { type: 'button', onclick: () => busy(go, async () => { try {
      const x = await api('/api/tokens', { method: 'POST', body: { name: name.value.trim(), role: role.value, ttl_days: Number(ttl.value) } }); dlg.close();
      const show = openDialog({ title: t('Copy the key now'), dismissible: false, body: h('div.stack', h('p', t('It is shown only this once. Keep it like a password.')), copyable(x.token, t('Access key')), h('p.small.muted', t('Programs send it like this:')), copyable('Authorization: Bearer ' + x.token)), actions: [h('button.btn.btn-primary', { type: 'button', onclick: () => show.close() }, t('I have stored it'))] });
      await reload(); } catch (e) { showErrors(dlg.el, e); } }) }, t('Create key'));
    const dlg = openDialog({ title: t('New access key'), body: h('div.form', field({ label: t('Name'), name: 'name', control: name }), field({ label: t('May do as much as'), name: 'role', control: role, help: t('Choose Viewer unless the program has to change something.') }), field({ label: t('Valid for'), name: 'ttl_days', control: ttl })), actions: [cancel(() => dlg), go] }); name.focus();
  };
  const revoke = async (x) => { if (!await confirmDialog({ title: t('Delete the key "{name}"?', { name: x.name }), text: t('Programs that use it lose access at once.'), danger: true, confirm: t('Delete') })) return; try { await api('/api/tokens/' + encodeURIComponent(x.id), { method: 'DELETE' }); toast(t('Deleted.')); await reload(); } catch (e) { toast(e.message, { danger: true }); } };
  fill(box, card(t('Access keys for programs'), t('For scripts and other systems that use the API of this Console.'), h('button.btn.btn-primary', { type: 'button', onclick: add }, icon('plus'), t('New key')), h('div', { style: 'margin-top:12px' }, r.tokens.length ? table([t('Name'), t('Role'), t('Last used'), t('Valid until'), ''], r.tokens.map((x) => [h('b', x.name), roleName(x.role), x.last_used_at ? timeEl(x.last_used_at) : t('Never'), x.expired ? badge(t('Expired'), 'danger') : x.expires_at ? fmtDate(x.expires_at) : t('For good'), h('button.btn.btn-s', { type: 'button', onclick: () => revoke(x) }, t('Delete'))])) : empty('key', t('No key yet'), t('People sign in with their account and do not need one.')))));
}
async function sessions(box) {
  const r = await api('/api/sessions');
  const end = async (x) => { if (!await confirmDialog({ title: t('Sign out {name}?', { name: x.user }), text: t('They have to sign in again on that device.'), confirm: t('Sign out') })) return; try { await api('/api/sessions/' + encodeURIComponent(x.jti), { method: 'DELETE' }); toast(t('Signed out.')); await sessions(box); } catch (e) { toast(e.message, { danger: true }); } };
  fill(box, card(t('Who is signed in'), null, null, h('div', { style: 'margin-top:12px' }, table([t('Name'), t('Device'), t('Address'), t('Last active'), ''], r.sessions.map((x) => [h('b', x.user), device(x.ua), h('span.mono', x.ip || '-'), timeEl(x.last_seen_at || x.created_at), x.jti === r.current_jti ? badge(t('This device'), 'ok') : h('button.btn.btn-s', { type: 'button', onclick: () => end(x) }, t('Sign out'))])))));
}
tabbed($('#users'), [{ id: 'accounts', icon: 'users', title: t('Accounts'), render: accounts }, { id: 'rules', icon: 'lock', title: t('Rules for signing in'), render: rules }, { id: 'sso', icon: 'link', title: t('Company sign-in (SSO)'), render: sso }, { id: 'keys', icon: 'key', title: t('Access keys'), render: tokens }, { id: 'sessions', icon: 'display', title: t('Who is signed in'), render: sessions }]);
