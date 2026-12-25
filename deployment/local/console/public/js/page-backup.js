// Backup and restore: download an encrypted copy, keep automatic ones, restore step by step.
import { $, api, busy, card, confirmDialog, empty, failed, fieldError, fill, fmtBytes, fmtDateTime, h, icon, menuButton, notice, openDialog, t, table, timeEl, toast, tServer, tx } from './ui.js';
import { choices, field, filePick, input, showErrors } from './forms.js';

const root = $('#backup');

function save(blob, name) { const a = h('a', { href: URL.createObjectURL(blob), download: name }); document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 60000); }
function download() {
  const one = input({ type: 'password', autocomplete: 'new-password' }); const two = input({ type: 'password', autocomplete: 'new-password' }); let full = true;
  const secret = h('div.form', h('div.fields', field({ label: t('Password for the file'), name: 'passphrase', control: one, help: t('At least 12 characters. Without it nobody can open the file, not even we.') }), field({ label: t('Repeat it'), control: two })));
  const go = h('button.btn.btn-primary', { type: 'button', onclick: () => busy(go, async () => {
    if (full) { if (one.value.length < 12) { fieldError(one, t('Use at least 12 characters.')); one.focus(); return; } if (one.value !== two.value) { fieldError(two, t('The two entries are different.')); two.focus(); return; } }
    const r = await fetch('/api/backup/export', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(full ? { passphrase: one.value, include_secrets: true } : {}) });
    if (!r.ok) { let b = {}; try { b = await r.json(); } catch (_) { /* no details */ } fieldError(one, b.error ? tServer(b.error) : t('The Console could not complete the request (code {code}).', { code: r.status })); return; }
    const name = (/filename="([^"]+)"/.exec(r.headers.get('content-disposition') || '') || [])[1] || 'aerish-backup.json';
    save(await r.blob(), name); dlg.close(); toast(t('Downloaded. Keep the file and its password in different places.')); load();
  }) }, icon('download'), t('Download'));
  const dlg = openDialog({ title: t('Download a backup'), wide: true, body: h('div.form', choices({ legend: t('What should be in it?'), value: 'full', onchange: (v) => { full = v === 'full'; secret.hidden = !full; }, options: [
    { value: 'full', title: t('Everything, encrypted'), text: t('With accounts, certificates and keys. Enough for a new server.') }, { value: 'plain', title: t('Settings only'), text: t('Without passwords and keys. Good for comparing or for support.') }] }), secret), actions: [h('button.btn', { type: 'button', onclick: () => dlg.close() }, t('Cancel')), go] });
}
// What a restore would do, or did: sites by name, everything else in one line each.
const DONE = { restored: tx('Comes from the backup'), cleared: tx('Is emptied'), kept: tx('Stays as it is here') };
function plan(r) {
  const names = (list) => list.map((x) => x.domain || x.username || x).join(', ');
  const line = (label, list) => (list && list.length ? h('li', h('b', label + ': '), h('span.break', names(list.slice(0, 20)) + (list.length > 20 ? ', +' + (list.length - 20) : ''))) : null);
  const s = r.sites; const c = r.certificates || {}; const a = r.accounts || {};
  const parts = (r.sections || []).filter((x) => DONE[x.action]).map((x) => [h('b', tServer(x.title)), t(DONE[x.action])]);
  const lines = [line(t('New sites'), s.added), line(t('Changed sites'), s.changed), line(t('Removed sites'), s.removed), line(t('Certificates installed'), c.installed), line(t('New accounts'), a.added), line(t('Changed accounts'), a.changed), line(t('Removed accounts'), a.removed)].filter(Boolean);
  return h('div.stack', (r.attention || []).map((w) => notice(tServer(w), 'warn')), lines.length ? h('ul', { style: 'margin:0;padding-left:20px' }, lines) : null, parts.length ? table([t('Part'), t('What happens')], parts) : null, lines.length || parts.length ? null : h('p', t('Nothing would change.')));
}
function restoreSteps(send) {
  let mode = 'merge'; const out = h('div');
  const look = h('button.btn.btn-primary', { type: 'button', onclick: () => busy(look, async () => {
    try {
      const r = await send(mode, true);
      fill(out, h('div.stack', h('h3', t('This would happen')), plan(r)));
      if (!go.isConnected) look.after(go); look.className = 'btn'; look.textContent = t('Check again');
    } catch (e) { showErrors(dlg.el, e); }
  }) }, t('Check first'));
  const go = h('button.btn.btn-danger', { type: 'button', onclick: () => busy(go, async () => {
    if (!await confirmDialog({ title: t('Restore now?'), text: mode === 'replace' ? t('Everything that is not in the backup is removed. A copy of the present state is made first.') : t('A copy of the present state is made first, so you can go back.'), danger: true, confirm: t('Restore') })) return;
    try { const r = await send(mode, false); dlg.close(); load(); const todo = r.attention || []; if (todo.length) openDialog({ title: t('Restored. Something is left to do'), body: h('div.stack', todo.map((w) => notice(tServer(w), 'warn'))) }); else toast(t('Restored. The WAF is loading the settings.')); } catch (e) { showErrors(dlg.el, e); }
  }) }, t('Restore'));
  const extra = h('div.form');
  const dlg = openDialog({ title: t('Restore a backup'), wide: true, body: h('div.form', extra, choices({ legend: t('How?'), value: mode, onchange: (v) => { mode = v; fill(out); go.remove(); }, options: [{ value: 'merge', title: t('Add and update'), text: t('Sites that are only here stay.') }, { value: 'replace', title: t('Replace everything'), text: t('Afterwards everything is as in the backup.') }] }), out), actions: [h('button.btn', { type: 'button', onclick: () => dlg.close() }, t('Cancel')), look] });
  return extra;
}
async function fromFile(file) {
  let bundle; try { bundle = JSON.parse(await file.text()); } catch (_) { toast(t('This is not a backup of Aerish WAF.'), { danger: true }); return; }
  const secret = bundle.encrypted === true; const pass = input({ type: 'password', autocomplete: 'off' });
  const extra = restoreSteps((mode, dry) => api('/api/backup/import', { method: 'POST', body: { bundle, passphrase: secret ? pass.value : undefined, mode, dry_run: dry } }));
  fill(extra, h('p', t('File: {name}', { name: file.name })), secret ? field({ label: t('Password for the file'), name: 'passphrase', control: pass }) : null); if (secret) pass.focus();
}
const REASON = { daily: tx('Automatic'), auto: tx('Automatic'), manual: tx('Made by hand'), before_restore: tx('Before a restore'), 'before-restore': tx('Before a restore') };
async function load() {
  const r = await api('/api/backup/snapshots'); const all = r.snapshots || []; const last = r.last || {};
  const now = h('button.btn', { type: 'button', onclick: () => busy(now, async () => { try { await api('/api/backup/snapshots', { method: 'POST' }); toast(t('A copy was made.')); await load(); } catch (e) { toast(e.message, { danger: true }); } }) }, icon('plus'), t('Make a copy now'));
  fill(root, last.last_error ? notice([h('b', t('The last automatic copy failed.')), h('div', tServer(last.last_error))], 'danger') : null,
    h('div.grid-2', card(t('Download a backup'), t('Keep it outside this server, for example on another computer.'), null, h('div.card-body', h('button.btn.btn-primary', { type: 'button', onclick: download }, icon('download'), t('Download')), last.last_download_at ? h('p.small.muted', { style: 'margin-top:12px' }, t('Last download: {date}', { date: fmtDateTime(last.last_download_at) })) : null)),
      card(t('Restore from a file'), t('You see what would change before anything happens.'), null, h('div.card-body', filePick(t('Choose a file'), '.json,.aerish,application/json', fromFile)))),
    card(t('Automatic copies on this server'), t('Made every day. They help after a mistake, not when the server itself is lost.'), now, h('div', { style: 'margin-top:12px' }, all.length ? table([t('Made'), t('Reason'), t('Size'), ''], all.map((s) => [h('b', timeEl(s.created_at || s.at)), t(REASON[s.reason || s.kind] || REASON.auto), fmtBytes(s.size),
      menuButton(t('Actions'), [{ label: t('Restore'), icon: 'undo', onclick: () => { const extra = restoreSteps((mode, dry) => api('/api/backup/snapshots/' + encodeURIComponent(s.id) + '/restore', { method: 'POST', body: { mode, dry_run: dry } })); fill(extra, h('p', t('Copy of {date}', { date: fmtDateTime(s.created_at || s.at) }))); } }], { iconOnly: true })])) : empty('archive', t('No copy yet'), t('The first one is made tonight.')))));
  root.removeAttribute('aria-busy');
}
load().catch((e) => fill(root, h('section.card', failed(e, () => location.reload()))));
