// Topic "Attack protection": what is checked, how strictly, and what happens then.
import { h, notice, sides, t, toggle, tServer, tx, titled } from '../ui.js';
import { choices, field, listEditor, multiSelect, number, setting } from '../forms.js';
import { exceptionForm } from './exceptions.js';
import { CATEGORIES, exceptionText, groupExceptions, kindName } from './fields.js';

const card = (title, text, ...body) => h('section.card', h('div.card-head', titled('h2', title, text)), h('div.card-body', body));

const expired = (x) => x.enabled === false || (x.expires_at && new Date(x.expires_at) < new Date());

const TYPES = { [t('Pictures')]: 'jpg jpeg png gif webp svg heic bmp', [t('Documents')]: 'pdf doc docx xls xlsx ppt pptx odt ods txt csv', [t('Sound and video')]: 'mp3 m4a wav mp4 mov webm', [t('Archives')]: 'zip rar 7z gz' };
const FILE_TYPES = Object.entries(TYPES).flatMap(([group, list]) => list.split(' ').map((x) => ({ value: x, label: x, group })));
const fileType = (v) => { const x = v.toLowerCase().replace(/^\*?\./, ''); return /^[a-z0-9]{1,10}$/.test(x) ? { value: x, label: x } : null; };

// Messages inside a WebSocket, after the connection was opened.
export function websocketCard({ draft: d, changed, redraw, readonly }) {
  const x = d.websocket = d.websocket || {};
  const size = number({ value: x.max_message_kb ?? '', min: 1, max: 4096, placeholder: '64', disabled: readonly, oninput: () => { if (size.value === '') delete x.max_message_kb; else x.max_message_kb = Number(size.value); changed(); } });
  const block = x.mode === 'block';
  return card(t('Messages in WebSockets'), t('Chats, live lists and games send their messages through a connection that stays open. Without this only the opening of the connection is checked.'),
    choices({ name: 'websocket.mode', legend: t('What happens to an attack in a message?'), value: x.mode || 'off', disabled: readonly, onchange: (v) => { if (v === 'off') delete x.mode; else x.mode = v; changed(); redraw(); }, options: [
      { value: 'off', title: t('Off'), text: t('Messages are passed on without a look.') },
      { value: 'monitor', title: t('Watch only'), text: t('Recorded but let through. Start here.') },
      { value: 'block', title: t('Block'), text: t('The connection is closed and the attack recorded.') }] }),
    x.mode === 'monitor' || block ? h('div.form', { style: 'margin-top:16px' },
      d.mode === 'off' ? notice(t('Nothing is checked at the moment, because the protection mode of this site is off.'), 'warn') : null,
      h('p.help', t('For terminals, database consoles and code editors in the browser stay with watching only: what people type there looks like an attack.')),
      field({ label: t('Largest message checked (KB)'), name: 'websocket.max_message_kb', optional: true, control: size, help: block ? t('A larger message closes the connection.') : t('A larger message is passed on without a check.') })) : null);
}
export function websocketRisks(a, b) {
  const x = b.websocket || {}; const y = a.websocket || {};
  if (x.mode !== 'block' || y.mode === 'block' || b.mode === 'off') return [];
  return [t('A WebSocket with a message that looks like an attack is closed from now on, and so is one with a message over {n} KB. Look at the recorded events first.', { n: x.max_message_kb || 64 })];
}

export default {
  id: 'protection', icon: 'shield', title: tx('Attack protection'),
  fields: ['mode', 'policy', 'protection', 'semantic', 'upload_check', 'websocket', 'rule_exceptions'],
  risks(a, b) {
    const out = [];
    if (a.mode === 'block' && b.mode === 'monitor') out.push(t('Attacks on this site are only recorded from now on. They reach your server.'));
    if (a.mode !== 'off' && b.mode === 'off') out.push(t('Attacks on this site are no longer noticed or stopped.'));
    if (a.mode !== 'block' && b.mode === 'block') out.push(t('Suspicious requests are refused from now on. Look at the recorded events first: a normal visitor may be among them.'));
    if (b.mode === 'block' && a.policy !== 'strict' && b.policy === 'strict') out.push(t('Strict protection may also refuse unusual but harmless requests. Watch the events for a few days.'));
    const quiet = Object.keys(CATEGORIES).filter((k) => (a.protection || {})[k] !== false && (b.protection || {})[k] === false).map((k) => t(CATEGORIES[k][0]));
    if (quiet.length && b.mode !== 'off') out.push(t('These attacks are no longer noticed or stopped: {list}', { list: quiet.join(', ') }));
    const ua = a.upload_check || {}; const ub = b.upload_check || {};
    if (ub.mode === 'block' && ua.mode !== 'block') out.push(t('Uploads whose content does not fit their name are refused from now on. Look at the recorded events first.'));
    if (ub.mode === 'block' && ub.allow && ub.allow.length && JSON.stringify(ua.allow) !== JSON.stringify(ub.allow)) out.push(t('Only these file types can still be uploaded: {list}', { list: ub.allow.join(', ') }));
    const seen = new Set((a.rule_exceptions || []).map((x) => JSON.stringify(x)));
    for (const x of groupExceptions((b.rule_exceptions || []).filter((y) => !seen.has(JSON.stringify(y)) && !y.scoped && !expired(y)))) out.push(t('"{name}" is no longer noticed anywhere on this site.', { name: kindName(x.rule_ids) }));
    return out.concat(websocketRisks(a, b));
  },
  render(ctx) {
    const { draft: d, changed, redraw, readonly } = ctx;
    const up = d.upload_check;
    const set = (k) => (v) => { d[k] = v; changed(); };
    const list = listEditor({
      items: groupExceptions(d.rule_exceptions), disabled: readonly, form: exceptionForm, blank: () => ({ rule_ids: [], scoped: true }),
      onchange: (groups) => { d.rule_exceptions = groups.flatMap(({ rule_ids: ids, key: _, active: __, ...rest }) => ids.map((id) => ({ ...rest, rule_id: id }))); changed(); }, off: expired,
      title: (x) => exceptionText(x), sub: (x) => (x.reason ? tServer(x.reason) : t('No reason given')),
      add: t('Add an exception'), emptyText: t('There are none. The quickest way to add one is from an event that was blocked by mistake.'),
      dialogTitle: (isNew) => (isNew ? t('Add an exception') : t('Change the exception')),
    });
    return h('div.cards',
      sides([
      card(t('What happens to an attack?'), null, choices({ name: 'mode', legend: t('Protection mode'), value: d.mode, disabled: readonly, onchange: set('mode'), options: [
        { value: 'block', title: t('Block'), text: t('The attack is refused and recorded. For everyday use.') },
        { value: 'monitor', title: t('Watch only'), text: t('The attack is recorded but let through. Good for the first days. Your own lists and limits still block.') },
        { value: 'off', title: t('Off'), text: t('Nothing is checked for attacks. Your own lists and limits still apply.') }] })),
      card(t('How strict?'), null, choices({ name: 'policy', legend: t('Strictness'), value: d.policy, disabled: readonly, onchange: set('policy'), options: [
        { value: 'basic', title: t('Basic'), text: t('Stops clear attacks only. For old applications that are easily disturbed.') },
        { value: 'standard', title: t('Standard'), text: t('Fits almost every site.') },
        { value: 'strict', title: t('Strict'), text: t('Stops at the slightest suspicion. For payment and sensitive data; expect to add a few exceptions.') }] })),
      card(t('Uploaded files'), t('Looks at the content of a file instead of trusting its name: a disk image, a program or a script that calls itself photo.jpg is recognised, also when it is sent as base64 in JSON or a form.'),
        choices({ name: 'upload_check.mode', legend: t('What happens to a disguised or dangerous file?'), value: up.mode || 'off', disabled: readonly, onchange: (v) => { up.mode = v; changed(); redraw(); }, options: [
          { value: 'off', title: t('Off'), text: t('Files are not checked in this way. Hidden server programs such as PHP are still found.') },
          { value: 'monitor', title: t('Watch only'), text: t('Recorded but let through. Start here.') },
          { value: 'block', title: t('Block'), text: t('The upload is refused and recorded.') }] }),
        up.mode && up.mode !== 'off' ? h('div.form', { style: 'margin-top:16px' },
          multiSelect({ label: t('Allowed file types'), name: 'upload_check.allow', values: up.allow || [], optional: true, disabled: readonly, placeholder: t('Every type'), options: FILE_TYPES, custom: fileType, help: t('Leave empty to allow every type that is what it says it is, except programs.'), onchange: (list) => { if (list.length) up.allow = list; else delete up.allow; changed(); } }),
          h('label.check', h('input', { type: 'checkbox', checked: !!up.block_archives, disabled: readonly, onchange: (e) => { if (e.target.checked) up.block_archives = true; else delete up.block_archives; changed(); } }), h('span', t('Refuse archives and disk images too'), h('span.help', t('For example zip, rar and iso, even with their correct name.'))))) : null),
      websocketCard(ctx)], [
      card(t('Attack types'), t('Leave everything on unless a type keeps stopping normal visitors.'),
        h('div', { 'data-field': 'protection' }, Object.entries(CATEGORIES).map(([k, [name, help]]) => setting({ title: t(name), help: t(help), control: toggle(d.protection[k] !== false, t(name), (v) => { d.protection[k] = v; changed(); }, readonly) })),
          setting({ title: t('Deep analysis'), help: t('Also recognises database and script injection that is disguised to slip past ordinary rules.'), control: toggle(!d.semantic || d.semantic.enabled !== false, t('Deep analysis'), (v) => { d.semantic = { ...d.semantic, enabled: v }; changed(); }, readonly) })))]),
      card(t('Exceptions'), t('Rules that stay quiet for a part of this site because they stopped something harmless.'), h('div', { 'data-field': 'rule_exceptions' }, list.el)));
  },
};
