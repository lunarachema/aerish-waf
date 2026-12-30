// ---------------------------------------------------------------------------
// Form building blocks. Same rules as ui.js: DOM through h(), texts through t().
// A control that belongs to an API field carries data-field="origins[0].host"; when
// the server refuses a value, showErrors() puts the message right under that control.
// ---------------------------------------------------------------------------
import { $, $$, ApiError, busy, fieldError, h, hint, icon, openDialog, t, titled, toggle, tServer, toastError } from './ui.js';

let seq = 0;
const uid = (p) => p + '-' + (seq += 1);

// ---- Single controls ---------------------------------------------------------
export const input = (attrs = {}) => h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', ...attrs });
export const number = (attrs = {}) => h('input', { type: 'number', inputmode: 'numeric', ...attrs });
export const textarea = (attrs = {}) => { const { value, ...rest } = attrs; const el = h('textarea', { spellcheck: 'false', ...rest }); el.value = value == null ? '' : value; return el; };
// options: ['a', 'b'] or [['value', 'Label']]
export function select(options, attrs = {}) {
  const { value, ...rest } = attrs;
  const el = h('select', rest, options.map((o) => { const [v, l] = Array.isArray(o) ? o : [o, o]; return h('option', { value: v }, l); }));
  if (value !== undefined) el.value = String(value);
  return el;
}

// "How long?" in days, '' for good, as the API wants it. null says "without an end": when nothing is
// sent, the server takes its own default, or keeps the end that is there already.
export const endIn = (days) => (Number(days) ? new Date(Date.now() + days * 864e5).toISOString() : null);

// Button that opens the file chooser of the browser. onfile(file) gets the chosen file.
export function filePick(label, accept, onfile, { disabled = false } = {}) {
  const el = h('input', { type: 'file', accept, hidden: true, onchange: () => { const f = el.files[0]; el.value = ''; if (f) onfile(f); } });
  return h('div', h('button.btn.btn-s', { type: 'button', disabled, onclick: () => el.click() }, icon('upload'), label), el);
}

// Label, control, help and (later) error as one unit.
// field({ label, control, help, optional, name: 'custom_rules[0].pattern' })
export function field({ label, control, help, optional = false, name = '', cls = '' }) {
  const target = control.matches('input,select,textarea') ? control : $('input,select,textarea,button.multi', control);
  if (target) {
    if (!target.id) target.id = uid('f');
    if (name) target.dataset.field = name;
  }
  const helpId = help ? uid('help') : '';
  if (target && help) { target.dataset.help = helpId; target.setAttribute('aria-describedby', helpId); }
  return h('div.field', { class: cls }, h('div.label-row', h('label', { for: target ? target.id : null }, label, optional ? h('span.opt', ' (' + t('optional') + ')') : null), help ? hint(help, label, helpId) : null), control);
}
export function check({ label, help, checked = false, name = '', onchange, disabled = false }) {
  return h('div.check-row', h('label.check', h('input', { type: 'checkbox', checked, disabled, 'data-field': name || null, onchange: onchange ? (e) => onchange(e.target.checked) : null }), h('span', label)), help ? hint(help, label) : null);
}
// Title with its explanation behind a (?) on the left, any control on the right.
// note: a short state that has to stay in sight, for example when something was updated.
export const setting = ({ title, help, note, control, body = null }) => h('div', h('div.setting', h('div', titled('span.title', title, help), note ? h('p.help', note) : null), control), body ? h('div.setting-body', body) : null);

// Radio cards. options: [{ value, title, text, badge }]
export function choices({ legend, name, value, options, onchange, disabled = false }) {
  const group = uid('c');
  return h('fieldset', { 'data-field': name || null }, h('legend', legend), h('div.choices', options.map((o) => h('div.choice-box', h('label.choice', h('input', { type: 'radio', name: group, value: o.value, checked: o.value === value, disabled, onchange: () => onchange(o.value) }),
    h('b', o.title), o.badge || null), o.text ? hint(o.text, o.title) : null))));
}

// Several short values (addresses, names) as chips. Enter, comma, space or paste adds.
// chips({ label, values, check: (v) => '' | 'message', placeholder, onchange })
export function chips({ label, values = [], check: valid = () => '', placeholder = '', onchange = () => {}, name = '', help = '', optional = false, disabled = false }) {
  const list = h('div.chips');
  const box = input({ placeholder, disabled });
  const wrap = h('div.stack-s', box, list);
  const el = field({ label, control: wrap, help, name, optional });
  const draw = () => list.replaceChildren(...values.map((v, i) => h('span.chip', h('span.mono', v), disabled ? null : h('button', { type: 'button', 'aria-label': t('Remove {name}', { name: v }), onclick: () => { values.splice(i, 1); draw(); onchange(values); box.focus(); } }, icon('x', 'icon-s')))));
  const add = (text) => {
    const rest = [];
    for (const v of text.split(/[\s,;]+/).filter(Boolean)) {
      if (values.includes(v)) continue;
      const problem = valid(v);
      if (problem) { rest.push(v); fieldError(box, problem); } else values.push(v);
    }
    box.value = rest.join(' '); draw(); onchange(values);
  };
  box.addEventListener('keydown', (e) => {
    if ((e.key === 'Enter' || e.key === ',' || e.key === ' ') && box.value.trim()) { e.preventDefault(); add(box.value); } else if (e.key === 'Enter') e.preventDefault();
  });
  box.addEventListener('blur', () => { if (box.value.trim()) add(box.value); });
  box.addEventListener('paste', (e) => { const x = e.clipboardData.getData('text'); if (/[\s,;]/.test(x.trim())) { e.preventDefault(); add(box.value + ' ' + x); } });
  draw();
  el.values = () => values.slice();
  return el;
}

// ---- Several choices from a list ---------------------------------------------------
// multiSelect({ label, options: [{ value, label, sub, note, group, words }], values, ... })
// The list stays open while several boxes are ticked, and closes on a click outside, on
// Esc or on "Done". What was chosen before stands on top. `custom(text)` may turn a search
// text that is not on the list into an option. el.values() gives the chosen values.
export function multiSelect({ label, options, values = [], onchange = () => {}, name = '', help = '', optional = false, disabled = false, placeholder = t('Choose…'), custom = null }) {
  const id = uid('multi'); const chosen = new Set(values.map(String)); const extra = new Map();
  const find = (v) => options.find((o) => o.value === v) || extra.get(v) || (custom && custom(v)) || { value: v, label: v };
  const text = h('span.multi-text'); const count = h('span.badge', { hidden: true });
  const button = h('button.multi', { type: 'button', disabled, popovertarget: id, 'aria-haspopup': 'dialog' }, text, count, icon('chevron-down'));
  const search = h('input', { type: 'search', placeholder: t('Search'), 'aria-label': t('Search'), autocomplete: 'off' });
  const list = h('div.multi-list', { role: 'group', 'aria-label': label });
  const total = h('span.muted.small.grow');
  const clear = h('button.btn.btn-s', { type: 'button', onclick: () => { chosen.clear(); $$('input', list).forEach((i) => { i.checked = false; }); update(); } }, t('Clear'));
  const panel = h('div.multi-panel', { id, popover: 'auto' }, search, list, h('div.multi-foot', total, clear, h('button.btn.btn-s.btn-primary', { type: 'button', onclick: () => { panel.hidePopover(); button.focus(); } }, t('Done'))));
  const wrap = h('div.multi-box', button, panel);
  const el = field({ label, control: wrap, help, name, optional });
  function state() {
    const names = [...chosen].map((v) => find(v).label);
    text.textContent = names.length ? names.join(', ') : placeholder; text.classList.toggle('muted', !names.length);
    count.textContent = names.length; count.hidden = names.length < 2; button.title = names.join('\n');
    total.textContent = t('{n} chosen', { n: names.length }); clear.disabled = !names.length;
  }
  function update() { state(); fieldError(button, ''); onchange([...chosen]); }
  const row = (o) => h('label.multi-row', { 'data-words': [o.label, o.sub || '', o.words || '', o.group || ''].join(' ').toLowerCase() },
    h('input', { type: 'checkbox', checked: chosen.has(o.value), onchange: (e) => { if (e.target.checked) chosen.add(o.value); else chosen.delete(o.value); update(); } }),
    h('span', h('b', o.label), o.sub ? h('span.sub', o.sub) : null), o.note ? h('span.note', o.note) : null);
  function draw() {
    const groups = new Map();
    const put = (g, o) => groups.set(g, (groups.get(g) || []).concat(o));
    for (const v of chosen) put(t('Chosen'), find(v));
    for (const o of [...options, ...extra.values()]) if (!chosen.has(o.value)) put(o.group || (chosen.size ? t('All') : ''), o);
    list.replaceChildren(...[...groups].map(([g, items]) => h('div.multi-group', g ? h('div.multi-title', g) : null, items.map(row))), h('p.muted.multi-none', { hidden: true }, t('Nothing found.')));
  }
  function filter() {
    const q = search.value.trim().toLowerCase();
    $$('.multi-new', list).forEach((x) => x.remove());
    for (const r of $$('.multi-row', list)) r.hidden = !q.split(/\s+/).every((w) => r.dataset.words.includes(w));
    for (const g of $$('.multi-group', list)) g.hidden = !$$('.multi-row', g).some((r) => !r.hidden);
    const none = $$('.multi-row', list).every((r) => r.hidden); const own = none && q && custom && custom(q);
    if (own) { extra.set(own.value, own); const r = row(own); r.classList.add('multi-new'); list.prepend(r); }
    $('.multi-none', list).hidden = !none || !!own;
    list.scrollTop = 0;
  }
  // Below the button, or above it when there is more room.
  function place() {
    const b = button.getBoundingClientRect(); const below = innerHeight - b.bottom - 12; const above = b.top - 12; const up = below < 260 && above > below;
    Object.assign(panel.style, { left: Math.max(8, Math.min(b.left, innerWidth - Math.max(b.width, 280) - 8)) + 'px', width: Math.max(b.width, Math.min(280, innerWidth - 16)) + 'px', maxHeight: Math.min(up ? above : below, 440) + 'px', top: up ? 'auto' : b.bottom + 4 + 'px', bottom: up ? innerHeight - b.top + 4 + 'px' : 'auto' });
  }
  const follow = (e) => { if (!panel.contains(e.target)) place(); };
  panel.addEventListener('beforetoggle', (e) => {
    if (e.newState === 'open') { search.value = ''; draw(); place(); addEventListener('scroll', follow, true); addEventListener('resize', place); } else { removeEventListener('scroll', follow, true); removeEventListener('resize', place); extra.forEach((_, v) => { if (!chosen.has(v)) extra.delete(v); }); }
  });
  panel.addEventListener('toggle', (e) => { if (e.newState === 'open') search.focus(); });
  search.addEventListener('input', filter);
  panel.addEventListener('keydown', (e) => {
    const rows = $$('.multi-row input', list).filter((i) => !i.closest('[hidden]')); const at = rows.indexOf(document.activeElement);
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); panel.hidePopover(); button.focus(); } // only the list, not the dialog around it
    else if (e.key === 'ArrowDown') { e.preventDefault(); (rows[at + 1] || rows[at] || search).focus(); } else if (e.key === 'ArrowUp') { e.preventDefault(); (at > 0 ? rows[at - 1] : search).focus(); } else if (e.key === 'Enter') { e.preventDefault(); if (at >= 0) rows[at].click(); else if (search.value && rows.length) rows[0].click(); }
  });
  state();
  el.values = () => [...chosen]; el.button = button;
  return el;
}
export const isIp = (v) => {
  const [a, n, extra] = String(v).split('/');
  if (extra !== undefined || (n !== undefined && !/^\d{1,3}$/.test(n))) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(a)) return a.split('.').every((x) => Number(x) <= 255 && String(Number(x)) === x) && (n === undefined || Number(n) <= 32);
  return a.includes(':') && /^[0-9a-f:.]+$/i.test(a) && a.split(':').length <= 8 && a.split('::').length <= 2 && (n === undefined || Number(n) <= 128);
};
export const ipProblem = (v) => (isIp(v) ? '' : t('{value} is not an IP address or range. Example: 203.0.113.7 or 203.0.113.0/24', { value: v }));

// ---- Lists of rules -------------------------------------------------------------
// listEditor({ items, title: (item) => text, sub: (item) => text, off: (item) => bool,
//   form: (draft) => ({ body, read: () => item }), blank: () => ({}), add: 'Add rule',
//   dialogTitle, emptyText, max, onchange, wide })
// name: the field of the list, for errors about one entry. sortable: entries can be moved, for
// lists that are read in order. onoff: (item, on) => item, for a switch in every row.
// `form` builds the fields for one entry; read() returns the entry or throws
// new FormProblem(control, message). Editing happens in a dialog; nothing changes
// until "Done" is pressed there.
export class FormProblem extends Error { constructor(control, message) { super(message); this.control = control; } }
export function listEditor({ items, title, sub, off, form, blank, add, dialogTitle, emptyText, max = 200, onchange = () => {}, disabled = false, wide = false, name = '', sortable = false, onoff = null }) {
  const root = h('div.stack-s');
  const edit = (index) => {
    const isNew = index < 0;
    const f = form(isNew ? blank() : JSON.parse(JSON.stringify(items[index])));
    const done = h('button.btn.btn-primary', { type: 'button', onclick: () => {
      try {
        const v = f.read();
        if (isNew) items.push(v); else items[index] = v;
        dlg.close(); draw(); onchange(items);
      } catch (e) { if (e instanceof FormProblem) { if (e.control) { fieldError(e.control, e.message); e.control.focus(); } else toastError(e); } else throw e; }
    } }, t('Done'));
    const dlg = openDialog({ title: dialogTitle(isNew), wide, body: h('form.form', { onsubmit: (e) => { e.preventDefault(); done.click(); } }, f.body, h('button', { type: 'submit', hidden: true })),
      actions: [h('button.btn', { type: 'button', onclick: () => dlg.close() }, t('Cancel')), done] });
    const first = $('.dialog-body input, .dialog-body select, .dialog-body textarea', dlg.el); if (first) first.focus();
  };
  const move = (i, by) => {
    items.splice(i + by, 0, ...items.splice(i, 1)); draw(); onchange(items);
    const [up, down] = $$('[data-move]', root.querySelectorAll('.rule')[i + by]); const same = by < 0 ? up : down;
    (same.disabled ? (same === up ? down : up) : same).focus(); // the row went away from under the finger
  };
  const arrow = (item, i, by) => h('button.icon-btn', { type: 'button', 'data-move': by, disabled: !items[i + by], title: by < 0 ? t('Move up') : t('Move down'), 'aria-label': by < 0 ? t('Move {name} up', { name: title(item) }) : t('Move {name} down', { name: title(item) }), onclick: () => move(i, by) },
    h('span', { style: 'display:inline-flex' + (by < 0 ? ';transform:rotate(180deg)' : '') }, icon('chevron-down')));
  const row = (item, i) => h('div.rule', h('div.rule-head', { style: 'cursor:default' + (sortable || onoff ? ';flex-wrap:wrap' : '') },
    h('div.rule-title', { style: sortable || onoff ? 'flex:1 1 220px' : null }, h('div', { 'data-field': name ? name + '[' + i + ']' : null, tabindex: name ? '-1' : null }, h('b', title(item)), sub ? h('span', sub(item)) : null)),
    onoff ? toggle(!off(item), t('Use {name}', { name: title(item) }), (on) => { items[i] = onoff(items[i], on); onchange(items); }, disabled) : off && off(item) ? h('span.badge', t('Off')) : null,
    disabled ? null : [sortable && items.length > 1 ? [arrow(item, i, -1), arrow(item, i, 1)] : null, h('button.icon-btn', { type: 'button', 'aria-label': t('Edit {name}', { name: title(item) }), title: t('Edit'), onclick: () => edit(i) }, icon('edit')),
      h('button.icon-btn', { type: 'button', 'aria-label': t('Remove {name}', { name: title(item) }), title: t('Remove'), onclick: () => { items.splice(i, 1); draw(); onchange(items); } }, icon('trash'))]));
  function draw() {
    root.replaceChildren(items.length ? h('div.rule-list', items.map(row)) : h('div.title-row', h('span.muted', t('None yet.')), hint(emptyText)),
      disabled ? '' : h('div', h('button.btn.btn-s', { type: 'button', disabled: items.length >= max, onclick: () => edit(-1) }, icon('plus'), add)));
  }
  draw();
  return { el: root, draw, items };
}

// ---- Comparing ---------------------------------------------------------------------
// "Not set", empty text, empty list and empty object all mean the same thing here, so
// opening a page never counts as a change.
export function canon(v) {
  if (v === null || v === '') return undefined;
  if (Array.isArray(v)) return v.length ? v.map((x) => canon(x) ?? null) : undefined;
  if (typeof v !== 'object') return v;
  const out = {};
  for (const k of Object.keys(v).sort()) { const x = canon(v[k]); if (x !== undefined) out[k] = x; }
  return Object.keys(out).length ? out : undefined;
}

// ---- Saving -----------------------------------------------------------------------
// Bar at the bottom of the page while there are unsaved changes.
export function saveBar({ onsave, ondiscard, label = t('Save and apply') }) {
  const text = h('div.grow', t('You have unsaved changes.'));
  const save = h('button.btn.btn-primary', { type: 'button' }, icon('check'), label);
  const bar = h('div.savebar', { hidden: true, role: 'region', 'aria-label': t('Unsaved changes') }, text,
    h('button.btn', { type: 'button', onclick: ondiscard }, t('Discard')), save);
  save.addEventListener('click', () => busy(save, onsave));
  return { el: bar, show: (on, message) => { bar.hidden = !on; if (message) text.textContent = message; else text.textContent = t('You have unsaved changes.'); } };
}

// Put the server's complaints next to the fields they belong to, open the section that
// hides them, and move the focus to the first. Returns true when at least one was placed.
export function showErrors(root, error, { reveal } = {}) {
  if (!(error instanceof ApiError)) { toastError(error); return false; }
  const list = (Array.isArray(error.body.errors) ? error.body.errors : []).filter((e) => e && e.field);
  if (!list.length && error.body.field) list.push(error.body);
  let first = null;
  for (const e of list) {
    const parts = [e.field];
    while (/[.[]/.test(parts[parts.length - 1])) parts.push(parts[parts.length - 1].replace(/(\.[^.[\]]+|\[\d+\])$/, '')); // fall back to the enclosing group
    const el = parts.map((p) => $$('[data-field]', root).find((x) => x.dataset.field === p)).find(Boolean);
    if (!el) continue;
    if (reveal) reveal(el, e.field);
    const control = el.matches('input,select,textarea') ? el : $('input,select,textarea', el) || el;
    fieldError(control, tServer(e));
    first = first || control;
  }
  if (first) { first.scrollIntoView({ block: 'center' }); first.focus({ preventScroll: true }); } else toastError(error);
  return !!first;
}

// Readable before/after list. changes: [{ field, before, after }], names: { field: 'Label' },
// show: (field, value) => text
export function changeList(changes, names = {}, show = (f, v) => (v == null || v === '' ? '-' : typeof v === 'object' ? JSON.stringify(v) : String(v))) {
  const line = (tag, label, c, v) => (v === undefined ? null : h(tag, h('span.sr-only', label + ': '), show(c.field, v)));
  return h('div.diff', changes.map((c) => h('div', h('b', names[c.field] || c.field), line('del', t('Before'), c, c.before), line('ins', t('After'), c, c.after))));
}

// "Load more" list state shared by events and audit: pages through ?cursor=.
export function pagedList({ load, row, body, more, onerror }) {
  let cursor = null; let ticket = 0;
  const next = async (reset) => {
    const mine = (ticket += 1);
    if (reset) cursor = null;
    try {
      const r = await load(cursor);
      if (mine !== ticket) return; // a newer filter won
      if (reset) body.replaceChildren();
      body.append(...r.items.map(row));
      cursor = r.next_cursor || null;
      more.hidden = !cursor;
    } catch (e) { if (mine === ticket) onerror(e, reset); }
  };
  more.addEventListener('click', () => busy(more, () => next(false)));
  return { reset: () => next(true) };
}
