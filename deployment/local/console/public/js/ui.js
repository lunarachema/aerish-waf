// ---------------------------------------------------------------------------
// Shared building blocks for every Console page. No dependency, no build step.
// Rule of the house: build DOM with h(); never put data into innerHTML.
// ---------------------------------------------------------------------------
import { lang, t, tServer, tx } from './i18n.js';

export { lang, t, tServer, tx };
export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
export const page = document.body.dataset;

const RANK = { viewer: 1, operator: 2, admin: 3 };
export const can = (role) => (RANK[page.role] || 0) >= RANK[role];

// ---- DOM -------------------------------------------------------------------
// h('button.btn.btn-primary', { type: 'button', onclick: save }, icon('check'), t('Save'))
export function h(spec, ...rest) {
  const [tag, ...classes] = spec.split('.');
  const el = document.createElement(tag || 'div');
  if (classes.length) el.className = classes.join(' ');
  for (const item of rest) append(el, item);
  return el;
}
function append(el, item) {
  if (item == null || item === false || item === true) return;
  if (Array.isArray(item)) { item.forEach((x) => append(el, x)); return; }
  if (item instanceof Node) { el.append(item); return; }
  if (typeof item !== 'object') { el.append(String(item)); return; }
  for (const [k, v] of Object.entries(item)) {
    if (v == null || v === false) continue;
    if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = (el.className + ' ' + v).trim();
    else if (k === 'dataset') Object.assign(el.dataset, v);
    else if (k === 'value' || k === 'checked' || k === 'disabled' || k === 'selected' || k === 'hidden' || k === 'open') el[k] = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
}
export function icon(name, cls = '') {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('class', 'icon' + (cls ? ' ' + cls : ''));
  svg.setAttribute('aria-hidden', 'true');
  const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  use.setAttribute('href', '/assets/img/icons.svg#' + name);
  svg.append(use);
  return svg;
}
// Replaces what is inside `el`. A person who works with the keyboard keeps the place:
// when the focused control is drawn again, the new one gets the focus.
const CONTROLS = 'input, select, textarea, button, a[href]';
const sign = (x) => [x.tagName, x.type, x.type === 'radio' ? x.value : '', x.getAttribute('href') || '', x.getAttribute('aria-label') || (x.tagName === 'BUTTON' ? x.textContent : ''), (x.closest('[data-field]') || x).dataset.field || ''].join('|');
export function fill(el, ...children) {
  const old = document.activeElement; const inside = old && old !== el && el.contains(old);
  const key = inside ? sign(old) : ''; const twins = () => [...el.querySelectorAll(CONTROLS)].filter((x) => sign(x) === key);
  const nth = inside ? twins().indexOf(old) : -1;
  el.replaceChildren(); append(el, children);
  if (inside && (!document.activeElement || document.activeElement === document.body)) { const now = twins(); const to = now[nth] || now[0]; if (to) to.focus({ preventScroll: true }); }
  return el;
}

// ---- Formatting ------------------------------------------------------------
const LOCALE = lang === 'id' ? 'id-ID' : 'en-GB';
const nf = new Intl.NumberFormat(LOCALE);
const dt = new Intl.DateTimeFormat(LOCALE, { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
const dts = new Intl.DateTimeFormat(LOCALE, { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23', timeZoneName: 'short' });
const d = new Intl.DateTimeFormat(LOCALE, { day: 'numeric', month: 'long', year: 'numeric' });
const rt = new Intl.RelativeTimeFormat(LOCALE, { numeric: 'auto' });
const asDate = (v) => { const x = v instanceof Date ? v : new Date(v); return Number.isNaN(x.getTime()) ? null : x; };
export const fmtNum = (n) => (n == null || Number.isNaN(Number(n)) ? '-' : nf.format(n));
export const fmtDateTime = (v) => (asDate(v) ? dt.format(asDate(v)) : '-');
export const fmtExact = (v) => (asDate(v) ? dts.format(asDate(v)) : '-');
export const fmtDate = (v) => (asDate(v) ? d.format(asDate(v)) : '-');
export function fmtAgo(v) {
  const x = asDate(v);
  if (!x) return '-';
  const s = (x.getTime() - Date.now()) / 1000;
  const a = Math.abs(s);
  if (a < 45) return t('just now');
  if (a < 3600) return rt.format(Math.round(s / 60), 'minute');
  if (a < 86400) return rt.format(Math.round(s / 3600), 'hour');
  if (a < 86400 * 30) return rt.format(Math.round(s / 86400), 'day');
  return fmtDate(x);
}
// "12 more than the period before"
export function compare(now, before) {
  if (before == null) return null;
  if (now === before) return t('same as the period before');
  return now > before ? t('{n} more than the period before', { n: fmtNum(now - before) }) : t('{n} fewer than the period before', { n: fmtNum(before - now) });
}
export const timeEl = (v) => h('time', { datetime: v || '', title: fmtExact(v) }, fmtAgo(v));
export function fmtBytes(n) {
  if (n == null) return '-';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0; let x = Number(n);
  while (x >= 1024 && i < u.length - 1) { x /= 1024; i += 1; }
  return new Intl.NumberFormat(LOCALE, { maximumFractionDigits: x < 10 && i ? 1 : 0 }).format(x) + ' ' + u[i];
}

// ---- API -------------------------------------------------------------------
// Resolves with the JSON body, or throws ApiError with a message ready to show.
export class ApiError extends Error {
  constructor(message, status, body) { super(message); this.status = status; this.body = body || {}; }
}
// background: true for refreshes nobody asked for; they do not keep the session alive.
export async function api(path, { method = 'GET', body, signal, background = false } = {}) {
  let res;
  const headers = { Accept: 'application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (background) headers['X-Aerish-Poll'] = '1';
  try {
    res = await fetch(path, { method, signal, credentials: 'same-origin', headers, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch (e) {
    if (e && e.name === 'AbortError') throw e;
    throw new ApiError(t('The Console cannot be reached. Check your connection and try again.'), 0);
  }
  if (res.status === 401) {
    const next = '/login?next=' + encodeURIComponent(location.pathname + location.search);
    if (unsaved.on) sessionEnded(); else location.href = next;
    throw new ApiError(t('Your session has ended. Please sign in again.'), 401);
  }
  let data = {};
  try { data = await res.json(); } catch (_) { /* handled by the status below */ }
  if (!res.ok || data.ok === false) {
    const msg = data.error ? tServer(data)
      : res.status === 403 ? t('Your role does not allow this.')
        : t('The Console could not complete the request (code {code}).', { code: res.status });
    throw new ApiError(msg, res.status, data);
  }
  return data;
}

// ---- Feedback --------------------------------------------------------------
export function toast(message, { danger = false } = {}) {
  const box = $('#toasts');
  if (!box) return;
  const item = h('div.toast', { class: danger ? 'danger' : '', role: danger ? 'alert' : null }, icon(danger ? 'alert' : 'check-circle'), h('div', message));
  const close = () => item.remove();
  item.append(h('button.icon-btn', { type: 'button', 'aria-label': t('Close'), onclick: close }, icon('x', 'icon-s')));
  box.append(item);
  while (box.children.length > 4) box.firstElementChild.remove();
  setTimeout(close, danger ? 12000 : 6000);
}
export const toastError = (e) => { if (!e || e.name !== 'AbortError') toast((e && e.message) || String(e), { danger: true }); };

// Runs an async action while its button shows a spinner and cannot be pressed twice.
export async function busy(button, action) {
  if (button.getAttribute('aria-busy') === 'true') return undefined;
  button.setAttribute('aria-busy', 'true');
  try { return await action(); } finally { button.removeAttribute('aria-busy'); }
}

// Native <dialog>: focus trap, Esc and inert background come from the browser.
// openDialog({ title, body, actions: [button...], wide, drawer, onclose }) -> { el, close }
// guard: async () => bool, asked before X, Esc or a click outside closes the dialog.
export function openDialog({ title, body, actions = [], wide = false, drawer = false, onclose, dismissible = true, guard = null }) {
  const id = 'dlg-' + Math.random().toString(36).slice(2, 8);
  const el = h('dialog', { class: drawer ? 'drawer' : 'dialog' + (wide ? ' wide' : ''), 'aria-labelledby': id });
  const close = (value) => { el.close(value === undefined ? '' : String(value)); };
  const leave = async () => { if (!guard || await guard()) close(); };
  let typed = false; el.addEventListener('input', () => { typed = true; });
  el.append(h('div.dialog-head', h('h2', { id }, title),
    h('button.icon-btn', { type: 'button', 'aria-label': t('Close'), onclick: leave }, icon('x'))),
  h('div.dialog-body', body));
  if (actions.length) el.append(h('div.dialog-foot', actions));
  el.addEventListener('close', () => { el.remove(); if (onclose) onclose(el.returnValue); });
  el.addEventListener('cancel', (e) => { if (e.target !== el) return; if (!dismissible || guard) e.preventDefault(); if (dismissible && guard) leave(); });
  if (dismissible) el.addEventListener('mousedown', (e) => { if (e.target === el && !typed) leave(); });
  document.body.append(el);
  el.showModal();
  return { el, close, leave };
}

// Resolves true only when the person presses the confirming button. For actions that
// cannot be undone pass { type: 'the-domain.id' } so the name has to be typed first.
export function confirmDialog({ title, text, detail, confirm = t('Continue'), cancel = t('Cancel'), danger = false, type = '' }) {
  return new Promise((resolve) => {
    let result = false;
    const back = h('button.btn', { type: 'button', onclick: () => dlg.close() }, cancel);
    const ok = h('button.btn', { type: 'button', class: danger ? 'btn-danger' : 'btn-primary', disabled: !!type, onclick: () => { result = true; dlg.close(); } }, confirm);
    const input = type ? h('input', { type: 'text', id: 'confirm-type', autocomplete: 'off', spellcheck: 'false', oninput: (e) => { ok.disabled = e.target.value.trim() !== type; } }) : null;
    const dlg = openDialog({
      title,
      body: h('div.stack-s', text ? h('p', text) : null, detail || null,
        type ? h('div.field', { style: 'margin-top:8px' }, h('label', { for: 'confirm-type' }, t('Type {name} to confirm', { name: type })), input) : null),
      actions: [back, ok],
      onclose: () => resolve(result),
    });
    (input || (danger ? back : ok)).focus(); // Enter must never delete by accident
  });
}

// ---- Hints -------------------------------------------------------------------
// Explanations stay out of the way: a (?) next to the title, one tap shows the text.
// Anything a person must read before acting is a notice() instead, never a hint.
// Esc, a tap elsewhere and "only one open" come from the browser's popover.
let hints = 0;
export function hint(text, about = '', id = 'hint-' + (hints += 1)) {
  if (!text) return null;
  return [h('button.hint', { type: 'button', popovertarget: id, 'aria-label': about ? t('What is this? {name}', { name: about }) : t('What is this?') }, icon('help')),
    h('span.hint-pop', { id, popover: 'auto' }, text)];
}
function placeHint(pop) {
  const b = document.querySelector('[popovertarget="' + pop.id + '"]'); if (!b) return;
  const r = b.getBoundingClientRect(); const w = pop.offsetWidth; const tall = pop.offsetHeight; const edge = 12;
  pop.style.left = Math.max(edge, Math.min(r.left + r.width / 2 - w / 2, innerWidth - w - edge)) + 'px';
  pop.style.top = (r.bottom + 8 + tall > innerHeight - edge && r.top - 8 - tall > edge ? r.top - 8 - tall : r.bottom + 8) + 'px';
  pop.classList.add('placed');
}
let openHint = null;
document.addEventListener('toggle', (e) => {
  const pop = e.target; if (!(pop instanceof Element) || !pop.classList.contains('hint-pop')) return;
  if (e.newState === 'open') { openHint = pop; placeHint(pop); } else { pop.classList.remove('placed'); if (openHint === pop) openHint = null; }
}, true);
for (const [name, target] of [['scroll', document], ['resize', window]]) target.addEventListener(name, (e) => { if (openHint && !openHint.contains(e.target)) openHint.hidePopover(); }, { capture: true, passive: true });
// Title with its (?) behind it.
export const titled = (tag, text, help) => h('div.title-row', h(tag, text), help instanceof Node ? help : hint(help, typeof text === 'string' ? text : ''));

// ---- Small components --------------------------------------------------------
export const badge = (text, tone = '', ic = '') => h('span.badge', { class: tone }, ic ? icon(ic) : null, text);
export const notice = (content, tone = '', action = null) => h('div.notice', { class: tone, role: tone === 'danger' ? 'alert' : null },
  icon(tone === 'ok' ? 'check-circle' : tone === 'warn' ? 'warn' : tone === 'danger' ? 'alert' : 'info'), h('div', content), action);
export const empty = (ic, title, text, action = null) => h('div.empty', icon(ic), h('b', title), text ? h('p', text) : null, action);
export const failed = (e, retry) => empty('alert', t('This could not be loaded'), e && e.message, retry ? h('button.btn', { type: 'button', onclick: retry }, icon('refresh'), t('Try again')) : null);
// While loading: the rough shape of what comes, so nothing jumps. The first one of a page
// is already in the HTML (lib/pages.js).
const bar = (width, cls = '') => h('span.skeleton', { class: cls, style: 'width:' + width });
export const skeletonRows = (n = 4) => h('div.sk-rows', { 'aria-hidden': 'true' }, Array.from({ length: n }, (_, i) => h('div.sk-row', h('div', bar(46 - (i % 3) * 9 + '%'), bar(28 + (i % 2) * 10 + '%', 'thin')), bar('74px', 'pill'))));
export function copyable(text, label = '') {
  return h('div.copy', h('span', text), h('button.icon-btn', {
    type: 'button', title: t('Copy'), 'aria-label': label ? t('Copy {what}', { what: label }) : t('Copy'),
    onclick: async () => { try { await navigator.clipboard.writeText(text); toast(t('Copied')); } catch (_) { toast(t('Copying was blocked by the browser. Select the text and copy it yourself.'), { danger: true }); } },
  }, icon('copy', 'icon-s')));
}
export function toggle(checked, label, onchange, disabled = false) {
  return h('span.switch', h('input', { type: 'checkbox', role: 'switch', checked: !!checked, disabled, 'aria-label': label, onchange: (e) => onchange(e.target.checked, e.target) }), h('i'));
}
// Button that opens a small menu. items: [{ label, icon, onclick | href, danger }]
export function menuButton(label, items, { cls = '', ic = 'more', iconOnly = false } = {}) {
  const list = h('div.menu', { role: 'menu', hidden: true }, items.filter(Boolean).map((x) => (x.href
    ? h('a', { href: x.href, role: 'menuitem' }, x.icon ? icon(x.icon) : null, x.label)
    : h('button', { type: 'button', role: 'menuitem', class: x.danger ? 'danger' : '', onclick: () => { show(false); x.onclick(); } }, x.icon ? icon(x.icon) : null, x.label))));
  const btn = h(iconOnly ? 'button.icon-btn' : 'button.btn', { type: 'button', class: cls, 'aria-haspopup': 'menu', 'aria-expanded': 'false', 'aria-label': iconOnly ? label : null, title: iconOnly ? label : null, onclick: () => show(list.hidden) }, iconOnly ? icon(ic) : [label, icon('chevron-down', 'icon-s')]);
  const outside = (e) => { if (!wrap.contains(e.target)) show(false); };
  const show = (on) => {
    list.hidden = !on; btn.setAttribute('aria-expanded', String(on));
    if (on) { document.addEventListener('pointerdown', outside); $('a,button', list).focus(); } else document.removeEventListener('pointerdown', outside);
  };
  const wrap = h('div.menu-wrap', btn, list);
  wrap.addEventListener('keydown', (e) => {
    if (list.hidden) return;
    const all = $$('a,button', list); const i = all.indexOf(document.activeElement);
    if (e.key === 'Escape') { e.stopPropagation(); show(false); btn.focus(); }
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); all[(i + (e.key === 'ArrowDown' ? 1 : all.length - 1)) % all.length].focus(); }
  });
  wrap.addEventListener('focusout', (e) => { if (!list.hidden && e.relatedTarget && !wrap.contains(e.relatedTarget)) show(false); });
  return wrap;
}
export const kv = (pairs) => h('dl.kv', pairs.filter(Boolean).map(([k, v]) => [h('dt', k), h('dd', v == null || v === '' ? '-' : v)]));

export const card = (title, text, action, ...body) => h('section.card', title ? h('div.card-head', titled('h2', title, text), action || null) : null, body);
// Two columns that each stack their own cards: a short card leaves no hole beside a long
// one, and what grows moves only what is below it.
export const sides = (left, right) => { const [a, b] = [left, right].map((x) => x.flat().filter(Boolean)); return a.length && b.length ? h('div.sides', h('div.stack', a), h('div.stack', b)) : h('div.stack', a, b); };
// table(['Name', 'State'], rows): the first cell of a row is its title; on phones the
// other cells carry their column name.
export function table(cols, rows) {
  return h('div.tbl-wrap', h('table.tbl.records', h('thead', h('tr', cols.map((c) => h('th', c)))), h('tbody', rows.map((r) => h('tr', r.map((c, i) => h(!i ? 'td.main-cell' : cols[i] ? 'td' : 'td.act', i && cols[i] ? { 'data-l': cols[i] } : null, c)))))));
}
// Marks the open topic. On a phone the topics are one long row, and the open one may be outside of it.
export function markTab(a, on) {
  a.setAttribute('aria-current', String(on));
  const row = a.parentElement;
  if (on && row && row.scrollWidth > row.clientWidth) row.scrollLeft += a.getBoundingClientRect().left - row.getBoundingClientRect().left - (row.clientWidth - a.offsetWidth) / 2;
}
// Topics on one page, kept in the address (#id). topics: [{ id, icon, title, render(box) }]
export function tabbed(root, topics) {
  const nav = h('nav.tabs', { 'aria-label': t('Topics') }, topics.map((x) => h('a', { id: 'tab-' + x.id, href: '#' + x.id }, icon(x.icon), h('span', x.title))));
  const box = h('div.cards', { tabindex: '-1' });
  const show = () => {
    const x = topics.find((y) => y.id === location.hash.slice(1)) || topics[0];
    topics.forEach((y) => markTab($('#tab-' + y.id, nav), y === x));
    fill(box, h('section.card', skeletonRows(5)));
    Promise.resolve().then(() => x.render(box)).catch((e) => fill(box, h('section.card', failed(e, show))));
  };
  addEventListener('hashchange', () => { show(); box.focus({ preventScroll: true }); });
  fill(root, h('div.with-tabs', nav, box)); root.removeAttribute('aria-busy'); show();
  return { show };
}

// "Chrome, Windows" out of a user agent, for lists of sessions
export const device = (ua) => { const s = String(ua || ''); const b = /Edg\//.test(s) ? 'Edge' : /OPR\//.test(s) ? 'Opera' : /Firefox\//.test(s) ? 'Firefox' : /Chrome\//.test(s) ? 'Chrome' : /Safari\//.test(s) ? 'Safari' : ''; const o = /Windows/.test(s) ? 'Windows' : /Android/.test(s) ? 'Android' : /iPhone|iPad/.test(s) ? 'iOS' : /Mac OS/.test(s) ? 'macOS' : /Linux/.test(s) ? 'Linux' : ''; return [b, o].filter(Boolean).join(', ') || t('Unknown device'); };

// ---- Form errors --------------------------------------------------------------
export function fieldError(input, message) {
  const field = input.closest('.field') || input.parentElement;
  $$('.field-error', field).forEach((x) => x.remove());
  if (!message) { input.removeAttribute('aria-invalid'); if (input.dataset.help) input.setAttribute('aria-describedby', input.dataset.help); else input.removeAttribute('aria-describedby'); return; }
  const id = (input.id || 'f' + Math.random().toString(36).slice(2, 7)) + '-error';
  input.setAttribute('aria-invalid', 'true');
  input.setAttribute('aria-describedby', id);
  field.append(h('p.field-error', { id, role: 'alert' }, icon('alert', 'icon-s'), h('span', message)));
  input.addEventListener('input', () => fieldError(input, ''), { once: true });
}
export function clearErrors(form) { $$('[aria-invalid="true"]', form).forEach((x) => fieldError(x, '')); }

export function debounce(fn, ms = 250) { let id; return (...a) => { clearTimeout(id); id = setTimeout(() => fn(...a), ms); }; }

// Calls fn now and then every ms, pausing while the tab is hidden.
export function poll(fn, ms) {
  let id = 0;
  const run = async () => { try { await fn(); } catch (_) { /* pages show their own error state */ } if (!document.hidden) id = setTimeout(run, ms); };
  document.addEventListener('visibilitychange', () => { clearTimeout(id); if (!document.hidden) run(); });
  run();
}

// Warn before leaving with unsaved changes. const dirty = guardUnsaved(); dirty.set(true)
const unsaved = { on: false };
export function guardUnsaved() {
  addEventListener('beforeunload', (e) => { if (unsaved.on) { e.preventDefault(); e.returnValue = ''; } });
  return { set: (v) => { unsaved.on = !!v; }, get: () => unsaved.on };
}
// Signing in again must not cost the person their unsaved work.
let endedShown = false;
function sessionEnded() {
  if (endedShown) return;
  endedShown = true;
  const dlg = openDialog({
    title: t('Your session has ended'), onclose: () => { endedShown = false; },
    body: h('p', t('Your changes on this page are still here. Sign in again in a new tab, then come back and save.')),
    actions: [h('button.btn', { type: 'button', onclick: () => dlg.close() }, t('Back to the page')),
      h('a.btn.btn-primary', { href: '/login', target: '_blank', rel: 'noopener', onclick: () => dlg.close() }, t('Sign in in a new tab'))],
  });
}
