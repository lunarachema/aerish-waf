'use strict';
// ---------------------------------------------------------------------------
// The pages of the Console without a browser: just enough of a document that public/js draws its
// real controls, a test ticks, chooses and presses them, and sees what the page sends.
//
//   const p = await openPage('page-events.js', { role: 'operator', roots: ['events'], answer })
//     answer(path, { method, body })   what the server answers; every call is in p.sent as well
//     p.press('Let it through')        the first button with this text, and what follows from it
//     p.control('How long?')           the control of the field with this label
//   const p = await openTopic('site/api.js', site)   one topic of the page of a site; p.draft is what would be saved
//
// Pages are hidden here, so nothing asks again and again after the test. Not here: layout, focus, popovers and everything else a person sees. Selectors know tags,
// classes, ids, attributes, :checked, spaces and commas.
// ---------------------------------------------------------------------------
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const camel = (s) => s.replace(/-(\w)/g, (_, c) => c.toUpperCase()); const kebab = (s) => s.replace(/[A-Z]/g, (c) => '-' + c.toLowerCase());
class Node { constructor() { this.parentElement = null; } remove() { const p = this.parentElement; if (p) p.childNodes.splice(p.childNodes.indexOf(this), 1); this.parentElement = null; } }
class Text extends Node { constructor(s) { super(); this.textContent = String(s); } }
class Element extends Node {
  constructor(tag) {
    super(); this.tagName = tag.toUpperCase(); this.childNodes = []; this.attrs = {}; this.on = {}; this.style = {}; this.checked = false; this.disabled = false; this.hidden = false; this.open = false;
    this.dataset = new Proxy({}, { get: (_, k) => (typeof k === 'string' ? this.attrs['data-' + kebab(k)] : undefined), set: (_, k, v) => { this.attrs['data-' + kebab(k)] = String(v); return true; }, deleteProperty: (_, k) => delete this.attrs['data-' + kebab(k)] });
    this.classList = { contains: (c) => this.className.split(' ').includes(c), add: (c) => this.classList.toggle(c, true), remove: (c) => this.classList.toggle(c, false), toggle: (c, want = !this.classList.contains(c)) => { this.className = this.className.split(' ').filter((x) => x && x !== c).concat(want ? c : []).join(' '); } };
  }
  get className() { return this.attrs.class || ''; } set className(v) { this.attrs.class = v; }
  get id() { return this.attrs.id || ''; } set id(v) { this.attrs.id = v; }
  get type() { return this.attrs.type || (this.tagName === 'SELECT' ? 'select-one' : 'text'); }
  get name() { return this.attrs.name; }
  get children() { return this.childNodes.filter((n) => n instanceof Element); }
  get firstElementChild() { return this.children[0] || null; }
  get textContent() { return this.childNodes.map((n) => n.textContent).join(''); } set textContent(s) { this.replaceChildren(String(s)); }
  // A list shows its first choice until something else is chosen, and nothing for a choice it does not have.
  get value() {
    if (this.tagName !== 'SELECT') return this.now === undefined ? this.attrs.value || (this.type === 'checkbox' ? 'on' : '') : this.now;
    const all = this.querySelectorAll('option').map((o) => o.value); return this.now === undefined ? all[0] || '' : all.includes(this.now) ? this.now : '';
  }
  set value(v) { this.now = String(v); }
  setAttribute(k, v) { if (k === 'value') this.now = String(v); else this.attrs[k] = String(v); } getAttribute(k) { return this.attrs[k] === undefined ? null : this.attrs[k]; } removeAttribute(k) { delete this.attrs[k]; } hasAttribute(k) { return k in this.attrs; }
  put(nodes, at) { const list = nodes.map((n) => (n instanceof Node ? n : new Text(n))); for (const n of list) { n.remove(); n.parentElement = this; } this.childNodes.splice(at, 0, ...list); }
  append(...n) { this.put(n, this.childNodes.length); } prepend(...n) { this.put(n, 0); }
  replaceChildren(...n) { for (const c of [...this.childNodes]) c.remove(); this.append(...n); }
  contains(n) { for (let x = n; x; x = x.parentElement) if (x === this) return true; return false; }
  addEventListener(k, fn, o) { (this.on[k] = this.on[k] || []).push({ fn, once: !!(o && o.once) }); } removeEventListener(k, fn) { this.on[k] = (this.on[k] || []).filter((l) => l.fn !== fn); }
  dispatchEvent(e) { e.target = e.target || this; for (let x = this; x; x = e.bubbles === false ? null : x.parentElement) { for (const l of [...(x.on[e.type] || [])]) { if (l.once) x.removeEventListener(e.type, l.fn); l.fn.call(x, e); } } return true; }
  fire(type, more) { return this.dispatchEvent({ type, preventDefault() {}, stopPropagation() {}, ...more }); }
  click() { if (this.disabled) return; if (this.tagName === 'INPUT' && this.type === 'checkbox') this.set(!this.checked); else this.fire('click'); }
  // What a person does with a control: tick it, or type or choose a value.
  set(v) { if (typeof v === 'boolean') this.checked = v; else this.value = v; this.fire('input'); this.fire('change'); }
  focus() {} scrollIntoView() {} showModal() { this.open = true; } hidePopover() {} close(v) { this.returnValue = v; this.open = false; this.fire('close', { bubbles: false }); }
  matches(sel) { return sel.split(',').some((s) => { const parts = s.trim().split(/\s+/); let x = this; if (!one(x, parts.pop())) return false; while (parts.length) { const p = parts.pop(); do { x = x.parentElement; } while (x && !one(x, p)); if (!x) return false; } return true; }); }
  closest(sel) { for (let x = this; x; x = x.parentElement) if (x.matches(sel)) return x; return null; }
  querySelectorAll(sel) { return this.children.flatMap((c) => [...(c.matches(sel) ? [c] : []), ...c.querySelectorAll(sel)]); } querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}
// One part of a selector: input.mono[data-field="x"]:checked
function one(el, part) {
  const left = part.replace(/\[([\w-]+)(?:="([^"]*)")?\]|:(checked)|#([\w-]+)|\.([\w-]+)|^([a-z][\w-]*|\*)/gi, (_, attr, v, checked, id, cls, tag) => {
    const ok = attr ? (v === undefined ? el.hasAttribute(attr) || el[camel(attr)] === true : el.getAttribute(attr) === v) : checked ? el.checked : id ? el.id === id : cls ? el.classList.contains(cls) : tag === '*' || el.tagName === tag.toUpperCase();
    return ok ? '' : '!';
  });
  if (/[^!]/.test(left)) throw new Error('page-dom.js does not know the selector ' + part);
  return !left;
}

const settle = async () => { for (let i = 0; i < 6; i += 1) await new Promise((r) => { setImmediate(r); }); };
async function openPage(file, { role = 'admin', roots = [], address = '/', answer = () => ({ ok: true }) } = {}) {
  const body = new Element('body'); body.attrs['data-role'] = role; const sent = [];
  for (const id of roots) { const el = new Element('div'); el.id = id; body.append(el); }
  const document = new Element('document'); document.append(body); Object.assign(document, { hidden: true, body, documentElement: Object.assign(new Element('html'), { lang: 'en' }), activeElement: body, createElement: (n) => new Element(n), createElementNS: (_, n) => new Element(n) });
  const before = {}; const url = new URL(address, 'http://console.test');
  const globals = {
    document, window: document, Node, Element, Event: class { constructor(type) { this.type = type; } }, location: url, history: { replaceState() {} }, innerWidth: 1200, innerHeight: 800, addEventListener() {}, removeEventListener() {}, getSelection: () => '', matchMedia: () => ({ matches: false, addEventListener() {} }),
    fetch: async (where, { method = 'GET', body: text } = {}) => { const call = { path: String(where), method, body: text === undefined ? undefined : JSON.parse(text) }; sent.push(call); const a = await answer(call.path, call); const { status = 200, ...data } = a || {}; return { ok: status < 400, status, json: async () => data }; },
  };
  for (const [k, v] of Object.entries(globals)) { before[k] = Object.getOwnPropertyDescriptor(globalThis, k); Object.defineProperty(globalThis, k, { value: v, configurable: true, writable: true }); }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aerish-page-'));
  const close = () => { for (const [k, d] of Object.entries(before)) { if (d) Object.defineProperty(globalThis, k, d); else delete globalThis[k]; } fs.rmSync(dir, { recursive: true, force: true }); };
  fs.cpSync(path.join(__dirname, '../public/js'), dir, { recursive: true }); fs.writeFileSync(path.join(dir, 'package.json'), '{"type":"module"}');
  let module; try { module = await import(path.join(dir, file)); await settle(); } catch (e) { close(); throw e; }
  const buttons = (text) => body.querySelectorAll('button').filter((b) => (b.getAttribute('aria-label') || b.textContent) === text);
  return {
    module, body, sent, close, buttons, settle,
    async press(text) { const b = buttons(text).pop(); if (!b) throw new Error('no button "' + text + '", only: ' + body.querySelectorAll('button').map((x) => x.getAttribute('aria-label') || x.textContent).join(' | ')); b.click(); await settle(); },
    control(label) { const l = body.querySelectorAll('label').filter((x) => x.getAttribute('for') && x.textContent === label).pop(); if (!l) throw new Error('no field "' + label + '"'); return body.querySelectorAll('input,select,textarea,button').find((x) => x.id === l.getAttribute('for')); },
  };
}

async function openTopic(file, site, options) {
  const p = await openPage(file, { roots: ['topic'], ...options }); const draft = structuredClone(site);
  const draw = () => p.body.querySelector('#topic').replaceChildren(p.module.default.render(ctx));
  const ctx = { site, draft, readonly: !!(options && options.readonly), changed() {}, redraw: draw, async reload() {} };
  try { draw(); } catch (e) { p.close(); throw e; }
  return Object.assign(p, { draft });
}

module.exports = { openPage, openTopic };
