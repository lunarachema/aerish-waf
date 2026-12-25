// Help Panel (bagian 10): closed | docked | overlay | sheet | expanded.
import { announce, fill, h, icon, iconButton, uid } from './dom.js';
import { modal } from './focus.js';
import { canRead, searchHelp } from './help-model.js';

const MIN = 320;
const MAX = 560;
const MAIN_MIN = 640;

/**
 * @param loadIndex  () => Promise<index>, dokumen bahasa aktif + cadangan Indonesia (tiap entri boleh punya `fallback: true`)
 * @param loadDoc    (entri index) => Promise<dokumen>
 * @param resolve    (index) => entri untuk route aktif
 */
export function helpPanel(shell, { labels, prefs, roles = [], loadIndex, loadDoc, resolve, centerUrl, imageBase = '', onNavigate, openers = [] }) {
  const panel = shell.querySelector('.cx-help');
  const saved = prefs.get('helpPanel', {});
  const prefer = (patch) => prefs.set('helpPanel', { ...prefs.get('helpPanel', {}), ...patch });
  let size = Math.min(MAX, Math.max(MIN, Number(saved.size) || 400));
  let isOpen = false;
  let expanded = false;
  let pinned = false;
  let trigger = null;
  let release = null;
  let index = null;
  let shown = null;
  let tab = 'start';
  const cache = new Map();
  const scrolls = new Map();

  const handle = h('div', { class: 'cx-help__resize', role: 'separator', tabindex: '0', 'aria-orientation': 'vertical', 'aria-label': labels.resize, 'aria-valuemin': MIN });
  const pinButton = iconButton({ icon: 'pin', label: labels.pin, 'aria-pressed': 'false' });
  const expandButton = iconButton({ icon: 'maximize-2', label: labels.expand, className: 'cx-icon-btn cx-help__expand', 'aria-pressed': 'false' });
  const heading = h('h2', { tabindex: '-1', id: uid('cx-help') }, labels.title);
  const searchInput = h('input', { type: 'search', class: 'cx-search__input', placeholder: labels.search, 'aria-label': labels.search, autocomplete: 'off' });
  const tools = h('div', { class: 'cx-help__tools' });
  const scroll = h('div', { class: 'cx-help__scroll', tabindex: '0', role: 'group' });
  // Elemen <aside> tidak boleh berganti role menjadi dialog, jadi markup-nya <div> dengan role yang diatur di sini.
  panel.setAttribute('role', 'complementary');
  panel.setAttribute('aria-label', labels.title);
  panel.replaceChildren(
    handle,
    h('div', { class: 'cx-help__head' }, heading, pinButton, expandButton, iconButton({ icon: 'x', label: labels.close, on: { click: () => close() } })),
    h('div', { class: 'cx-help__tools' }, h('div', { class: 'cx-search__box' }, icon('search'), searchInput)),
    tools,
    scroll,
    ...(centerUrl ? [h('div', { class: 'cx-help__foot' }, h('a', { class: 'cx-link', href: centerUrl, target: '_blank', rel: 'noopener noreferrer' }, labels.center, ' ', icon('external-link')))] : []),
  );

  // ---- State ----
  const room = () => {
    const css = getComputedStyle(shell);
    const px = (name) => parseFloat(css.getPropertyValue(name)) || 0;
    const side = { rail: px('--cx-size-side-rail'), hidden: 0 }[shell.dataset.side] ?? px('--cx-size-side');
    return document.documentElement.clientWidth - side - px('--cx-size-rail') - MAIN_MIN;
  };
  const target = () => {
    if (!isOpen) return 'closed';
    const width = document.documentElement.clientWidth;
    if (width < 768) return 'sheet';
    if (expanded) return 'expanded';
    return width >= 1280 && room() >= MIN ? 'docked' : 'overlay';
  };
  const applySize = () => {
    const max = Math.max(MIN, Math.min(MAX, room()));
    const now = Math.min(size, max);
    shell.style.setProperty('--cx-help-size', `${now}px`);
    handle.setAttribute('aria-valuemax', String(max));
    handle.setAttribute('aria-valuenow', String(now));
    handle.setAttribute('aria-valuetext', `${now} px`);
    return { now, max };
  };
  function update({ focus = false } = {}) {
    const next = target();
    const before = shell.dataset.help;
    if (next === 'docked') applySize();
    shell.dataset.help = next;
    const isModal = ['overlay', 'sheet', 'expanded'].includes(next);
    if (isModal && !release) {
      panel.setAttribute('role', 'dialog');
      panel.setAttribute('aria-modal', 'true');
      release = modal(panel, { trigger, onClose: () => close(), scrim: next !== 'sheet', initial: () => heading });
    } else if (!isModal && release) {
      panel.setAttribute('role', 'complementary');
      panel.removeAttribute('aria-modal');
      const done = release;
      release = null;
      done({ restore: false });
    } else if (focus) heading.focus({ preventScroll: true });
    expandButton.setAttribute('aria-pressed', String(expanded));
    expandButton.setAttribute('aria-label', expanded ? labels.shrink : labels.expand);
    expandButton.dataset.tip = expanded ? labels.shrink : labels.expand;
    expandButton.replaceChildren(icon(expanded ? 'minimize-2' : 'maximize-2'));
    openers.forEach((b) => b.setAttribute('aria-expanded', String(isOpen)));
    if (before !== next) shell.dispatchEvent(new CustomEvent('cx:layout'));
  }

  // ---- Isi ----
  const inline = (nodes) => nodes.map((n) => {
    if (typeof n === 'string') return n;
    if (n.t === 'code') return h('code', {}, n.x);
    if (n.t === 'b') return h('strong', {}, inline(n.c));
    if (n.t === 'i') return h('em', {}, inline(n.c));
    if (n.doc) return h('button', { type: 'button', class: 'cx-link', on: { click: () => show(find(n.doc), { user: true }) } }, inline(n.c));
    if (n.ext) return h('a', { class: 'cx-link', href: n.href, target: '_blank', rel: 'noopener noreferrer' }, inline(n.c), ' ', icon('external-link'), h('span', { class: 'cx-vh' }, ` ${labels.newTab}`));
    return h('a', { class: 'cx-link', href: n.href, on: { click: (event) => { if (event.metaKey || event.ctrlKey || event.shiftKey) return; event.preventDefault(); if (release) close(false); onNavigate(n.href); } } }, inline(n.c));
  });
  const block = (b) => {
    if (b.t === 'h') return h('h3', { id: `cx-help-${b.id}`, tabindex: '-1' }, inline(b.c));
    if (b.t === 'p') return h('p', {}, inline(b.c));
    if (b.t === 'ul' || b.t === 'ol') return h(b.t, {}, b.items.map((c) => h('li', {}, inline(c))));
    if (b.t === 'pre') return h('pre', { tabindex: '0' }, h('code', {}, b.x));
    if (b.t === 'img') return h('img', { src: `${imageBase}${b.src}`, alt: b.alt, loading: 'lazy' });
    if (b.t === 'table') return h('table', {}, h('thead', {}, h('tr', {}, b.head.map((c) => h('th', { scope: 'col' }, inline(c))))), h('tbody', {}, b.rows.map((r) => h('tr', {}, r.map((c) => h('td', {}, inline(c)))))));
    return h('div', { class: 'cx-banner', data: { tone: b.tone } }, h('div', {}, b.c.map(block)));
  };
  const find = (id) => index?.find((d) => d.id === id && canRead(d, roles));
  const key = () => `${shown?.id}:${tab}`;
  const say = (node, busy = false) => { scroll.setAttribute('aria-busy', String(busy)); scroll.replaceChildren(node); };
  const skeleton = () => h('div', { class: 'cx-stack', 'aria-hidden': 'true' }, [1, 2, 3, 4].map(() => h('span', { class: 'cx-skeleton' })));
  const failed = (retry) => h('div', { class: 'cx-empty', role: 'alert' }, h('p', { class: 'cx-empty__title' }, labels.errorTitle), h('p', {}, labels.errorBody), h('button', { type: 'button', class: 'cx-btn', on: { click: retry } }, labels.retry));

  function drawTools(doc) {
    const here = index && resolve(index);
    const crumbs = h('nav', { 'aria-label': labels.breadcrumb }, h('ol', { class: 'cx-crumbs' }, h('li', {}, h('button', { type: 'button', class: 'cx-link', on: { click: contents } }, labels.contents)), h('li', { 'aria-current': 'page' }, shown?.title ?? '')));
    const elsewhere = pinned && here && shown && here.id !== shown.id
      ? h('p', { class: 'cx-help__pinned' }, h('button', { type: 'button', class: 'cx-link', on: { click: () => { setPinned(false); show(here, { user: true }); } } }, labels.thisPage)) : null;
    const tabs = doc && h('div', { class: 'cx-tabs', role: 'tablist', 'aria-label': shown.title }, doc.tabs.map((t) => h('button', { type: 'button', class: 'cx-tab', role: 'tab', id: `cx-help-tab-${t.id}`, 'aria-selected': String(t.id === tab), 'aria-controls': scroll.id, tabindex: t.id === tab ? '0' : '-1', on: { click: () => pickTab(doc, t.id) } }, t.label)));
    tabs?.addEventListener('keydown', (event) => {
      const at = doc.tabs.findIndex((t) => t.id === tab);
      const to = { ArrowRight: (at + 1) % doc.tabs.length, ArrowLeft: (at - 1 + doc.tabs.length) % doc.tabs.length, Home: 0, End: doc.tabs.length - 1 }[event.key];
      if (to === undefined) return;
      event.preventDefault();
      pickTab(doc, doc.tabs[to].id);
      tools.querySelector('[aria-selected="true"]').focus();
    });
    tools.replaceChildren(...[elsewhere, crumbs, shown?.fallback && h('p', { class: 'cx-meta' }, labels.fallback), tabs].filter(Boolean));
  }
  function drawDoc(doc, anchor) {
    if (!doc.tabs.some((t) => t.id === tab)) tab = doc.tabs[0].id;
    drawTools(doc);
    scroll.setAttribute('role', 'tabpanel');
    scroll.setAttribute('aria-labelledby', `cx-help-tab-${tab}`);
    scroll.removeAttribute('aria-label');
    say(h('div', { class: 'cx-doc', lang: doc.locale }, doc.tabs.find((t) => t.id === tab).blocks.map(block)));
    const spot = anchor && scroll.querySelector(`#cx-help-${CSS.escape(anchor)}`);
    if (spot) { spot.scrollIntoView({ block: 'start' }); spot.focus({ preventScroll: true }); } else scroll.scrollTop = scrolls.get(key()) ?? 0;
  }
  function pickTab(doc, id) { tab = id; drawDoc(doc); }
  scroll.id = uid('cx-help-body');
  scroll.addEventListener('scroll', () => { if (shown && !searchInput.value) scrolls.set(key(), scroll.scrollTop); }, { passive: true });

  async function show(entry, { user = false, anchor, toTab } = {}) {
    if (!entry) return;
    const same = shown?.id === entry.id;
    shown = entry;
    if (toTab) tab = toTab; else if (!same) tab = 'start';
    if (user) searchInput.value = '';
    const id = `${entry.fallback ? 'id' : ''}${entry.id}`;
    if (!cache.has(id)) {
      drawTools(null);
      say(skeleton(), true);
      try { cache.set(id, await loadDoc(entry)); } catch { if (shown === entry) say(failed(() => show(entry, { anchor, toTab }))); return; }
    }
    if (shown === entry) drawDoc(cache.get(id), anchor);
  }
  function list(items, title) {
    scroll.setAttribute('role', 'group');
    scroll.setAttribute('aria-label', title);
    scroll.removeAttribute('aria-labelledby');
    say(h('div', {}, items.length ? items : h('p', { class: 'cx-muted' }, labels.empty)));
    scroll.scrollTop = 0;
  }
  function contents() {
    if (!index) return;
    searchInput.value = '';
    shown = null;
    tools.replaceChildren(h('p', { class: 'cx-help__title' }, labels.contents));
    list(index.filter((d) => canRead(d, roles)).map((d) => h('button', { type: 'button', class: 'cx-help__result', on: { click: () => { show(d, { user: true }); heading.focus(); } } }, h('b', {}, d.title))), labels.contents);
  }
  async function ready() {
    if (index) return true;
    say(skeleton(), true);
    try { index = await loadIndex(); return true; } catch {
      say(failed(async () => { if (await ready()) show(shown ?? resolve(index)); }));
      return false;
    }
  }
  searchInput.addEventListener('input', () => {
    if (!index) return;
    if (!searchInput.value.trim()) { if (shown) show(shown); else contents(); return; }
    const found = searchHelp(index, searchInput.value, roles);
    tools.replaceChildren();
    list(found.map((r) => h('button', { type: 'button', class: 'cx-help__result', on: { click: () => show(r.doc, { user: true, anchor: r.anchor, toTab: r.tab ?? 'start' }) } }, h('b', {}, r.text), h('span', { class: 'cx-meta' }, r.doc.title))), labels.results);
    announce(fill(labels.resultCount, { count: found.length }));
  });

  // ---- Aksi ----
  function setPinned(on) {
    pinned = on;
    pinButton.setAttribute('aria-pressed', String(on));
    pinButton.setAttribute('aria-label', on ? labels.unpin : labels.pin);
    pinButton.dataset.tip = on ? labels.unpin : labels.pin;
    pinButton.replaceChildren(icon(on ? 'pin-off' : 'pin'));
    if (shown && cache.size && !searchInput.value) { const doc = cache.get(`${shown.fallback ? 'id' : ''}${shown.id}`); if (doc) drawTools(doc); }
  }
  async function open({ from = document.activeElement, id, focus = true } = {}) {
    trigger = from;
    isOpen = true;
    prefer({ open: true });
    update({ focus });
    if (!(await ready())) return;
    if (id) show(find(id) ?? resolve(index)); else if (!pinned || !shown) show(resolve(index)); else show(shown);
  }
  function close(restore = true) {
    if (!isOpen) return;
    isOpen = false;
    expanded = false;
    prefer({ open: false });
    const inside = panel.contains(document.activeElement);
    update();
    if (restore && (inside || document.activeElement === document.body)) (trigger?.isConnected && trigger.getClientRects().length ? trigger : [...openers].find((b) => b.getClientRects().length))?.focus({ preventScroll: true });
  }
  /** Panggil setelah route berubah (FR-DOC-03). */
  async function routeChanged() {
    if (!isOpen) return;
    if (release && target() !== 'docked') { close(false); return; }
    if (!(await ready())) return;
    if (!pinned) show(resolve(index)); else if (shown) setPinned(true);
  }

  pinButton.addEventListener('click', () => setPinned(!pinned));
  expandButton.addEventListener('click', () => { expanded = !expanded; const keep = expandButton; if (release) { const done = release; release = null; done({ restore: false }); } update(); keep.focus({ preventScroll: true }); });
  openers.forEach((b) => b.addEventListener('click', () => (isOpen && !release ? close() : open({ from: b }))));
  panel.addEventListener('keydown', (event) => { if (event.key === 'Escape' && !release && !event.defaultPrevented) { event.preventDefault(); close(); } });

  const resize = (value) => { const { max } = applySize(); size = Math.min(max, Math.max(MIN, Math.round(value))); applySize(); };
  handle.addEventListener('keydown', (event) => {
    const { now, max } = applySize();
    const to = { ArrowLeft: now + 16, ArrowRight: now - 16, Home: MIN, End: max }[event.key];
    if (to === undefined) return;
    event.preventDefault();
    resize(to);
    prefer({ size });
  });
  handle.addEventListener('pointerdown', (event) => {
    event.preventDefault();
    handle.setPointerCapture(event.pointerId);
    const [from, width] = [event.clientX, applySize().now];
    const move = (e) => resize(width + from - e.clientX);
    const stop = () => { handle.removeEventListener('pointermove', move); prefer({ size }); };
    handle.addEventListener('pointermove', move);
    handle.addEventListener('lostpointercapture', stop, { once: true });
  });
  const relayout = () => {
    if (!isOpen) return;
    const next = target();
    if (next === shell.dataset.help) { if (next === 'docked') applySize(); return; }
    if (release) { const done = release; release = null; panel.setAttribute('role', 'complementary'); panel.removeAttribute('aria-modal'); done({ restore: false }); }
    update();
  };
  addEventListener('resize', relayout);
  shell.addEventListener('cx:layout', relayout);

  shell.dataset.help = 'closed';
  // Panel hanya dibuka kembali otomatis bila tidak menutupi halaman.
  if (saved.open) { isOpen = true; if (target() === 'docked') open({ from: null, focus: false }); else isOpen = false; }
  return { open, close, routeChanged, get state() { return shell.dataset.help; } };
}
