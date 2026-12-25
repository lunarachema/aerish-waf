// Service menu mode multi (9.4).
import { announce, fill, h, icon, iconButton, uid } from './dom.js';
import { modal } from './focus.js';
import { entries, known, searchNav, toggleFavorite, MAX_FAVORITES } from './nav-model.js';

export function serviceMenu(shell, trigger, { nav, prefs, labels, onNavigate }) {
  let panel = null;
  let release = null;
  let az = false;
  let query = '';

  const close = (restore = true) => {
    if (!panel) return;
    const [el, done] = [panel, release];
    panel = null;
    release = null;
    trigger.setAttribute('aria-expanded', 'false');
    done({ restore });
    el.remove();
  };
  const go = (event, href) => {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.button) return;
    event.preventDefault();
    close(false);
    onNavigate(href);
  };
  const star = (item) => {
    const on = prefs.get('favorites', []).includes(item.id);
    return h('button', { type: 'button', class: 'cx-star', 'aria-pressed': String(on), 'aria-label': fill(labels.favorite, { name: item.label }), data: { star: item.id }, on: { click: () => {
      const next = toggleFavorite(prefs.get('favorites', []), item.id);
      if (next.full) { announce(fill(labels.favoritesFull, { max: MAX_FAVORITES })); return; }
      prefs.set('favorites', next.ids);
      announce(fill(next.added ? labels.favoriteAdded : labels.favoriteRemoved, { name: item.label }));
      draw(item.id);
    } } }, icon('star'));
  };
  const row = ({ item }, label = item.label) => h('div', { class: 'cx-services__link' }, h('a', { href: item.href, on: { click: (event) => go(event, item.href) } }, label), star(item));
  const section = (id, title, body) => h('section', { class: 'cx-services__section', data: { section: id }, 'aria-label': title }, h('h2', {}, title), body);
  const grid = (services) => h('div', { class: 'cx-services__grid' }, services.map((service) => h('div', { class: 'cx-services__service' }, h('h3', {}, service.label), service.groups.flatMap((group) => group.items.map((item) => row({ service, item }))))));
  const flat = (list) => h('div', { class: 'cx-services__grid' }, list.map((e) => row(e, `${e.service.label} › ${e.item.label}`)));

  function sections() {
    if (query.trim()) {
      const found = searchNav(nav, query, 40);
      return [section('search', fill(labels.results, { count: found.length }), found.length ? flat(found) : h('p', { class: 'cx-muted' }, labels.empty))];
    }
    const out = [];
    const recents = known(nav, prefs.get('recents', []));
    const favorites = known(nav, prefs.get('favorites', []));
    if (favorites.length) out.push(section('favorites', labels.favorites, flat(favorites)));
    if (recents.length) out.push(section('recents', labels.recents, flat(recents)));
    if (az) {
      const sorted = entries(nav).sort((a, b) => a.item.label.localeCompare(b.item.label, labels.locale));
      for (const letter of new Set(sorted.map((e) => e.item.label[0].toUpperCase()))) out.push(section(`az-${letter}`, letter, flat(sorted.filter((e) => e.item.label[0].toUpperCase() === letter))));
    } else for (const category of categories()) out.push(section(category, category, grid(nav.services.filter((s) => s.category === category))));
    return out;
  }
  const categories = () => [...new Set(nav.services.map((s) => s.category))];

  let body;
  let cats;
  function draw(focusStar) {
    const at = body.scrollTop;
    const list = sections();
    body.querySelector('[data-results]').replaceChildren(...list);
    cats.replaceChildren(
      ...list.filter((s) => s.dataset.section !== 'search').map((s, i) => h('button', { type: 'button', class: 'cx-services__cat', 'aria-current': i === 0 ? 'true' : undefined, on: { click: (event) => {
        cats.querySelectorAll('[aria-current]').forEach((c) => c.removeAttribute('aria-current'));
        event.currentTarget.setAttribute('aria-current', 'true');
        s.scrollIntoView({ block: 'start' });
      } } }, s.getAttribute('aria-label'))),
      h('button', { type: 'button', class: 'cx-services__cat', 'aria-pressed': String(az), on: { click: () => { az = !az; draw(); cats.querySelector('[aria-pressed]').focus(); } } }, labels.alphabetical, az && icon('check')));
    if (focusStar) { body.scrollTop = at; body.querySelector(`[data-star="${CSS.escape(focusStar)}"]`)?.focus({ preventScroll: true }); }
  }

  function open() {
    if (panel) { close(); return; }
    query = '';
    const input = h('input', { type: 'search', class: 'cx-search__input', placeholder: labels.placeholder, 'aria-label': labels.search, autocomplete: 'off', on: {
      input: () => { query = input.value; draw(); if (query.trim()) announce(body.querySelector('h2').textContent); },
      keydown: (event) => { if (event.key === 'ArrowDown') { event.preventDefault(); links()[0]?.focus(); } if (event.key === 'Enter' && query.trim()) links()[0]?.click(); },
    } });
    const links = () => [...body.querySelectorAll('.cx-services__link a')];
    cats = h('div', { class: 'cx-services__cats', role: 'group', 'aria-label': labels.categories });
    body = h('div', { class: 'cx-services__body' }, h('div', { class: 'cx-services__head' }, h('div', { class: 'cx-search__box' }, icon('search'), input), iconButton({ icon: 'x', label: labels.close, tip: false, on: { click: () => close() } })), h('div', { data: { results: '' } }));
    body.addEventListener('keydown', (event) => {
      const at = links().indexOf(document.activeElement);
      if (at < 0 || !['ArrowDown', 'ArrowUp'].includes(event.key)) return;
      event.preventDefault();
      if (event.key === 'ArrowUp' && at === 0) input.focus(); else links()[Math.min(links().length - 1, at + (event.key === 'ArrowDown' ? 1 : -1))].focus();
    });
    panel = h('div', { class: 'cx-services', id: uid('cx-services'), role: 'dialog', 'aria-modal': 'true', 'aria-label': labels.title }, cats, body);
    shell.append(panel);
    draw();
    trigger.setAttribute('aria-expanded', 'true');
    release = modal(panel, { trigger, onClose: close, initial: () => input });
  }
  trigger.setAttribute('aria-haspopup', 'dialog');
  trigger.setAttribute('aria-expanded', 'false');
  trigger.addEventListener('click', open);
  return { open, close };
}
