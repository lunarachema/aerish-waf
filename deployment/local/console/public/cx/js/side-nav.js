// Collapse handle dan drawer side navigation (FR-NAV-06). Bekerja pada markup .cx-side yang sudah ada.
import { modal } from './focus.js';

export function sideNav(shell, { prefs, labels }) {
  const side = shell.querySelector('.cx-side');
  const handle = side.querySelector('.cx-side__handle');
  const openers = shell.querySelectorAll('.cx-side__open');
  const narrow = matchMedia('(max-width: 1023px)');
  // Ciutkan ke rail hanya bila semua item punya ikon.
  const collapsed = [...side.querySelectorAll('.cx-side__item')].every((i) => i.querySelector('.cx-icon')) ? 'rail' : 'hidden';
  let release = null;

  const apply = (closed) => {
    shell.dataset.side = closed ? collapsed : 'expanded';
    handle?.setAttribute('aria-expanded', String(!closed));
    handle?.setAttribute('aria-label', closed ? labels.expand : labels.collapse);
  };
  const setCollapsed = (closed) => { prefs.set('sideNav', closed ? 'collapsed' : 'expanded'); apply(closed); shell.dispatchEvent(new CustomEvent('cx:layout')); };
  const closeDrawer = (restore = true) => {
    if (!release) return;
    delete shell.dataset.drawer;
    openers.forEach((b) => b.setAttribute('aria-expanded', 'false'));
    const done = release;
    release = null;
    done({ restore });
  };
  const openDrawer = (event) => {
    if (release) return;
    shell.dataset.drawer = 'open';
    openers.forEach((b) => b.setAttribute('aria-expanded', 'true'));
    release = modal(side, { trigger: event.currentTarget, onClose: closeDrawer, initial: () => side.querySelector('[aria-current="page"]') ?? undefined });
  };

  handle?.addEventListener('click', () => setCollapsed(shell.dataset.side === 'expanded'));
  openers.forEach((b) => { b.setAttribute('aria-expanded', 'false'); b.addEventListener('click', openDrawer); });
  side.querySelector('.cx-side__close')?.addEventListener('click', () => closeDrawer());
  side.addEventListener('click', (event) => { if (event.target.closest('a')) closeDrawer(false); });
  narrow.addEventListener('change', () => { if (!narrow.matches) closeDrawer(false); });
  apply(prefs.get('sideNav', 'expanded') === 'collapsed');
  return { setCollapsed, closeDrawer };
}
