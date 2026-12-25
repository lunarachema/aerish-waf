import { h } from './dom.js';
import { focusables } from './focus.js';

/** Letakkan pop di dekat tombol. Dipakai bersama top layer, jadi tidak terpotong container scroll atau tertutup sel sticky. */
function place(button, pop, align) {
  const [b, p] = [button.getBoundingClientRect(), pop.getBoundingClientRect()];
  const gap = 4;
  let x = align === 'start' ? b.left : align === 'rail' ? b.left - p.width - gap * 2 : b.right - p.width;
  let y = align === 'rail' ? b.top : b.bottom + gap;
  if (align !== 'rail' && y + p.height > innerHeight - gap && b.top - p.height - gap > 0) y = b.top - p.height - gap;
  x = Math.max(gap, Math.min(x, document.documentElement.clientWidth - p.width - gap));
  y = Math.max(gap, Math.min(y, innerHeight - p.height - gap));
  pop.style.setProperty('left', `${x}px`);
  pop.style.setProperty('top', `${y}px`);
}

/** Tombol pembuka dropdown menu (CMP-12b) atau panel popover (menu: false). align: end | start | rail. */
export function popButton(button, pop, { menu = true, onOpen, align } = {}) {
  pop.setAttribute('popover', 'manual');
  const follow = () => place(button, pop, align ?? button.parentElement?.dataset.align);
  button.setAttribute('aria-expanded', 'false');
  if (menu) { button.setAttribute('aria-haspopup', 'menu'); pop.setAttribute('role', 'menu'); } else button.setAttribute('aria-haspopup', 'dialog');
  pop.hidden = true;
  const items = () => (menu ? [...pop.querySelectorAll('[role="menuitem"]:not(:disabled)')] : focusables(pop));
  const outside = (event) => { if (!pop.contains(event.target) && !button.contains(event.target)) close(false); };
  const open = (last = false) => {
    onOpen?.();
    pop.hidden = false;
    pop.showPopover();
    follow();
    button.setAttribute('aria-expanded', 'true');
    document.addEventListener('pointerdown', outside);
    addEventListener('scroll', follow, { capture: true, passive: true });
    addEventListener('resize', follow);
    items().at(last ? -1 : 0)?.focus({ preventScroll: true });
  };
  const close = (refocus = true) => {
    if (pop.hidden) return;
    if (pop.isConnected) pop.hidePopover();
    pop.hidden = true;
    button.setAttribute('aria-expanded', 'false');
    document.removeEventListener('pointerdown', outside);
    removeEventListener('scroll', follow, { capture: true });
    removeEventListener('resize', follow);
    if (refocus) button.focus();
  };
  button.addEventListener('click', () => (pop.hidden ? open() : close()));
  button.addEventListener('keydown', (event) => {
    if (menu && ['ArrowDown', 'ArrowUp'].includes(event.key)) { event.preventDefault(); open(event.key === 'ArrowUp'); }
  });
  pop.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') { event.preventDefault(); event.stopPropagation(); close(); return; }
    if (!menu) return;
    const list = items();
    const at = list.indexOf(document.activeElement);
    const to = { ArrowDown: (at + 1) % list.length, ArrowUp: (at - 1 + list.length) % list.length, Home: 0, End: list.length - 1 }[event.key];
    if (to !== undefined) { event.preventDefault(); list[to].focus(); } else if (event.key === 'Tab') close(false);
  });
  pop.addEventListener('focusout', (event) => { if (event.relatedTarget && !pop.contains(event.relatedTarget) && event.relatedTarget !== button) close(false); });
  pop.addEventListener('click', (event) => { if (menu && event.target.closest('[role="menuitem"]')) close(); });
  return { open, close };
}

/** Menu dari daftar aksi. Aksi destruktif diletakkan terakhir setelah pemisah. */
export function actionMenu(button, actions, { align } = {}) {
  const item = (a) => h(a.href ? 'a' : 'button', { ...(a.href ? { href: a.href } : { type: 'button' }), role: 'menuitem', tabindex: '-1', class: `cx-option${a.danger ? ' cx-option--danger' : ''}`, disabled: a.disabled, on: { click: () => a.onSelect?.() } }, a.label);
  const [safe, danger] = [actions.filter((a) => !a.danger), actions.filter((a) => a.danger)];
  const pop = h('div', { class: 'cx-pop' }, safe.map(item), safe.length && danger.length ? h('hr', { role: 'separator' }) : null, danger.map(item));
  const wrap = h('div', { class: 'cx-menu-wrap', data: { align } }, button, pop);
  popButton(button, pop, { align });
  return wrap;
}
