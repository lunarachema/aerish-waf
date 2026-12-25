// "Security standards": what PCI DSS, ISO 27001 and UU PDP ask of this site. The list is
// shown first; what the person ticks goes into the draft and is saved like any other
// change. Steps that can turn visitors away are never ticked beforehand.
import { api, badge, failed, fill, h, icon, notice, openDialog, skeletonRows, t, tServer, titled } from '../ui.js';

const isObject = (v) => v && typeof v === 'object' && !Array.isArray(v);
// Puts the settings of a step into the draft; lists and everything it does not name stay.
export function merge(target, add) {
  for (const [k, v] of Object.entries(add)) { if (isObject(v) && isObject(target[k])) merge(target[k], v); else target[k] = JSON.parse(JSON.stringify(v)); }
  return target;
}
const MARK = { done: ['ok', 'check-circle'], met: ['ok', 'check-circle'], partial: ['warn', 'warn'], todo: ['', 'info'] };

export function openStandards({ site, readonly, apply }) {
  const box = h('div.standards', skeletonRows(6));
  const picked = new Map(); // standard id -> Set of step ids
  let list = []; let note = ''; let chosen = null;
  const count = () => { const n = readonly || !chosen ? 0 : picked.get(chosen.id).size; go.disabled = !n; go.textContent = n ? t('Switch on {n} settings', { n }) : t('Nothing chosen'); };
  const go = h('button.btn.btn-primary', { type: 'button', disabled: true, onclick: () => {
    const ids = picked.get(chosen.id); const settings = chosen.steps.filter((s) => ids.has(s.id)).reduce((all, s) => merge(all, s.set), {});
    dlg.close(); apply(settings);
  } }, t('Nothing chosen'));

  // The paragraph is for the auditor, so it waits behind the question mark.
  const about = (text, refs) => tServer(text) + ' ' + t('In {standard}: {refs}.', { standard: chosen.name, refs: refs.join(', ') });
  function step(s) {
    const words = (extra) => h('div', titled('b', tServer(s.title), about(s.text, s.refs)), extra || null);
    if (readonly || !s.set) {
      const [tone, ic] = MARK[s.state] || MARK.todo;
      return h('li', h('span.mark', { class: tone }, icon(ic)), words(), s.where ? h('a.btn.btn-s', { href: '#' + s.where, onclick: () => dlg.close() }, t('Open')) : null);
    }
    const ids = picked.get(chosen.id);
    const id = 'std-' + s.id;
    const tick = h('input', { type: 'checkbox', id, checked: ids.has(s.id), onchange: (e) => { if (e.target.checked) ids.add(s.id); else ids.delete(s.id); count(); } });
    tick.setAttribute('aria-label', tServer(s.title));
    return h('li', h('span.mark', tick), words(s.risk ? h('p.warn-text', tServer(s.risk)) : null));
  }
  const outside = (c) => {
    const [tone, ic] = MARK[c.state] || MARK.todo;
    return h('li', h('span.mark', { class: tone }, icon(ic)), h('div', titled('b', tServer(c.title), about({ key: c.key, params: c.params, message: c.evidence }, c.refs))), h('a.btn.btn-s', { href: c.href }, t('Open')));
  };
  function draw() {
    const done = chosen.steps.filter((s) => s.state === 'done').length;
    fill(box,
      h('div.row.between', h('div.seg', { role: 'group', 'aria-label': t('Standard') }, list.map((x) => h('button', { type: 'button', 'aria-pressed': String(x === chosen), onclick: () => { chosen = x; draw(); box.querySelector('.seg [aria-pressed="true"]').focus(); } }, x.name))),
        badge(t('{done} of {all} in place', { done, all: chosen.steps.length }), done === chosen.steps.length ? 'ok' : '', done === chosen.steps.length ? 'check' : null)),
      h('p.muted.small', tServer(chosen.text)),
      h('ul.tasks', chosen.steps.map(step)),
      chosen.system.length ? [h('h3', t('For the whole WAF')), h('ul.tasks', chosen.system.map(outside))] : null,
      notice(tServer(note)));
    count();
  }
  const load = () => api('/api/sites/' + encodeURIComponent(site.id) + '/standards').then((r) => {
    list = r.standards; note = r.note; chosen = list[0];
    for (const x of list) picked.set(x.id, new Set(x.steps.filter((s) => s.state === 'set').map((s) => s.id)));
    draw();
  }, (e) => fill(box, failed(e, load)));
  const dlg = openDialog({ title: t('Security standards'), body: box, wide: true,
    actions: [h('button.btn', { type: 'button', onclick: () => dlg.close() }, readonly ? t('Close') : t('Cancel')), readonly ? null : go].filter(Boolean) });
  load();
}
