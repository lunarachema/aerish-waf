// Topic "History": who changed what, and the way back.
import { api, badge, busy, confirmDialog, empty, failed, fill, fmtExact, fmtNum, h, icon, notice, openDialog, skeletonRows, t, timeEl, titled, toast, tServer, tx } from '../ui.js';
import { changeList } from '../forms.js';
import { FIELD_KEYS, fieldName, fieldText } from './fields.js';

const NAMES = Object.fromEntries(FIELD_KEYS.map((f) => [f, fieldName(f)]));
const PAGE = 20;

function entry(ctx, r, isCurrent) {
  const url = '/api/sites/' + encodeURIComponent(ctx.site.id);
  const detail = h('div', { hidden: true, style: 'margin-top:10px' });
  const changed = (r.changed || []).map(fieldName);
  const open = h('button.btn.btn-s', { type: 'button', 'aria-expanded': 'false', onclick: async () => {
    const show = detail.hidden;
    detail.hidden = !show; open.setAttribute('aria-expanded', String(show));
    if (!show || detail.dataset.done) return;
    fill(detail, h('span.skeleton', { style: 'width:60%' }));
    try {
      const one = await api(url + '/revisions/' + r.rev);
      const diff = one.diff || [];
      fill(detail, one.first ? h('p.muted', t('This is the oldest version that is kept.')) : diff.length ? changeList(diff, NAMES, fieldText) : h('p.muted', t('No setting was different from the version before.')));
      detail.dataset.done = '1';
    } catch (e) { fill(detail, notice(e.message, 'danger')); }
  } }, t('What changed'));
  const back = isCurrent || ctx.readonly ? null : h('button.btn.btn-s', { type: 'button', onclick: () => busy(back, async () => {
    const ok = await confirmDialog({ title: t('Go back to version {n}?', { n: r.rev }), confirm: t('Go back'),
      text: t('The settings of {date} come into use at once. The domain and the certificate stay as they are now. You can undo this from the history too.', { date: fmtExact(r.ts) }) });
    if (!ok) return;
    try {
      const x = await api(url + '/rollback', { method: 'POST', body: { version: r.rev } });
      if (!x.pending) await ctx.reload();
      const left = x.not_restored || [];
      if (left.length) { const dlg = openDialog({ title: t('Version {n} is in use again, except for this:', { n: r.rev }), body: h('div.stack', left.map((w) => notice(tServer(w), 'warn'))), actions: [h('button.btn.btn-primary', { type: 'button', onclick: () => dlg.close() }, t('Close'))] }); return; }
      toast(x.pending ? t('Your change waits for a second administrator. Until then the old settings stay in use.') : t('Version {n} is in use again.', { n: r.rev }));
    } catch (e) { toast(e.message, { danger: true }); }
  }) }, icon('undo'), t('Go back to this version'));
  return h('li', { class: isCurrent ? 'is-current' : '' }, h('div.row', h('b', t('Version {n}', { n: r.rev })), isCurrent ? badge(t('In use'), 'ok') : null, h('span.muted.small', timeEl(r.ts), ' ', t('by {name}', { name: r.actor || t('the system') }), r.approved_by ? ', ' + t('approved by {name}', { name: r.approved_by }) : '')),
    r.note_text ? h('div', tServer(r.note_text)) : null, changed.length ? h('p.muted.small', changed.join(', ')) : null,
    h('div.row', { style: 'margin-top:8px' }, open, back), detail);
}

export default {
  id: 'history', icon: 'history', title: tx('History'), fields: [],
  render(ctx) {
    const box = h('div', skeletonRows(4));
    const load = async () => {
      try {
        const r = await api('/api/sites/' + encodeURIComponent(ctx.site.id) + '/revisions');
        const list = r.revisions || [];
        if (!list.length) { fill(box, empty('history', t('No saved version yet'), t('From now on every saved change appears here.'))); return; }
        const ul = h('ul.timeline');
        const more = h('button.btn', { type: 'button', onclick: () => add() }, t('Show older versions'));
        const add = () => { const from = ul.children.length; ul.append(...list.slice(from, from + PAGE).map((x, i) => entry(ctx, x, from + i === 0))); more.hidden = ul.children.length >= list.length; };
        add();
        const k = r.kept;
        fill(box, h('div.card-body', ul, more, k ? h('p.help', t('Versions stay for a year, and the newest {n} longer. When the versions of a site need more than {mb} MB together, the oldest go first.', { n: fmtNum(k.entries), mb: fmtNum(k.max_mb) })) : null));
      } catch (e) { fill(box, failed(e, load)); }
    };
    load();
    return h('section.card', h('div.card-head', titled('h2', t('History of this site'), t('Every saved version with the person who made it. You can go back to any of them.'))), box);
  },
};
