// Topic "Speed": less to send, and less work for the server behind the WAF.
import { api, busy, fmtNum, h, icon, notice, t, titled, toast, toggle, tx } from '../ui.js';
import { chips, field, number, select, setting } from '../forms.js';

const card = (title, text, ...body) => h('section.card', h('div.card-head', titled('h2', title, text)), h('div.card-body', body));
const pathStart = (v) => (/^\/[^\s?#*]*$/.test(v) ? '' : t('Write how the path begins, starting with /, without the name of the site and without the signs * ? #.'));

export function compressionCard({ draft: d, changed, redraw, readonly }) {
  const x = d.compression = d.compression || { enabled: false, html: false };
  return card(t('Smaller answers'), null, setting({
    title: t('Pack answers'), help: t('Scripts, styles and data travel packed and arrive faster, most of all on a phone. Answers that your server packs itself stay as they are.'),
    control: toggle(x.enabled, t('Pack answers'), (v) => { x.enabled = v; changed(); redraw(); }, readonly),
    body: x.enabled ? h('label.check', h('input', { type: 'checkbox', checked: !!x.html, disabled: readonly, 'data-field': 'compression.html', onchange: (e) => { x.html = e.target.checked; changed(); } }), h('span', t('Pack whole pages (HTML) too'),
      h('span.help', t('Not for pages that show something secret next to a text the visitor can choose, such as a search. From the size of the packed page an attacker can guess the secret (BREACH).')))) : null,
  }));
}

const STALE = () => [['', t('Standard (1 day)')], ['0', t('Not at all')], ['3600', t('1 hour')], ['86400', t('1 day')], ['604800', t('7 days')], ['2592000', t('30 days')]];
// site: as it is stored, to empty its memory. Without it there is no button.
export function cacheCard({ site, draft: d, changed, redraw, readonly }) {
  const x = d.cache = d.cache || { enabled: false, paths: [] };
  const put = (k, v) => { if (v === '') delete x[k]; else x[k] = Number(v); changed(); };
  const size = number({ value: x.max_mb ?? '', min: 1, max: 65536, placeholder: '64', disabled: readonly, oninput: () => put('max_mb', size.value) });
  const now = x.stale_if_error === undefined || x.stale_if_error === null ? '' : String(x.stale_if_error);
  const stale = select(STALE().some(([v]) => v === now) ? STALE() : STALE().concat([[now, t('{n} seconds', { n: fmtNum(x.stale_if_error) })]]), { value: now, disabled: readonly, onchange: () => put('stale_if_error', stale.value) });
  const empty = h('button.btn.btn-s', { type: 'button', onclick: () => busy(empty, async () => {
    try {
      const r = await api('/api/sites/' + encodeURIComponent(site.id) + '/cache/purge', { method: 'POST' });
      if (r.failed) toast(t('Emptied, but {failed} of {engines} WAF servers did not answer. Try again in a moment.', { failed: r.failed, engines: r.engines }), { danger: true });
      else toast(r.purged ? t('Emptied: {n} answers are fetched again from your server.', { n: fmtNum(r.purged) }) : t('There was nothing in the memory.'));
    } catch (e) { toast(e.message, { danger: true }); }
  }) }, icon('refresh'), t('Empty the memory'));
  return card(t('Answers from memory'), t('The WAF remembers answers that are the same for everybody and gives them out itself. Your server has less to do, and pictures and styles stay available while it does not answer.'), setting({
    title: t('Keep answers in memory'), help: t('Only what your application marks as public with a lifetime (Cache-Control: public, max-age) is kept, and never longer than it says.'),
    control: toggle(x.enabled, t('Keep answers in memory'), (v) => { x.enabled = v; changed(); redraw(); }, readonly),
    body: x.enabled ? h('div.form',
      notice(t('What your application marks as public is shown to everybody, even when it carries the name or the shopping cart of one visitor. List only folders with files that look the same for everyone, no pages behind a sign-in.'), 'warn'),
      d.mtls && d.mtls.enabled ? notice(t('No answers are kept while this site asks for client certificates.'), 'warn') : null,
      chips({ label: t('Folders to keep'), name: 'cache.paths', disabled: readonly, values: (x.paths || []).slice(), check: pathStart, placeholder: '/assets/', onchange: (list) => { x.paths = list.slice(); changed(); }, help: t('How the addresses begin, for example /assets/ or /images/. Upper and lower case count.') }),
      h('div.fields', field({ label: t('Memory for this site (MB)'), name: 'cache.max_mb', optional: true, control: size, help: t('Leave empty for 64 MB. All sites together have a limit as well, which belongs to the installation.') }),
        field({ label: t('Show the last answer while your server fails'), name: 'cache.stale_if_error', control: stale, help: t('Only for answers that are already in the memory. Your application can forbid it.') }))) : null,
  }), site && site.cache && site.cache.enabled && !readonly ? h('div.row', { style: 'flex-wrap:wrap;padding-top:16px;border-top:1px solid var(--line)' }, empty, h('span.help', { style: 'flex:1 1 260px' }, t('After you changed a file under the same name. Visitors get the new one at once.'))) : null);
}

export function speedRisks(a, b) {
  const out = []; const x = b.cache || {}; const y = a.cache || {};
  const had = new Set(y.enabled ? y.paths : []); const added = x.enabled ? (x.paths || []).filter((p) => !had.has(p)) : [];
  if (added.length) out.push(t('Answers below {list} are kept and shown to everybody. Make sure that nothing there belongs to a single visitor.', { list: added.join(', ') }));
  const pages = (s) => !!(s.compression && s.compression.enabled && s.compression.html);
  if (pages(b) && !pages(a)) out.push(t('Whole pages are packed from now on. Leave that off when a page shows a secret next to a text that the visitor can choose.'));
  return out;
}

export default {
  id: 'speed', icon: 'clock', title: tx('Speed'),
  fields: ['compression', 'cache'],
  risks: speedRisks,
  render: (ctx) => h('div.cards', cacheCard(ctx), compressionCard(ctx)),
};
