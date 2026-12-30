// Topic "Visitor access": address lists, countries, VPN and Tor, closed pages.
import { h, notice, sides, t, toggle, tx, titled } from '../ui.js';
import { chips, choices, field, FormProblem, input, ipProblem, listEditor, multiSelect, select, setting } from '../forms.js';
import { COUNTRY_CODES } from './countries.js';
import { countryName, pathText } from './fields.js';

const card = (title, text, ...body) => h('section.card', h('div.card-head', titled('h2', title, text)), h('div.card-body', body));
export const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'];
// A method that is set and not in the list, for example through the API, gets a box as well.
// Without one the next tick somewhere else would take it away unseen.
export const methodBoxes = (values, disabled, list = METHODS) => h('div.row', { style: 'flex-wrap:wrap' }, [...new Set([...list, ...(values || [])])].map((m) => h('label.check', h('input', { type: 'checkbox', value: m, checked: (values || []).includes(m), disabled }), h('span', m))));
export const readMethods = (box) => [...box.querySelectorAll('input:checked')].map((x) => x.value);
export const MATCH = () => [['prefix', t('This address and below')], ['exact', t('Only this address')], ['regex', t('Pattern (regular expression)')]];
export function checkPath(control, match) {
  const v = control.value.trim();
  if (!v) throw new FormProblem(control, t('Enter a page address, for example /admin'));
  if (match === 'regex') {
    try { RegExp(v); } catch (_) { throw new FormProblem(control, t('This pattern is not valid.')); }
    if (/^\^?\w/.test(v) && !v.includes('|')) throw new FormProblem(control, t('Every path begins with /, so this expression would never be found. Put the / in front, for example /admin.'));
    return v;
  }
  if (!v.startsWith('/')) throw new FormProblem(control, t('A page address starts with /'));
  return v;
}

function pathForm(r) {
  const path = input({ value: r.path || '', class: 'mono', placeholder: '/admin' });
  const match = select(MATCH(), { value: r.match || 'prefix' });
  const methods = methodBoxes(r.methods);
  const ips = chips({ label: t('Allowed addresses'), values: (r.ips || []).slice(), check: ipProblem, placeholder: '203.0.113.7' });
  let action = r.action || 'block'; ips.hidden = action !== 'allow_only_ips';
  return {
    body: [field({ label: t('Page address'), control: path }), field({ label: t('Applies to'), control: match }),
      choices({ legend: t('Who can open it?'), value: action, onchange: (v) => { action = v; ips.hidden = v !== 'allow_only_ips'; }, options: [{ value: 'block', title: t('Nobody'), text: t('Everyone gets the block page.') }, { value: 'allow_only_ips', title: t('Only certain addresses'), text: t('For example the office network. Everyone else gets the block page.') }] }),
      ips, h('fieldset', h('legend', t('Only for these request methods'), h('span.opt', ' (' + t('optional') + ')')), methods)],
    read() {
      const p = checkPath(path, match.value);
      if (action === 'allow_only_ips' && !ips.values().length) throw new FormProblem(ips.querySelector('input'), t('Enter at least one address that may open it.'));
      return { ...r, path: p, match: match.value, methods: readMethods(methods), action, ips: action === 'allow_only_ips' ? ips.values() : [] };
    },
  };
}

export default {
  id: 'access', icon: 'users', title: tx('Visitor access'),
  fields: ['access_rules', 'geo_block', 'vpn_block', 'path_rules'],
  risks(a, b) {
    const out = []; const g = b.geo_block || {}; const g0 = a.geo_block || {};
    if (g.mode === 'allow' && (g0.mode !== 'allow' || JSON.stringify(g0.countries) !== JSON.stringify(g.countries))) out.push(t('Only visitors from {list} can open this site from now on.', { list: g.countries.map(countryName).join(', ') }));
    if (g.mode === 'block' && g.countries.includes('ID') && !(g0.mode === 'block' && g0.countries.includes('ID'))) out.push(t('You are about to block Indonesia. Visitors from Indonesia can no longer open this site.'));
    if (b.vpn_block && b.vpn_block.enabled && b.vpn_block.level === 'strict' && !(a.vpn_block && a.vpn_block.enabled && a.vpn_block.level === 'strict')) out.push(t('Blocking data centres also stops partners and payment providers that call this site from a server. Add their addresses to the always allowed list.'));
    const wide = ((b.access_rules || {}).block_ips || []).filter((x) => /\/\d+$/.test(x) && Number(x.split('/')[1]) < (x.includes(':') ? 32 : 16) && !((a.access_rules || {}).block_ips || []).includes(x));
    if (wide.length) out.push(t('{list} covers a very large number of visitors.', { list: wide.join(', ') }));
    for (const r of b.path_rules || []) if (r.path === '/' && r.match !== 'exact' && !(a.path_rules || []).some((x) => JSON.stringify(x) === JSON.stringify(r))) out.push(t('The rule for / closes the whole site.'));
    return out;
  },
  render({ draft: d, changed, redraw, readonly }) {
    const { access_rules: ar, geo_block: g, vpn_block: v } = d;
    const both = (other) => (x) => ipProblem(x) || (other.includes(x) ? t('{value} is already in the other list.', { value: x }) : '');
    const off = g.mode === 'off';
    const lands = multiSelect({ label: t('Countries'), name: 'geo_block.countries', disabled: readonly || off, values: g.countries, placeholder: t('Choose countries'), onchange: (list) => { g.countries = list; changed(); },
      options: COUNTRY_CODES.map((c) => ({ value: c, label: countryName(c), words: c })).sort((x, y) => x.label.localeCompare(y.label)) });
    const geo = h('div.stack', choices({ name: 'geo_block', legend: t('Visitors from which countries?'), value: g.mode, disabled: readonly, onchange: (x) => { g.mode = x; changed(); redraw(); }, options: [
      { value: 'off', title: t('Every country'), text: t('No restriction.') }, { value: 'block', title: t('Every country except'), text: t('Refuse the countries in the list.') }, { value: 'allow', title: t('Only certain countries'), text: t('Refuse everyone outside the list.') }] }),
    lands,
    field({ label: t('When the country is unknown'), name: 'geo_block.unknown', help: t('For example new networks that are not in the list of countries yet.'), control: select([['', t('Standard: {what}', { what: g.mode === 'block' ? t('let them in') : t('refuse them') })], ['allow', t('Let them in')], ['block', t('Refuse them')]], { value: g.unknown || '', disabled: readonly || off, onchange: (e) => { if (e.target.value) g.unknown = e.target.value; else delete g.unknown; changed(); } }) }));
    const paths = listEditor({ items: d.path_rules, disabled: readonly, onchange: changed, form: pathForm, blank: () => ({}), title: (r) => pathText(r), sub: (r) => [(r.methods || []).join(', '), r.action === 'allow_only_ips' ? t('only for {ips}', { ips: (r.ips || []).join(', ') }) : t('closed for everybody')].filter(Boolean).join(' · '), add: t('Close a page'), emptyText: t('Every page is open. Close pages that nobody needs from the internet, such as /admin or /.git'), dialogTitle: (isNew) => (isNew ? t('Close a page') : t('Change the closed page')) });
    return h('div.cards',
      sides([
      card(t('Address lists'), null, h('div.form',
        chips({ label: t('Trusted addresses'), name: 'access_rules.trusted_ips', values: ar.trusted_ips, disabled: readonly, optional: true, check: both(ar.block_ips), onchange: changed, placeholder: '203.0.113.7', help: t('For example your office or a payment provider. Countries, VPN, bot checks and speed limits do not apply to them. Attacks from there are still stopped.') }),
        chips({ label: t('Always blocked'), name: 'access_rules.block_ips', values: ar.block_ips, disabled: readonly, optional: true, check: (x) => both(ar.trusted_ips)(x) || both(ar.allow_ips)(x), onchange: changed, placeholder: '198.51.100.0/24', help: t('Only for this site. To block an address everywhere, use Blocked IPs.') }),
        h('details', { open: ar.allow_ips.length > 0 }, h('summary', { style: 'cursor:pointer' }, t('Internal site: let in only certain addresses')), h('div.form', { style: 'margin-top:14px' },
          ar.allow_ips.length ? notice(t('Only the addresses below and the trusted ones can open this site. Everybody else is refused.'), 'warn') : null,
          chips({ label: t('Only these addresses may open the site'), name: 'access_rules.allow_ips', values: ar.allow_ips, disabled: readonly, optional: true, check: both(ar.block_ips), onchange: () => { changed(); redraw(); }, placeholder: '203.0.113.0/24', help: t('Leave it empty for a public site. With the first address in this list, everybody else is shut out.') })))))], [
      card(t('Countries'), null, geo),
      card(t('VPN, proxy and Tor'), null, setting({ title: t('Refuse visitors who hide their address'), help: t('Attackers often hide behind these services, but some honest visitors use them too.'), control: toggle(v.enabled, t('Refuse visitors who hide their address'), (x) => { v.enabled = x; changed(); redraw(); }, readonly),
        body: v.enabled ? h('div.form', choices({ name: 'vpn_block.level', legend: t('How far?'), value: v.level || 'standard', disabled: readonly, onchange: (x) => { v.level = x; changed(); }, options: [{ value: 'standard', title: t('Tor and known VPN'), text: t('Rarely affects normal visitors.') }, { value: 'strict', title: t('Data centres too'), text: t('Also stops most commercial VPN services, and every program that runs on a rented server.') }] }),
          chips({ label: t('Also refuse these ranges'), name: 'vpn_block.extra_cidrs', values: v.extra_cidrs, disabled: readonly, optional: true, check: ipProblem, onchange: changed, placeholder: '198.51.100.0/24' })) : null }))]),
      card(t('Closed pages'), t('Pages of your application that not everyone should reach.'), h('div', { 'data-field': 'path_rules' }, paths.el)));
  },
};
