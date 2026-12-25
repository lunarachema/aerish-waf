// Topic "Data and browser": personal data in responses, and headers that tell the
// browser of a visitor to be careful.
import { h, sides, t, toggle, tx, titled } from '../ui.js';
import { choices, field, FormProblem, input, listEditor, number, select, setting, textarea } from '../forms.js';
import { DETECTORS } from './fields.js';

const card = (title, text, ...body) => h('section.card', h('div.card-head', titled('h2', title, text)), h('div.card-body', body));

function patternForm(c) {
  const name = input({ value: c.name || '', maxlength: 64, placeholder: t('Patient number') });
  const pattern = input({ value: c.pattern || '', maxlength: 400, class: 'mono', placeholder: 'RM-\\d{8}' });
  const ci = h('input', { type: 'checkbox', checked: !!c.ci });
  const sample = input({ class: 'mono' }); const verdict = h('p.help', { 'aria-live': 'polite' });
  const tryIt = () => {
    if (!sample.value || !pattern.value) { verdict.textContent = ''; return; }
    try { const m = sample.value.match(new RegExp(pattern.value, ci.checked ? 'i' : '')); verdict.textContent = m ? t('Found: {text}', { text: m[0] }) : t('Not found in this text.'); } catch (_) { verdict.textContent = t('This pattern is not valid.'); }
  };
  for (const x of [sample, pattern, ci]) x.addEventListener('input', tryIt);
  return {
    body: [field({ label: t('What is it called?'), control: name }), field({ label: t('Pattern (regular expression)'), control: pattern, help: t('\\d means a digit, {8} means eight times.') }), h('label.check', ci, h('span', t('Ignore upper and lower case'))),
      field({ label: t('Try it with a text'), control: sample, optional: true }), verdict],
    read() {
      if (!name.value.trim()) throw new FormProblem(name, t('Enter a name.'));
      if (!pattern.value) throw new FormProblem(pattern, t('Enter a pattern.'));
      try { RegExp(pattern.value); } catch (_) { throw new FormProblem(pattern, t('This pattern is not valid.')); }
      return { ...c, name: name.value.trim(), pattern: pattern.value, ci: ci.checked };
    },
  };
}
const DAY = 86400;

export default {
  id: 'data', icon: 'eye', title: tx('Data and browser'),
  fields: ['dlp', 'security_headers', 'dynamic_protection'],
  risks(a, b) {
    const out = []; const x = b.dlp || {}; const y = a.dlp || {};
    if (x.enabled && x.mode === 'block' && !(y.enabled && y.mode === 'block')) out.push(t('Pages that show personal data to the person they belong to, such as a profile page, are blocked as well. Start with recording only.'));
    if (x.enabled && x.mode === 'redact' && !(y.enabled && y.mode === 'redact')) out.push(t('Numbers are masked everywhere on this site, also where staff need to read them.'));
    const h1 = (b.security_headers || {}).hsts || {}; const h0 = (a.security_headers || {}).hsts || {};
    if (h1.enabled && !h0.enabled) out.push(t('Browsers will refuse to open this site without HTTPS for a long time, even if you change your mind. Make sure HTTPS works for good.'));
    if (h1.enabled && h1.include_subdomains && !(h0.enabled && h0.include_subdomains)) out.push(t('Every name below this domain needs working HTTPS too.'));
    if ((b.security_headers || {}).csp && (b.security_headers || {}).csp !== (a.security_headers || {}).csp) out.push(t('A wrong Content-Security-Policy makes parts of the site stop working. Open the site after saving and look at every kind of page.'));
    return out;
  },
  render({ draft: d, changed, redraw, readonly }) {
    const { dlp: x, security_headers: sh, dynamic_protection: dyn } = d;
    x.detectors = x.detectors || {}; x.detectors.custom = x.detectors.custom || [];
    const hsts = sh.hsts = sh.hsts || { enabled: false, max_age: 180 * DAY };
    const patterns = listEditor({ items: x.detectors.custom, disabled: readonly, max: 20, onchange: changed, form: patternForm, blank: () => ({}), title: (c) => c.name, sub: (c) => c.pattern, add: t('Add your own pattern'), emptyText: t('For numbers only your organisation uses, such as patient or member numbers.'), dialogTitle: (isNew) => (isNew ? t('Add your own pattern') : t('Change the pattern')) });
    const size = number({ value: x.max_kb || '', min: 1, max: 10240, placeholder: '1024', disabled: readonly, oninput: () => { if (size.value === '') delete x.max_kb; else x.max_kb = Number(size.value); changed(); } });
    const head = (k, opts) => select(opts, { value: sh[k] || '', disabled: readonly, onchange: (e) => { sh[k] = e.target.value; changed(); } });
    const known = (opts, v) => (v && !opts.some(([o]) => o === v) ? opts.concat([[v, v]]) : opts);
    const long = (k, ph) => { const el = textarea({ value: sh[k] || '', class: 'mono', rows: 3, placeholder: ph, disabled: readonly, oninput: () => { sh[k] = el.value.replace(/\s*\n\s*/g, ' ').trim(); changed(); } }); return el; };
    return h('div.cards',
      sides([
      card(t('Personal data in responses'), t('The WAF reads what your server sends out and looks for data that should not leave.'),
        setting({ title: t('Look for personal data'), help: t('The event records which kind was found, never the data itself.'), control: toggle(x.enabled, t('Look for personal data'), (v) => { x.enabled = v; if (v && !Object.keys(DETECTORS).some((k) => x.detectors[k]) && !x.detectors.custom.length) { x.detectors.nik = true; x.detectors.credit_card = true; } changed(); redraw(); }, readonly),
          body: x.enabled ? h('div.form',
            choices({ name: 'dlp.mode', legend: t('What happens when something is found?'), value: x.mode || 'monitor', disabled: readonly, onchange: (v) => { x.mode = v; changed(); }, options: [
              { value: 'monitor', title: t('Only record'), text: t('Nothing changes for visitors. Start here.') }, { value: 'redact', title: t('Mask'), text: t('Digits are replaced by stars, the rest of the page stays the same.') }, { value: 'block', title: t('Block the page'), text: t('The visitor sees the block page instead.') }] }),
            h('fieldset', { 'data-field': 'dlp.detectors' }, h('legend', t('What to look for')), h('div.stack-s', Object.entries(DETECTORS).map(([k, l]) => h('label.check', h('input', { type: 'checkbox', checked: !!x.detectors[k], disabled: readonly, onchange: (e) => { x.detectors[k] = e.target.checked; changed(); } }), h('span', t(l)))))),
            h('div.field', { 'data-field': 'dlp.detectors.custom' }, h('span.label', t('Your own patterns')), patterns.el),
            field({ label: t('Largest response checked (KB)'), name: 'dlp.max_kb', optional: true, control: size, help: t('Of larger responses only the first part is checked.') })) : null })),
      card(t('Protection inside the browser'), null, setting({ title: t('Notice automated browsers'), help: t('Adds a small script to every page that recognises programs pretending to be a visitor. It collects no personal data.'), control: toggle(dyn.enabled, t('Notice automated browsers'), (v) => { dyn.enabled = v; changed(); }, readonly) }))], [
      card(t('Browser security headers'), t('Extra instructions for the browser of your visitors. The WAF adds them to every page.'),
        setting({ title: t('Always use HTTPS (HSTS)'), help: t('Browsers remember to open this site with HTTPS only.'), control: toggle(hsts.enabled, t('Always use HTTPS (HSTS)'), (v) => { hsts.enabled = v; if (v && !hsts.max_age) hsts.max_age = 180 * DAY; changed(); redraw(); }, readonly),
          body: hsts.enabled ? h('div.form', field({ label: t('Remember for'), name: 'security_headers.hsts.max_age', control: select(known([[String(DAY), t('1 day (to try it)')], [String(30 * DAY), t('30 days')], [String(180 * DAY), t('180 days')], [String(365 * DAY), t('1 year')], [String(730 * DAY), t('2 years')], ['0', t('0: withdraw it from browsers')]], String(hsts.max_age ?? '')).map(([v, l]) => [v, /^\d+$/.test(l) ? t('{n} seconds', { n: l }) : l]), { value: String(hsts.max_age ?? 180 * DAY), disabled: readonly, onchange: (e) => { hsts.max_age = Number(e.target.value); changed(); } }) }),
            h('label.check', h('input', { type: 'checkbox', checked: !!hsts.include_subdomains, disabled: readonly, onchange: (e) => { hsts.include_subdomains = e.target.checked; changed(); } }), h('span', t('Also for every name below this domain'))),
            h('label.check', h('input', { type: 'checkbox', checked: !!hsts.preload, disabled: readonly, onchange: (e) => { hsts.preload = e.target.checked; changed(); } }), h('span', t('Allow browsers to ship it built in (preload)'), h('span.help', t('Very hard to undo. Only after a year without problems.'))))) : null }),
        h('div.form', { style: 'padding-top:16px;border-top:1px solid var(--line)' },
          field({ label: t('May other sites show this site inside their page?'), name: 'security_headers.x_frame_options', control: head('x_frame_options', [['', t('Not set')], ['SAMEORIGIN', t('Only this site itself')], ['DENY', t('Nobody')]]), help: t('Protects against clicks that visitors never meant to make.') }),
          field({ label: t('What other sites learn when a visitor follows a link'), name: 'security_headers.referrer_policy', control: head('referrer_policy', known([['', t('Not set')], ['strict-origin-when-cross-origin', t('Only the name of this site')], ['same-origin', t('Nothing')], ['no-referrer', t('Nothing, not even inside this site')]], sh.referrer_policy)) }),
          h('details', h('summary', { style: 'cursor:pointer;font-weight:600' }, t('For developers')), h('div.form', { style: 'margin-top:14px' },
            field({ label: 'Content-Security-Policy', name: 'security_headers.csp', optional: true, control: long('csp', "default-src 'self'") }), field({ label: 'Permissions-Policy', name: 'security_headers.permissions_policy', optional: true, control: long('permissions_policy', 'camera=(), microphone=()') }),
            h('div.fields', field({ label: 'Cross-Origin-Opener-Policy', name: 'security_headers.coop', control: head('coop', known([['', t('Not set')], ['same-origin', 'same-origin'], ['same-origin-allow-popups', 'same-origin-allow-popups'], ['unsafe-none', 'unsafe-none']], sh.coop)) }), field({ label: 'Cross-Origin-Resource-Policy', name: 'security_headers.corp', control: head('corp', known([['', t('Not set')], ['same-origin', 'same-origin'], ['same-site', 'same-site'], ['cross-origin', 'cross-origin']], sh.corp)) }))))))]));
  },
};
