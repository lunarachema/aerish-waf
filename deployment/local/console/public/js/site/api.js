// Topic "API": only requests the application really knows may pass.
import { fmtNum, h, notice, sides, t, toast, toggle, tx, titled } from '../ui.js';
import { choices, field, filePick, input, setting } from '../forms.js';
import { METHODS, methodBoxes, readMethods } from './access.js';
import { apiPartRisks, graphqlCard, jwtCard } from './graphql-jwt.js';

// Methods beyond the ordinary ones, used by file shares and calendars (WebDAV).
const EXTRA = ['PROPFIND', 'PROPPATCH', 'REPORT', 'SEARCH', 'MKCOL', 'MKCALENDAR', 'COPY', 'MOVE', 'LOCK', 'UNLOCK'];
const card = (title, text, ...body) => h('section.card', h('div.card-head', titled('h2', title, text)), h('div.card-body', body));

export default {
  id: 'api', icon: 'code', title: tx('API'),
  fields: ['api_security', 'crs_allowed_methods'],
  risks(a, b) {
    const out = []; const x = b.api_security || {}; const y = a.api_security || {};
    if (x.openapi && x.openapi.enabled && !(y.openapi && y.openapi.enabled)) out.push(t('Every address that is not in the API description is refused from now on.'));
    const cx = x.openapi || {}; const cy = y.openapi || {};
    if (cx.check === 'block' && cy.check !== 'block') out.push(t('Requests that do not fit the API description are refused from now on. Look at the recorded events first: descriptions are often older than the application.'));
    if (cx.check === 'block' && cx.only_listed && !(cy.check === 'block' && cy.only_listed)) out.push(t('Requests with a parameter or field that the description does not mention are refused from now on.'));
    if (x.require_auth && x.require_auth.enabled && !(y.require_auth && y.require_auth.enabled)) out.push(t('Requests without the header {name} are refused from now on, also ordinary pages and the sign-in page itself.', { name: x.require_auth.header || 'Authorization' }));
    if (x.json_only && !y.json_only) out.push(t('Ordinary forms and file uploads are refused from now on.'));
    if (x.allowed_methods && x.allowed_methods.length && !x.allowed_methods.includes('GET')) out.push(t('Pages can no longer be opened, because GET is not in the list.'));
    return out.concat(apiPartRisks(a, b));
  },
  render(ctx) {
    const { draft: d, changed, redraw, readonly } = ctx;
    const x = d.api_security; const auth = x.require_auth = x.require_auth || { enabled: false, header: 'Authorization' };
    const oa = x.openapi = x.openapi || { enabled: false, rules: [], spec_name: '', check: 'off', only_listed: false };
    const known = !!oa.spec || (oa.rules || []).length > 0; // there is a description
    x.allowed_methods = x.allowed_methods || [];
    const methods = methodBoxes(x.allowed_methods, readonly); methods.addEventListener('change', () => { x.allowed_methods = readMethods(methods); changed(); });
    const crs = methodBoxes(d.crs_allowed_methods.filter((m) => !METHODS.includes(m)), readonly, EXTRA);
    crs.addEventListener('change', () => {
      const own = d.crs_allowed_methods.filter((m) => METHODS.includes(m)); const extra = readMethods(crs);
      d.crs_allowed_methods = own.length && own.length < METHODS.length ? own.concat(extra) : extra.length ? METHODS.concat(extra) : []; changed();
    });
    const header = input({ value: auth.header || 'Authorization', class: 'mono', disabled: readonly, oninput: () => { auth.header = header.value.trim(); changed(); } });
    const file = filePick(known ? t('Replace the description') : t('Upload a description'), '.json,.yaml,.yml,application/json', async (f) => {
      if (f.size > 4 * 1024 * 1024) { toast(t('The file is larger than 4 MB.'), { danger: true }); return; }
      // The server reads it when it is saved. The first one only records at first.
      oa.spec = await f.text(); oa.spec_name = f.name; oa.rules = []; delete oa.schemas;
      if (!known) oa.check = 'monitor';
      changed(); redraw();
    });
    return h('div.cards',
      notice(t('These rules are for sites that serve an API. For an ordinary website leave everything off.')),
      sides([
      card(t('API description'), t('The OpenAPI 3 file (JSON or YAML) of your application says which addresses exist and what a request to them looks like.'),
        h('div.form', { style: 'margin-bottom:16px', 'data-field': 'api_security.openapi' }, !known ? null : h('p.small', oa.spec ? t('Chosen: {name}. The file is read when you save.', { name: oa.spec_name }) : t('In use: {name}', { name: oa.spec_name || t('uploaded description') }) + ' (' + t('{n} addresses', { n: fmtNum(oa.rules.length) }) + ')'), readonly ? null : file),
        setting({ title: t('Only addresses in the API description'), help: t('Every other address is refused.'), control: toggle(oa.enabled, t('Only addresses in the API description'), (v) => { oa.enabled = v; changed(); }, readonly) }),
        choices({ name: 'api_security.openapi.check', legend: t('Parameters and content that do not fit the description'), value: oa.check || 'off', disabled: readonly, onchange: (v) => { oa.check = v; changed(); redraw(); }, options: [
          { value: 'off', title: t('Off'), text: t('Parameters and content are not compared.') },
          { value: 'monitor', title: t('Watch only'), text: t('Recorded but let through, whatever the protection mode of the site is. Start here: descriptions are often older than the application.') },
          { value: 'block', title: t('Block'), text: t('The request is refused and recorded.') }] }),
        (oa.check || 'off') === 'off' ? null : h('div', { style: 'margin-top:16px' }, setting({ title: t('Also names the description does not mention'), help: t('Finds parameters in the address and JSON fields that the description leaves out, for example a field that would make a visitor an administrator.'), control: toggle(oa.only_listed, t('Also names the description does not mention'), (v) => { oa.only_listed = v; changed(); }, readonly) }))),
      card(t('More API rules'), null,
        setting({ title: t('Only JSON'), help: t('Requests that send data must send JSON.'), control: toggle(x.json_only, t('Only JSON'), (v) => { x.json_only = v; changed(); }, readonly) }),
        setting({ title: t('Sign-in header required'), help: t('Refuses requests without this header before they reach your server. Your server still has to check whether it is valid.'), control: toggle(auth.enabled, t('Sign-in header required'), (v) => { auth.enabled = v; changed(); redraw(); }, readonly), body: auth.enabled ? field({ label: t('Name of the header'), name: 'api_security.require_auth.header', control: header }) : null }),
        h('div.stack-s', { style: 'padding-top:16px;border-top:1px solid var(--line)', 'data-field': 'api_security.allowed_methods', role: 'group', 'aria-label': t('Allowed request methods') }, titled('b', t('Allowed request methods'), t('Tick none to allow all of them.')), methods)),
      graphqlCard(ctx)], [
      jwtCard(ctx),
      card(t('Unusual request methods'), t('The attack rules refuse these. Tick the ones your application really uses, for example for shared folders or calendars.'), h('div', { 'data-field': 'crs_allowed_methods' }, crs))]));
  },
};
