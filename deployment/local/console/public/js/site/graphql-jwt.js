// Two parts of the topic "API": limits for GraphQL and signed sign-in tokens (JWT). Used by
// the page Kubernetes as well. What nobody filled in stays away; then the engine decides.
import { h, kv, notice, t, titled } from '../ui.js';
import { check, chips, choices, field, input, multiSelect, number, textarea } from '../forms.js';

const card = (title, text, ...body) => h('section.card', h('div.card-head', titled('h2', title, text)), h('div.card-body', body));
const isOn = (x) => !!x && (x.mode === 'monitor' || x.mode === 'block');
const pathStart = (v) => (/^\/[^\s?#*]*$/.test(v) ? '' : t('Write how the path begins, starting with /, without the name of the site and without the signs * ? #.'));
// NAME, HOST and TENANT are for the reader to replace.
const PROVIDERS = [['Auth0', 'https://NAME.auth0.com/.well-known/jwks.json'], ['Keycloak', 'https://HOST/realms/NAME/protocol/openid-connect/certs'], ['Microsoft', 'https://login.microsoftonline.com/TENANT/discovery/v2.0/keys'], ['Google', 'https://www.googleapis.com/oauth2/v3/certs']];
const ALGORITHMS = ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'EdDSA'];

// Access to one group inside api_security: empty values go, and so does a group that says nothing.
function part(d, name, { changed, readonly }) {
  const all = d.api_security = d.api_security || {}; const x = all[name] || {};
  const put = (k, v) => {
    if (v === undefined || v === '' || (Array.isArray(v) && !v.length) || (k === 'mode' && v === 'off')) delete x[k]; else x[k] = Array.isArray(v) ? v.slice() : v;
    if (Object.keys(x).length) all[name] = x; else delete all[name];
    changed();
  };
  const num = (k, attrs) => { const el = number({ value: x[k] ?? '', disabled: readonly, ...attrs, oninput: () => put(k, el.value === '' ? undefined : Number(el.value)) }); return el; };
  const text = (k, attrs) => { const el = input({ value: x[k] || '', class: 'mono', disabled: readonly, ...attrs, oninput: () => put(k, el.value.trim()) }); return el; };
  return { x, put, num, text };
}

export function graphqlCard(ctx) {
  const { draft: d, redraw, readonly } = ctx; const { x, put, num } = part(d, 'graphql', ctx); const at = 'api_security.graphql.';
  return card(t('GraphQL'), t('One GraphQL request can ask for so much that it keeps your server busy, or try many passwords at once. These limits stop that.'),
    choices({ name: at + 'mode', legend: t('What happens to a query over the limits?'), value: x.mode || 'off', disabled: readonly, onchange: (v) => { put('mode', v); redraw(); }, options: [
      { value: 'off', title: t('Off'), text: t('GraphQL queries are not counted. They are still checked for attacks.') },
      { value: 'monitor', title: t('Watch only'), text: t('Recorded but let through. Start here.') },
      { value: 'block', title: t('Block'), text: t('The request is refused and recorded. So are packed requests and requests over 4 MB, because nobody can count them.') }] }),
    isOn(x) ? h('div.form', { style: 'margin-top:16px' },
      chips({ label: t('Where your GraphQL answers'), name: at + 'paths', optional: true, disabled: readonly, values: (x.paths || []).slice(), check: pathStart, placeholder: '/graphql', onchange: (list) => put('paths', list), help: t('Leave empty for /graphql. Everything below a path counts too.') }),
      h('div.fields', { style: 'align-items:end' },
        field({ label: t('Levels inside each other'), name: at + 'max_depth', control: num('max_depth', { min: 1, max: 200, placeholder: '15' }), help: t('For example the orders of a customer with their products are three levels.') }),
        field({ label: t('Fields at the top'), name: at + 'max_root_fields', control: num('max_root_fields', { min: 1, max: 100000, placeholder: '20' }), help: t('How many different things one query may ask for.') }),
        field({ label: t('Renamed fields (aliases)'), name: at + 'max_aliases', control: num('max_aliases', { min: 0, max: 100000, placeholder: '15' }), help: t('With another name the same field can be asked for many times in one query, for example a sign-in with 100 passwords.') }),
        field({ label: t('Queries in one request'), name: at + 'max_batch', control: num('max_batch', { min: 1, max: 1000, placeholder: '10' }) })),
      h('p.help', t('The other limits count for each query. With 10 queries of 15 renamed fields, one request can still try 150 passwords. If people sign in through GraphQL, allow only a few queries in one request, best only 1.')),
      check({ label: t('Refuse questions about the schema'), checked: x.introspection === 'block', disabled: readonly, name: at + 'introspection', onchange: (v) => put('introspection', v ? 'block' : undefined), help: t('The schema lists everything your API can do. Developers need it, visitors do not. Tools such as GraphiQL stop working on this site.') })) : null);
}

const list = (v) => (v || []).join(', ');
export function jwtCard(ctx) {
  const { draft: d, redraw, readonly } = ctx; const { x, put, num, text } = part(d, 'jwt', ctx); const at = 'api_security.jwt.';
  const keys = textarea({ value: x.jwks || '', class: 'mono', rows: 4, disabled: readonly, placeholder: '{"keys":[{"kty":"RSA","n":"...","e":"AQAB"}]}', oninput: () => put('jwks', keys.value.trim()) });
  const shared = notice(t('Enter the audience if you can. Services such as Google and Microsoft sign the tokens of many applications with the same keys, and without it all of those are accepted.'), 'warn'); shared.hidden = (x.audience || []).length > 0;
  return card(t('Signed sign-in tokens (JWT)'), t('For an API whose users send a signed token. The WAF checks the signature and the expiry date before a request reaches your server.'),
    choices({ name: at + 'mode', legend: t('What happens without a valid token?'), value: x.mode || 'off', disabled: readonly, onchange: (v) => { put('mode', v); redraw(); }, options: [
      { value: 'off', title: t('Off'), text: t('Tokens are not checked. Your server has to do it.') },
      { value: 'monitor', title: t('Watch only'), text: t('Recorded but let through. Start here.') },
      { value: 'block', title: t('Block'), text: t('The request is refused with the status 401 and recorded.') }] }),
    isOn(x) ? h('div.form', { style: 'margin-top:16px' },
      h('div.stack-s', field({ label: t('Address of the public keys'), name: at + 'jwks_url', control: text('jwks_url', { placeholder: 'https://login.example.com/.well-known/jwks.json', inputmode: 'url' }), help: t('The WAF fetches the keys there and again when they change. Without a way to that address, paste the keys below.') }),
        h('p.help', t('Your sign-in service lists it under the name jwks_uri at its address /.well-known/openid-configuration.')),
        h('details.small', h('summary', { style: 'cursor:pointer' }, t('Addresses of common services')), h('div', { style: 'margin-top:10px' }, kv(PROVIDERS.map(([name, url]) => [name, h('code.break', url)]))))),
      field({ label: t('Or paste the public keys'), name: at + 'jwks', optional: true, control: keys, help: t('The text behind that address. You have to replace it yourself when the service changes its keys.') }),
      field({ label: t('Issuer (iss)'), name: at + 'issuer', optional: true, control: text('issuer', { placeholder: 'https://login.example.com/' }), help: t('Only tokens of this service are accepted. Write it as it is in the token.') }),
      chips({ label: t('Audience (aud)'), name: at + 'audience', optional: true, disabled: readonly, values: (x.audience || []).slice(), placeholder: 'api://default', onchange: (v) => { put('audience', v); shared.hidden = v.length > 0; }, help: t('The name of your application in the token. One of them is enough.') }),
      shared,
      chips({ label: t('Pages without a token'), name: at + 'exempt_paths', optional: true, disabled: readonly, values: (x.exempt_paths || []).slice(), check: (v) => (/^\/+$/.test(v) ? t('This is every page, so no request would need a token.') : pathStart(v)), placeholder: '/login', onchange: (v) => put('exempt_paths', v), help: t('For example the sign-in itself. Everything below such a path is open too.') }),
      h('details', { open: !!(x.header || x.cookie || x.algorithms || x.leeway !== undefined) }, h('summary', { style: 'cursor:pointer;font-weight:600' }, t('More about the token')), h('div.form', { style: 'margin-top:14px' },
        h('div.fields', { style: 'align-items:end' }, field({ label: t('Name of the header'), name: at + 'header', optional: true, control: text('header', { placeholder: 'Authorization' }) }), field({ label: t('Name of the cookie'), name: at + 'cookie', optional: true, control: text('cookie', { placeholder: 'session' }), help: t('Fill this in when browsers send the token in a cookie. The header counts as well.') }),
          field({ label: t('Clocks may differ by (seconds)'), name: at + 'leeway', control: num('leeway', { min: 0, max: 300, placeholder: '60' }) })),
        multiSelect({ label: t('Ways to sign'), name: at + 'algorithms', optional: true, disabled: readonly, values: x.algorithms || [], placeholder: 'RS256, ES256, EdDSA', options: ALGORITHMS.map((v) => ({ value: v, label: v })), onchange: (v) => put('algorithms', v), help: t('Leave empty for the usual ones. Shared secrets (HS256) are not possible.') })))) : null);
}

export function apiPartRisks(a, b) {
  const out = []; const [x, y] = [b.api_security || {}, a.api_security || {}]; const [g, g0] = [x.graphql || {}, y.graphql || {}]; const [j, j0] = [x.jwt || {}, y.jwt || {}];
  if (g.mode === 'block' && g0.mode !== 'block') out.push(t('GraphQL queries over the limits are refused from now on. Look at the recorded events first: an app of your own may ask for more.'));
  if (j.mode === 'block' && j0.mode !== 'block') out.push(t('Requests without a valid token are refused from now on, also ordinary pages and the sign-in itself. Open without a token: {list}', { list: list(j.exempt_paths) || t('nothing') }));
  else if (j.mode === 'block' && ['jwks_url', 'jwks', 'issuer', 'audience', 'algorithms', 'header', 'cookie'].some((k) => JSON.stringify(j[k] || '') !== JSON.stringify(j0[k] || ''))) out.push(t('Tokens are checked in another way from now on. With a wrong value nobody can use this site any more.'));
  return out;
}
