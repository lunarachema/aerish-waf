'use strict';
// ---------------------------------------------------------------------------
// "API protection" of a site: a required header, allowed methods, JSON only, and an
// OpenAPI document that says which paths exist and what a request to them looks like.
//
// Stored: { enabled, require_auth: { enabled, header }, allowed_methods, json_only,
//           openapi: { enabled, spec_name, rules: [{ method, pathRegex, params, body, open_query }],
//                      check: off | monitor | block, only_listed, schemas },
//           graphql?: { mode, paths, max_*, introspection }, jwt?: { mode, jwks_url, jwks, ... } }
//   openapi.enabled   refuse every address that is not in the document
//   openapi.check     compare parameters and JSON bodies: not at all, only record, refuse
//   only_listed       with check: also names that the document does not mention
//   schemas           missing: the document only gave addresses (uploaded before this
//                     existed, Swagger 2 or too large), so there is nothing to compare
// Sent with a new document: openapi.spec (or openapi_spec), JSON or YAML (openapi-read.js).
// `enabled` follows from the parts; whatever is sent for it is not used.
// ---------------------------------------------------------------------------
const { bool, isObject, list, object, oneOf, text, whole } = require('./check');
const { WAF_ENGINE } = require('./config');
const { graphql, jwt } = require('./graphql-jwt');
const { MAX_RULES, MAX_SIZE, METHODS, readOpenApi } = require('./openapi-read');

const EMPTY = () => ({ enabled: false, require_auth: { enabled: false, header: 'Authorization' }, allowed_methods: [], json_only: false, openapi: { enabled: false, rules: [], spec_name: '', check: 'off', only_listed: false } });
const MAX_NOTES = 12;
const SWAGGER = 'This is a Swagger 2 document, so only its addresses are compared. Convert it to OpenAPI 3 to compare parameters and content as well.';
const LARGE = 'The description is too large to compare parameters and content. Only its addresses are compared.';

// The rules of a new document, with a warning for every kind of thing that is not checked.
function readSpec(spec, field, c) {
  const notes = new Map();
  const got = readOpenApi(spec, {
    bad: (sentence, params) => c.bad(field, sentence, params),
    note: (what, where) => { const n = notes.get(what); if (n) n.count += 1; else notes.set(what, { count: 1, where }); },
  });
  if (!got || WAF_ENGINE !== 'coraza') return got;
  if (got.why) { notes.clear(); c.warn(field, got.why === 'swagger' ? SWAGGER : LARGE); }
  for (const [what, { count, where }] of [...notes].slice(0, MAX_NOTES)) c.warn(field, 'The description uses "{what}", which is not checked. Places: {n}, for example {where}.', { what, n: count, where: where.slice(0, 200) });
  if (notes.size > MAX_NOTES) c.warn(field, 'The description uses {n} more things that are not checked.', { n: notes.size - MAX_NOTES });
  return got;
}

// What the reader makes, sent back by the page or taken from another installation. The
// engine reports a schema that it cannot use.
const SCHEMA = 'This part of the API description cannot be read. Upload the description again.';
const schema = (v, field, c) => (isObject(v) || typeof v === 'boolean' ? v : c.bad(field, SCHEMA));
const byName = (item) => (v, field, c) => {
  if (!isObject(v)) return c.bad(field, SCHEMA);
  for (const [name, x] of Object.entries(v)) if (item(x, field + '.' + name.slice(0, 80), c) === undefined) return undefined;
  return v;
};
const parameter = object({ in: [oneOf('path', 'query', 'header'), ''], name: [text(200), ''], group: [whole(1, 200)], required: [bool], style: [oneOf('comma', 'space', 'pipe', 'deep', 'json')], schema: [schema] }, (p, field, c) => { if (!p.in || !p.name || (p.in === 'path' && !p.group)) c.bad(field, SCHEMA); });
const body = object({ required: [bool], types: [byName(schema), () => ({})] });

// checks: { header, methods, pathRegex, pathStart, pathStarts } from site-fields.js.
function apiSecurity(checks) {
  const rule = object({ method: [oneOf(...METHODS), ''], pathRegex: [checks.pathRegex, ''], params: [list(parameter, 500)], body: [body], open_query: [bool] }, (r, field, c) => { if (!r.method || !r.pathRegex) c.bad(field, 'Enter a path.'); });
  const document = object({
    enabled: [bool, false], rules: [list(rule, MAX_RULES), () => []], spec_name: [text(200), ''],
    check: [oneOf('off', 'monitor', 'block'), 'off'], only_listed: [bool, false], schemas: [byName(schema)],
  }, (o, field, c) => {
    if ((o.enabled || o.check !== 'off') && !o.rules.length) return void c.bad(field + '.spec', 'Upload the OpenAPI document first. Without it every request would be refused.');
    if (o.check !== 'off' && WAF_ENGINE !== 'coraza') return void c.bad(field + '.check', 'Comparing parameters and content needs the Coraza engine. This installation runs nginx.');
    if (o.check !== 'off' && !o.schemas) return void c.bad(field + '.check', 'The stored API description only has addresses. Upload it again to compare parameters and content.');
    if (o.schemas && JSON.stringify([o.rules, o.schemas]).length > MAX_SIZE) c.bad(field + '.spec', LARGE);
  });
  const shape = object({
    enabled: [bool], require_auth: [object({ enabled: [bool, false], header: [checks.header, 'Authorization'] }), () => EMPTY().require_auth],
    allowed_methods: [checks.methods, () => []], json_only: [bool, false], openapi: [document, () => EMPTY().openapi],
    graphql: [graphql(checks)], jwt: [jwt(checks)],
  }, (o) => {
    if (!o.require_auth.header) o.require_auth.header = 'Authorization';
    const enabled = o.require_auth.enabled || o.json_only || o.allowed_methods.length > 0 || o.openapi.enabled || (o.openapi.check || 'off') !== 'off' || [o.graphql, o.jwt].some((x) => x && x.mode !== 'off');
    return { ...o, enabled };
  });
  return (v, field, c, old) => {
    if (!isObject(v)) return shape(v, field, c, old);
    // Names that older API clients use.
    const { openapi_spec, openapi_enabled, openapi_spec_name, ...input } = v;
    const doc = { ...(input.openapi || {}) };
    if (openapi_enabled !== undefined) doc.enabled = openapi_enabled;
    if (openapi_spec_name !== undefined) doc.spec_name = openapi_spec_name;
    const spec = openapi_spec || doc.spec; delete doc.spec;
    if (!spec) return shape({ ...input, openapi: doc }, field, c, old);
    const got = readSpec(String(spec), field + '.openapi.spec', c);
    if (!got) return undefined;
    doc.rules = got.rules; delete doc.schemas;
    if (got.schemas) doc.schemas = got.schemas;
    else if (doc.check && doc.check !== 'off') return c.bad(field + '.openapi.check', 'Of this document only the addresses can be compared, because it is Swagger 2 or too large. Choose Off here, or convert or shorten the document.');
    return shape({ ...input, openapi: doc }, field, c);
  };
}

module.exports = { EMPTY, apiSecurity };
