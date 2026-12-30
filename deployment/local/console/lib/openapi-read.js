'use strict';
// ---------------------------------------------------------------------------
// Reads an OpenAPI document (3.0 to 3.2, JSON or YAML) into what the engine works with
// (deployment/dev/coraza/apicontract.go and apischema.go):
//
//   { rules: [{ method, pathRegex, params, body, open_query }], schemas: { name: schema } }
//
// 3.0 and 3.1 write some things differently; here both become one form. Whatever the
// engine cannot check is left out and reported with note(), never dropped in silence.
// The list of addresses must be complete, because everything else can be refused: a
// document whose addresses cannot all be read is an error, never a shorter list. The rest
// is dropped as a whole when it would be larger than MAX_SIZE, and also for Swagger 2:
// then "schemas" is missing and "why" says so.
// ---------------------------------------------------------------------------
const { URL } = require('url');
const { isObject } = require('./check');
const re2 = require('./re2');

const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'TRACE', 'QUERY'];
const MAX_RULES = 3000;
const MAX_NODES = 200000;
const MAX_SIZE = 512 * 1024; // of rules and schemas as JSON: every stored version of a site has a copy
const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const list = (v) => (Array.isArray(v) ? v : []);
const CONTROL = /[\u0000-\u001f\u007f]/;
// For places where a word belongs. A list there would be written out with everything in it,
// and in YAML 600 bytes can hold a list of gigabytes (see spend).
const asText = (v) => (v !== null && typeof v === 'object' ? '' : String(v));

// ---- Text to document -------------------------------------------------------------
let yaml = null;
function yamlReader() {
  if (!yaml) {
    const lib = require('./vendor/js-yaml');
    // Dates stay text, as in JSON. "<<" is not in the standard any more but still common.
    yaml = (text) => lib.load(text, { schema: lib.CORE_SCHEMA.extend({ implicit: [lib.types.merge] }) });
  }
  return yaml;
}
// With "&name" and "*name" one part of a YAML file stands in many places, and with $ref one
// part of any document. In memory it is one object; written out, every place gets a copy, and
// 600 bytes can become gigabytes. So nothing is written before its length is known, and the
// reader counts what it visits again.
// left = how much JSON text may still come. Throws RangeError when v needs more. Escaped
// characters are not counted, so v may still be longer, never shorter.
function spend(v, left) {
  let rest = left;
  if (typeof v === 'string') rest -= v.length + 2;
  else if (v === null || typeof v !== 'object') rest -= v === undefined ? 0 : JSON.stringify(v).length;
  else {
    rest -= 1;
    if (Array.isArray(v)) for (const x of v) rest = spend(x, rest) - 1;
    else for (const k of Object.keys(v)) if (v[k] !== undefined) rest = spend(v[k], rest - k.length - 4);
  }
  if (rest < 0) throw new RangeError('size');
  return rest;
}

function parse(text, bad) {
  const s = text.replace(/^\ufeff/, '');
  if (/^\s*[{[]/.test(s)) { try { return JSON.parse(s); } catch (_) { /* YAML may look like this too */ } }
  try { return yamlReader()(s) || null; } catch (e) {
    const line = e && e.mark && Number.isInteger(e.mark.line) ? e.mark.line + 1 : 0;
    return bad(...(line ? ['This file is neither JSON nor YAML. The first problem is in line {line} ({reason}).', { line, reason: String(e.reason || '').slice(0, 120) }] : ['This file is neither JSON nor YAML.']));
  }
}

// ---- Addresses ----------------------------------------------------------------------
// /users/{id}/posts -> ^/users/([^/]+)/posts/?(\?.*)?$   The nginx engine compares with
// the query string, hence the optional end.
const VARIABLE = /(\{[^}/]*\})/;
function pathRegex(template) {
  const literal = (s) => s.replace(/[.*+?^${}()|[\]\\/-]/g, '\\$&');
  return '^' + template.split(VARIABLE).map((part, i) => (i % 2 ? '([^/]+)' : literal(part))).join('') + '/?(\\?.*)?$';
}
const variables = (template) => template.split(VARIABLE).filter((_, i) => i % 2).map((s) => s.slice(1, -1));
// The paths of a document are relative to its servers: https://api.example.com/v1.
function basePaths(servers) {
  const out = new Set();
  for (const s of list(servers)) {
    const url = asText((s && s.url) || '').replace(/\{([^}]+)\}/g, (m, k) => asText((s.variables && s.variables[k] && s.variables[k].default) || '') || m);
    try { out.add(decodeURI(new URL(url, 'http://server.invalid').pathname).replace(/\/+$/, '')); } catch (_) { /* not an address: ignored like browsers do */ }
  }
  return out.size ? [...out] : [''];
}

// ---- Schemas ------------------------------------------------------------------------
const COUNTS = ['minLength', 'maxLength', 'minItems', 'maxItems', 'minContains', 'maxContains', 'minProperties', 'maxProperties'];
const ONE = ['items', 'contains', 'additionalProperties', 'propertyNames', 'not', 'if', 'then', 'else'];
const MANY = ['allOf', 'anyOf', 'oneOf', 'prefixItems'];
const NAMED = ['properties', 'dependentSchemas'];
// They describe and do not limit anything.
const WORDS = new Set(['title', 'description', 'default', 'example', 'examples', 'deprecated', 'readOnly', 'writeOnly', 'externalDocs', 'xml', 'discriminator',
  '$comment', '$schema', '$id', '$defs', 'definitions', 'contentEncoding', 'contentMediaType', 'contentSchema', 'nullable']);
const FORMATS = new Set(['date', 'date-time', 'uuid', 'email', 'ipv4', 'ipv6', 'int32', 'int64']);
const LOOSE_FORMATS = new Set(['float', 'double', 'byte', 'binary', 'password', '']);
const TYPES = new Set(['null', 'boolean', 'integer', 'number', 'string', 'array', 'object']);

// JavaScript writes some characters in a way that Go does not know.
const forGo = (s) => s.replace(/\\(?:u\{([0-9a-fA-F]+)\}|u([0-9a-fA-F]{4})|(\/)|([\s\S]))/g, (m, a, b, slash) => (a || b ? '\\x{' + (a || b) + '}' : slash || m));
const readable = (pattern) => { const s = forGo(pattern); return re2.problem(s) ? null : s; };

class Reader {
  constructor(doc, note) {
    this.doc = doc; this.note = note; this.nodes = 0; this.left = MAX_SIZE;
    this.old = !/^3\.[1-9]/.test(asText(doc.openapi || '')); // 3.0
    this.names = new Map(); // reference -> name of the shared schema, null = not found
    this.schemas = new Map(); this.patterns = new Map();
  }

  // An expression for the engine, or null. Many places can refer to the same long one.
  usable(pattern) {
    if (!this.patterns.has(pattern)) this.patterns.set(pattern, readable(pattern));
    return this.patterns.get(pattern);
  }

  // Also for every entry of a list that is looked at: the next place may have the same list.
  count(n = 1) { if ((this.nodes += n) > MAX_NODES) throw new RangeError('nodes'); }

  // The part of the document that "#/components/schemas/Siswa" means; undefined = none.
  target(ref) {
    if (typeof ref !== 'string' || !ref.startsWith('#')) return undefined;
    let at = this.doc;
    if (ref !== '#' && ref[1] !== '/') return undefined;
    for (const part of ref.split('/').slice(1)) {
      let key; try { key = decodeURIComponent(part).replace(/~1/g, '/').replace(/~0/g, '~'); } catch (_) { return undefined; }
      if (at === null || typeof at !== 'object' || !has(at, key)) return undefined;
      at = at[key];
    }
    return at;
  }

  // Follows references of anything that is not a schema.
  follow(node, where) {
    let at = node;
    for (let i = 0; i < 20 && isObject(at) && typeof at.$ref === 'string'; i += 1) {
      const next = this.target(at.$ref);
      if (next === undefined) { this.note(at.$ref.startsWith('#') ? '$ref (not found)' : '$ref (external)', where); return null; }
      at = next;
    }
    return isObject(at) && typeof at.$ref !== 'string' ? at : null;
  }

  // The name under which a referenced schema is shared, or null.
  shared(ref, where) {
    if (this.names.has(ref)) return this.names.get(ref);
    const found = this.target(ref);
    if (found === undefined) {
      this.note(ref.startsWith('#/') || ref === '#' ? '$ref (not found)' : '$ref (external)', where);
      this.names.set(ref, null);
      return null;
    }
    const wish = (ref.split('/').pop().replace(/[^\w.-]/g, '_') || 'schema').slice(0, 80);
    let name = wish;
    for (let i = 2; this.schemas.has(name); i += 1) name = wish + '_' + i;
    this.names.set(ref, name); this.schemas.set(name, true); // before it is read: it may contain itself
    this.schemas.set(name, this.schema(found, ref));
    return name;
  }

  // The schema behind references, to look at its fields.
  plain(node) {
    let at = node;
    for (let i = 0; i < 20 && isObject(at) && typeof at.$ref === 'string'; i += 1) at = this.target(at.$ref);
    return isObject(at) ? at : {};
  }

  // Fields the server fills in. A request need not have them, although "required" names them.
  readOnlyNames(node, out = new Set(), seen = new Set()) {
    const s = this.plain(node);
    if (seen.has(s)) return out;
    seen.add(s); this.count();
    if (isObject(s.properties)) for (const [name, p] of Object.entries(s.properties)) if (this.isReadOnly(p)) out.add(name);
    for (const part of list(s.allOf)) this.readOnlyNames(part, out, seen);
    return out;
  }
  isReadOnly(p) {
    if (!isObject(p)) return false;
    this.count(list(p.allOf).length);
    return p.readOnly === true || this.plain(p).readOnly === true || list(p.allOf).some((x) => this.plain(x).readOnly === true);
  }

  schema(node, where, readOnly = new Set()) {
    this.count();
    if (typeof node === 'boolean') return node;
    if (!isObject(node)) { this.note('schema (invalid)', where); return true; }
    const out = {}; const from = { ...node };
    if (typeof node.$ref === 'string') {
      const name = this.shared(node.$ref, where);
      if (name) out.$ref = name;
      // Before 3.1 everything beside $ref is ignored. "nullable" is often meant all the same.
      if (this.old) { if (node.nullable === true && name) out.nullable = true; return name ? out : true; }
      delete from.$ref;
    }
    const skip = new Set([...readOnly, ...(Array.isArray(from.required) || from.allOf ? this.readOnlyNames(from) : [])]);
    for (const [word, v] of Object.entries(from)) this.word(out, word, v, where + '/' + word, from, skip);
    if (from.nullable === true) out.nullable = true;
    if (isObject(from.discriminator)) {
      // The discriminator picks one form; that others fit as well is no mistake then.
      if (out.oneOf) { if (out.anyOf) out.allOf = [...(out.allOf || []), { anyOf: out.oneOf }]; else out.anyOf = out.oneOf; delete out.oneOf; }
      // A base: the forms with more fields refer to it, not it to them.
      else if (!out.anyOf && out.additionalProperties === undefined) out.additionalProperties = true;
    }
    return Object.keys(out).length ? out : true;
  }

  word(out, word, v, where, all, readOnly) {
    if (WORDS.has(word) || word.startsWith('x-') || v === undefined) return;
    const not = (what = word) => this.note(what, where);
    if (Array.isArray(v)) this.count(v.length);
    if (ONE.includes(word)) { if (Array.isArray(v)) return void not(word + ' (list)'); out[word] = this.schema(v, where); return; }
    if (MANY.includes(word)) {
      if (!Array.isArray(v) || !v.length) return void not();
      out[word] = v.map((x, i) => this.schema(x, where + '/' + i, word === 'allOf' ? readOnly : undefined));
      return;
    }
    if (NAMED.includes(word)) { if (!isObject(v)) return void not(); out[word] = Object.fromEntries(Object.entries(v).map(([k, x]) => [k, this.schema(x, where + '/' + k)])); return; }
    if (COUNTS.includes(word)) { if (Number.isInteger(v) && v >= 0) out[word] = v; else not(); return; }
    switch (word) {
      case 'type': {
        const names = Array.isArray(v) ? v : [v];
        if (names.length && names.every((x) => TYPES.has(x))) out.type = names.length === 1 ? names[0] : names; else not('type ' + asText(names[0]).slice(0, 30));
        return;
      }
      // Copied as they are, once for every place that refers to this schema.
      case 'enum': if (Array.isArray(v)) { this.left = spend(v, this.left); out.enum = v; } else not(); return;
      case 'const': {
        this.left = spend(v, this.left);
        const same = JSON.stringify(v);
        out.enum = Array.isArray(all.enum) && spend(all.enum, MAX_SIZE) >= 0 ? all.enum.filter((x) => JSON.stringify(x) === same) : [v];
        return;
      }
      case 'minimum': case 'maximum': {
        const strict = word === 'minimum' ? 'exclusiveMinimum' : 'exclusiveMaximum';
        if (typeof v !== 'number') not(); else out[all[strict] === true ? strict : word] = v; // true: how 3.0 writes it
        return;
      }
      case 'exclusiveMinimum': case 'exclusiveMaximum': if (typeof v === 'number') out[word] = v; else if (typeof v !== 'boolean') not(); return;
      case 'multipleOf': if (typeof v === 'number' && v > 0) out[word] = v; else not(); return;
      case 'uniqueItems': if (v === true) out[word] = true; return;
      case 'required': {
        if (!Array.isArray(v)) return void not('required (invalid)');
        const names = v.filter((x) => typeof x === 'string' && !readOnly.has(x));
        if (names.length) out.required = names;
        return;
      }
      case 'dependentRequired': if (isObject(v) && Object.values(v).every(Array.isArray)) out[word] = v; else not(); return;
      case 'pattern': { const p = typeof v === 'string' ? this.usable(v) : null; if (p === null) not('pattern (look-around)'); else out.pattern = p; return; }
      case 'patternProperties': {
        if (!isObject(v)) return void not();
        const fine = [];
        for (const [k, x] of Object.entries(v)) { const p = this.usable(k); if (p === null) { not('pattern (look-around)'); out.additionalProperties = true; } else fine.push([p, this.schema(x, where + '/' + k)]); }
        out[word] = Object.fromEntries(fine);
        return;
      }
      case 'format': if (FORMATS.has(v)) out.format = v; else if (!LOOSE_FORMATS.has(v)) not('format ' + asText(v).slice(0, 40)); return;
      case 'unevaluatedProperties': if (typeof v === 'boolean') out[word] = v; else { out[word] = true; not(); } return;
      default: not(word.slice(0, 40));
    }
  }

  // ---- Parameters -------------------------------------------------------------------
  takes(node, type, seen = new Set()) {
    const s = this.plain(node);
    if (seen.has(s)) return false;
    seen.add(s); this.count(1 + list(s.type).length);
    if (s.type !== undefined) return list(s.type).includes(type) || s.type === type;
    if (type === 'object' && isObject(s.properties)) return true;
    return [...list(s.allOf), ...list(s.anyOf), ...list(s.oneOf)].some((x) => this.takes(x, type, seen));
  }

  // The fields of an object whose names stand in the address one by one.
  fields(node, out = { all: new Map(), required: new Set(), open: false }, seen = new Set()) {
    const s = this.plain(node);
    if (seen.has(s)) return out;
    seen.add(s); this.count();
    if (isObject(s.properties)) for (const [k, x] of Object.entries(s.properties)) out.all.set(k, x);
    for (const k of list(s.required)) out.required.add(k);
    if (s.anyOf || s.oneOf || s.patternProperties || (s.additionalProperties !== undefined && s.additionalProperties !== false)) out.open = true;
    for (const x of list(s.allOf)) this.fields(x, out, seen);
    return out;
  }

  // One parameter of the document can become several: { rows, open }.
  parameter(p, where, groups) {
    const kind = p.in; const name = p.name;
    if (typeof name !== 'string' || !name || name !== name.trim() || name.length > 200 || CONTROL.test(name)) { this.note('parameter (invalid name)', where); return { rows: [] }; }
    if (!['path', 'query', 'header'].includes(kind)) { this.note('in: ' + asText(kind).slice(0, 20), where); return { rows: [], open: kind === 'querystring' }; }
    if (kind === 'header' && /^(accept|content-type|authorization)$/i.test(name)) return { rows: [] }; // by the standard
    const row = { in: kind, name };
    if (kind === 'path') { row.group = groups.indexOf(name) + 1; if (!row.group) return { rows: [] }; }
    if (p.required === true && kind !== 'path') row.required = true;
    if (isObject(p.content)) {
      const [type, media] = Object.entries(p.content)[0] || [];
      if (type && isJson(type) && isObject(media)) { row.style = 'json'; if (media.schema !== undefined) row.schema = this.schema(media.schema, where + '/schema'); } else this.note('content: ' + String(type).slice(0, 40), where);
      return { rows: [row] };
    }
    if (p.schema === undefined) return { rows: [row] };
    const style = p.style || (kind === 'query' ? 'form' : 'simple'); const explode = p.explode === undefined ? style === 'form' : p.explode === true;
    const array = this.takes(p.schema, 'array'); const object = this.takes(p.schema, 'object');
    const plain = () => { row.schema = this.schema(p.schema, where + '/schema'); if (p.allowEmptyValue === true && isObject(row.schema)) row.schema = { ...row.schema, nullable: true }; return { rows: [row] }; };
    if (kind === 'query' && object && style === 'form' && explode) {
      const f = this.fields(p.schema);
      return { open: f.open, rows: [...f.all].map(([k, x]) => ({ in: 'query', name: k, ...(p.required === true && f.required.has(k) ? { required: true } : {}), schema: this.schema(x, where + '/schema/' + k) })) };
    }
    if (style === 'deepObject' && kind === 'query') { row.style = 'deep'; return plain(); }
    if (object || !(kind === 'query' ? ['form', 'spaceDelimited', 'pipeDelimited'] : ['simple']).includes(style)) { this.note('style: ' + asText(style).slice(0, 30) + (object ? ' (object)' : ''), where); return { rows: [row] }; }
    if (array && !explode) row.style = { spaceDelimited: 'space', pipeDelimited: 'pipe' }[style] || 'comma';
    if (array && explode && kind !== 'query') row.style = 'comma';
    return plain();
  }

  body(node, where) {
    const b = this.follow(node, where);
    if (!b || !isObject(b.content) || !Object.keys(b.content).length) return { types: { '*/*': {} } };
    this.count(Object.keys(b.content).length);
    const types = Object.entries(b.content).map(([type, media]) => {
      const name = type.split(';')[0].trim().toLowerCase(); const schema = isObject(media) ? media.schema : undefined;
      if (schema === undefined) return [name, {}];
      if (isJson(name) || name.includes('*')) { const s = this.schema(schema, where + '/' + name); return [name, s === true ? {} : s]; }
      if (/form|xml/.test(name)) this.note('schema (' + name + ')', where);
      return [name, {}];
    });
    return { ...(b.required === true ? { required: true } : {}), types: Object.fromEntries(types) };
  }
}
const isJson = (type) => /^(application|text)\/(json|[\w.+-]+\+json)$/i.test(type.split(';')[0].trim());

// ---- The whole document ---------------------------------------------------------------
// bad(sentence, params) refuses the document; note(what, where) reports what is not checked.
function readOpenApi(text, { bad, note }) {
  const doc = parse(text, bad);
  if (doc === undefined) return undefined;
  if (isObject(doc) && !isObject(doc.paths) && isObject(doc.webhooks)) return bad('This document only describes messages that the API sends itself, and no address that could be protected.');
  if (!isObject(doc) || !isObject(doc.paths)) return bad('This document has no list of paths. Choose an OpenAPI 3 document.');
  if (/^2/.test(asText(doc.swagger || ''))) return read(doc, false, bad, note, 'swagger');
  try {
    const all = read(doc, true, bad, note, '');
    if (!all || (spend(all, MAX_SIZE) >= 0 && JSON.stringify(all).length <= MAX_SIZE)) return all;
  } catch (e) { if (!(e instanceof RangeError)) throw e; } // too long, no end, or nested too deeply
  return read(doc, false, bad, () => {}, 'large');
}
const TOO_MANY = 'This document lists {count} operations. At most {max} are possible.';
// all: also parameters and content.
function read(doc, all, bad, note, why) {
  const reader = new Reader(doc, note); const rules = new Map();
  const bases = new Map(); const basesOf = (servers) => { if (!bases.has(servers)) bases.set(servers, basePaths(servers)); return bases.get(servers); };
  // A key in the address belongs to signing in, so no operation lists it as a parameter.
  const keys = Object.values((isObject(doc.components) && isObject(doc.components.securitySchemes) && doc.components.securitySchemes) || {})
    .map((s) => (isObject(s) ? reader.plain(s) : {})).filter((s) => s.type === 'apiKey' && s.in === 'query' && typeof s.name === 'string').map((s) => ({ in: 'query', name: s.name }));
  for (const [name, entry] of Object.entries(doc.paths)) {
    if (!name.startsWith('/') || !isObject(entry)) continue;
    const item = typeof entry.$ref === 'string' ? { ...(isObject(reader.target(entry.$ref)) ? reader.target(entry.$ref) : { $ref: entry.$ref }), ...Object.fromEntries(Object.entries(entry).filter(([k]) => k !== '$ref')) } : entry;
    if (typeof item.$ref === 'string') return bad('The path {path} is described in another file. Combine everything in one document first.', { path: name });
    if (isObject(item.additionalOperations)) note('additionalOperations', name);
    for (const method of METHODS) {
      const op = item[method.toLowerCase()];
      if (!op) continue;
      const rule = { method }; const where = method + ' ' + name;
      if (all) {
        const params = new Map();
        reader.count(list(item.parameters).length + list(op.parameters).length + keys.length);
        for (const p of [...list(item.parameters), ...list(op.parameters)]) { const x = reader.follow(p, where); if (x) params.set(asText(x.in) + ' ' + asText(x.name), x); }
        const rows = [];
        for (const p of params.values()) { const got = reader.parameter(p, where + ' ' + asText(p.name), variables(name)); rows.push(...got.rows); if (got.open) rule.open_query = true; }
        rows.push(...keys.filter((k) => !rows.some((r) => r.in === 'query' && r.name === k.name)));
        if (rows.length) rule.params = rows.map((r) => { const { schema, ...rest } = r; return schema === undefined || schema === true ? rest : r; });
        if (op.requestBody !== undefined) rule.body = reader.body(op.requestBody, where + ' requestBody');
      }
      for (const base of why === 'swagger' ? [asText(doc.basePath || '').replace(/\/+$/, '')] : basesOf(op.servers || item.servers || doc.servers)) {
        const regex = pathRegex(base + name); const skipped = variables(base).length;
        rules.set(method + regex, { ...rule, pathRegex: regex, ...(skipped && rule.params ? { params: rule.params.map((r) => (r.group ? { ...r, group: r.group + skipped } : r)) } : {}) });
        // Every address counts once per server, so a short file can list millions.
        if (rules.size > 10 * MAX_RULES) return bad(TOO_MANY, { count: rules.size, max: MAX_RULES });
      }
    }
  }
  if (!rules.size) return bad('This document lists no path with a method, so every request would be refused.');
  if (rules.size > MAX_RULES) return bad(TOO_MANY, { count: rules.size, max: MAX_RULES });
  return { rules: [...rules.values()], ...(all ? { schemas: Object.fromEntries(reader.schemas) } : { why }) };
}

module.exports = { MAX_RULES, MAX_SIZE, METHODS, readOpenApi };
