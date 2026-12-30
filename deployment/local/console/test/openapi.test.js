'use strict';
// Reading an API description (lib/openapi-read.js) and saving it with a site.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { after, before, test } = require('node:test');
const { startConsole } = require('./helper');
const { MAX_SIZE, readOpenApi } = require('../lib/openapi-read');

// { rules, schemas, why, error, notes: { what: count } }
function read(doc) {
  const notes = {}; let error = null;
  const got = readOpenApi(typeof doc === 'string' ? doc : JSON.stringify(doc), { bad: (s, p) => { error = s.replace(/\{(\w+)\}/g, (_, k) => p[k]); }, note: (what) => { notes[what] = (notes[what] || 0) + 1; } });
  return { ...got, error, notes };
}
const one = (operation, more) => read({ openapi: '3.1.0', paths: { '/siswa': { post: operation } }, ...more });
// The schema of a body as the engine gets it.
const schemaOf = (schema, more = {}, version = '3.1.0') => { const r = read({ openapi: version, paths: { '/siswa': { post: { requestBody: { content: { 'application/json': { schema } } } } } }, ...more }); return { got: r.rules[0].body.types['application/json'], ...r }; };

const SCHOOL = path.join(__dirname, '../../../dev/coraza/testdata/openapi_sekolah');
test('the school API becomes what the engine is tested with', { skip: !fs.existsSync(SCHOOL + '.yaml') && 'the engine folder is not here' }, () => {
  const { rules, schemas, error, notes } = read(fs.readFileSync(SCHOOL + '.yaml', 'utf8'));
  assert.equal(error, null); assert.deepEqual(notes, { 'schema (multipart/form-data)': 1 });
  if (process.env.UPDATE_OPENAPI) fs.writeFileSync(SCHOOL + '.json', JSON.stringify({ rules, schemas }, null, 1) + '\n');
  assert.deepEqual({ rules, schemas }, JSON.parse(fs.readFileSync(SCHOOL + '.json', 'utf8')));
});

test('JSON and YAML give the same, and what is neither says where', () => {
  const yaml = 'openapi: "3.1.0"\npaths:\n  /libur/{tanggal}:\n    get:\n      parameters:\n        - {name: tanggal, in: path, required: true, schema: {type: string, enum: [2026-12-25, "no", yes]}}\n';
  const json = { openapi: '3.1.0', paths: { '/libur/{tanggal}': { get: { parameters: [{ name: 'tanggal', in: 'path', required: true, schema: { type: 'string', enum: ['2026-12-25', 'no', 'yes'] } }] } } } };
  assert.deepEqual(read(yaml), read(json)); assert.deepEqual(read('\ufeff' + JSON.stringify(json)), read(json));
  assert.deepEqual(read(yaml).rules[0].params[0].schema.enum, ['2026-12-25', 'no', 'yes']); // no dates, no booleans
  assert.match(read('openapi: 3.1.0\npaths:\n  /a: [\n').error, /neither JSON nor YAML.*line [345]/);
  assert.match(read('{"openapi": "3.1.0", "paths": ').error, /neither JSON nor YAML/);
  assert.match(read('hanya teks').error, /no list of paths/); assert.match(read('').error, /no list of paths/);
  assert.match(read({ openapi: '3.1.0', webhooks: { siswaBaru: { post: {} } } }).error, /messages that the API sends itself/);
  for (const evil of ['!!js/function "function(){}"', '!!js/undefined ""']) assert.match(read('paths: ' + evil).error, /neither JSON nor YAML/);
  assert.equal({}.polluted, undefined); read('__proto__: {polluted: 1}\npaths: {/a: {get: {}}}'); read('{"__proto__": {"polluted": 1}, "paths": {}}'); assert.equal({}.polluted, undefined);
});

test('3.0 and 3.1 write the same thing differently', () => {
  const old = (s, more) => schemaOf(s, more, '3.0.3').got; const now = (s, more) => schemaOf(s, more).got;
  assert.deepEqual(old({ type: 'number', minimum: 0, exclusiveMinimum: true, maximum: 5, exclusiveMaximum: false }), { type: 'number', exclusiveMinimum: 0, maximum: 5 });
  assert.deepEqual(now({ type: 'number', exclusiveMinimum: 0, maximum: 5 }), { type: 'number', exclusiveMinimum: 0, maximum: 5 });
  assert.deepEqual(old({ type: 'string', nullable: true }), { type: 'string', nullable: true });
  assert.deepEqual(now({ type: ['string', 'null'], const: 'a' }), { type: ['string', 'null'], enum: ['a'] });
  const more = { components: { schemas: { Wali: { type: 'object' } } } }; const ref = { $ref: '#/components/schemas/Wali', nullable: true, minProperties: 2, description: 'x' };
  assert.deepEqual(old(ref, more), { $ref: 'Wali', nullable: true }); // 3.0 ignores what stands beside $ref
  assert.deepEqual(now(ref, more), { $ref: 'Wali', nullable: true, minProperties: 2 });
});

test('what a request need not have, and which form may fit', () => {
  const more = { components: { schemas: { Dasar: { type: 'object', required: ['id', 'jenis'], properties: { id: { type: 'integer', readOnly: true }, jenis: { type: 'string' } }, discriminator: { propertyName: 'jenis' } }, Kode: { type: 'string', readOnly: true } } } };
  assert.deepEqual(schemaOf({ allOf: [{ $ref: '#/components/schemas/Dasar' }], required: ['id', 'nama', 'kode'], properties: { kode: { $ref: '#/components/schemas/Kode' } } }, more).got.required, ['nama']);
  const r = schemaOf({ $ref: '#/components/schemas/Dasar' }, more);
  assert.deepEqual([r.schemas.Dasar.required, r.schemas.Dasar.additionalProperties], [['jenis'], true]); // forms with more fields build on it
  assert.deepEqual(Object.keys(schemaOf({ oneOf: [{}, {}], discriminator: { propertyName: 'x' } }).got), ['anyOf']);
  assert.deepEqual(Object.keys(schemaOf({ oneOf: [{}, {}] }).got), ['oneOf']);
});

test('references: shared, recursive, strange and missing ones', () => {
  const more = { components: { schemas: { 'Kelas/7~A': { type: 'object', properties: { ketua: { $ref: '#/components/schemas/Siswa' } } }, Siswa: { properties: { kelas: { $ref: '#/components/schemas/Kelas~17~0A' } } } } } };
  const r = schemaOf({ $ref: '#/components/schemas/Siswa' }, more);
  assert.deepEqual(r.schemas, { Siswa: { properties: { kelas: { $ref: 'Kelas_17_0A' } } }, Kelas_17_0A: { type: 'object', properties: { ketua: { $ref: 'Siswa' } } } });
  const lost = schemaOf({ properties: { a: { $ref: '#/components/schemas/Hilang' }, b: { $ref: 'lain.yaml#/A' }, c: { $ref: 'https://example.com/a.json' } } });
  assert.deepEqual([lost.got.properties, lost.notes], [{ a: true, b: true, c: true }, { '$ref (not found)': 1, '$ref (external)': 2 }]);
  assert.equal(one({ parameters: [{ $ref: '#/components/parameters/A' }] }, { components: { parameters: { A: { $ref: '#/components/parameters/A' } } } }).rules.length, 1);
  assert.match(read({ paths: { '/a': { $ref: 'lain.json' } } }).error, /\/a is described in another file/);
  assert.equal(read({ openapi: '3.1.0', paths: { '/a': { $ref: '#/components/pathItems/A' } }, components: { pathItems: { A: { get: {}, post: {} } } } }).rules.length, 2);
});

test('what is not checked is named, and lets everything through', () => {
  const r = schemaOf({ type: 'object', properties: { situs: { type: 'string', format: 'uri' }, sandi: { type: 'string', format: 'password', pattern: '^(?=.*\\d).{8,}$' }, nama: { type: 'string', pattern: '^[\\u0041-\\u005A]\\/$' }, x: { $dynamicRef: '#x', unevaluatedItems: false }, y: { type: 'file' } } });
  assert.deepEqual(r.got.properties, { situs: { type: 'string' }, sandi: { type: 'string' }, nama: { type: 'string', pattern: '^[\\x{0041}-\\x{005A}]/$' }, x: true, y: true });
  assert.deepEqual(r.notes, { 'format uri': 1, 'pattern (look-around)': 1, $dynamicRef: 1, unevaluatedItems: 1, 'type file': 1 });
  const p = one({ parameters: [{ name: 'sesi', in: 'cookie', schema: { type: 'string' } }, { name: 'titik', in: 'path', style: 'matrix', schema: { type: 'string' } }, { name: 'a\nb', in: 'query' }, { name: 'q', in: 'query', content: { 'text/csv': {} } }] });
  assert.deepEqual([p.rules[0].params, p.notes], [[{ in: 'query', name: 'q' }], { 'in: cookie': 1, 'parameter (invalid name)': 1, 'content: text/csv': 1 }]);
});

test('parameters: inherited, replaced, taken apart and the key for signing in', () => {
  const r = read({ openapi: '3.1.0', servers: [{ url: '/{versi}', variables: { versi: { default: 'v2' } } }, { url: 'https://b.example.com/' }], components: { securitySchemes: { Kunci: { type: 'apiKey', in: 'query', name: 'api_key' }, Token: { type: 'http', scheme: 'bearer' } } },
    paths: { '/kelas/{kelas}/siswa/{id}': { parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'integer' } }, { name: 'n', in: 'query', schema: { type: 'integer' } }],
      get: { parameters: [{ name: 'n', in: 'query', schema: { type: 'string' } }, { name: 'saring', in: 'query', required: true, schema: { type: 'object', required: ['dari'], properties: { dari: { type: 'string' } }, additionalProperties: { type: 'string' } } }, { name: 'ids', in: 'header', schema: { type: 'array' } }] } } } });
  assert.deepEqual(r.rules.map((x) => x.pathRegex), ['^\\/v2\\/kelas\\/([^/]+)\\/siswa\\/([^/]+)/?(\\?.*)?$', '^\\/kelas\\/([^/]+)\\/siswa\\/([^/]+)/?(\\?.*)?$']);
  assert.deepEqual(r.rules[0].params, [{ in: 'path', name: 'id', group: 2, schema: { type: 'integer' } }, { in: 'query', name: 'n', schema: { type: 'string' } }, { in: 'query', name: 'dari', required: true, schema: { type: 'string' } }, { in: 'header', name: 'ids', style: 'comma', schema: { type: 'array' } }, { in: 'query', name: 'api_key' }]);
  assert.equal(r.rules[0].open_query, true);
});

test('Swagger 2 and documents without end only give their addresses', () => {
  const s = read({ swagger: '2.0', basePath: '/api/', paths: { '/a/{b}': { get: { parameters: [{ name: 'b', in: 'path', type: 'integer' }] } } } });
  assert.deepEqual([s.why, s.schemas, s.rules], ['swagger', undefined, [{ method: 'GET', pathRegex: '^\\/api\\/a\\/([^/]+)/?(\\?.*)?$' }]]);
  const bomb = 'openapi: 3.1.0\nx0: &x0 {type: string}\n' + Array.from({ length: 40 }, (_, i) => 'x' + (i + 1) + ': &x' + (i + 1) + ' {allOf: [*x' + i + ', *x' + i + ', *x' + i + ']}\n').join('') + 'paths:\n  /a:\n    post: {requestBody: {content: {application/json: {schema: *x40}}}}\n';
  const deep = '{"openapi":"3.1.0","paths":{"/a":{"post":{"requestBody":{"content":{"application/json":{"schema":' + '{"not":'.repeat(20000) + '{}' + '}'.repeat(20000) + '}}}}}}}';
  const wide = { openapi: '3.1.0', paths: { '/a': { post: { requestBody: { content: { 'application/json': { schema: { enum: ['x'.repeat(MAX_SIZE)] } } } } } } } };
  for (const [name, doc] of Object.entries({ bomb, deep, wide })) {
    const began = process.cpuUsage(); const r = read(doc); const d = process.cpuUsage(began); const ms = (d.user + d.system) / 1000;
    assert.deepEqual([r.error, r.why, r.rules], [null, 'large', [{ method: 'POST', pathRegex: '^\\/a/?(\\?.*)?$' }]], name);
    assert.ok(ms < 5000, name + ' took ' + ms + ' ms');
  }
});

// ---- With a site ----------------------------------------------------------------------
let c; let admin; let id;
before(async () => { c = await startConsole(); admin = await c.login(); const r = await admin.post('/api/sites', { domain: 'api.sekolah.test', tls: 'off', origins: [{ host: '10.0.0.5', port: 80 }] }); assert.equal(r.status, 201, r.text); id = r.body.site.id; });
after(() => c.stop());
const save = (openapi) => admin.patch('/api/sites/' + id, { api_security: { openapi } });
const stored = () => c.read('sites.json').find((s) => s.id === id).api_security;
const doc = JSON.stringify({ openapi: '3.0.0', paths: { '/siswa': { get: { parameters: [{ name: 'situs', in: 'query', schema: { type: 'string', format: 'uri' } }] } } } });

test('a new description only records at first and says what is left out', async () => {
  let r = await save({ spec: doc, spec_name: 'sekolah.json', check: 'monitor' });
  assert.equal(r.status, 200, r.text);
  assert.deepEqual(stored(), { enabled: true, require_auth: { enabled: false, header: 'Authorization' }, allowed_methods: [], json_only: false, openapi: { enabled: false, rules: [{ method: 'GET', pathRegex: '^\\/siswa/?(\\?.*)?$', params: [{ in: 'query', name: 'situs', schema: { type: 'string' } }] }], spec_name: 'sekolah.json', check: 'monitor', only_listed: false, schemas: {} } });
  assert.match(r.body.engine.warnings[0].message, /"format uri", which is not checked. Places: 1, for example GET \/siswa situs/);
  // What the page sends back, with another choice.
  const { api_security } = (await admin.get('/api/sites/' + id)).body.site; api_security.openapi.check = 'block'; api_security.openapi.only_listed = true;
  r = await admin.patch('/api/sites/' + id, { api_security }); assert.equal(r.status, 200, r.text);
  assert.deepEqual([stored().openapi.check, stored().openapi.only_listed, stored().openapi.rules[0].params.length], ['block', true, 1]);
});

test('a description that cannot be compared is refused together with the check', async () => {
  const swagger = JSON.stringify({ swagger: '2.0', paths: { '/a': { get: {} } } });
  for (const [openapi, field, text] of [
    [{ check: 'monitor' }, 'spec', /Upload the OpenAPI document first/], [{ check: 'mungkin' }, 'check', /Choose one of these: off, monitor, block/],
    [{ spec: swagger, check: 'monitor' }, 'check', /only the addresses can be compared/], [{ rules: [{ method: 'GET', pathRegex: '^/a$' }], check: 'block' }, 'check', /Upload it again/],
    [{ rules: [{ method: 'GET', pathRegex: '^/a$', params: [{ in: 'path', name: 'a' }] }] }, 'rules[0].params[0]', /Upload the description again/], [{ rules: [{ method: 'GET', pathRegex: '^/a$', body: { types: { 'application/json': 5 } } }] }, 'rules[0].body.types.application/json', /Upload the description again/],
    [{ rules: [{ method: 'GET', pathRegex: '^/a$' }], schemas: { A: 'x' } }, 'schemas.A', /Upload the description again/], [{ rules: [{ method: 'GET', pathRegex: '^/a$' }], schemas: { A: { enum: ['x'.repeat(MAX_SIZE)] } } }, 'spec', /too large/],
  ]) { const r = await save(openapi); assert.deepEqual([r.status, r.body.field], [400, 'api_security.openapi.' + field], r.text.slice(0, 300)); assert.match(r.body.error, text); }
  const r = await save({ spec: swagger, enabled: true }); assert.equal(r.status, 200, r.text);
  assert.match(r.body.engine.warnings[0].message, /Swagger 2 document/); assert.equal(stored().openapi.schemas, undefined);
});

// console-4: 649 bytes of YAML stood still for 17 seconds and took more than 1 GB.
test('a small file that unfolds to gigabytes gives its addresses at once', () => {
  const nested = (depth, where) => 'openapi: 3.1.0\nx-a0: &a0 [halo,halo,halo,halo,halo,halo,halo,halo,halo]\n' +
    Array.from({ length: depth }, (_, i) => 'x-a' + (i + 1) + ': &a' + (i + 1) + ' [' + Array(9).fill('*a' + i).join(',') + ']\n').join('') + 'paths: {/a: {post: {requestBody: {content: {application/json: {schema: ' + where.replace('LAST', '*a' + depth) + '}}}}}}\n';
  // Processor time and memory: only the addresses are used, because the rest is too long to store.
  // At most 0.3 s on a laptop. Written out in full it takes 3 to 17 s or all memory, so a slow machine does not fail here.
  const only = (doc, addresses, name) => {
    const t = process.cpuUsage(); const heap = process.memoryUsage().heapUsed; const r = read(doc); const d = process.cpuUsage(t); const ms = (d.user + d.system) / 1000;
    assert.deepEqual([r.error, r.why, r.rules && r.rules.length], [null, 'large', addresses], name);
    assert.ok(ms < 1500, name + ' took ' + ms + ' ms'); assert.ok(process.memoryUsage().heapUsed - heap < 200e6, name + ' took much memory');
  };
  read(nested(1, '{enum: LAST}')); // the YAML reader is loaded now
  for (const depth of [5, 8, 9, 60]) for (const where of ['{enum: LAST}', '{const: LAST}', '{enum: [1], const: LAST}', '{dependentRequired: {a: LAST}}']) only(nested(depth, where), 1, depth + ' ' + where);
  for (const word of ['properties: {anak: *s}', 'enum: [1, *s]']) only('openapi: 3.1.0\npaths: {/a: {post: {requestBody: {content: {application/json: {schema: &s {' + word + '}}}}}}}\n', 1, word);

  // The same without YAML: many addresses that refer to one long list.
  const at = (n, item) => Object.fromEntries(Array.from({ length: n }, (_, i) => ['/a' + i, item]));
  const kota = (schema) => ({ openapi: '3.1.0', paths: at(2500, { get: { parameters: [{ $ref: '#/components/parameters/Kota' }] } }), components: { parameters: { Kota: { name: 'kota', in: 'query', schema } } } });
  for (const schema of [{ enum: Array(50000).fill('Yogyakarta') }, { required: Array(50000).fill('a') }, { type: Array(50000).fill('string') }]) only(kota(schema), 2500, Object.keys(schema)[0]);
  only({ openapi: '3.1.0', paths: at(2500, { $ref: '#/x' }), x: { get: { parameters: Array(50000).fill({}) } } }, 2500, 'parameters');
  only({ openapi: '3.1.0', paths: at(2500, { post: { requestBody: { $ref: '#/x' } } }), x: { content: Object.fromEntries(Array.from({ length: 50000 }, (_, i) => ['a/' + i, {}])) } }, 2500, 'content');
  // Read for each address again, a long expression takes 2,500 times as long. Compared with a single address, in
  // processor time: a limit in milliseconds failed while the runner was busy with other jobs.
  const long = (n) => {
    const doc = kota({ pattern: 'a'.repeat(200000) }); doc.paths = Object.fromEntries(Object.entries(doc.paths).slice(0, n));
    const t = process.cpuUsage(); assert.deepEqual(read(doc).notes, { 'pattern (look-around)': n }); const d = process.cpuUsage(t); return (d.user + d.system) / 1000;
  };
  long(1); const [one, all] = [Math.max(long(1), 1), long(2500)]; assert.ok(all < 200 * one + 200, 'a long expression is read once: ' + one + ' ms for one address, ' + all + ' ms for 2500');
  const t = process.cpuUsage(); const many = read({ openapi: '3.1.0', servers: Array.from({ length: 3000 }, (_, i) => ({ url: '/v' + i })), paths: at(3000, { get: {} }) });
  assert.match(many.error, /This document lists \d+ operations\. At most 3000/); const d = process.cpuUsage(t); assert.ok((d.user + d.system) / 1000 < 2000, (d.user + d.system) / 1000 + ' ms');
});

// The same list where a word belongs: written into an address or a message it ended the process.
test('a list of gigabytes in the place of a word is not written out', () => {
  const nested = 'x-a0: &a0 [halo,halo,halo,halo,halo,halo,halo,halo,halo]\n' + Array.from({ length: 9 }, (_, i) => 'x-a' + (i + 1) + ': &a' + (i + 1) + ' [' + Array(9).fill('*a' + i).join(',') + ']\n').join('');
  const doc = (operation, head = 'openapi: 3.1.0') => nested + head + '\npaths: {/a: {post: {' + operation + '}}}\n';
  const schema = (words) => doc('requestBody: {content: {application/json: {schema: {' + words + '}}}}'); const parameter = (words) => doc('parameters: [{' + words + '}]');
  for (const [name, text] of Object.entries({
    type: schema('type: *a9'), format: schema('format: *a9'), name: parameter('in: query, name: *a9'), in: parameter('in: *a9, name: q'), style: parameter('in: query, name: q, style: *a9, schema: {type: string}'),
    openapi: doc('', 'openapi: *a9'), swagger: doc('', 'swagger: *a9'), basePath: doc('', 'swagger: "2.0"\nbasePath: *a9'), url: doc('', 'openapi: 3.1.0\nservers: [{url: *a9}]'), variable: doc('', 'openapi: 3.1.0\nservers: [{url: "/{v}", variables: {v: {default: *a9}}}]'),
  })) {
    const t = process.cpuUsage(); const r = read(text); const d = process.cpuUsage(t);
    assert.deepEqual([r.error, r.rules && r.rules.length], [null, 1], name); assert.ok((d.user + d.system) / 1000 < 400, name + ' took ' + (d.user + d.system) / 1000 + ' ms');
  }
});

test('ordinary anchors are read like the same text without them', () => {
  const doc = (id, galat, head) => 'openapi: 3.1.0\n' + head + 'paths:\n' + Array.from({ length: 300 }, (_, i) => '  /siswa' + i + '/{id}:\n    get:\n      parameters: [{name: id, in: path, required: true, schema: ' + id + '}]\n      responses: {"400": ' + galat + '}\n').join('');
  const r = read(doc('*id', '*galat', 'x-galat: &galat {description: Gagal}\nx-id: &id {type: string, enum: [a, b], const: b}\n'));
  assert.deepEqual([r.error, r.why, r.rules.length], [null, undefined, 300]); assert.deepEqual(r.rules[299].params, [{ in: 'path', name: 'id', group: 1, schema: { type: 'string', enum: ['b'] } }]);
  assert.deepEqual(r, read(doc('{type: string, enum: [a, b], const: b}', '{description: Gagal}', '')));
});
