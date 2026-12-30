'use strict';
// Explains one event in plain words: what was found, where, and what to do about it.
// Every text is a translation key; `where` also carries parameters.
const { ATTACKS, ERROR_PAGE } = require('./threats');
const { reasonsOf } = require('./reasons');
const { COMPANIONS, RULES, THREATS, VIRTUAL_PATCH } = require('./rule-texts');

const byId = new Map(RULES.flatMap(([ids, title, text, normal]) => ids.split(' ').map((id) => [id, { title, text, normal: normal || null }])));
const isPatch = (id) => VIRTUAL_PATCH[0].test(String(id));
const known = (id) => byId.get(String(id)) || (isPatch(id) ? { title: VIRTUAL_PATCH[1], text: VIRTUAL_PATCH[2], normal: null } : null);
// Rules that no ordinary visitor sets off.
const CERTAIN = new Set(RULES.filter(([, , , normal]) => !normal).flatMap(([ids]) => ids.split(' ')).filter((id) => !/^920/.test(id)).concat(['942100', '930120']));

const ruleTitle = (id) => (known(id) || { title: String(id) === ERROR_PAGE ? THREATS.app_error[0] : '' }).title;

// "ARGS:q" -> a sentence about the place.
function placeOf(variable) {
  const [, kind, name] = /^!?&?([A-Z_]+)(?::([\s\S]+))?$/.exec(String(variable || '')) || [];
  if (!kind) return null;
  if (/_NAMES$/.test(kind)) return { key: 'Found in the name of a field.', params: {} };
  if (/^ARGS/.test(kind) && name) return { key: 'Found in the field {name}.', params: { name } };
  if (/^REQUEST_COOKIES/.test(kind) && name) return { key: 'Found in the cookie {name}.', params: { name } };
  if (/^REQUEST_HEADERS/.test(kind) && name) return { key: 'Found in the header {name}.', params: { name } };
  if (/^RESPONSE/.test(kind)) return { key: 'Found in the answer of your application.', params: {} };
  if (/^(FILES|MULTIPART)/.test(kind)) return { key: 'Found in an uploaded file.', params: {} };
  if (/^(REQUEST_BODY|XML|JSON|ARGS_POST)/.test(kind)) return { key: 'Found in the data that was sent.', params: {} };
  if (/^(REQUEST_URI|REQUEST_FILENAME|REQUEST_BASENAME|QUERY_STRING|ARGS)/.test(kind)) return { key: 'Found in the address of the page.', params: {} };
  return { key: 'Found in the way the request is built.', params: {} };
}

const PLACES = [[/^ARGS(_GET|_POST)?:/, 'field'], [/^ARGS(_GET|_POST)?_NAMES/, 'name'], [/^REQUEST_COOKIES:|^REQUEST_HEADERS:(User-Agent|Referer)$/i, 'header'], [/^REQUEST_(URI|FILENAME)/, 'address'], [/^XML/, 'xml']];
// The rules that would stop the same request next, after an exception for `rules`:
// [{ rule_id, rule_title, param?, likely }]. likely: the event found SQL or a script in exactly
// this field, so they almost certainly see the same.
function companionsOf(rules, { method, threat }) {
  const out = [];
  const add = (kind, id, param) => {
    if (rules.concat(out).some((r) => r.rule_id === id && (!r.param || r.param === param))) return;
    out.push({ rule_id: id, rule_title: ruleTitle(id), ...(param ? { param } : {}), likely: kind !== 'file' && ['sql_injection', 'xss', 'semantic'].includes(threat) });
  };
  for (const { rule_id: id, param } of rules) {
    const place = (PLACES.find(([re]) => re.test(param || '')) || [])[1];
    for (const [kind, family, own] of COMPANIONS) {
      if (!place || !family.test(String(id))) continue;
      // 10011 reads the address in three ways, so only the whole rule helps.
      const at = (where) => (kind === 'file' ? undefined : where);
      for (const other of own[place] || []) add(kind, other, at(param));
      // A field of a GET is also part of the address, and there it is read once more.
      if (['field', 'name'].includes(place) && ['GET', 'HEAD'].includes(method)) for (const other of own.address) add(kind, other, at('REQUEST_URI'));
    }
  }
  return out;
}

// Does this look like an attack and not like a false alarm? kinds, hits: what the same
// address did in the last 24 hours.
function looksReal(event, { kinds = 0, hits = 0 } = {}) {
  if (!ATTACKS.has(event.threat)) return false;
  const attacks = event.matched.filter((m) => /^(913|93\d|94[1-4]|10\d)/.test(m.rule_id));
  return event.threat === 'scanner' || CERTAIN.has(event.rule_id) || attacks.some((m) => CERTAIN.has(m.rule_id)) || new Set(attacks.map((m) => m.rule_id)).size >= 6 || (kinds >= 3 && hits >= 20);
}

// { title, text (key or { key, params }), also: more of the same, normal, advice, where: { key, params } | null, warning }
function explain(event, sender) {
  const [title, text, advice] = Object.hasOwn(THREATS, event.threat) ? THREATS[event.threat] : THREATS.waf;
  const rule = known(event.rule_id);
  const why = reasonsOf(event, !!rule); const main = rule ? null : why.find((r) => !r.beside);
  // An error page says nothing about the place of an event that is named after something else.
  const first = event.matched.find((m) => m.rule_id === event.rule_id) || event.matched.find((m) => m.rule_id !== ERROR_PAGE);
  return {
    title: rule ? rule.title : title, text: rule ? rule.text : main ? { key: main.key, params: main.params } : text, also: why.filter((r) => r !== main).map(({ key, params }) => ({ key, params })),
    normal: rule ? rule.normal : null, advice: rule && isPatch(event.rule_id) ? VIRTUAL_PATCH[3] : (main && main.advice) || advice,
    where: first ? placeOf(first.variable) : null,
    warning: looksReal(event, sender) ? 'This looks like a real attack. Do not add an exception unless you know this visitor.' : null,
  };
}

// The same texts as a list to choose from, for an exception made without an event.
const GROUPS = [[/^(942|1000004[035]|10140|10147)/, 'Database'], [/^(941|1000004[14])/, 'Scripts in pages'], [/^(932|933|934|944|10000010|1000004[678]|10145|10155|10041|100[6-9]\d\b)/, 'Commands and programs'],
  [/^(930|920440|10001$|10010|10020|10000042)/, 'Files and hidden pages'], [/^/, 'How the request is built']];
const KINDS = RULES.map(([ids, title, text, normal]) => ({ rule_ids: ids.split(' ').map(Number), title, text, normal: normal || null, group: GROUPS.find(([re]) => re.test(ids))[1] }));

module.exports = { GROUPS, KINDS, companionsOf, explain, looksReal, ruleTitle };
