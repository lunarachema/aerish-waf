'use strict';
// Explains one event in plain words: what was found, where, and what to do about it.
// Every text is a translation key; `where` also carries parameters.
const { ATTACKS } = require('./threats');
const { reasonOf } = require('./reasons');
const { RULES, THREATS } = require('./rule-texts');

const byId = new Map(RULES.flatMap(([ids, title, text, normal]) => ids.split(' ').map((id) => [id, { title, text, normal: normal || null }])));
const known = (id) => byId.get(String(id)) || null;
// Rules that no ordinary visitor sets off.
const CERTAIN = new Set(RULES.filter(([, , , normal]) => !normal).flatMap(([ids]) => ids.split(' ')).filter((id) => !/^920/.test(id)).concat(['942100', '930120']));

const ruleTitle = (id) => (known(id) || { title: '' }).title;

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

// Does this look like an attack and not like a false alarm? kinds, hits: what the same
// address did in the last 24 hours.
function looksReal(event, { kinds = 0, hits = 0 } = {}) {
  if (!ATTACKS.has(event.threat)) return false;
  const attacks = event.matched.filter((m) => /^(913|93\d|94[1-4]|10\d)/.test(m.rule_id));
  return event.threat === 'scanner' || CERTAIN.has(event.rule_id) || attacks.some((m) => CERTAIN.has(m.rule_id)) || new Set(attacks.map((m) => m.rule_id)).size >= 6 || (kinds >= 3 && hits >= 20);
}

// { title, text (key or { key, params }), normal, advice, where: { key, params } | null, warning }
function explain(event, sender) {
  const [title, text, advice] = Object.hasOwn(THREATS, event.threat) ? THREATS[event.threat] : THREATS.waf;
  const rule = known(event.rule_id);
  const why = rule ? null : reasonOf(event.detail);
  const first = event.matched.find((m) => m.rule_id === event.rule_id) || event.matched[0];
  return {
    title: rule ? rule.title : title, text: rule ? rule.text : why ? { key: why.key, params: why.params } : text, normal: rule ? rule.normal : null, advice: (why && why.advice) || advice,
    where: first ? placeOf(first.variable) : null,
    warning: looksReal(event, sender) ? 'This looks like a real attack. Do not add an exception unless you know this visitor.' : null,
  };
}

// The same texts as a list to choose from, for an exception made without an event.
const GROUPS = [[/^(942|10000040|10140)/, 'Database'], [/^(941|10000041)/, 'Scripts in pages'], [/^(932|933|934|944|10000010|10145|10155|10041)/, 'Commands and programs'],
  [/^(930|920440|10001$|10010|10000042)/, 'Files and hidden pages'], [/^/, 'How the request is built']];
const KINDS = RULES.map(([ids, title, text, normal]) => ({ rule_ids: ids.split(' ').map(Number), title, text, normal: normal || null, group: GROUPS.find(([re]) => re.test(ids))[1] }));

module.exports = { GROUPS, KINDS, explain, looksReal, ruleTitle };
