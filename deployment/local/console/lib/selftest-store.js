'use strict';
// The security test of every site: selftests.json { "<site id>": { current, history[] } }.
// current is the whole last report; history keeps a short summary of earlier runs so the
// page can show a trend. Older files that stored the result flat are read as well.
const path = require('path');
const { STORE } = require('./config');
const { jsonStore } = require('./json-store');

const HISTORY_MAX = 20;
const store = jsonStore(path.join(path.dirname(STORE), 'selftests.json'), {}, { check: (v) => !!v && typeof v === 'object' && !Array.isArray(v) });
const all = () => { try { return store.read(); } catch (_) { return {}; } }; // can be made again

// A stored entry, whichever shape it was written in.
function entry(v, id) {
  if (!Object.hasOwn(v, id) || !v[id]) return null;
  const e = v[id];
  if (e.current || e.history) return { current: e.current || null, history: Array.isArray(e.history) ? e.history : [] };
  return { current: e, history: [] }; // old flat shape: the result itself
}

const lastResult = (id) => { const e = entry(all(), id); return e ? e.current : null; };
const history = (id) => { const e = entry(all(), id); return e ? e.history : []; };
const anyResult = () => Object.values(all()).some((e) => e && (e.current || e.results));

const digest = (result) => ({
  ran_at: result.ran_at, mode: result.mode, policy: result.policy,
  score: result.summary ? result.summary.score : null,
  leaked: result.summary ? result.summary.leaked : null,
  caught: result.summary ? result.summary.caught : null,
  attacks: result.summary ? result.summary.attacks : null,
  false_positives: result.summary ? result.summary.false_positives : null,
});

const save = (id, result, known) => store.update((v) => {
  const e = entry(v, id) || { current: null, history: [] };
  const hist = [digest(result), ...e.history].slice(0, HISTORY_MAX);
  v[id] = { current: result, history: hist };
  for (const k of Object.keys(v)) if (!known.has(k)) delete v[k];
});

module.exports = { anyResult, history, lastResult, save };
