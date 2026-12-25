'use strict';
// The last self-test of every site: selftests.json { "<site id>": result }.
const path = require('path');
const { STORE } = require('./config');
const { jsonStore } = require('./json-store');

const store = jsonStore(path.join(path.dirname(STORE), 'selftests.json'), {}, { check: (v) => !!v && typeof v === 'object' && !Array.isArray(v) });
const all = () => { try { return store.read(); } catch (_) { return {}; } }; // can be made again
const lastResult = (id) => { const v = all(); return Object.hasOwn(v, id) ? v[id] : null; };
const anyResult = () => Object.keys(all()).length > 0;
const save = (id, result, known) => store.update((v) => { v[id] = result; for (const k of Object.keys(v)) if (!known.has(k)) delete v[k]; });

module.exports = { anyResult, lastResult, save };
