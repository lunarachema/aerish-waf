'use strict';
// ---------------------------------------------------------------------------
// Settings that the running engines took, but that do not work as somebody wrote them, and the
// virtual patches they use (/status: config.warnings and config.virtual_patches). Several
// engines, for example the pods in Kubernetes, say the same: it is told once.
// ---------------------------------------------------------------------------
const { AERISH_CLI } = require('./config');
const { loadStore } = require('./store');

const list = (v) => (Array.isArray(v) ? v : []);
const text = (v, max) => String(v == null ? '' : v).slice(0, max);
const MOST = 200; // as many as one engine lists
const nameOf = (r) => text((r.status && r.status.node) || r.address, 100);

// engines: the answer of engineStatus(). Returns
// { list: [{ domain, site_id, ingress, field, message, only_on }], total,
//   patches: { rules: [number], error, differ, loaded_at } | null, asked, answered }
// only_on: names of the engines that say so when others do not, for example the one without country data.
function engineWarnings(engines) {
  const told = engines.filter((r) => r.ok && r.status && r.status.config);
  const byText = new Map(); let total = 0;
  for (const r of told) {
    const own = list(r.status.config.warnings);
    total = Math.max(total, Number(r.status.config.warnings_total) || own.length);
    for (const w of own) {
      if (!w || typeof w !== 'object') continue;
      const one = { domain: text(w.domain, 253), field: text(w.field, 200), message: text(w.message, 600) }; const key = JSON.stringify(one);
      if (!byText.has(key)) { if (byText.size >= MOST) continue; byText.set(key, { ...one, on: new Set() }); }
      byText.get(key).on.add(nameOf(r));
    }
  }
  const ids = new Map(loadStore().map((s) => [s.domain, s.id])); const knows = told.filter((r) => Array.isArray(r.status.config.warnings)).length;
  const patches = told.map((r) => r.status.config.virtual_patches).filter((p) => p && typeof p === 'object');
  return {
    // A name that is no site of the Console belongs to an Ingress.
    list: [...byText.values()].map(({ on, ...w }) => ({ ...w, site_id: ids.get(w.domain) || null, ingress: !ids.has(w.domain) && told.some((r) => !!r.status.config.ingress), only_on: on.size < knows ? [...on] : [] })),
    total: Math.max(total, byText.size),
    patches: patches.length ? {
      rules: [...new Set(patches.flatMap((p) => list(p.rules)))].filter(Number.isInteger).sort((a, b) => a - b).slice(0, 100), error: text(patches.map((p) => p.last_error).find(Boolean), 500),
      differ: new Set(patches.map((p) => text(p.sha256, 64))).size > 1, loaded_at: patches.map((p) => text(p.loaded_at, 40)).filter(Boolean).sort().pop() || null,
    } : null,
    asked: engines.length, answered: engines.filter((r) => r.ok).length,
  };
}

// ---- ENGINE_OVERRIDE ----------------------------------------------------------
// One mode for all sites, set in the environment of the engine for an emergency. It counts more than
// the settings of the sites, so whoever forgets it has no protection. null, or
// { mode: 'off' | 'monitor' | 'block' | null, word, title, text: { key, params } };
// mode null: the word is none that the engine knows, and every site keeps its own mode.
// Of several engines the one that protects least counts.
const FORCED = [['Off', 'off'], ['DetectionOnly', 'monitor'], ['On', 'block']];
function engineOverride(engines) {
  const all = engines.filter((r) => r.ok && r.status && r.status.config).map((r) => r.status.config);
  const [word, mode] = FORCED.find(([w]) => all.some((c) => c.engine_override === w)) || [];
  if (mode) {
    return { mode, word, title: mode === 'block' ? 'Every site blocks attacks right now' : 'No site blocks attacks right now', text: { ...(AERISH_CLI
      ? { key: 'The emergency setting ENGINE_OVERRIDE={word} counts more than the settings of the sites. When the emergency is over, take that line out of the file .env on the server, then run {command}.', params: { word, command: AERISH_CLI + ' start' } }
      : { key: 'The emergency setting ENGINE_OVERRIDE={word} counts more than the settings of the sites. When the emergency is over, take it out of the settings of the WAF engine and start the engine again.', params: { word } }) } };
  }
  const wrong = text(all.map((c) => c.engine_override_unknown).find(Boolean), 60);
  return wrong ? { mode: null, word: wrong, title: 'The emergency setting ENGINE_OVERRIDE does nothing', text: { key: 'It is {word}. Known are On, DetectionOnly and Off. Every site keeps its own mode.', params: { word: wrong } } } : null;
}

module.exports = { engineOverride, engineWarnings };
