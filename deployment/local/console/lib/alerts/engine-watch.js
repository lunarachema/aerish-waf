'use strict';
// ---------------------------------------------------------------------------
// Watches the WAF engines and the servers behind them.
//
//   const w = createHealthWatcher({ notify, solved, forget, openOf });
//   w.check({ engines, expected, sha256, error })   one look, every 30 seconds
//
// engines: [{ address, ok, status: <answer of /status> | null, error }]; [] = none found.
// error:   the question itself failed (Docker does not answer); that says nothing about
//          the WAF and is reported separately after a while.
// Two looks in a row must agree, so a restart that takes seconds alarms nobody.
// ---------------------------------------------------------------------------
const LOOKS = 2;
const BLIND_LOOKS = 3;

function createHealthWatcher({ notify, solved, forget, openOf }) {
  const streak = new Map(); // problem -> { looks, since }
  let best = 0; // most engines seen at once, when nobody told us how many to expect
  let known = new Set(); // sites whose refusal was reported

  // True once a problem was seen often enough in a row.
  function lasting(id, present, now, looks = LOOKS) {
    if (!present) { streak.delete(id); return false; }
    const s = streak.get(id) || { looks: 0, since: new Date(now).toISOString() };
    s.looks += 1; streak.set(id, s);
    return s.looks >= looks;
  }
  const since = (id) => streak.get(id).since;
  const over = (event, payload, now) => { if (openOf(event).length) solved(event, payload, { now }); };

  function checkEngines(engines, expected, now) {
    const up = engines.filter((e) => e.ok);
    best = Math.max(best, up.length);
    const want = expected || Math.max(1, best);
    if (up.length >= want) { lasting('down', false, now); over('node_down', { running: up.length, expected: want }, now); return; }
    if (!lasting('down', true, now)) return;
    const reason = engines.filter((e) => !e.ok && e.error).map((e) => e.address + ': ' + e.error).join('; ').slice(0, 300) || 'No running WAF engine was found.';
    notify('node_down', { node: 'WAF', running: up.length, healthy: up.length, total: want, expected: want, down: want - up.length, reason, since: since('down') }, { now });
  }

  function checkConfiguration(engines, sha256, now) {
    const say = engines.filter((e) => e.ok && e.status && e.status.config);
    if (!say.length) return;
    const old = sha256 ? say.filter((e) => e.status.config.sha256 && e.status.config.sha256 !== sha256) : [];
    if (lasting('outdated', old.length > 0, now)) notify('engine_outdated', { nodes: old.map((e) => e.status.node || e.address).join(', '), since: since('outdated') }, { now });
    else if (!old.length) over('engine_outdated', {}, now);

    const refused = new Map();
    for (const { status: { config } } of say) {
      if (config.last_error) refused.set('', { error: String(config.last_error).slice(0, 300) });
      for (const s of Array.isArray(config.site_errors) ? config.site_errors : []) refused.set(String(s.domain || ''), { site: s.domain, error: String(s.error || '').slice(0, 300), serving: s.serving });
    }
    // The engine names the site; a second, general message about the same thing adds nothing.
    if (refused.size > 1) refused.delete('');
    for (const [site, p] of refused) if (lasting('refused|' + site, true, now)) { known.add(site); notify('engine_rejected', p, { now }); }
    for (const o of openOf('engine_rejected')) known.add(o.key === 'all' ? '' : o.key);
    for (const site of known) if (!refused.has(site)) { known.delete(site); streak.delete('refused|' + site); solved('engine_rejected', site ? { site } : {}, { now }); }
    for (const id of streak.keys()) if (id.startsWith('refused|') && !refused.has(id.slice(8))) streak.delete(id);
  }

  function checkOrigins(engines, now) {
    const say = engines.filter((e) => e.ok && e.status && Array.isArray(e.status.origins));
    if (!say.length) return;
    // An origin is down when every engine that watches it says so.
    const sites = new Map();
    for (const o of say.flatMap((e) => e.status.origins)) {
      if (!o || !o.domain) continue;
      if (!sites.has(o.domain)) sites.set(o.domain, new Map());
      const seen = sites.get(o.domain).get(o.origin);
      if (!seen || o.healthy) sites.get(o.domain).set(o.origin, o);
    }
    for (const [domain, origins] of sites) {
      const all = [...origins.values()]; const down = all.filter((o) => !o.healthy);
      const partly = down.length < all.length;
      // Separate counts: "one of two" may be an old story when the second one falls too.
      const some = lasting('origin|' + domain, down.length > 0, now); const none = lasting('site|' + domain, !partly, now);
      if (some) notify('origin_down', { site: domain, partly: !none, origins: down.map((o) => o.origin).join(', '), reason: down.map((o) => o.last_error).find(Boolean) || '', since: down[0].since || since('origin|' + domain) }, { now });
    }
    for (const o of openOf('origin_down')) {
      const origins = sites.get(o.key);
      if (!origins) forget('origin_down', o.key); // the site was deleted or is no longer watched
      else if ([...origins.values()].every((x) => x.healthy)) solved('origin_down', { site: o.key }, { now });
    }
  }

  return {
    check({ engines = [], expected = 0, sha256 = '', error = '' }, now = Date.now()) {
      if (error) {
        if (lasting('blind', true, now, BLIND_LOOKS)) notify('node_down', { blind: true, reason: error, since: since('blind') }, { now });
        return;
      }
      lasting('blind', false, now);
      checkEngines(engines, expected, now);
      checkConfiguration(engines, sha256, now);
      checkOrigins(engines, now);
    },
  };
}

module.exports = { createHealthWatcher };
