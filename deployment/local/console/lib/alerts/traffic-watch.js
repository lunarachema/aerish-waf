'use strict';
// ---------------------------------------------------------------------------
// Attack spike and block rate per site.
//
// Source: the security log of the engine (lib/log-tail.js). Installations without that
// log but with ClickHouse are measured there (lastMinute() in lib/events/clickhouse.js). Only events of the last minute count, so a
// Console that starts again never alarms about old ones.
// ---------------------------------------------------------------------------
const { ATTACKS, ERROR_PAGE, NO_ATTACK, threatKey } = require('../events/threats');

const recorded = (e) => !!e && (e.action === 'blocked' || e.action === 'detected') && e.rule_id !== ERROR_PAGE && !NO_ATTACK.has(threatKey(e.threat));
const isAttack = (e) => recorded(e) && ATTACKS.has(threatKey(e.threat));
// The engine writes a flood from one address as one line with a count.
const weight = (e) => Math.min(1e6, Math.max(1, Math.floor(Number(e.repeat)) || 1));

const MINUTE = 60 * 1000;
const CALM = 10 * MINUTE; // below the limit for this long = over
const MAX_SITES = 2000; const MAX_NAMES = 5000;

// Counts per site and second-of-minute buckets would be exact; ten-second buckets are
// enough and keep the memory small under attack.
const BUCKET = 10 * 1000;
function createCounter() {
  const buckets = new Map(); // start time -> Map(site -> counts)
  const top = (m) => { let best = ''; let n = 0; for (const [k, v] of m) if (v > n) { best = k; n = v; } return best; };
  const bump = (m, k, n) => { if (k && (m.has(k) || m.size < MAX_NAMES)) m.set(k, (m.get(k) || 0) + n); };
  // The kinds, rules and addresses of the attacks and of everything that was blocked: an alert
  // names what it counted, not what a country rule refused in the same minute.
  const fresh = () => ({ blocked: 0, attacks: 0, attacks_blocked: 0, attack: [new Map(), new Map(), new Map()], block: [new Map(), new Map(), new Map()] });
  const named = ([threats, rules, ips]) => ({ threat: top(threats), rule: top(rules), ip: top(ips) });
  return {
    add(e, now) {
      if (!recorded(e)) return;
      const t = Date.parse(e.timestamp);
      if (!(t > now - 2 * MINUTE) || t > now + MINUTE) return;
      const start = Math.floor(t / BUCKET) * BUCKET;
      if (!buckets.has(start)) buckets.set(start, new Map());
      const sites = buckets.get(start); const host = String(e.host || '').toLowerCase().slice(0, 253);
      if (!sites.has(host)) { if (sites.size >= MAX_SITES) return; sites.set(host, fresh()); }
      const c = sites.get(host); const n = weight(e);
      const note = (maps) => [threatKey(e.threat), String(e.rule_id || ''), String(e.client_ip || '')].forEach((name, i) => bump(maps[i], name, n));
      if (e.action === 'blocked') { c.blocked += n; note(c.block); }
      if (isAttack(e)) { c.attacks += n; if (e.action === 'blocked') c.attacks_blocked += n; note(c.attack); }
    },
    // [{ host, blocked, attacks, attacks_blocked, attack: { threat, rule, ip }, block: the same }]
    // of the last minute; attack and block: the most common ones
    lastMinute(now) {
      const total = new Map();
      for (const [start, sites] of buckets) {
        if (start < now - 2 * MINUTE) { buckets.delete(start); continue; }
        if (start + BUCKET <= now - MINUTE) continue;
        for (const [host, c] of sites) {
          if (!total.has(host)) total.set(host, { host, ...fresh() });
          const t = total.get(host);
          for (const k of ['blocked', 'attacks', 'attacks_blocked']) t[k] += c[k];
          for (const k of ['attack', 'block']) c[k].forEach((map, i) => { for (const [name, n] of map) t[k][i].set(name, (t[k][i].get(name) || 0) + n); });
        }
      }
      return [...total.values()].map((c) => ({ ...c, attack: named(c.attack), block: named(c.block) }));
    },
  };
}

// ---- Limits --------------------------------------------------------------------
// deps: { notify, solved, openOf, config(), siteName(host) -> domain, '' = not one of ours }
function createTrafficWatcher(deps) {
  const over = new Map(); // event|site -> last time over the limit
  return {
    check(rows, now = Date.now()) {
      const cfg = deps.config();
      const total = new Map(); // names that are not ours are reported together
      for (const r of rows) {
        const site = deps.siteName(r.host);
        const t = total.get(site);
        if (!t) { total.set(site, { ...r }); continue; }
        if (r.attacks > t.attacks) t.attack = r.attack;
        if (r.blocked > t.blocked) t.block = r.block;
        t.blocked += r.blocked; t.attacks += r.attacks; t.attacks_blocked += r.attacks_blocked;
      }
      const look = (event, site, names, count, limit, extra) => {
        if (!(count > limit)) return;
        over.set(event + '|' + site, now);
        deps.notify(event, { site: site || 'unknown addresses', count, threshold: limit, window: '1m', top_threat: names.threat, top_rule: names.rule, top_ip: names.ip, ...extra }, { now });
      };
      for (const [site, r] of total) {
        look('attack_spike', site, r.attack, r.attacks, cfg.thresholds.attack_spike_per_min, { blocked: r.attacks_blocked, detected: r.attacks - r.attacks_blocked });
        look('block_threshold', site, r.block, r.blocked, cfg.thresholds.block_rate_per_min, { rate: r.blocked });
      }
      for (const event of ['attack_spike', 'block_threshold']) {
        for (const o of deps.openOf(event)) {
          const id = event + '|' + (o.key === 'unknown addresses' ? '' : o.key);
          if (now - (over.get(id) || o.seen_at) >= CALM) { over.delete(id); deps.solved(event, { site: o.key }, { now }); }
        }
      }
    },
  };
}

module.exports = { createCounter, createTrafficWatcher };
