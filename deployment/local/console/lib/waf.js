'use strict';

const { CATEGORIES, CATEGORY_KEYS, STORE, WAF_CONTAINER, WAF_ENGINE, WAF_SERVICE } = require('./config');
const fs = require('fs');
const { addresses, validateSites } = require('./engine-client');
const { hasProgram, run, spawnSyncSafe } = require('./run');

// Populated at startup from the live CRS files (falls back to the lists above).
// { sqli: [ids...], xss: [...], ... }
let CATEGORY_IDS = {};
let CATEGORY_ID_SOURCE = 'fallback';

// Enumerate ALL rule ids for each category from the CRS rule files in the WAF
// container. Cached once. Robust to CRS upgrades. If docker exec fails, we fall
// back to the (best-effort) hardcoded lists and mark the source accordingly.
function loadCategoryIdsSync() {
  const out = {};
  let enumeratedOK = true;
  // The Coraza engine has no rule files to read and does not use these ids.
  const target = WAF_ENGINE === 'coraza' ? null : wafReplicasSync()[0]; // any replica has the same CRS files
  if (!target) {
    for (const key of CATEGORY_KEYS) out[key] = CATEGORIES[key].fallback.slice();
    CATEGORY_IDS = out;
    CATEGORY_ID_SOURCE = 'fallback (no waf replica found yet)';
    return out;
  }
  for (const key of CATEGORY_KEYS) {
    const globs = CATEGORIES[key].files.map((n) => '/opt/owasp-crs/rules/REQUEST-' + n + '-*.conf').join(' ');
    // grep every `id:NNNNNN` across the category's files, unique-sort them.
    const cmd = "grep -rhoE 'id:[0-9]+' " + globs + " 2>/dev/null | grep -oE '[0-9]+' | sort -un";
    const r = spawnSyncSafe('docker', ['exec', target, 'sh', '-c', cmd]);
    const ids = (r.stdout || '')
      .split('\n').map((s) => s.trim()).filter(Boolean)
      .map((s) => parseInt(s, 10)).filter((n) => Number.isInteger(n));
    if (r.code === 0 && ids.length) {
      out[key] = ids;
    } else {
      enumeratedOK = false;
      out[key] = CATEGORIES[key].fallback.slice();
    }
  }
  CATEGORY_IDS = out;
  CATEGORY_ID_SOURCE = enumeratedOK ? 'crs-live-enumeration' : 'fallback (partial: docker exec failed)';
  return out;
}

// Enumerate the aerish-semantic BLOCKING rule ids (the deny rules, id >= 10110)
// from the mounted semantic conf inside the WAF, so per-site disable removes the
// exact live ids even if the .conf is edited. The phase:1/2 ACME guards (10100/
// 10101) are pass rules and are intentionally excluded. Falls back to the
// hardcoded list if docker exec is unavailable.
function loadSemanticIdsSync() {
  const target = WAF_ENGINE === 'coraza' ? null : wafReplicasSync()[0];
  if (!target) { SEMANTIC_RULE_IDS = SEMANTIC_RULE_IDS_FALLBACK.slice(); return SEMANTIC_RULE_IDS; }
  const cmd = "grep -hoE 'id:[0-9]+' " + SEMANTIC_CONF_IN_WAF + " 2>/dev/null | grep -oE '[0-9]+' | sort -un";
  const r = spawnSyncSafe('docker', ['exec', target, 'sh', '-c', cmd]);
  const ids = (r.stdout || '').split('\n').map((s) => parseInt(s.trim(), 10))
    .filter((n) => Number.isInteger(n) && n >= 10110);
  SEMANTIC_RULE_IDS = ids.length ? ids : SEMANTIC_RULE_IDS_FALLBACK.slice();
  return SEMANTIC_RULE_IDS;
}

// ---------------------------------------------------------------------------
// WAF replica discovery (works with `docker compose up -d --scale waf=N`)
// ---------------------------------------------------------------------------
// Return the container IDs of all running WAF replicas, discovered by the compose
// service label. Falls back to WAF_CONTAINER (if set) when nothing is found.
function wafReplicasSync() {
  if (!hasProgram('docker')) return [];
  const r = spawnSyncSafe('docker', [
    'ps', '--filter', 'label=com.docker.compose.service=' + WAF_SERVICE,
    '--filter', 'status=running', '-q',
  ]);
  let ids = (r.stdout || '').split('\n').map((s) => s.trim()).filter(Boolean);
  if (!ids.length && WAF_CONTAINER) ids = [WAF_CONTAINER];
  return ids;
}
// The same question for the alerts, where "Docker does not answer" and "no engine runs"
// must not look alike: { ids, error }. A named container only counts while it runs.
async function lookForReplicas() {
  if (!hasProgram('docker')) return { ids: [], error: 'the docker program is missing' };
  const r = await run('docker', ['ps', '--filter', 'label=com.docker.compose.service=' + WAF_SERVICE, '--filter', 'status=running', '-q']);
  if (r.code) return { ids: [], error: (r.stderr || 'docker ps failed').trim().slice(0, 200) };
  const ids = r.stdout.split('\n').map((s) => s.trim()).filter(Boolean);
  if (ids.length || !WAF_CONTAINER) return { ids, error: '' };
  const one = await run('docker', ['inspect', '-f', '{{.State.Running}}', WAF_CONTAINER]);
  return { ids: one.stdout.trim() === 'true' ? [WAF_CONTAINER] : [], error: '' };
}
// Coraza: every address behind the control-port name is one engine (no Docker access).
async function wafReplicas() { return WAF_ENGINE === 'coraza' ? addresses() : wafReplicasSync(); }
// Blocking rule ids emitted by aerish-semantic-include.conf. Enumerated live from
// the mounted rule file at startup (loadSemanticIdsSync); this is the fallback if
// the WAF container is unreachable. Keep in sync with the .conf if you hand-edit.
const SEMANTIC_RULE_IDS_FALLBACK = [10110, 10111, 10112, 10113, 10120, 10121, 10122];
const SEMANTIC_CONF_IN_WAF = '/etc/modsecurity.d/owasp-crs/rules/zzy-aerish-semantic.conf';
let SEMANTIC_RULE_IDS = SEMANTIC_RULE_IDS_FALLBACK.slice();

// ---------------------------------------------------------------------------
// WAF reload - dynamic across ALL replicas (config is on shared volumes, so every
// replica reads the same files; we validate on one, then reload each one).
// ---------------------------------------------------------------------------
// Coraza: ask a running engine to compile the stored sites over its control port. An
// engine from before that port existed is asked with `docker exec ... --validate`, but
// only when nothing answers there and this container has a Docker client at all.
async function corazaValidate() {
  let json = '[]';
  try { json = fs.readFileSync(STORE, 'utf8'); } catch (_) { /* no sites yet */ }
  const v = await validateSites(json);
  if (v.supported) return { code: v.ok ? 0 : 1, stdout: '', stderr: v.errors.map((e) => (e.domain ? e.domain + ': ' : '') + e.error).join('; ') };
  const reps = v.answered ? [] : wafReplicasSync();
  if (!reps.length) return { code: 1, stdout: '', stderr: v.answered ? 'this WAF engine is too old to check a configuration' : 'no running WAF engine answers' };
  return run('docker', ['exec', reps[0], '/coraza-waf', '--validate']);
}
async function nginxTest() {
  if (WAF_ENGINE === 'coraza') return corazaValidate();
  const reps = await wafReplicas();
  if (!reps.length) return { code: 1, stdout: '', stderr: 'no running waf replica found' };
  // Validate on the first replica; all replicas share the same config volumes.
  return run('docker', ['exec', reps[0], 'nginx', '-t']);
}
// Reload every replica. Returns { code, reloaded, failed:[{id,err}], total }.
async function nginxReload() {
  const reps = await wafReplicas();
  if (!reps.length) return { code: 1, stdout: '', stderr: 'no running waf replica found', reloaded: 0, failed: [], total: 0 };
  if (WAF_ENGINE === 'coraza') {
    // Coraza polls sites.json and rebuilds its routing table atomically on change; there
    // is no reload signal to send. Writing the store IS the reload, applied
    // within RELOAD_SECONDS. Report success across the discovered replicas.
    return { code: 0, reloaded: reps.length, failed: [], total: reps.length, stderr: '',
      stdout: 'coraza hot-reload (' + reps.length + ' replica(s), <=' + (process.env.RELOAD_SECONDS || '5') + 's)' };
  }
  const results = await Promise.all(reps.map(async (id) => {
    const r = await run('docker', ['exec', id, 'nginx', '-s', 'reload']);
    return { id, ok: r.code === 0, err: (r.stderr || r.stdout || '').trim().slice(0, 200) };
  }));
  const failed = results.filter((r) => !r.ok).map((r) => ({ id: r.id.slice(0, 12), err: r.err }));
  const reloaded = results.length - failed.length;
  return {
    code: failed.length ? 1 : 0,
    reloaded, failed, total: results.length,
    stderr: failed.length ? ('reload failed on ' + failed.length + '/' + results.length +
      ' replica(s): ' + failed.map((f) => f.id + ' (' + f.err + ')').join('; ')) : '',
    stdout: 'reloaded ' + reloaded + '/' + results.length + ' replica(s)',
  };
}

module.exports = {
  SEMANTIC_RULE_IDS_FALLBACK, loadCategoryIdsSync, loadSemanticIdsSync, lookForReplicas, nginxReload, nginxTest,
  wafReplicas, wafReplicasSync,
  get CATEGORY_IDS() { return CATEGORY_IDS; },
  get CATEGORY_ID_SOURCE() { return CATEGORY_ID_SOURCE; },
  get SEMANTIC_RULE_IDS() { return SEMANTIC_RULE_IDS; },
};
