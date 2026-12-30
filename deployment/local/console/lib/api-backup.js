'use strict';
// Backup and restore (administrators only).
//   GET  /api/backup/export                                  readable file without secrets
//   POST /api/backup/export {passphrase, include_secrets}    encrypted file; secrets unless include_secrets is false
//   POST /api/backup/import {bundle, passphrase?, mode, dry_run}
//   GET|POST /api/backup/snapshots                           stored copies; make one now
//   GET|POST /api/backup/snapshots/:id/download              the same two kinds of file
//   POST /api/backup/snapshots/:id/restore {mode, dry_run}
//   GET|PUT|DELETE /api/backup/target                         storage outside this server
//   POST /api/backup/target/send                              send a copy there now
const { auditLog } = require('./audit');
const { MAX_FILE, checkPassphrase, collect, exportFile, openFile } = require('./backup-file');
const target = require('./backup-target');
const backups = require('./backups');
const { fail } = require('./fail');
const { readJson, sendJson } = require('./http');
const { restore } = require('./restore');

const flag = (v, field, fallback) => {
  if (v === undefined || v === null) return fallback;
  if (typeof v !== 'boolean') throw fail(400, 'Send true or false here.', null, { field });
  return v;
};
function modeOf(b) {
  const mode = b.mode === undefined ? 'merge' : b.mode;
  if (!['merge', 'replace'].includes(mode)) throw fail(400, 'Choose how to restore: merge or replace.', null, { field: 'mode' });
  return mode;
}

async function sendFile(req, res, ctx, content, method, detail) {
  const b = method === 'POST' ? await readJson(req) : {};
  const passphrase = method === 'POST' ? checkPassphrase(b.passphrase) : undefined;
  const f = await exportFile(content, { passphrase, include_secrets: flag(b.include_secrets, 'include_secrets', true) });
  auditLog(req, 'backup.export', { actor: ctx.user, detail: [passphrase ? 'encrypted' : 'readable', f.secrets_included ? 'with secrets' : 'without secrets', detail].filter(Boolean).join(', ') });
  try { await backups.noteDownload(); } catch (e) { console.warn('[aerish-console] backup: ' + e.message); }
  res.writeHead(200, {
    'Content-Type': 'application/json; charset=utf-8', 'Content-Disposition': 'attachment; filename="' + f.filename + '"',
    'Content-Length': Buffer.byteLength(f.text), 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'X-Secrets-Included': String(f.secrets_included),
  });
  res.end(f.text);
}

async function restoreInto(req, res, ctx, content, b) {
  const report = await restore(content, {
    mode: modeOf(b), dryRun: flag(b.dry_run, 'dry_run', false), req, ctx, copyFirst: () => backups.create('before-restore', { damaged: [] }),
  });
  return sendJson(res, 200, report);
}

const targetAnswer = (res) => sendJson(res, 200, { ok: true, config: target.publicSettings(), state: target.result(), limits: { keep_max: target.KEEP_MAX, keep_by_hand: target.KEEP_BY_HAND } });
async function handleTarget(req, res, action, method, ctx) {
  if (!action && method === 'GET') return targetAnswer(res);
  if (!action && method === 'PUT') {
    const c = await target.change(await readJson(req));
    auditLog(req, 'backup.target', { actor: ctx.user, detail: (c.enabled ? 'on ' : 'off ') + c.endpoint + ' ' + c.bucket + ' ' + c.prefix + ' keep=' + c.keep });
    return targetAnswer(res);
  }
  if (!action && method === 'DELETE') { await target.forget(); auditLog(req, 'backup.target', { actor: ctx.user, detail: 'removed' }); return targetAnswer(res); }
  if (action === 'send' && method === 'POST') {
    let sent;
    try { sent = await target.sendNow(); } catch (e) { auditLog(req, 'backup.send', { actor: ctx.user, result: 'fail', detail: String(e.message).slice(0, 200) }); throw e; }
    auditLog(req, 'backup.send', { actor: ctx.user, target: sent.key, detail: sent.size + ' bytes' });
    return sendJson(res, 200, { ok: true, sent: { key: sent.key, at: sent.at, size: sent.size, sha256: sent.sha256 }, state: target.result() });
  }
  throw fail(404, 'Unknown address.', null, { code: 'not_found' });
}

async function handleBackupApi(req, res, pathname, method, ctx) {
  if (pathname === '/api/backup/export' && (method === 'GET' || method === 'POST')) return sendFile(req, res, ctx, collect(), method);
  if (pathname === '/api/backup/import' && method === 'POST') {
    const b = await readJson(req, MAX_FILE + 64 * 1024);
    if (b.bundle === undefined) throw fail(400, 'Choose a backup file.', null, { field: 'bundle' });
    if (b.passphrase !== undefined && typeof b.passphrase !== 'string') throw fail(400, 'Enter a passphrase.', null, { field: 'passphrase' });
    return restoreInto(req, res, ctx, await openFile(b.bundle, b.passphrase), b);
  }
  if (pathname === '/api/backup/snapshots' && method === 'GET') return sendJson(res, 200, { ok: true, snapshots: backups.list(), last: backups.result(), keep: { daily: backups.DAILY, monthly: backups.MONTHLY } });
  if (pathname === '/api/backup/snapshots' && method === 'POST') {
    const snapshot = await backups.create('manual');
    auditLog(req, 'backup.snapshot', { actor: ctx.user, target: snapshot.id });
    return sendJson(res, 201, { ok: true, snapshot });
  }
  const away = /^\/api\/backup\/target(?:\/(\w+))?$/.exec(pathname); if (away) return handleTarget(req, res, away[1], method, ctx);
  const [, id, action] = /^\/api\/backup\/snapshots\/([\w-]+)\/(download|restore)$/.exec(pathname) || [];
  if (action === 'download' && (method === 'GET' || method === 'POST')) return sendFile(req, res, ctx, await backups.read(id), method, 'copy ' + id);
  if (action === 'restore' && method === 'POST') { const b = await readJson(req); return restoreInto(req, res, ctx, await backups.read(id), b); }
  throw fail(404, 'Unknown address.', null, { code: 'not_found' });
}

module.exports = { handleBackupApi };
