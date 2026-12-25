'use strict';

const { execFile, spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');

// The Coraza containers have no Docker client. Looking first avoids starting a process
// that can only fail.
function hasProgram(name) {
  return String(process.env.PATH || '').split(path.delimiter).filter(Boolean).some((dir) => {
    try { fs.accessSync(path.join(dir, name), fs.constants.X_OK); return true; } catch (_) { return false; }
  });
}

// Synchronous command run (used once at startup for CRS id enumeration).
function spawnSyncSafe(cmd, args) {
  try {
    const r = spawnSync(cmd, args, { timeout: 30000, encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 });
    return {
      code: typeof r.status === 'number' ? r.status : (r.error ? 1 : 0),
      stdout: r.stdout || '',
      stderr: r.stderr || '',
    };
  } catch (e) { return { code: 1, stdout: '', stderr: String(e && e.message) }; }
}

// Run a command, resolve { code, stdout, stderr } (never rejects on non-zero).
function run(cmd, args, opts = {}) {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout: 30000, ...opts }, (err, stdout, stderr) => {
      resolve({
        code: err && typeof err.code === 'number' ? err.code : err ? 1 : 0,
        stdout: (stdout || '').toString(),
        stderr: (stderr || '').toString(),
        error: err || null,
      });
    });
  });
}
function withTimeout(promise, ms, message) {
  let timer;
  return Promise.race([
    promise.finally(() => clearTimeout(timer)),
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(message)), ms);
      timer.unref && timer.unref();
    }),
  ]);
}

module.exports = {
  hasProgram, run, spawnSyncSafe, withTimeout,
};
