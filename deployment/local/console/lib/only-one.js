'use strict';
// Two Consoles on one shared folder (NFS) would overwrite each other's files, for example when a
// node that was cut off comes back. With SHARED_DATA=true the one that runs writes a line into
// console.lock every 5 s; another one that finds it moving does not start. The old one can still
// write for up to 5 s after it was replaced: this makes the damage unlikely, not impossible.
const fs = require('fs');
const os = require('os');
const path = require('path');
const { STORE } = require('./config');

const FILE = path.join(path.dirname(STORE), 'console.lock');
const ME = os.hostname() + ' ' + process.pid + ' ' + Date.now();
const read = () => { try { return fs.readFileSync(FILE, 'utf8'); } catch (e) { if (e.code === 'ENOENT') return ''; throw e; } };
const mine = (text) => text.startsWith(ME + '\n');
const write = () => fs.writeFileSync(FILE, ME + '\n' + Date.now());

function onlyOne(every = 5000) {
  if (process.env.SHARED_DATA !== 'true') return;
  const before = read();
  if (before) {
    console.log('[aerish-console] looking whether another Console still uses this data folder');
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, every * 4);
    if (read() !== before) { console.error('[aerish-console] another Console uses this data folder; not started'); process.exit(1); }
  }
  write();
  setInterval(() => {
    try { if (mine(read())) return write(); } catch (_) { return undefined; } // the share does not answer: look again
    console.error('[aerish-console] another Console has taken over this data folder; stopping'); return process.exit(1);
  }, every).unref();
  process.on('exit', () => { try { if (mine(read())) fs.unlinkSync(FILE); } catch (_) { /* the next one waits */ } });
}
module.exports = { onlyOne };
