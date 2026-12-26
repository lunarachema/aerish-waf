'use strict';
// ---------------------------------------------------------------------------
// Aerish WAF Console: entry point. Zero dependencies (Node standard library only).
//
//   lib/router.js       request flow            lib/pages.js   HTML pages, assets
//   lib/auth-routes.js  sign-in, SSO            lib/api*.js    JSON API per resource
//   lib/boot.js         start-up, jobs          lib/jobs/      what runs in the background
// ---------------------------------------------------------------------------
const http = require('http');
const { prepare, startJobs } = require('./lib/boot');
const { HOST, PORT, WAF_ENGINE } = require('./lib/config');
const { handle } = require('./lib/router');
const { VERSION } = require('./lib/version');

require('./lib/recent-errors').start();

// The WAF asks this process about visitors, so one faulty request must not stop it.
// Many faults in a short time mean the state is broken: then stop and let the
// container restart clean.
let faults = [];
function fault(kind, e) {
  console.error('[aerish-console] ' + kind + ': ' + ((e && e.stack) || e));
  const now = Date.now();
  faults = faults.filter((t) => now - t < 60000).concat(now);
  if (faults.length > 20) { console.error('[aerish-console] too many faults in one minute, restarting'); process.exit(1); }
}
process.on('uncaughtException', (e) => fault('uncaught exception', e));
process.on('unhandledRejection', (e) => fault('unhandled rejection', e));

if (process.argv.includes('--renew-due')) {
  require('./lib/jobs/certificates').renewDueCommand().then((code) => process.exit(code), (e) => { console.error(e.message); process.exit(2); });
  return;
}
// Never starts a second Console.
if (process.argv.includes('--reset-password')) {
  process.exitCode = require('./lib/server-reset').resetCommand(process.argv.slice(2));
  return;
}
require('./lib/only-one').onlyOne();
prepare();
const server = http.createServer(handle);
// Slow senders: headers within 20 seconds, the whole request within two minutes.
server.headersTimeout = 20000;
server.requestTimeout = 120000;
server.on('clientError', (_, socket) => { if (socket.writable) socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n'); else socket.destroy(); });
server.on('error', (e) => { console.error('[aerish-console] cannot listen on ' + HOST + ':' + PORT + ': ' + e.message); process.exit(1); });
server.listen(PORT, HOST, () => {
  console.log('[aerish-console] version ' + VERSION + ' listening on http://' + HOST + ':' + PORT + ' (engine ' + WAF_ENGINE + ')');
  startJobs();
});

// `docker stop` sends SIGTERM: finish open answers, then leave.
for (const sig of ['SIGTERM', 'SIGINT']) {
  process.on(sig, () => {
    server.close(() => process.exit(0));
    if (server.closeIdleConnections) server.closeIdleConnections();
    setTimeout(() => process.exit(0), 5000).unref();
  });
}
