'use strict';
// ---------------------------------------------------------------------------
// Files with secrets that the WAF engine has to read: the private keys, the site list (password
// hashes of protected paths) and the settings of the engine (key of its control port).
//
// The engine is another user (uid and gid 65532 in the shipped image), so they belong to group
// CERT_GID with mode 0640. That needs the right to change the group: the Console container runs
// as root and has it. Where it does not work they stay readable for every account (0644),
// because an engine that cannot read its sites or keys serves nobody.
// ---------------------------------------------------------------------------
const fs = require('fs');

const ENGINE_GID = 65532;
const CERT_GID = /^\d+$/.test(process.env.CERT_GID || '') ? Number(process.env.CERT_GID) : ENGINE_GID;

// true: the file belongs to the group of the engine now.
function giveToEngine(file) { try { fs.chownSync(file, fs.statSync(file).uid, CERT_GID); return true; } catch (_) { return false; } }
function forEngine(file) { const mode = giveToEngine(file) ? 0o640 : 0o644; fs.chmodSync(file, mode); }

module.exports = { CERT_GID, forEngine, giveToEngine };
