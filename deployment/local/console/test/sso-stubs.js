'use strict';
// A small OpenID Connect provider and a small LDAP directory on this machine.
const crypto = require('node:crypto');
const http = require('node:http');
const net = require('node:net');

// p.person = the claims of who signs in; p.forge(header, claims) may change the token.
async function startOidc() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'k1', use: 'sig', alg: 'RS256' };
  const b64 = (v) => Buffer.from(JSON.stringify(v)).toString('base64url');
  const p = { person: {}, forge: null, codes: new Map(), challengeOk: true };
  const server = http.createServer((req, res) => {
    const send = (code, v) => { res.writeHead(code, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(v)); };
    if (req.url === '/.well-known/openid-configuration') return send(200, { issuer: p.issuer, authorization_endpoint: p.issuer + '/authorize', token_endpoint: p.issuer + '/token', jwks_uri: p.issuer + '/keys' });
    if (req.url === '/keys') return send(200, { keys: [jwk] });
    if (req.url !== '/token') return send(404, {});
    let body = ''; req.on('data', (d) => { body += d; });
    return req.on('end', () => {
      const f = new URLSearchParams(body); const saved = p.codes.get(f.get('code')); p.codes.delete(f.get('code'));
      if (!saved || crypto.createHash('sha256').update(f.get('code_verifier') || '').digest('base64url') !== saved.challenge) return send(400, { error: 'invalid_grant' });
      const now = Math.floor(Date.now() / 1000);
      let header = { alg: 'RS256', kid: 'k1' }; let claims = { iss: p.issuer, aud: 'waf', sub: 's-1', exp: now + 300, iat: now, nonce: saved.nonce, ...p.person };
      let sign = (text) => crypto.sign('sha256', Buffer.from(text), privateKey).toString('base64url');
      if (p.forge) ({ header = header, claims = claims, sign = sign } = p.forge(header, claims, jwk) || {});
      const text = b64(header) + '.' + b64(claims);
      return send(200, { id_token: text + '.' + sign(text), token_type: 'Bearer' });
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r)); server.unref();
  p.issuer = 'http://127.0.0.1:' + server.address().port;
  // What the browser does at the provider: returns the path to call at the Console.
  p.approve = (location) => {
    const u = new URL(location); const code = crypto.randomBytes(8).toString('hex');
    p.codes.set(code, { nonce: u.searchParams.get('nonce'), challenge: u.searchParams.get('code_challenge') });
    return '/auth/sso/callback?code=' + code + '&state=' + encodeURIComponent(u.searchParams.get('state'));
  };
  p.stop = () => new Promise((r) => { server.closeAllConnections(); server.close(r); });
  return p;
}

// Directory: d.people = { name: { password, groups: [] } }; the DN is uid=<name>,ou=people.
function ber(tag, ...parts) {
  const v = Buffer.concat(parts.map((p) => (Buffer.isBuffer(p) ? p : Buffer.from(String(p)))));
  return Buffer.concat([v.length < 128 ? Buffer.from([tag, v.length]) : Buffer.from([tag, 0x82, v.length >> 8, v.length & 255]), v]);
}
async function startLdap(people) {
  const d = { people, binds: [] };
  const read = (buf, at = 0) => { let size = buf[at + 1]; let from = at + 2; if (size > 128) { const n = size - 128; size = buf.readUIntBE(from, n); from += n; } return { tag: buf[at], value: buf.subarray(from, from + size), end: from + size }; };
  const kids = (v) => { const out = []; for (let at = 0; at < v.length;) { const e = read(v, at); out.push(e); at = e.end; } return out; };
  const done = (id, op, code) => ber(0x30, ber(2, Buffer.from([id])), ber(op, ber(0x0a, Buffer.from([code])), ber(4, ''), ber(4, '')));
  const server = net.createServer((s) => {
    s.on('error', () => {});
    s.on('data', (data) => {
      const [number, op] = kids(read(data).value); const id = number.value[0];
      if (op.tag === 0x60) {
        const [, dn, pw] = kids(op.value).map((x) => String(x.value)); d.binds.push(dn);
        const who = d.people[(dn.match(/^uid=([^,]+),/) || [])[1]];
        return s.write(done(id, 0x61, !pw || (who && who.password === pw) ? 0 : 49));
      }
      if (op.tag === 0x63) {
        const dn = String(kids(op.value)[0].value); const who = d.people[(dn.match(/^uid=([^,]+),/) || [])[1]];
        s.write(ber(0x30, ber(2, Buffer.from([id])), ber(0x64, ber(4, dn), ber(0x30, ber(0x30, ber(4, 'memberOf'), ber(0x31, ...((who && who.groups) || []).map((g) => ber(4, g))))))));
        return s.write(done(id, 0x65, 0));
      }
      return undefined;
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r)); server.unref();
  d.url = 'ldap://127.0.0.1:' + server.address().port;
  d.stop = () => new Promise((r) => server.close(r));
  return d;
}

module.exports = { startLdap, startOidc };
