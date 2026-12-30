'use strict';
// ---------------------------------------------------------------------------
// The few calls that a backup needs on S3-compatible storage (Amazon S3, MinIO, Cloudflare
// R2, Backblaze B2, Wasabi and others), signed with AWS Signature Version 4.
//
//   put(place, key, body)      stores one object, in one piece
//   check(place, key)          reads it back: { size, sha256 }
//   remove(place, key)         deletes it; true when it is gone
//
// place: { endpoint, region, bucket, access_key, secret_key }. Every function throws an
// HttpError with a sentence for the person. No redirect is followed: it would carry the
// signature to another server. Cloud metadata and link-local addresses are never asked;
// private ones are, because many people run their own storage.
// An error of put() has unsure: true when the object may be there all the same.
// The bucket goes into the path, except when the address already begins with it
// (https://bucket.s3.example.com), which some services ask for (OWN_NAME below).
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const http = require('http');
const https = require('https');
const { URL } = require('url');
const { lookup, never, refusal } = require('./cloud-addresses');
const { fail } = require('./fail');

const QUIET_MS = Math.max(200, Number(process.env.BACKUP_TARGET_TIMEOUT_MS) || 60000); // nothing moves for so long
const TOTAL_MS = 15 * 60 * 1000;
const MAX_ANSWER = 64 * 1024; // of an error text
// minio.example.com with a bucket called "minio" begins with the bucket too, and there the bucket
// belongs into the path: without it the first folder would be taken for the bucket. So the rest of
// the name has to be a service that is known to give every bucket a name of its own. At any other
// one that does, a bucket in the path is only one more folder.
const OWN_NAME = /^(s3|oss|cos|obs)[.-]|^storage\.googleapis\.com$|^[^.]+\.((eu|fedramp)\.)?r2\.cloudflarestorage\.com$|^[^.]+\.(digitaloceanspaces|linodeobjects|vultrobjects|your-objectstorage)\.com$/;

const sha256 = (v) => crypto.createHash('sha256').update(v).digest('hex');
const hmac = (key, v) => crypto.createHmac('sha256', key).update(v).digest();
// RFC 3986: everything except A-Z a-z 0-9 - . _ ~
const enc = (s) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
const encPath = (p) => p.split('/').map(enc).join('/');

// Adds x-amz-date, x-amz-content-sha256 and Authorization. path: not encoded yet; headers: with host.
function sign({ method, path, query = {}, headers, payloadHash, region, access_key: id, secret_key: secret, now = new Date() }) {
  const time = now.toISOString().replace(/[-:]|\.\d+/g, ''); const day = time.slice(0, 8);
  const all = { ...headers, 'x-amz-content-sha256': payloadHash, 'x-amz-date': time };
  const lower = Object.entries(all).map(([k, v]) => [k.toLowerCase(), String(v).trim().replace(/ +/g, ' ')]).sort(([a], [b]) => (a < b ? -1 : 1));
  const names = lower.map(([k]) => k).join(';');
  const search = Object.entries(query).map(([k, v]) => enc(k) + '=' + enc(v)).sort().join('&');
  const request = [method, encPath(path), search, ...lower.map(([k, v]) => k + ':' + v), '', names, payloadHash].join('\n');
  const scope = day + '/' + region + '/s3/aws4_request';
  const key = ['s3', 'aws4_request'].reduce(hmac, hmac(hmac('AWS4' + secret, day), region));
  const signature = hmac(key, ['AWS4-HMAC-SHA256', time, scope, sha256(request)].join('\n')).toString('hex');
  return { ...all, Authorization: 'AWS4-HMAC-SHA256 Credential=' + id + '/' + scope + ', SignedHeaders=' + names + ', Signature=' + signature };
}

// One request: { status, text, size, sha256 }. The body of a good answer is only counted and
// hashed, at most `most` bytes of it.
function request(place, method, key, { body = Buffer.alloc(0), most = 0 } = {}) {
  const base = new URL(place.endpoint); const secure = base.protocol === 'https:';
  const name = base.hostname.replace(/^\[|\]$/g, '');
  const folder = decodeURIComponent(base.pathname).replace(/\/+$/, ''); const own = place.bucket.toLowerCase() + '.';
  const path = folder + (name.startsWith(own) && OWN_NAME.test(name.slice(own.length)) ? '' : '/' + place.bucket) + '/' + key;
  const headers = sign({ ...place, method, path, payloadHash: sha256(body), headers: { host: base.host, ...(method === 'PUT' ? { 'content-type': 'application/json' } : {}) } });
  return new Promise((resolve, reject) => {
    if (refusal(name)) { reject(refusal(name)); return; }
    let answered = false;
    const req = (secure ? https : http).request({
      method, hostname: name, port: base.port || (secure ? 443 : 80), path: encPath(path), agent: false, lookup, setHost: false,
      headers: { ...headers, 'user-agent': 'aerish-waf-console', ...(method === 'PUT' ? { 'content-length': body.length } : {}) },
    }, (res) => {
      answered = true;
      const good = res.statusCode >= 200 && res.statusCode < 300; const hash = crypto.createHash('sha256'); const chunks = []; let size = 0;
      res.on('data', (c) => {
        size += c.length;
        if (good) { hash.update(c); if (size > most) res.destroy(); } else if (size <= MAX_ANSWER) chunks.push(c); else res.destroy();
      });
      res.on('close', () => {
        clearTimeout(timer);
        if (good && !res.complete && size <= most) { reject(Object.assign(new Error('aborted'), { code: 'ECONNRESET' })); return; }
        resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString('utf8'), size, sha256: hash.digest('hex') });
      });
      res.on('error', () => {}); // told by close
    });
    const timer = setTimeout(() => req.destroy(Object.assign(new Error('late'), { code: 'ETIMEDOUT' })), TOTAL_MS);
    req.setTimeout(QUIET_MS, () => req.destroy(Object.assign(new Error('late'), { code: 'ETIMEDOUT' })));
    req.on('error', (e) => { clearTimeout(timer); if (!answered) reject(e); });
    req.end(body);
  });
}

const CODES = {
  InvalidAccessKeyId: 'The storage does not know this access key.', SignatureDoesNotMatch: 'The secret key does not belong to this access key.',
  AccessDenied: 'This access key may not do this in the bucket. It needs the permission to write, read and delete objects.',
  NoSuchBucket: 'This bucket does not exist at this address.', AuthorizationHeaderMalformed: 'The region is wrong for this bucket.', InvalidRegionName: 'The region is wrong for this bucket.',
  RequestTimeTooSkewed: 'The clock of this server is wrong. Set the time and try again.', EntityTooLarge: 'The storage does not accept a file of this size.',
};
for (const c of ['QuotaExceeded', 'XMinioStorageFull', 'XMinioAdminBucketQuotaExceeded', 'InsufficientStorage', 'StorageLimitExceeded', 'StorageCapExceeded']) CODES[c] = 'The bucket is full. Make room, or keep fewer copies.';
const STATUS = { 301: 'moved', 302: 'moved', 303: 'moved', 307: 'moved', 308: 'moved', 401: 'AccessDenied', 403: 'AccessDenied', 413: 'EntityTooLarge', 507: 'InsufficientStorage' };
CODES.moved = 'The storage sends the Console to another address, which is not followed. Enter the address for the region of the bucket.';

const tag = (xml, name) => { const m = new RegExp('<' + name + '>([^<]{0,400})</' + name + '>').exec(xml); return m ? m[1].replace(/&quot;/g, '"').replace(/&apos;|&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').trim() : ''; };
const printable = (s) => String(s).replace(/[\0-\x1f\x7f]+/g, ' ');
// What the storage answered, in a sentence of ours where we know the reason, always with its own words.
function refused(place, r) {
  const code = printable(tag(r.text, 'Code')).slice(0, 60); const message = printable(tag(r.text, 'Message')).slice(0, 300);
  const region = tag(r.text, 'Region'); const known = Object.hasOwn(CODES, code) ? CODES[code] : code ? '' : CODES[STATUS[r.status]];
  const answer = ['HTTP ' + r.status, code, message, region && code === 'AuthorizationHeaderMalformed' ? '(' + region + ')' : ''].filter(Boolean).join(' ');
  return fail(502, (known ? known + ' ' : '') + 'Answer of the storage: ' + answer.split(place.secret_key).join('***'), null, { code: 'storage_refused' });
}
function unreachable(e) {
  const code = String(e.code || '');
  if (code === 'FORBIDDEN') return fail(400, 'This address belongs to this server or to its cloud provider and is never used for backups. Enter the address of the storage.', null, { field: 'endpoint', code: 'forbidden_address' });
  if (['ECONNRESET', 'EPIPE'].includes(code)) return fail(502, 'The connection to the storage broke off before everything was sent.', null, { code: 'storage_unreachable' });
  if (code === 'ETIMEDOUT') return fail(502, 'The storage does not answer in time.', null, { code: 'storage_unreachable' });
  if (/CERT|SELF_SIGNED|UNABLE_TO_/.test(code)) return fail(502, 'The certificate of the storage is not trusted: {reason}', { reason: code }, { code: 'storage_unreachable' });
  return fail(502, 'The storage cannot be reached: {reason}', { reason: { ENOTFOUND: 'its name is not known (DNS)', ECONNREFUSED: 'nothing answers at this address and port' }[code] || code || e.message }, { code: 'storage_unreachable' });
}
async function call(place, method, key, options) {
  let r;
  // unsure: it may have been done all the same, only the answer did not come.
  try { r = await request(place, method, key, options); } catch (e) { throw Object.assign(unreachable(e), { unsure: ['ECONNRESET', 'EPIPE', 'ETIMEDOUT'].includes(e.code) }); }
  if (r.status >= 200 && r.status < 300) return r;
  throw Object.assign(refused(place, r), { answer: r.status, unsure: r.status >= 500 });
}

const put = (place, key, body) => call(place, 'PUT', key, { body, most: MAX_ANSWER });
async function check(place, key, most) { const r = await call(place, 'GET', key, { most }); return { size: r.size, sha256: r.sha256 }; }
async function remove(place, key) { try { await call(place, 'DELETE', key, { most: MAX_ANSWER }); } catch (e) { if (e.answer !== 404) throw e; } return true; }

module.exports = { check, never, put, remove, sign };
