'use strict';
// ---------------------------------------------------------------------------
// The addresses at which a cloud answers its own servers, with access keys and passwords:
// link-local ones and a few more. Whoever may write an address into a setting must not get
// there through the Console or the WAF. Private addresses are fine: many people run their
// own services. The engine has the same list (cloudaddresses.go).
//
//   isCloud(ip)       one of these addresses
//   never(ip)         one of these, or an address that belongs to no single server
//   refusal(host)     an error for an address written as numbers that is never asked, or null
//   lookup            for http, tls and net: the same for names. The address that is checked is
//                     the one that is used, so the name cannot lead elsewhere a moment later.
//                     Node does not call it for numbers, therefore refusal()
// ---------------------------------------------------------------------------
const dns = require('dns');
const { ipMatcher } = require('./client-address');

const CLOUD = ['169.254.0.0/16', 'fe80::/10', '192.0.0.0/24', '100.100.100.200', '168.63.129.16', 'fd00:ec2::/112', 'fd20:ce::254', '64:ff9b::a9fe:0/112'];
const isCloud = ipMatcher(CLOUD);
const never = ipMatcher([...CLOUD, '0.0.0.0/8', '224.0.0.0/4', '240.0.0.0/4', '::', 'ff00::/8']);

const forbidden = () => Object.assign(new Error('this address belongs to this server or to its cloud provider and is never asked'), { code: 'FORBIDDEN' });
const refusal = (host) => (never(String(host || '').replace(/^\[|\]$/g, '')) ? forbidden() : null);
function lookup(host, options, done) {
  dns.lookup(host, { ...(typeof options === 'number' ? { family: options } : options), all: true }, (e, list) => {
    if (e) return done(e);
    if (list.some((a) => never(a.address))) return done(forbidden());
    return options.all ? done(null, list) : done(null, list[0].address, list[0].family);
  });
}

module.exports = { CLOUD, isCloud, lookup, never, refusal };
