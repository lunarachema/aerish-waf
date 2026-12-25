'use strict';
// Which addresses belong to a service that sits in front of websites? Used to explain what
// people see; nothing is allowed or refused because of it.
// Cloudflare: https://www.cloudflare.com/ips/ (read on 2026-12-23), same list as
// deployment/dev/coraza/cloudflare.go.
const { ipMatcher } = require('./client-address');

const RANGES = {
  Cloudflare: ['173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20',
    '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
    '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32'],
};
const known = Object.entries(RANGES).map(([name, list]) => [name, ipMatcher(list)]);
const cdnOf = (addresses) => (known.find(([, has]) => addresses.some(has)) || [''])[0];

// Does the engine take the visitor's address from this service? Without it every visitor
// seems to be the service, and lists, limits and countries hit the wrong people.
const words = String(process.env.HTTP_TRUSTED_PROXIES || '').split(',').map((x) => x.trim()).filter(Boolean);
const believed = (name, addresses) => words.some((x) => x.toLowerCase() === name.toLowerCase()) || (addresses.length > 0 && addresses.every(ipMatcher(words.concat(String(process.env.TRUSTED_PROXIES || '').split(',')))));

module.exports = { RANGES, believed, cdnOf };
