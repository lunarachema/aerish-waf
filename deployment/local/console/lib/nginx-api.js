'use strict';
// API protection of a site (lib/openapi.js) as nginx directives. nginx `if` takes a single
// condition, so each check sets a flag and the last line refuses the request.
const { comment, q } = require('./nginx-text');

const headerVar = (name) => '$http_' + String(name).toLowerCase().replace(/[^a-z0-9]/g, '_');

function openApiLines(rules, i) {
  const lines = [i + 'set $aerish_api_ok 0;'];
  for (const method of new Set(rules.map((r) => r.method))) {
    lines.push(i + 'set $aerish_api_m 0;', i + 'if ($request_method = ' + method + ') { set $aerish_api_m 1; }');
    for (const r of rules.filter((x) => x.method === method)) {
      // "11" = this method and this path.
      lines.push(i + 'set $aerish_api_mp "${aerish_api_m}";',
        i + 'if ($request_uri ~ ' + q(r.pathRegex) + ') { set $aerish_api_mp "${aerish_api_m}1"; }',
        i + 'if ($aerish_api_mp = "11") { set $aerish_api_ok 1; }');
    }
  }
  return lines.concat(i + 'if ($aerish_api_ok = 0) { set $aerish_deny_api 1; }');
}

// The directives, or null when nothing is switched on.
function apiSecurityLines(site, i) {
  const a = site.api_security;
  if (!a || !a.enabled) return null;
  const lines = [i + '# API protection.', i + 'set $aerish_deny_api 0;'];
  if (a.require_auth && a.require_auth.enabled) {
    lines.push(i + '# ' + comment(a.require_auth.header) + ' must be there. Whether it is valid is checked by the application.');
    lines.push(i + 'if (' + headerVar(a.require_auth.header) + ' = "") { set $aerish_deny_api 1; }');
  }
  const methods = (a.allowed_methods || []).filter((m) => /^[A-Z]+$/.test(m));
  if (methods.length) lines.push(i + 'if ($request_method !~ ^(' + methods.join('|') + ')$) { set $aerish_deny_api 1; }');
  if (a.json_only) {
    lines.push(i + 'set $aerish_api_write 0;', i + 'if ($request_method ~ ^(POST|PUT|PATCH)$) { set $aerish_api_write 1; }',
      i + 'if ($content_type ~* ^application/json) { set $aerish_api_write 0; }', i + 'if ($aerish_api_write) { set $aerish_deny_api 1; }');
  }
  if (a.openapi && a.openapi.enabled && a.openapi.rules.length) lines.push(...openApiLines(a.openapi.rules, i));
  lines.push(i + 'if ($request_uri ~ ^/\\.well-known/acme-challenge/) { set $aerish_deny_api 0; }', i + 'if ($aerish_deny_api) { return 403; }');
  return lines.join('\n');
}

module.exports = { apiSecurityLines };
