'use strict';
// ---------------------------------------------------------------------------
// Console pages: route table, HTML shell, sign-in page and static files.
// Pages are small HTML fragments in views/ plus one ES module in public/js/.
// All text goes through lib/i18n.js; all values are escaped here.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const i18n = require('./i18n');
const { ENABLED: IN_CLUSTER } = require('./kube');

const VIEW_DIR = path.join(__dirname, '..', 'views');
const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const esc = i18n.esc;

// need: the lowest role that can open the page (viewer < operator < admin).
const PAGES = [
  { path: '/', id: 'overview', title: 'Overview' },
  { path: '/events', id: 'events', title: 'Security events' },
  { path: '/monitoring', id: 'monitoring', title: 'Traffic charts' },
  { path: '/monitoring/tv', id: 'tv', title: 'Wall screen', layout: 'bare' },
  { path: '/reports', id: 'reports', title: 'Reports' },
  { path: '/sites', id: 'sites', title: 'Protected sites' },
  { path: '/sites/new', id: 'sites', title: 'Protected sites', need: 'operator' }, // the list with the dialog open
  { re: /^\/sites\/([^/]+)(?:\/(?:edit|policy))?$/, id: 'site', nav: 'sites', title: 'Site settings', crumbs: [['Protected sites', '/sites']] },
  { path: '/kubernetes', id: 'kubernetes', title: 'Kubernetes' },
  { path: '/certificates', id: 'certificates', title: 'Certificates' },
  { path: '/blocklist', id: 'blocklist', title: 'Blocked IPs' },
  { path: '/alerts', id: 'alerts', title: 'Alerts', need: 'admin' },
  { path: '/users', id: 'users', title: 'Users', need: 'admin' },
  { path: '/audit', id: 'audit', title: 'Audit trail' },
  { path: '/backup', id: 'backup', title: 'Backup and restore', need: 'admin' },
  { path: '/security', id: 'security', title: 'Account security' },
  { path: '/system', id: 'system', title: 'System' },
];
const NAV = [
  ['Monitor', [['overview', '/', 'Overview', 'overview'], ['events', '/events', 'Events', 'events'],
    ['monitoring', '/monitoring', 'Traffic charts', 'chart'], ['reports', '/reports', 'Reports', 'report']]],
  ['Protect', [['sites', '/sites', 'Sites', 'globe'], ['kubernetes', '/kubernetes', 'Kubernetes', 'cluster'], ['certificates', '/certificates', 'Certificates', 'certificate'],
    ['blocklist', '/blocklist', 'Blocked IPs', 'ban']]],
  ['Manage', [['alerts', '/alerts', 'Alerts', 'bell', 'admin'], ['users', '/users', 'Users', 'users', 'admin'],
    ['audit', '/audit', 'Audit trail', 'history'], ['backup', '/backup', 'Backup', 'archive', 'admin'],
    ['system', '/system', 'System', 'server']]],
];
const RANK = { viewer: 1, operator: 2, admin: 3 };
const atLeast = (role, need) => !need || (RANK[role] || 0) >= RANK[need];

const viewCache = new Map();
function view(name) {
  if (process.env.NODE_ENV === 'production' && viewCache.has(name)) return viewCache.get(name);
  const html = fs.readFileSync(path.join(VIEW_DIR, name), 'utf8');
  viewCache.set(name, html);
  return html;
}
// %%NAME%% placeholders. A function replacement keeps "$&" and friends literal, and
// inserted values are never scanned again, so a value cannot smuggle in a placeholder.
const put = (html, vars) => html.replace(/%%([A-Z_]+)%%/g, (m, k) => (vars[k] === undefined ? m : vars[k]));
const icon = (name, cls = '') => '<svg class="icon' + (cls ? ' ' + cls : '') + '" aria-hidden="true"><use href="/assets/img/icons.svg#' + name + '"></use></svg>';

// The rough shape of a page, in the HTML itself: something is there before any script runs.
const bar = (width, cls = '') => '<span class="skeleton' + (cls ? ' ' + cls : '') + '" style="width:' + width + '"></span>';
const many = (n, f) => Array.from({ length: n }, (_, i) => f(i)).join('');
const skRows = (n) => '<div class="sk-rows">' + many(n, (i) => '<div class="sk-row"><div>' + bar(46 - (i % 3) * 9 + '%') + bar(28 + (i % 2) * 10 + '%', 'thin') + '</div>' + bar('74px', 'pill') + '</div>') + '</div>';
const skCard = (inner, head = '180px') => '<div class="card" aria-hidden="true"><div class="card-head">' + bar(head, 'big') + '</div>' + inner + '</div>';
const SKELETONS = {
  SKEL_TABLE: skCard(skRows(7), '300px'),
  SKEL_STATS: '<div class="stats" aria-hidden="true">' + many(4, () => '<div class="stat">' + bar('60%', 'thin') + bar('38%', 'tall') + '</div>') + '</div><div class="grid-2" aria-hidden="true">' + skCard(skRows(4)) + skCard(skRows(4)) + '</div>',
  SKEL_FORM: skCard(skRows(5)) + skCard(skRows(5)),
  SKEL_TABS: '<div class="with-tabs" aria-hidden="true"><div class="sk-nav">' + many(6, (i) => bar(84 - (i % 3) * 14 + '%')) + '</div><div class="cards">' + skCard(skRows(4)) + skCard(skRows(4)) + '</div></div>',
  SKEL_REPORT: '<div class="report" aria-hidden="true">' + bar('46%', 'tall') + '<div style="height:26px"></div>' + skRows(8) + '</div>',
};
const HINT = {
  HINT_A: '<button class="hint" type="button" popovertarget="page-hint" aria-label="{{What is this?}}">' + icon('help') + '</button><span class="hint-pop" id="page-hint" popover="auto">',
  HINT_B: '</span>',
};

function match(pathname) {
  for (const p of PAGES) {
    if (p.path === pathname) return { page: p, id: '' };
    if (p.re) {
      const m = pathname.match(p.re);
      if (m) { let id = ''; try { id = decodeURIComponent(m[1]); } catch (_) { return null; } return { page: p, id }; }
    }
  }
  return null;
}

function navHtml(active, role, lang, opts) {
  return NAV.map(([group, items]) => {
    const rows = items.filter(([id, , , , need]) => atLeast(role, need) && (id !== 'monitoring' || opts.monitoring !== false) && (id !== 'kubernetes' || IN_CLUSTER))
      .map(([id, href, label, ic]) => '<a class="nav-link" href="' + href + '"' + (id === active ? ' aria-current="page"' : '') +
        ' data-nav="' + id + '">' + icon(ic) + '<span>' + esc(i18n.t(lang, label)) + '</span></a>').join('');
    return rows ? '<div class="nav-group">' + esc(i18n.t(lang, group)) + '</div>' + rows : '';
  }).join('');
}

// Render one page inside the shell.
// opts: { user, role, siteId, org, version, mfaNudge, monitoring }
function renderPage(req, page, opts = {}) {
  const lang = i18n.langOf(req);
  const crumbs = page.crumbs ? '<nav class="crumbs" aria-label="' + esc(i18n.t(lang, 'You are here')) + '">' + page.crumbs.map(([label, href]) => '<a href="' + href + '">' + esc(i18n.t(lang, label)) + '</a>' + icon('chevron-right', 'icon-s')).join('') + '<b id="crumb-title">' + esc(i18n.t(lang, page.title)) + '</b></nav>' : '';
  const nudge = opts.mfaNudge && page.id !== 'security' && !page.layout ? view('mfa-nudge.html') : '';
  const user = String(opts.user || '');
  return put(i18n.renderTokens(put(view(page.layout ? 'layout-' + page.layout + '.html' : 'layout.html'), { CONTENT: nudge + put(view(page.id + '.html'), HINT) }), lang), {
    LANG: lang, LANG_NEXT: lang === 'id' ? 'EN' : 'ID', TITLE: esc(i18n.t(lang, page.title)), CRUMBS: crumbs, PAGE: page.id, SITE_ID: esc(opts.siteId || ''),
    USER: esc(user), INITIAL: esc((user[0] || '?').toUpperCase()), ROLE: esc(opts.role || 'viewer'),
    ROLE_LABEL: esc(i18n.t(lang, { admin: 'Administrator', operator: 'Operator', viewer: 'Viewer' }[opts.role] || 'Viewer')),
    NAV: navHtml(page.nav || page.id, opts.role, lang, opts), ORG: esc(opts.org || i18n.t(lang, 'Control panel')),
    VERSION: esc(opts.version || ''), ...SKELETONS,
  });
}

// opts: { error (text), next, step: 'password'|'code', user, sso (bool), org }
function renderLogin(req, opts = {}) {
  const lang = i18n.langOf(req);
  const code = opts.step === 'code';
  const html = put(view('login.html'), {
    FIELDS: view(code ? 'login-code.html' : 'login-password.html'),
    SSO: opts.sso && !code ? view('login-sso.html') : '',
    ERROR: opts.error ? '<div class="notice danger" role="alert">' + icon('alert') + '<div>%%ERROR_TEXT%%</div></div>' : '',
  });
  return put(i18n.renderTokens(html, lang), {
    LANG: lang, LANG_NEXT: lang === 'id' ? 'EN' : 'ID', NEXT: esc(opts.next || ''), USER: esc(opts.user || ''), ERROR_TEXT: esc(opts.error ? i18n.t(lang, opts.error, opts.params) : ''),
    ORG: esc(opts.org || ''),
  });
}

function renderMessage(req, { title, text, href = '/', action = 'Back to overview' }) {
  const lang = i18n.langOf(req);
  return put(i18n.renderTokens(view('message.html'), lang), {
    LANG: lang, TITLE: esc(i18n.t(lang, title)), TEXT: esc(i18n.t(lang, text)), HREF: esc(href), ACTION: esc(i18n.t(lang, action)),
  });
}

// ---- Static files ----------------------------------------------------------
const MIME = {
  '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.woff2': 'font/woff2', '.txt': 'text/plain; charset=utf-8',
};
function send(req, res, type, data, etag) {
  const headers = { 'Content-Type': type, ETag: etag, 'Cache-Control': 'no-cache', 'X-Content-Type-Options': 'nosniff' };
  if (req.headers['if-none-match'] === etag) { res.writeHead(304, headers); return res.end(); }
  headers['Content-Length'] = Buffer.byteLength(data);
  res.writeHead(200, headers);
  return res.end(req.method === 'HEAD' ? undefined : data);
}
function serveStatic(req, res, pathname) {
  const missing = () => { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', 'X-Content-Type-Options': 'nosniff' }); res.end('not found'); };
  let rel;
  try { rel = decodeURIComponent(pathname.replace(/^\/assets\//, '')); } catch (_) { return missing(); }
  const dict = rel.match(/^i18n\/(id|en)\.js$/);
  if (dict) return send(req, res, MIME['.js'], i18n.MODULES[dict[1]].body, i18n.MODULES[dict[1]].etag);
  if (rel.includes('\0')) return missing();
  const file = path.normalize(path.join(PUBLIC_DIR, rel));
  if (!file.startsWith(PUBLIC_DIR + path.sep)) return missing();
  return fs.readFile(file, (err, data) => {
    if (err) return missing();
    return send(req, res, MIME[path.extname(file)] || 'application/octet-stream', data,
      '"' + crypto.createHash('sha256').update(data).digest('hex').slice(0, 20) + '"');
  });
}

// Security headers for every Console HTML page. No inline script anywhere, so the
// policy needs no nonce; inline style attributes are used for bar widths only.
const PAGE_HEADERS = {
  'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  'X-Frame-Options': 'DENY', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'same-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()', 'Cross-Origin-Opener-Policy': 'same-origin',
};

module.exports = { PAGES, NAV, PAGE_HEADERS, match, atLeast, renderPage, renderLogin, renderMessage, serveStatic };
