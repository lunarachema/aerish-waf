'use strict';
// ---------------------------------------------------------------------------
// Starting points for well-known applications. A preset sets exactly the settings
// listed under `settings`, and `changes` says each of them in plain words. It is used
// once, when the site is created; the request wins over the preset.
//
// Rules on sign-in pages only record. An office or a school often has one public
// address for everybody, so a blocking limit has to be chosen by someone who knows it.
//
// Exceptions are made from what these applications really send (deployment/dev/coraza/
// testdata/apps): each one is one rule, one path, one parameter and one method (every method for
// the name of a file, which is in the address of all of them). The engine test TestPresets says
// which honest requests are still refused and what the exceptions cost.
// After a change here: UPDATE_CONTRACT=1 node --test test/site-presets.test.js
// ---------------------------------------------------------------------------
const limit = (id, name, path, requests, period = 60, extra) => ({ id, name, enabled: true, path, path_match: 'exact', methods: ['POST'], key: 'ip', key_name: '', requests, period, action: 'monitor', ...extra });
const deny = (path, match = 'exact') => ({ path, match, methods: [], action: 'block', ips: [] });
const except = (reason, method, path, param, ...rules) => rules.map((rule_id) => ({ rule_id, path, path_match: path !== '/' && path.endsWith('/') ? 'prefix' : 'exact', param, ...(method ? { method } : {}), scoped: true, enabled: true, reason }));

// Where Nextcloud keeps and shares files: the folders of a person, the same under the old address, and public links.
const CLOUD_FILES = ['/remote.php/dav/files/', '/remote.php/webdav/', '/public.php/dav/files/', '/public.php/webdav/', '/s/', '/index.php/s/'];
const CLOUD_NAME = 'Files of people may have any name here. On other pages, names such as .key, .log or .ini are files of the server.';
const POST_TEXT = 'Text of a post: words such as "sudo" and code samples are not commands there.';

const PRESETS = [
  {
    id: 'generic', name: 'Any website', description: 'Standard protection without assumptions about the application.',
    changes: ['No extra settings.'], settings: {},
  },
  {
    id: 'wordpress', name: 'WordPress', description: 'For websites and shops made with WordPress.',
    changes: [
      'Records more than 20 sign-in attempts per minute from one address on /wp-login.php.',
      'Records more than 20 calls per minute from one address to /xmlrpc.php.',
      'Blocks /wp-content/debug.log, which can contain error details.',
      'Lets the editor save posts and pages with samples of commands in them: 2 narrow exceptions, each for one rule, one field and the addresses under which the editor saves.',
      'Still refused until you allow it: a script or an SVG drawing inside a post, saving with a page builder such as Elementor, and the list of authors, because strangers use it to find sign-in names.',
    ],
    settings: {
      rate_rules: [limit('wp-login', 'WordPress sign-in', '/wp-login.php', 20), limit('wp-xmlrpc', 'WordPress XML-RPC', '/xmlrpc.php', 20)],
      path_rules: [deny('/wp-content/debug.log')],
      rule_exceptions: [
        ...['/wp-json/wp/v2/posts/', '/wp-json/wp/v2/pages/'].flatMap((path) => except(POST_TEXT, 'POST', path, 'ARGS:json.content', 932260)),
      ],
    },
  },
  {
    id: 'laravel', name: 'Laravel', description: 'For applications made with the Laravel PHP framework.',
    changes: [
      'Records more than 20 sign-in attempts per minute from one address on /login.',
      'Blocks /.env and everything below /.git, which can contain passwords and source code.',
    ],
    settings: { rate_rules: [limit('login', 'Sign-in', '/login', 20)], path_rules: [deny('/.env'), deny('/.git', 'prefix')] },
  },
  {
    id: 'nextjs', name: 'Next.js', description: 'For applications made with Next.js, also with sign-in by NextAuth (Auth.js).',
    changes: [
      'Records more than 20 sign-in attempts per minute from one address on /api/auth/callback/credentials.',
    ],
    settings: { rate_rules: [limit('nextauth-login', 'Sign-in', '/api/auth/callback/credentials', 20)] },
  },
  {
    id: 'nextcloud', name: 'Nextcloud', description: 'For files, calendars and contacts with Nextcloud, also with its apps for computers and phones.',
    changes: [
      'Allows the request methods of WebDAV, which files, calendars and contacts need.',
      'Allows uploads up to 1 GB at a time. Larger files arrive in parts.',
      'Records more than 20 sign-in attempts per minute from one address on /login.',
      'Blocks /data and /config, where Nextcloud keeps files and passwords.',
      'Lets people store and share files whatever their name ends with, for example .key, .log, .db and .ini: 6 narrow exceptions, each for one rule, the name of the file and one address for files or public links. What is in the files is still inspected.',
      'Still refused: storing files that contain program code or commands (.php, .sh, .html, .js, .sql and texts with such samples) and names that begin with a dot. The WAF cannot tell them from an attack. Do not switch off the inspection of /remote.php/dav for it.',
    ],
    settings: {
      crs_allowed_methods: ['GET', 'HEAD', 'POST', 'OPTIONS', 'PUT', 'PATCH', 'DELETE', 'PROPFIND', 'PROPPATCH', 'REPORT', 'MKCOL', 'MKCALENDAR', 'COPY', 'MOVE', 'LOCK', 'UNLOCK', 'SEARCH'],
      body_limit: { max_body_size: '1g' },
      rate_rules: [limit('nextcloud-login', 'Sign-in', '/login', 20), limit('nextcloud-login-php', 'Sign-in', '/index.php/login', 20)],
      path_rules: [deny('/data', 'prefix'), deny('/config', 'prefix')],
      rule_exceptions: CLOUD_FILES.flatMap((path) => except(CLOUD_NAME, '', path, 'REQUEST_BASENAME', 920440)),
    },
  },
  {
    id: 'spa_api', name: 'Web app with an API', description: 'For React, Vue, Angular or mobile apps that talk to an API under /api/.',
    changes: [
      'Records more than 20 sign-in attempts per minute from one address on /api/login and /api/auth/login.',
      'Records more than 1200 requests per minute from one address below /api/.',
    ],
    settings: {
      rate_rules: [
        limit('api-login', 'API sign-in', '/api/login', 20), limit('api-auth-login', 'API sign-in', '/api/auth/login', 20),
        limit('api-all', 'All API requests', '/api/', 1200, 60, { path_match: 'prefix', methods: [] }),
      ],
    },
  },
  {
    id: 'moodle', name: 'Moodle', description: 'For the Moodle learning platform.',
    changes: [
      'Records more than 60 sign-in attempts per minute from one address on /login/index.php, because a class often shares one address.',
      'Allows uploads up to 250 MB for assignments and course files.',
    ],
    settings: { rate_rules: [limit('moodle-login', 'Moodle sign-in', '/login/index.php', 60)], body_limit: { max_body_size: '250m' } },
  },
  {
    id: 'payment', name: 'Payment or customer portal', description: 'For pages where customers sign in, pay or see personal data.',
    changes: [
      'Records more than 10 sign-in attempts per minute from one address on /login.',
      'Records more than 10 payment attempts per minute from one address on /checkout and /payment.',
      'Records pages that show complete card numbers. Nothing is blocked or hidden.',
      'Tells browsers to use only HTTPS for this site for the next 30 days.',
    ],
    settings: {
      rate_rules: [limit('login', 'Sign-in', '/login', 10), limit('checkout', 'Checkout', '/checkout', 10), limit('payment', 'Payment', '/payment', 10)],
      dlp: { enabled: true, mode: 'monitor', detectors: { credit_card: true, nik: false, email: false, phone_id: false, custom: [] } },
      security_headers: { hsts: { enabled: true, max_age: 2592000, include_subdomains: false, preload: false } },
    },
  },
];

const publicPresets = () => PRESETS.map(({ id, name, description, changes }) => ({ id, name, description, changes }));
const presetSettings = (id) => { const p = PRESETS.find((x) => x.id === id); return p ? JSON.parse(JSON.stringify(p.settings)) : null; };

module.exports = { PRESETS, presetSettings, publicPresets };
