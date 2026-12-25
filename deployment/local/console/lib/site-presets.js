'use strict';
// ---------------------------------------------------------------------------
// Starting points for well-known applications. A preset sets exactly the settings
// listed under `settings`, and `changes` says each of them in plain words. It is used
// once, when the site is created; the request wins over the preset.
//
// Rules on sign-in pages only record. An office or a school often has one public
// address for everybody, so a blocking limit has to be chosen by someone who knows it.
// ---------------------------------------------------------------------------
const limit = (id, name, path, requests, period = 60, extra) => ({ id, name, enabled: true, path, path_match: 'exact', methods: ['POST'], key: 'ip', key_name: '', requests, period, action: 'monitor', ...extra });
const deny = (path, match = 'exact') => ({ path, match, methods: [], action: 'block', ips: [] });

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
    ],
    settings: {
      rate_rules: [limit('wp-login', 'WordPress sign-in', '/wp-login.php', 20), limit('wp-xmlrpc', 'WordPress XML-RPC', '/xmlrpc.php', 20)],
      path_rules: [deny('/wp-content/debug.log')],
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
