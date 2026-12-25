# Aerish WAF Console

The web interface and JSON API of the WAF: sites, protection, certificates, events, reports,
notifications, users and backups. It writes the settings; the [engine](../../dev/coraza/README.md)
reads them and handles the traffic. When the Console is stopped, the sites stay protected and reachable.

Node.js 22 with the standard library only: no npm packages, no build step.

To install the whole product on a server, use [deployment/server](../../server/README.md). This
page is for people who work on the Console itself.

## Run it from source

```bash
export D="$(mktemp -d)" CONSOLE_SECRET="$(openssl rand -hex 32)"
WAF_ENGINE=coraza CONSOLE_BIND=127.0.0.1 STORE=$D/sites.json SITES_DIR=$D/sites CERTS_DIR=$D/certs \
  MODSEC_DIR=$D/modsec ACME_DIR=$D/acme node server.js
```

Open http://127.0.0.1:4000. The first start prints a one-time password for the user `admin`; you choose
your own at the first sign-in. Without an engine the pages work and say that no WAF answers.

There is no default password. The Console refuses to start when `CONSOLE_SECRET` is shorter than
32 characters or still an example value. Without one it makes a key and keeps it next to `STORE`.

## Tests

```bash
node --test test/*.test.js
```

The tests start real Console processes with an empty folder and a stand-in for the engine
(`test/helper.js`). They need neither Docker nor the internet.

## Where things are

| Path | What it does |
|---|---|
| `server.js` | Entry point |
| `lib/router.js` | One request in, one answer out: who may do what, in which order |
| `lib/api.js`, `lib/api-*.js` | JSON API, one file per resource. The roles are in `lib/api.js` |
| `lib/change-sites.js` | The only way to change sites |
| `lib/engine-client.js` | Talks to the control port of every running engine |
| `lib/events/` | Reads events from the engine's log files or from ClickHouse |
| `lib/alerts/`, `lib/jobs/` | Notifications, and what runs in the background |
| `lib/accounts.js`, `lib/sessions.js`, `lib/mfa.js`, `lib/oidc.js`, `lib/ldap.js` | Signing in |
| `lib/config.js` | Settings from environment variables |
| `views/`, `public/` | Pages, styles and browser scripts |
| `i18n/` | Indonesian texts. The source texts are English |
| `data/` | List of countries per IPv4 address |

## How a change reaches the WAF

1. `change-sites.js` works on a copy of `sites.json`, one change at a time.
2. The engine compiles that copy (`POST /validate`). If it refuses a site you changed, nothing is saved.
3. If a second person has to approve, the change waits here.
4. Certificates and `sites.json` are written. Files are replaced as a whole, never half.
5. The engine loads them at once (`POST /reload`), without dropping connections.
6. The change gets an entry in the site's history and in the audit trail.

## Settings and API

Environment variables, all addresses of the API, and what to check before an upgrade are in
[docs/19-console-api.md](../../../docs/19-console-api.md) (Indonesian).

Data lives in the folder of `STORE` (`/data` in the image): sites, accounts, audit trail, backups. It
holds password hashes and keys, so treat copies of it as secret.

## Rules for changes

- The control port of the engine (18081) and the Console itself do not belong on the internet.
- Text that people read goes through the translation: English in the code, Indonesian in `i18n/`.
  The tests report a missing translation.
- No new dependency. An answer from outside (list, OIDC, webhook) has a time limit and a size limit.

## The older nginx engine

`WAF_ENGINE=nginx`, which is still the value when nothing is set, controls nginx with ModSecurity
through Docker. The files `lib/nginx-*.js` belong to it. New installations use `WAF_ENGINE=coraza`.
