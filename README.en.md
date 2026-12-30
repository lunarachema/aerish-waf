<p align="center"><a href="https://lunarachema.github.io/aerish-waf/en/"><img src="https://lunarachema.github.io/aerish-waf/img/favicon.svg" width="72" alt="Logo Aerish WAF"></a></p>
<h1 align="center">Aerish WAF</h1>
<p align="center">A self-hosted web application firewall with a Console in Indonesian and English.</p>
<p align="center"><b><a href="https://lunarachema.github.io/aerish-waf/en/">Visit the Aerish WAF site →</a></b></p>
<p align="center"><a href="README.md">Bahasa Indonesia</a> · <a href="docs/en/requirements.md">What you need</a> · <a href="docs/en/features.md">All features</a> · <a href="docs/en/proof.md">Test results</a> · <a href="docs/en/comparison.md">Comparison</a></p>

Aerish WAF is a reverse proxy in front of your sites. It inspects every request and stops attacks such as SQL injection, XSS and
path traversal before they reach the application, which needs no changes; everything is set up on web pages.

[![Overview page with sample data](https://lunarachema.github.io/aerish-waf/en/img/ringkasan.webp)](https://lunarachema.github.io/aerish-waf/en/)

## Install

You need a 64-bit Linux server with Docker, Compose v2 and Buildx, 2 GB of RAM, 10 GB of free disk, and ports 80 and 443 free.
The whole list: [What you need](docs/en/requirements.md). Run this as root (`sudo -i`):

```bash
git clone https://github.com/lunarachema/aerish-waf.git /opt/aerish-waf
cd /opt/aerish-waf/deployment/server
./aerish install
```

The last command checks the server, creates the secrets, builds the programs (one to two minutes in our tests) and prints the
address of the Console with a one-time password. The Console listens on the server itself only. From your computer:

```bash
ssh -L 4000:127.0.0.1:4000 user@SERVER-ADDRESS
```

Open <http://127.0.0.1:4000>, add a site and point its DNS here. New sites start in **Monitor** mode: attacks are recorded, not
blocked. Switch to **Block** once a few days of events look right.

Every step, also with a finished package: [one server](deployment/server/README.en.md) or [Kubernetes](deployment/kubernetes/README.en.md).

## What it does

| You want to | What there is |
| --- | --- |
| Stop attacks | SQL injection, XSS, shell commands, path traversal, SSRF, XXE and scanners, with three levels of strictness per site. New holes that are attacked everywhere get a virtual patch |
| Put a false alarm right | "This was a mistake" on the event: let one field through on one page, until a date. Ready settings for [WordPress](docs/en/applications/wordpress.md), [Nextcloud](docs/en/applications/nextcloud.md), [Laravel](docs/en/applications/laravel.md) and [Next.js](docs/en/applications/nextjs.md) |
| Hold back bots and password guessers | Rate limits per page, automatic temporary bans, a browser check, and rules for countries, VPN, Tor and AI crawlers |
| Protect an API | Checks with an OpenAPI file, JWT tokens, limits for GraphQL, and WebSocket messages |
| Keep personal data in | Indonesian ID numbers, credit cards, phone numbers and e-mail addresses in answers: record, mask or block |
| Filter uploads | Programs and scripts disguised as pictures or PDFs. It is not an antivirus |
| Close a part of a site | Sign-in or a list of IP addresses for one path such as `/admin`, and client certificates (mTLS) |
| Keep serving when the application fails | Several origins with health checks, answers from memory, and a maintenance page |
| Have HTTPS | Let's Encrypt by itself, also over DNS for `*.example.com`, or your own certificates |
| Work as a team | Three roles, two-step sign-in, OIDC, LDAP, approval by a second person, and an audit trail |
| Know when something is wrong | E-mail, Telegram, Slack, Discord, Teams, webhook, logs to a SIEM, and [Prometheus and Grafana](docs/en/monitoring.md) |
| Keep backups elsewhere | Every day, encrypted, to S3 storage |
| Run in Kubernetes | An ingress controller with Gateway API, gRPC, canary and several pods at once |

Extra functions are off until you switch them on. The whole list, with the place of each in the Console: [All features](docs/en/features.md).

During development every feature is free, with no limit on the number of sites and no licence key.

## What it does not do

- **It does not stop large DDoS attacks** that fill the connection of the server. Those have to be stopped before they arrive.
- **It does not replace repairs in the application.** A WAF lowers the risk; the hole still has to be closed.
- **One server is a single point of failure.** When it is down, the sites behind it cannot be reached, and an upgrade interrupts them
  for a few seconds. For high availability run [several pods in Kubernetes](deployment/kubernetes/README.en.md).
- Answers compressed with br or zstd, PDFs and binary files are not checked for personal data.
- `./aerish enable whatsapp` does not work in the community version; that program is not in this repository.
- **Not tried with the real services yet:** Slack, Discord, Teams, Active Directory, S3 storage, certificates over DNS, CrowdSec, and
  sign-in through oauth2-proxy, Authelia and Authentik. IPv6 was tried in a simulated network only, and Kubernetes not at a cloud provider.

## How good it is

Tested on 30 December 2026 with the code of 0.1.0-rc.2, level Standard, mode Block:

| Test | Attacks refused | Other requests passed |
| --- | --- | --- |
| Our three suites in [`tests/waf`](tests/waf) | 75 of 75 | 39 of 39 |
| The official tests of OWASP CRS, through Aerish WAF | 2,845 of 3,183 | 666 of 798 (*) |
| The same tests, CRS without changes | 3,126 of 3,183 | 561 of 798 (*) |
| Requests of WordPress, Nextcloud, Laravel and Next.js, without exceptions | - | 213 of 227 |

(*) Requests that must not set off one particular rule. Some of them carry an attack of another kind, so not all have to pass.

CRS without changes refuses more of the sample attacks. Aerish WAF relaxes a part of its rules on purpose, so that ordinary requests are
not refused with them; every difference is listed with its reason. These are our own tests, not a guarantee.
Details, how to repeat them, and the results of installation and high availability are in [Test results](docs/en/proof.md).

## Documents

| For | Read |
| --- | --- |
| Installing and looking after it | [One server](deployment/server/README.en.md), [Kubernetes](deployment/kubernetes/README.en.md), [upgrades](docs/en/upgrade.md), [monitoring](docs/en/monitoring.md) |
| Requests that are refused by mistake | [False positives](docs/en/false-positives.md) |
| Coming from something else | [Moving from ModSecurity](docs/en/moving-from-modsecurity.md), [comparison](docs/en/comparison.md) |
| Writing scripts or changing the code | [Console API](docs/19-console-api.md) (in Indonesian), [ARCHITECTURE.md](ARCHITECTURE.md), [CHANGELOG.md](CHANGELOG.md) |

## Support and managed service

You are free to install and run Aerish WAF yourself. If you would rather have help, paid services are available: help with installing,
tuning and upgrading, or we run the WAF on your server for you. Open an issue with the
[service template](https://github.com/lunarachema/aerish-waf/issues/new?template=layanan.yml). Issues are public, so leave out domain
names, server addresses and personal contact details.

## Helping

Reports of false alarms and of attacks that get through help most, also in English. Read [CONTRIBUTING.md](CONTRIBUTING.md).
Report vulnerabilities as described in [SECURITY.md](SECURITY.md), never in a public issue.

## Licence

Copyright © 2026 Lunar Achema. Released under the [GNU AGPL, version 3](LICENSE) (`AGPL-3.0-only`), without any warranty. You may use
it freely, also in a business. If you change the program and offer it to others over a network, your changed source must be available
to them.

The engine is built on [OWASP Coraza](https://coraza.io) and the [OWASP CRS](https://coreruleset.org); this project is not affiliated
with OWASP. Third-party components: [THIRD_PARTY.md](THIRD_PARTY.md).
