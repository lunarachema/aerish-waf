<p align="center"><a href="https://lunarachema.github.io/aerish-waf/en/"><img src="https://lunarachema.github.io/aerish-waf/img/favicon.svg" width="72" alt="Logo Aerish WAF"></a></p>
<h1 align="center">Aerish WAF</h1>
<p align="center">A self-hosted web application firewall with a Console in Indonesian and English.</p>
<p align="center"><b><a href="https://lunarachema.github.io/aerish-waf/en/">Visit the Aerish WAF site →</a></b></p>
<p align="center"><a href="README.md">Bahasa Indonesia</a></p>

[![Overview page with sample data](https://lunarachema.github.io/aerish-waf/en/img/ringkasan.webp)](https://lunarachema.github.io/aerish-waf/en/)

Aerish WAF is a reverse proxy in front of your sites. It inspects every request, stops attacks such as SQL injection,
XSS and path traversal, and passes the rest to your application, which needs no changes.

The engine is built on [OWASP Coraza](https://coraza.io) and the [OWASP CRS](https://coreruleset.org), with structural
SQL and script detection (libinjection) and our own rules on top. This project is not affiliated with OWASP.

## Install

You need a 64-bit Linux server with Docker and Compose v2, 2 GB of RAM (3 GB with traffic charts), 10 GB of free disk,
and ports 80 and 443 free.

```bash
git clone https://github.com/lunarachema/aerish-waf.git
cd aerish-waf/deployment/server
./aerish install
```

The installer checks the server, creates the secrets, builds the images and prints the Console address with a one-time
password. The Console listens on the server itself only; reach it through SSH:

```bash
ssh -L 4000:127.0.0.1:4000 user@SERVER-ADDRESS
```

Open <http://127.0.0.1:4000>, add a site and point its DNS here. New sites start in **Monitor** mode: attacks are
recorded, not blocked. Switch to **Block** once a few days of events look right.

The installer's messages and most guides are in Indonesian for now. The Console switches to English with one button.

## What is in it

- Attack inspection with three strictness levels per site, and exceptions per rule, path and parameter that can expire
- Rate limits per site and page, automatic temporary bans, proof-of-work browser check
- IP lists, countries, VPN and Tor, public attacker lists, client certificates
- API rules: methods, JSON only, and requests that match an OpenAPI file: paths, methods, parameters and JSON bodies
- Uploads: programs and scripts disguised as pictures or PDFs are recorded or refused (off until you turn it on per site)
- Kubernetes ingress controller with Gateway API, gRPC and canary; you build the images yourself: [guide](deployment/kubernetes/README.md) (in Indonesian)
- Personal data in responses (Indonesian ID numbers, credit cards, phone numbers, e-mail): record, mask or block
- Let's Encrypt or your own certificates, several origins with health checks
- Three roles, two-step sign-in, OIDC, LDAP/AD, second-person approval, hash-chained audit trail
- Alerts by e-mail, Telegram, Slack, Discord, Teams and webhook; Prometheus metrics; log forwarding to a SIEM

During development every feature is free, with no limit on the number of sites and no licence key.

## Test results

Run on 25 December 2026 with the scripts in [`tests/`](tests), Standard level, Block mode:

| Test | Attacks blocked | Ordinary requests passed |
| --- | --- | --- |
| `tests/engine/run.sh`, engine alone | 26 of 26 | 17 of 17 |
| `tests/waf/effectiveness.sh`, Docker install | 39 of 39 | 16 of 16 |
| [In front of OWASP Juice Shop](docs/uji-juice-shop.md) (in Indonesian), three suites over the internet | 74 of 74 | 39 of 39 |

A password that is a complete attack string (`' OR 1=1--`, `;--<script>`) is refused as well.
These are our own tests with common attacks, not a guarantee.

## Limits

- It does not stop volumetric DDoS that fills the server's connection.
- One server is a single point of failure, and an upgrade interrupts traffic for a few seconds.
- Visitors over IPv6 are off until you run `./aerish enable ipv6` (needs Docker 27). Add the `AAAA` record after that, not before. Tested on a simulated network only.
- The installer has been tested on clean servers: Ubuntu 22.04, 24.04 and 26.04, Debian 12 and 13, Rocky Linux 9 (x86_64), and Ubuntu 24.04 (ARM64). Other distributions have not been tried.
- Kubernetes has been tested on k3s ARM64 and on a four-node kind cluster on x86_64. Clusters of cloud providers have not been tried.
- Slack, Discord and Teams have not been tested with the real services yet. Telegram has.
- `./aerish enable whatsapp` does not work in the community version; that program is not in this repository.

How it differs from SafeLine, BunkerWeb, open-appsec and CrowdSec: [comparison](docs/perbandingan.md) (in Indonesian).

## Support and managed service

You are free to install and run Aerish WAF yourself. If you would rather have help, paid services are available:

- **Support:** help with installing, tuning false positives, upgrading and incidents.
- **Managed service:** we install, watch and upgrade the WAF on your server.

Open an issue with the [service template](https://github.com/lunarachema/aerish-waf/issues/new?template=layanan.yml).
Issues are public, so leave out domain names, server addresses and personal contact details.

## Licence

Copyright © 2026 Lunar Achema. Released under the [GNU AGPL, version 3](LICENSE) (`AGPL-3.0-only`), without any
warranty. If you change the program and offer it to others over a network, your changed source must be available to them.

Third-party components: [THIRD_PARTY.md](THIRD_PARTY.md). Report vulnerabilities as described in
[SECURITY.md](SECURITY.md), never in a public issue.
