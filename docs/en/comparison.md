# Aerish WAF and other WAFs

[Bahasa Indonesia](../perbandingan.md)

Checked on 30 December 2026 in the documentation, price lists and official repositories of each project. "Not found" means that the
official pages we read do not describe it, not that it does not exist. We make Aerish WAF, so check again whatever matters to you.
Something is wrong or has changed? Write an [issue](https://github.com/lunarachema/aerish-waf/issues).

## In short

- **Aerish WAF:** a panel in Indonesian and English, any number of sites, checks for Indonesian ID numbers and for APIs, functions for teams. Everything is free during development. Only just opened to the public.
- **SafeLine Personal:** the most stars here, with a semantic engine of its own. Free for up to 10 applications, not on ARM.
- **BunkerWeb:** very complete and based on NGINX, with newer CRS rules, but it needs a larger server.
- **open-appsec:** detection by machine learning, added to an NGINX, Kong or Envoy you already have.
- **CrowdSec:** joins the web server you already have and shares lists of attackers between its users.
- **ModSecurity or Coraza with OWASP CRS:** no panel, everything is in files. The CRS rules are complete and newer, so more of the sample attacks of CRS are refused, and more false alarms are left for you to sort out.
- **Cloudflare:** the only one here that stops large DDoS attacks. **F5 WAF for NGINX:** a subscription product with support from the vendor.

## Free WAFs with a panel

What is compared is the **free** version.

| | Aerish WAF | SafeLine Personal | BunkerWeb | open-appsec Community | CrowdSec |
| --- | --- | --- | --- | --- | --- |
| Licence | AGPL-3.0 | GPL-3.0. The code of its detection engine was not found in the repository | AGPL-3.0, PRO functions separate | Apache-2.0 | MIT |
| GitHub stars | Only just opened | 23,758 | 11,556 | 1,788 | 16,412 |
| Last release | Code 0.1.0-rc.2, a release candidate | 9.4.7, 23 Nov 2026. Beta 9.5.0, 28 Dec 2026 | 1.6.20, 10 Dec 2026 | 1.1.38, 7 Dec 2026 | 1.8.3, 7 Dec 2026 |
| Paid edition | None, everything is still free | Lite 10 dollars, Pro 100 dollars a month, and higher | PRO, from 49 euros a month | Check Point WAF | Console Premium |
| **Protection** | | | | | |
| How it detects | OWASP CRS 4.25.3, libinjection, own rules | Semantic analysis | ModSecurity and OWASP CRS 4.30.0 | Machine learning, two models | Own rules, OWASP CRS can be added |
| Watch first without blocking | Yes, the default for new sites | Yes, Audit mode | Yes | Yes | Yes |
| Rate limits | Yes | Yes | Yes | One rule | Yes |
| Browser or bot check | Yes | Yes | Yes | Paid | Yes |
| Blocking countries | Yes | Paid (Lite) | Yes | Through exception rules | Yes, with a rule you write yourself |
| Checks with OpenAPI | Yes, down to parameters and JSON bodies | Not found | Paid (PRO) | Paid | Yes, down to parameters and bodies |
| Personal data in answers | Indonesian ID numbers, cards, phone numbers, e-mail | Not found | Not found | Regex patterns you write yourself | Not found |
| **Installation** | | | | | |
| Form | Reverse proxy | Reverse proxy | Reverse proxy | Addition to NGINX, Envoy, Kong and others | Separate engine and a connector in the web server |
| Server needs | 2 GB of RAM, 10 GB of disk | 1 CPU, 1 GB of RAM, 5 GB of disk | At least 2 vCPUs and 8 GB of RAM recommended | Not found | 1 CPU, 100 MB of free RAM, 1 GB of disk, without the web server |
| Limit on sites | None | 10 applications | Not found | Not found | Not found |
| ARM64 servers | Yes, tested | Needs a Pro licence | Yes | The latest image is amd64 only | Yes |
| Kubernetes | Yes, also Gateway API | Plugin for Ingress-NGINX | Yes, also Gateway API | Yes | Yes |
| Several origins | Yes | Paid (Pro) | Paid (PRO) | Set in the web server | Set in the web server |
| **Panel and team** | | | | | |
| Web panel | On your own server | On your own server | On your own server | SaaS service, or a configuration file | Service of CrowdSec: free for one user and 500 alerts a month |
| Languages of the panel | Indonesian and English | Not found | 20 languages. Indonesian was translated by a person, 13 others by machine | Not found | Not found |
| Two-step sign-in | Yes | Yes | Yes | Paid | Not found |
| Panel sign-in with OIDC or LDAP | Yes | Paid (Business, still beta) | Not found | Not found | Not found |
| Sign-in in front of a site | Yes: names and passwords, or your own sign-in service (not tried with the real services yet) | Yes, also OIDC. LDAP is paid (Pro) | Yes: names and passwords. OIDC and LDAP are paid (PRO) | Not found | Not found |
| Prometheus metrics | Yes | Not found | Paid (PRO) | Yes, still beta | Yes |

## Engines without a panel, a cloud service and a subscription product

| | ModSecurity + OWASP CRS | Coraza + CRS in Caddy | Cloudflare (Free) | F5 WAF for NGINX (formerly NGINX App Protect) |
| --- | --- | --- | --- | --- |
| Form | Module for NGINX or Apache | Module for Caddy; you build Caddy with `xcaddy` | Service in front of the server; traffic goes through the network of Cloudflare | Module for NGINX, Docker or Kubernetes |
| Licence or price | Apache-2.0 | Apache-2.0 | 0 dollars. Pro is 20 dollars a month when paid by the year | Needs a subscription for F5 WAF for NGINX |
| Last release | 3.0.19 and 2.9.17, 21 Dec 2026. CRS 4.32.0, 22 Dec 2026 | coraza-caddy 2.7.1, 19 Dec 2026. Coraza 3.9.0, 21 Dec 2026 | - | 5.16.4, 9 Dec 2026 |
| GitHub stars | 9,935, CRS 3,433 | 723, Coraza 4,157 | - | - |
| Attack rules | The whole OWASP CRS | OWASP CRS, already inside the program | Free Managed Ruleset. The complete rules and OWASP from Pro on | Signatures of F5, updated separately |
| Panel and readable events | None, files and logs | None, files and logs | Yes | Policies are JSON files |
| Watch first | Yes, `DetectionOnly` | Yes, `DetectionOnly` | The action Log is Enterprise only | Yes, transparent mode |
| Rate limits | Set in the web server | Another module for Caddy | One rule, counted per 10 seconds | Set in NGINX |
| Blocking countries | Yes, with a database of MaxMind | An additional plugin | Yes, within five custom rules | Yes |
| Checks with OpenAPI | Not found | Not found | Yes, bodies up to 1 KiB | Yes |
| Personal data in answers | Not found | Not found | Enterprise only | Yes: cards, US social security numbers, own patterns. Masked or blocked |
| Large DDoS attacks | No | No | **Yes, unmetered, on every plan** | Not found |

Aerish WAF itself is built on Coraza and CRS, and adds the panel, settings per site, events and the installation.

## When to choose which

- **Aerish WAF:** your team works in Indonesian, you have many sites, you have to mask Indonesian ID numbers, or you need OIDC and LDAP, which are free at present.
- **SafeLine:** you want a product that many people already use, on a small server, for no more than 10 sites.
- **BunkerWeb:** you need a very large choice of settings or a panel in another language, and your server is big enough. Its panel is in Indonesian as well.
- **open-appsec:** you already run NGINX, Kong or Envoy and want detection that learns from the traffic of your own site.
- **CrowdSec:** you do not want to replace your web server, and want lists of attackers collected by everybody. It can also work together
  with Aerish WAF: [the bridge](../../deployment/integrations/crowdsec/README.md) is in this repository.
- **ModSecurity or Coraza by themselves:** you are used to setting up a web server with files and need no panel. You would like one? See
  [Moving from ModSecurity](moving-from-modsecurity.md).
- **You have to stop large DDoS attacks:** a service in front of the server, for example Cloudflare. Aerish WAF can stand behind it.
- **You need official support from a large vendor:** F5 or Check Point.

## Where Aerish WAF is weaker now

- It was opened on 25 December 2026, so there is no community and no experience of other users yet, and what exists is a release candidate.
- Its OWASP CRS rules are version 4.25.3 of the LTS line, not the newest (4.32.0). Some rules are relaxed so that ordinary requests are
  not refused, and so fewer of the sample attacks of CRS are stopped: [the numbers](proof.md#detection).
- One server is a single point of failure. When it is down, the sites behind it cannot be reached. For high availability run several
  pods in [Kubernetes](../../deployment/kubernetes/README.en.md).
- Installation was tested on clean servers with Ubuntu 22.04, 24.04 and 26.04, Debian 12 and 13, and Rocky Linux 9 (x86_64), and on Ubuntu 24.04 (ARM64). Other distributions were not tried.
- Kubernetes was tested in k3s on ARM64 and in a kind cluster of four x86_64 nodes. Clusters of cloud providers were not tried.
- Visits over IPv6 are off until you switch them on, need Docker 27, and were tested in a simulated network only.
- Slack, Discord, Teams and Active Directory were not tested with the real services. Telegram and OpenLDAP were.

## Not compared

We did **not** let these products compete in detection or speed. The numbers in [Test results](proof.md) are only for Aerish WAF and for
CRS without changes. SafeLine publishes test results of its own in its repository, with other samples, so the numbers cannot be put
side by side.

## Sources

All opened on 30 December 2026. Stars and last releases come from the GitHub API.

- SafeLine: [prices and editions](https://cyberserval.tech/landing/safeline), [installation](https://docs.waf.chaitin.com/en/GetStarted/Deploy), [questions](https://docs.waf.chaitin.com/en/faq/home), [release notes](https://github.com/chaitin/SafeLine/releases) (Audit mode 9.4.1, OIDC 8.6.0, LDAP 8.7.0, SSO of the Business edition 9.5.0-beta.2), [repository and licence](https://github.com/chaitin/SafeLine)
- BunkerWeb: [features, with the PRO marks and the CRS version](https://docs.bunkerweb.io/1.6.20/features/), [server needs](https://docs.bunkerweb.io/1.6.20/quickstart-guide/), [installation](https://docs.bunkerweb.io/1.6.20/integrations/), [panel](https://docs.bunkerweb.io/1.6.20/web-ui/), [languages of the panel](https://github.com/bunkerity/bunkerweb/tree/v1.6.20/src/ui/app/static/locales), [OIDC and LDAP](https://docs.bunkerweb.io/1.6.20/advanced/), [price of PRO](https://panel.bunkerweb.io/store/bunkerweb-pro), [repository and licence](https://github.com/bunkerity/bunkerweb)
- open-appsec: [editions](https://docs.openappsec.io/what-is-open-appsec), [rate limits](https://docs.openappsec.io/additional-security-engines/rate-limit), [anti-bot](https://docs.openappsec.io/additional-security-engines/anti-bot), [OpenAPI](https://docs.openappsec.io/additional-security-engines/api-schema-enforcement), [personal data](https://docs.openappsec.io/additional-security-engines/data-loss-prevention-dlp-rules), [country rules](https://docs.openappsec.io/setup-instructions/setup-custom-rules-and-exceptions), [two-step sign-in](https://docs.openappsec.io/setup-instructions/setup-multi-factor-authentication), [Prometheus](https://docs.openappsec.io/prometheus), [repository and licence](https://github.com/openappsec/openappsec)
- CrowdSec: [WAF](https://docs.crowdsec.net/docs/appsec/intro/), [OWASP CRS](https://docs.crowdsec.net/docs/appsec/crs/intro/), [bot check](https://docs.crowdsec.net/docs/appsec/bot_detection/intro/), [rate limits](https://docs.crowdsec.net/docs/appsec/rate_limiting/), [OpenAPI](https://docs.crowdsec.net/docs/appsec/api_validation/), [blocking countries](https://docs.crowdsec.net/docs/appsec/rules_examples/), [Prometheus](https://docs.crowdsec.net/docs/observability/prometheus/), [server needs](https://docs.crowdsec.net/u/getting_started/intro/), [limits of the free Console](https://docs.crowdsec.net/u/console/premium_upgrade/features_overview/), [repository and licence](https://github.com/crowdsecurity/crowdsec)
- ModSecurity and CRS: [repository](https://github.com/owasp-modsecurity/ModSecurity), [NGINX connector](https://github.com/owasp-modsecurity/ModSecurity-nginx), [directives](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-(v3.x)), [OWASP CRS](https://github.com/coreruleset/coreruleset)
- Coraza and Caddy: [Caddy module](https://github.com/corazawaf/coraza-caddy), [Coraza](https://github.com/corazawaf/coraza), [directives](https://coraza.io/docs/seclang/directives/), [rate limits for Caddy](https://github.com/mholt/caddy-ratelimit)
- Cloudflare: [WAF by plan](https://developers.cloudflare.com/waf/), [managed rules](https://developers.cloudflare.com/waf/managed-rules/), [custom rules](https://developers.cloudflare.com/waf/custom-rules/), [rate limits](https://developers.cloudflare.com/waf/rate-limiting-rules/), [OpenAPI](https://developers.cloudflare.com/api-shield/security/schema-validation/), [DDoS](https://developers.cloudflare.com/ddos-protection/), [prices](https://www.cloudflare.com/plans/)
- F5 WAF for NGINX: [features and systems](https://docs.f5.com/waf/fundamentals/technical-specifications/), [installation and subscription](https://docs.f5.com/waf/install/virtual-environment/), [modes](https://docs.f5.com/waf/policies/configuration/), [OpenAPI](https://docs.f5.com/waf/policies/external-references/), [data in answers](https://docs.f5.com/waf/policies/data-guard/), [releases](https://docs.f5.com/waf/changelog/)

The names and brands above belong to their owners.
