# Third-party components

What Aerish WAF ships that others wrote. Send this file with every delivery, together with the
licence texts of the components. The images hold them in `/licenses`: those of the Go modules always,
those of Node.js, `lego` and the packages of the base image when the build gets them
(`--build-context notices=FOLDER`, see the head of each `Dockerfile`), as the finished images do.
Check this file whenever `go.mod` or a `Dockerfile` changes. A complete list of what is inside
comes with every release.

## WAF engine (`deployment/dev/coraza`)

| Component | Version | Licence |
| --- | --- | --- |
| OWASP Coraza | 3.9.0, parts of it copied into `rxcoraza.go` | Apache-2.0 |
| OWASP CRS | 4.25.3 LTS, unchanged, with its licence in `deployment/dev/coraza/crs/rules` | Apache-2.0 |
| CrowdSec Hub, the rules `vpatch-CVE-2026-114938`, `-132825`, `-109618` and `-109619`, changed, in `deployment/local/waf/aerish-vpatch.conf` | as of December 2026 | MIT, text in that file |
| libinjection-go | 0.3.7 | BSD-3-Clause |
| go-redis | 9.7.3 | BSD-2-Clause |
| aho-corasick, go-rendezvous, xxhash, gjson, match, pretty, jsonschema, go-i18n, go-json, go-yaml | see `go.mod` | MIT |
| makeplural, messageformat | see `go.mod` | BSD-2-Clause |
| ocsf-schema-golang | 1.0.3 | Apache-2.0 |
| golang.org/x/crypto, x/net, x/sync, x/text, protobuf, binaryregexp, Go standard library | see `go.mod` | BSD-3-Clause |

## Ingress controller (`deployment/kubernetes/controller`)

| Component | Version | Licence |
| --- | --- | --- |
| Kubernetes client libraries and Gateway API types (`k8s.io/*`, `sigs.k8s.io/*`) | see `go.mod` | Apache-2.0, `sigs.k8s.io/yaml` MIT |
| controller-runtime | 0.25.3 | Apache-2.0 |
| Prometheus client | 1.24.0 | Apache-2.0 |
| go-openapi, gnostic-models, logr, zapr, modern-go, jsonpatch, go.yaml.in/yaml/v2 | see `go.mod` | Apache-2.0 |
| perks, xxhash, go-restful, cbor, json-iterator, float16, zap, multierr, go.yaml.in/yaml/v3 | see `go.mod` | MIT |
| json-patch, fsnotify, uuid, goautoneg, pflag, inf.v0, go-difflib, protobuf, golang.org/x/* | see `go.mod` | BSD-3-Clause |
| go-spew | see `go.mod` | ISC |

## Console and traffic data (`deployment/local/console`, `deployment/local/dashboard`)

| Component | Licence |
| --- | --- |
| Node.js 22 (image `node:22-alpine`) | MIT and others, see its LICENSE |
| lego 5.8.1 (certificate requests) | MIT |
| js-yaml 4.3.2, unchanged, reads API descriptions in YAML | MIT, text in `lib/vendor/js-yaml.LICENSE` |
| OpenSSL (Alpine package) | Apache-2.0 |
| Inter (font) | SIL OFL 1.1, text in `public/cx/fonts/OFL.txt` |
| Lucide (icons of the shared console theme) | ISC and MIT, text in `public/cx/icons/LICENSE.txt` |
| IP to country lists for IPv4 and IPv6 (`ip-location-db`, user-country), converted: see `deployment/local/console/data/ATTRIBUTION.txt` | [PDDL 1.0](https://opendatacommons.org/licenses/pddl/1-0/) |
| ClickHouse 25.8 (own container, unchanged) | Apache-2.0 |

No npm packages.

`provision-geoip.sh` can fetch another list. DB-IP Lite is **CC BY 4.0**: where its results are shown,
the text "IP Geolocation by DB-IP" with a link to https://db-ip.com is required. MaxMind GeoLite2
has its own licence agreement.

## WhatsApp bridge

Not part of this repository, so `./aerish enable whatsapp` does not work here.

## Names

"OWASP", "Coraza", "ClickHouse", "NGINX", "HAProxy", "Redis", "Let's Encrypt" and "WhatsApp" are
trademarks of others. "Based on OWASP Coraza" is fine; do not suggest their approval.
