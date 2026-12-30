# Architecture

One program serves the visitors (the **engine**, Go), one is for people (the **Console**, Node). They share files, and
visitors never depend on the Console. Everything else is optional.

```mermaid
flowchart LR
  V[Visitor] -->|80, 443| E
  subgraph waf [Server or gateway pod]
    E[Engine<br/>deployment/dev/coraza]
    C[Ingress controller<br/>deployment/kubernetes/controller<br/>only in Kubernetes]
    C -->|ingress-sites.json, certificates| E
  end
  E --> A[Your application]
  P[People] -->|4000| K[Console<br/>deployment/local/console]
  K -->|sites.json, certificates| E
  K -->|check, reload, bans: port 18081| E
  E -->|security log| K
  E -.->|optional| R[(Redis)]
  E -.->|optional| H[(ClickHouse)]
  H -.-> D[Traffic data<br/>deployment/local/dashboard]
  D -.-> K
```

On one server Console and engine share folders. In Kubernetes the controller next to each engine turns `Ingress`, Gateway API and
`WafPolicy` into the same list of sites, and fetches the sites of the Console over HTTP (`deployment/kubernetes/controller/console.go`).

The folder names are history: `deployment/dev/coraza` is the engine of every installation, `deployment/local/console` its Console.

## The way of a request

All files are in `deployment/dev/coraza`; the order is in `handler.go`. The first layer that says no answers the visitor.

| # | Layer | Files |
|---|---|---|
| 1 | Connection, TLS, time limits, header size | `server.go`, `connections.go`, `tls.go`, `deadlines.go` |
| 2 | Let's Encrypt and `/healthz` are answered here | `server.go`, `ingress.go` |
| 3 | Who the visitor is, behind trusted proxies only | `clientaddr.go`, `proxyproto.go` |
| 4 | Which site: 404 for an unknown name, 503 for a site that cannot be served | `router.go`, `lastgood.go` |
| 5 | Room in memory for headers and body, else 503 | `overload.go`, `bodymemory.go` |
| 6 | HTTPS, client certificate, maintenance page | `clientcert.go`, `maintenance.go` |
| 7 | Connections per address, size of the body | `connlimit.go`, `bodylimit.go` |
| 8 | Blocked addresses, countries, VPN and data centres; temporary bans | `addresslists.go`, `bans.go` |
| 9 | Lists of the site, bots, own rules, lists of a route | `policy.go`, `aicrawlers.go`, `customrules.go`, `routes.go` |
| 10 | Rate limits | `ratelimit.go`, `raterules.go`, `ratelimit_redis.go` |
| 11 | API methods, path rules, then tokens, the API description, GraphQL | `apisec.go`, `pathrules.go`, `jwt.go`, `apicontract.go`, `graphql.go` |
| 12 | Bypass rules: they skip 13 and 14, nothing above | `bypassrules.go` |
| 13 | Browser check | `challenge.go` |
| 14 | **Attack inspection:** Coraza with the OWASP Core Rule Set and our rules | `detect.go`, `directives.go`, `bodyscan.go`, rules in `deployment/local/waf` |
| 15 | To the application, or an answer from memory | `upstream.go`, `origins.go`, `routes.go`, `sticky.go`, `cache.go` |
| 16 | The answer: personal data, client script, gzip, security headers | `response_inspect.go`, `client_protection.go`, `compress.go`, `secheaders.go` |
| 17 | The record: log, numbers, ClickHouse | `telemetry.go`, `events.go`, `stats.go` |

The mode of a site (block, monitor, off) belongs to layer 14. The layers before it are the owner's own rules and count in every mode.

**A change** goes through `deployment/local/console/lib/change-sites.js`: a running engine compiles the new list (`POST /validate`), then the file is
replaced in one step, then the engine loads it (`POST /reload`, else it notices within seconds). What a running engine refuses is not saved.

## Where state lives

| What | Where |
|---|---|
| Sites, users, settings, history, audit trail | JSON files of the Console: `data/console` on one server, a volume in Kubernetes. No database. |
| Certificates and keys | `data/certs`; in Kubernetes Secrets, and the volume of the Console for its own sites |
| Security log | JSON lines in `data/security-logs`, written by the engine; in Kubernetes the Console fetches them from each pod |
| The last settings of a site that worked | `LAST_GOOD_FILE` of the engine |
| Rate limits, temporary bans | memory of the engine, or Redis for several engines |
| Kept answers (`cache`) | memory of each engine |
| Traffic data | ClickHouse, every request for 30 days, only when switched on |

## When a part stops

| Part | What happens |
|---|---|
| Console | Sites are served and protected as before. No changes, no sign-in, no alerts, no new certificates. |
| Engine | The sites of this server are unreachable. In Kubernetes the other pods go on. |
| Controller | The engine serves what it has; changes in the cluster wait. |
| Redis | Each engine counts for itself, and tries again after a few seconds. |
| ClickHouse | Events wait in memory up to `CLICKHOUSE_BUFFER_MB`, then the oldest are lost and counted. The security log is complete. |
| Traffic data | The traffic page is empty; nothing else changes. |
| An application server | Another one is asked when there is one, else kept answers or an error page. |

## Where to change what

| You want to | Look at |
|---|---|
| repair a false positive | `deployment/dev/coraza/crs_tuned.go`, a line in `testdata/honest_requests.txt`; [docs/17](docs/17-waf-false-positive-tuning.md) |
| find an attack that gets through | the rules in `deployment/local/waf`, a line in `testdata/attack_requests.txt`; `tests/crs/run.sh` |
| add a setting of a site | `config.go` and its layer in the engine; `lib/site-fields.js`, `public/js/site/` and `i18n/id/` in the Console; the schema of `WafPolicy` with `UPDATE_SCHEMA=1 go test -run TestWafPolicySchema .`, then `deployment/kubernetes/build-manifest.sh` |
| change a page or a text | `deployment/local/console/public/js`; English is in the code, Indonesian in `i18n/id/` |
| change the API of the Console | `deployment/local/console/lib/api*.js` and [docs/19](docs/19-console-api.md) |
| change the installation | `deployment/server` for one server, `deployment/kubernetes/chart` and `build-manifest.sh` for Kubernetes |
| make a release | `tools/release.sh`, called by `.github/workflows/rilis.yml` |

Which tests to run is in [CONTRIBUTING.md](CONTRIBUTING.md). The comments at the head of the files say why they are the way they are.
