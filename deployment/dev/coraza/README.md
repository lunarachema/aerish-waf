# Coraza data plane - Console-driven (dev/test)

A **Coraza + OWASP CRS** reverse proxy (the ModSecurity-compatible Go WAF engine the
roadmap targets) that is
**driven by the Console** - it reads the Console's own site store (`sites.json`) and
enforces per-site policy, the same desired-state model as the nginx path.

> **Console = control plane** (writes `sites.json` + generated config). **This = data
> plane** (reads `sites.json`, routes + enforces). The same binary is used by the
> production Coraza overlay; this directory remains its isolated dev/test harness.

## What it reads from each site (schema identical to the Console)
| Field | Effect in Coraza |
|---|---|
| `domain` | Virtual-host routing (Host header). Unknown host → 404 (closed, no default_server leak). |
| `origins[]` | Upstream pool - round-robin reverse proxy. |
| `mode` | `SecRuleEngine`: `off`→Off, `monitor`→DetectionOnly, `block`→On. |
| `policy` (basic/standard/strict) | CRS **paranoia** (1/2/3) + inbound **anomaly threshold** (10/5/3) - same mapping as `server.js`. |
| `rule_exceptions[]` | Switches single rules off. With `scoped: true` only for the given path, parameter, method and address. Expired entries never apply. |
| `aliases[]` | More names of the site; `*.a.test` covers exactly one label. |
| `rate_rules[]` | Limits for single pages (login, OTP): `requests` per `period` seconds, 429 with `Retry-After`. |
| `dlp` | Personal data in answers: `monitor`, `block` or `redact`. See below. |
| `upload_check` | Is an uploaded file what its name says? See below. |
| `origin_options`, `health_check` | Host, time limits and TLS towards the origins; background checks. |

**Hot-reload:** it polls `sites.json` and rebuilds the routing table atomically on
change - a Console "Save & Apply" propagates within `RELOAD_SECONDS`, no restart.

## Run the dev demo (self-contained sample store)
```bash
cd deployment/dev/coraza
docker compose up -d --build     # builds the Go proxy (Coraza v3 + CRS v4)

curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: demo.local' "http://localhost:8090/"                    # 200 (clean)
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: demo.local' "http://localhost:8090/?id=1'%20OR%20'1'='1" # 403 (SQLi blocked)
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: demo.local' "http://localhost:8090/?q=<script>alert(1)</script>" # 403 (XSS)
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: nope.local'  "http://localhost:8090/"                    # 404 (no site)
curl -s http://localhost:8090/healthz                                                                        # ok sites=N
```
Edit `sites.sample.json` while it runs (add a site, flip `mode` to `monitor`) → the
proxy reloads within a few seconds. Verified end-to-end: routing, block/monitor/off,
paranoia/anomaly per level, per-site exceptions, and hot-reload.

## Drive it from the LIVE Console
Replace the sample bind-mount with the Console's data volume (read-only) so it reads
the real onboarded sites:
```yaml
    volumes:
      - aerish-console-data:/data:ro
# ...
volumes:
  aerish-console-data:
    external: true
```
Keep `SITES_JSON=/data/sites.json` (default). Now every site you onboard/edit in the
Console is enforced by Coraza too, in parallel with the nginx WAF.

## Config (env)
| Var | Default | Meaning |
|---|---|---|
| `SITES_JSON` | `/data/sites.json` | Console site store (source of truth) |
| `INGRESS_SITES_JSON` | *(unset)* | Sites of the ingress controller, same format plus `routes`. A site of `SITES_JSON` with the same name wins. |
| `PORT` | `8080` | Listen port (container) |
| `HEALTH_PORT` | `18081` | Plain internal `/healthz`; returns 503 while draining |
| `RELOAD_SECONDS` | `5` | Store poll / hot-reload interval |
| `DEFAULT_POLICY` | `standard` | Fallback level when a site omits `policy` |
| `ENGINE_OVERRIDE` | *(unset)* | Force `On`/`DetectionOnly`/`Off` for ALL sites (else per-site `mode`) |
| `CLICKHOUSE_URL` | *(unset)* | ClickHouse HTTP endpoint for the event pipeline (e.g. `http://default:pw@db:8123`). Unset = events disabled. |
| `CLICKHOUSE_DB` | `aerish` | ClickHouse database (table `waf_events`) |
| `WAF_NODE` / `TENANT_ID` / `APPLICATION_ID` | `coraza-<host>` / `demo` / `demo-app` | Event labels |
| `RATE_LIMIT_REDIS_URL` | *(unset)* | Optional shared Redis token bucket. Unset/error falls back to node-local limiting. |
| `RATE_LIMIT_REDIS_PREFIX` | `aerish:waf:ratelimit` | Redis key namespace; identities are SHA-256 hashed. |
| `RATE_LIMIT_REDIS_TIMEOUT_MS` | `100` | Tight Redis request timeout before local fallback/circuit breaker. |
| `HTTP2_CLEARTEXT` | `on` with an ingress controller, else `off` | Accept HTTP/2 without TLS on the HTTP port, for gRPC programs and load balancers that end TLS. |
| `AERISH_RULES_DIR` | `/etc/aerish/rules` | The Aerish rules (`deployment/local/waf`). The engine does not start when a file is missing. |
| `AERISH_RULES_OPTIONAL` | | `true` = start anyway, with OWASP CRS only and a warning in the log |
| `DRAIN_SECONDS` | `5` | Time readiness stays 503 before listener shutdown. Visitors are still served. |
| `SHUTDOWN_TIMEOUT_SECONDS` | `20` | After that, maximum wait for open requests and WebSockets. |
| `CLIENT_IDLE_SECONDS` | `60` | A visitor who sends or takes nothing for so long is disconnected. There is no limit for the whole transfer. |
| `CLIENT_MIN_BODY_RATE` | `500` | Slowest accepted upload in bytes per second. |
| `CLIENT_MAX_BODY_SIZE` | `50m` | Largest request body of sites without `body_limit`. |
| `TRUSTED_PROXIES` | *(unset)* | Addresses that may send the PROXY protocol (HAProxy). |
| `HTTP_TRUSTED_PROXIES` | *(unset)* | Addresses whose `X-Forwarded-For` and `X-Forwarded-Proto` are believed. Private networks are not trusted by themselves. |
| `CERTS_DIR` | `/etc/aerish/certs` | Certificates by domain; `_.a.test` holds the one for `*.a.test`. |
| `ENGINE_SETTINGS` | next to `sites.json` | `engine-settings.json` of the Console: keys, block page, bans. |
| `SECURITY_LOG_DIR` | *(unset)* | Folder for `blocked-`, `detected-` and `stats-*.jsonl`. |
| `SECURITY_LOG_MAX_MB` / `_TOTAL_MB` / `_RETENTION_DAYS` | `50` / days × 2 × MAX_MB / `30` | One file, all files, age. The oldest files go first. |
| `SECURITY_LOG_STDOUT` | `false` | `true`: the same lines also on standard output, for `kubectl logs`. |
| `CLICKHOUSE_BUFFER_MB` | `32` | Events kept while ClickHouse is away; when full, ordinary traffic is dropped before attacks. |
| `AERISH_VERSION` | build | Version shown in `/status` and `/metrics`. |
| `CORAZA_PORT` | `8090` | Host port (compose) |

At each config reload, sites with identical immutable SecLang directives share one
compiled Coraza engine. Sites in effective `off` mode compile no CRS engine at all;
access/rate/body/custom protections still run. This keeps RAM growth tied mostly to
unique policy variants rather than raw domain count.

## Control port (`HEALTH_PORT`)
Only loopback and private networks may ask, except for `/healthz`. Do not publish the port.

`GET /healthz`, `GET /status` (JSON), `GET /metrics` (Prometheus, prefix `aerish_`), `POST /validate`,
`POST /reload`, `GET /bans`, `DELETE /bans/<ip>`, `GET /logs`, `GET /logs/<file>?from=<byte>`. Those after `/metrics`
need the header `X-Aerish-Key`.
`coraza-waf --validate [file] [--json]` checks a `sites.json` on the command line.

## Routes (`routes`, used by the ingress controller)
A site can send paths to different origins: `[{"match": "prefix|exact|regex", "path": "/api", "origins": [...]}]`.
The first route that matches wins, so the most specific one comes first (the ingress controller sorts
them). A route can also have `replace_prefix`, `rewrite`, `allow_ips` and `block_ips` (`routes.go`), conditions
(`when`, `route_match.go`), header changes and redirects (`route_change.go`), weighted `backends` (`route_split.go`),
sign-in (`auth`, `route_auth.go`), `cors` and `grpc`. The order of all that is `serve` in `routes.go`. Origins of
gRPC services have the scheme `h2c` or `h2`.
How it is used: [Kubernetes](../../kubernetes/README.md).

## Order of the checks
Client certificate, connection and body limits, IP lists and countries, temporary bans, access
rules, custom rules, rate limits, API rules, path rules, API description (parameters and
content), browser check, then the attack inspection. The owner's own rules apply in every mode; a bypass rule switches off only the
attack inspection and the upload check.

## Attack inspection
OWASP CRS 4.25 LTS plus the files in `deployment/local/waf`. Some CRS rules match single words or
characters; they keep their number but must find more than that (`crs_tuned.go`, `evidence.go`).
The files of CRS are in `crs/rules`, unchanged. `crs/update.sh 4.25.4` replaces them with another
release after it has checked the signature. When one of the changed rules is not found any more or
looks different, the engine does not start. After an update run
`go test -run 'BothLists|Tuned|Variant|CRS'`.

Request bodies are checked completely: the first 1 MiB before the origin hears of the request,
the rest piece by piece while it is sent. The limits are listed in `bodyguard.go`. The contents of
uploaded files are only searched for server scripts in pictures.

## API description (`api_security.openapi`)
The Console turns an OpenAPI 3 document into `rules` (method, expression for the path, `params`, `body`) and
shared `schemas`. `enabled` refuses every address that is not in it. `check: off|monitor|block` compares the
parameters in path, query and headers and JSON bodies with it, `only_listed` also finds names the document does
not mention. `monitor` records and lets through, whatever the mode of the site is (`apicontract.go`).

`apischema.go` lists what a schema can say; anything else is reported by `/validate` and not checked.
`jsoncheck.go` compares a text with a schema and counts its steps, because with nested `anyOf` a hundred
bytes could keep a processor busy for seconds. A JSON body is read completely before the origin hears of the
request, so it may have at most 4 MB. A larger, compressed or endless one does not fit. Cookies are not compared,
forms and files only by their type. How forms combine follows JSON Schema 2020-12, except that
`unevaluatedProperties: false` also accepts fields of a form (`anyOf`, `if`) that did not fit.

## Uploads (`upload_check`, off unless set)
`{"mode": "off|monitor|block", "allow": ["jpg","pdf"], "block_archives": false}`. Recognises files by
their first 64 KB. Rule ids: `upload:mismatch`, `upload:executable`, `upload:not_allowed`, `upload:name`.

- **Forms**: every file. Plain text under the name of a picture, PDF, archive or film is refused, because a
  `.bat` or `.ps1` has no signature of its own.
- **A body that is the file** (`uploadraw.go`): its name comes from `Content-Disposition`, `X-File-Name`, the query
  (`filename`, `name`, `file`, `path`) or the path of a `PUT`.
- **Base64 in JSON and forms** (`uploadencoded.go`, `uploadbeside.go`): `data:image/jpeg;base64,...`, and values that
  decode to a known format or to a script, also in JSON that is itself a value. The fields beside it (`filename`,
  `name`, `type` and the like) say what the file should be. Words, tokens and hashes are no files.
- **Pieces of a large file** (`Content-Range`, `partNumber`, `chunk`, `dzchunkindex` ...) may start anywhere. In the
  later ones only programs, scripts, other known formats and text under the name of a photo, sound or film are refused.

It does not look into archives, base64 in XML, WebSocket or gRPC messages, does not see what is appended to a real
picture, and is no virus scanner. A script called `.txt` is a text for it, unless its first line gives it away (`#!/`,
`<?php`, `@echo off`). With `allow` it is strictest: list the few types that the application needs.

Contents that nobody can read are refused under the name of a common picture, PDF, Office document or archive, for
example a `.pdf` that the browser encrypted before the upload. A known format under another name is refused as well, such
as gzip called `.csv`. Start with `monitor` where an application does that. While a name and a file contradict each
other, up to 4 MiB are held back for a field that explains it; after that the request is refused.

## Personal data in answers (`dlp`)
The engine reads text answers up to `max_kb` (default 1024). `block` holds an answer back until it is
checked; what lies behind `max_kb`, answers slower than two seconds and event streams go out in
pieces and are cut at a finding. `redact` masks the values in the whole answer. Not checked: answers
compressed with br or zstd, PDF files and other binary formats, UTF-16.

## Limits
- An address that is in neither list has no country; `geo_block.unknown` decides about it. MaxMind `.mmdb` files are not supported.
- Rules of CRS about answers can only record.
- The Console issues certificates; the engine loads them.
- Measure capacity on the target machine.

## Where this sits vs the roadmap
- **Engine (Coraza + CRS): done** - real, blocking, OWASP CRS v4.
- **Console integration (routing + core policy): done here** - driven by `sites.json`.
- **Gateway (APISIX): not needed for this path.** This ships Coraza as the engine
  behind HAProxy, keeping the current control plane (no APISIX Admin-API/etcd rewrite).
