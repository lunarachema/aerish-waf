# Aerish WAF engine

The program that serves the visitors: a reverse proxy in Go with [Coraza](https://github.com/corazawaf/coraza) and
the OWASP Core Rule Set. The same program runs in production on one server (`deployment/server`) and in Kubernetes
(`deployment/kubernetes`, there next to the ingress controller).

The Console writes the sites to a file (`sites.json`), the engine reads it, and follows every change without a restart.
It keeps serving when the Console is away. The head of `main.go` says which file does what; the folder is called
`dev/coraza` for historical reasons only.

## Settings of a site (`sites.json`)
| Field | Effect |
|---|---|
| `domain` | Virtual-host routing (Host header). Unknown host → 404 (closed, no default_server leak). A site whose settings do not work → 503 with `Retry-After`, never the page of a wider site. |
| `origins[]` | Upstream pool - weighted round-robin reverse proxy. See "Origins" below. |
| `mode` | `SecRuleEngine`: `off`→Off, `monitor`→DetectionOnly, `block`→On. |
| `policy` (basic/standard/strict) | CRS **paranoia** (1/2/3) + inbound **anomaly threshold** (10/5/3) - same mapping as `server.js`. |
| `rule_exceptions[]` | Switches single rules off. With `scoped: true` only for the given path, parameter, method and address. Expired entries never apply. |
| `bot_block.ai_training` | `true`: crawlers that say they collect pages for training AI (GPTBot, ClaudeBot, CCBot, Bytespider ...; the list with sources is in `aicrawlers.go`) get a short 403, also without `bot_block.enabled`. `/robots.txt` stays open. Agents that fetch a page for a person or a search are not meant, and a crawler that calls itself a browser is not found. |
| `custom_rules[]` | The owner's own conditions with `action` `block`, `log` or `challenge`. See "Custom rules" below. |
| `aliases[]` | More names of the site; `*.a.test` covers exactly one label. |
| `rate_rules[]` | Limits for single pages (login, OTP): `requests` per `period` seconds, 429 with `Retry-After`. |
| `dlp` | Personal data in answers: `monitor`, `block` or `redact`. See below. |
| `upload_check` | Is an uploaded file what its name says? See below. |
| `websocket` | `{"mode": "off\|monitor\|block", "max_message_kb": 64}`: what visitors send through a WebSocket goes through the attack inspection. See below. |
| `origin_options`, `health_check` | Host, time limits and TLS towards the origins; background checks. `health_check.eject_errors: false` keeps servers in use that mostly answer 5xx. |
| `api_security.jwt` | Only requests with a valid token (JWT) reach the origin. See below. |
| `api_security.graphql` | How much one GraphQL request may ask for: depth, aliases, fields at the root, queries at once. See below. |
| `sticky` | `{"mode": "cookie"}` keeps a visitor with one origin; also in a route, where a missing value means as the site. |
| `maintenance` | `{"enabled": true, "until": "2026-12-30T02:00:00Z", "message": "", "allow_ips": []}`: 503 with a page of its own. See below. |
| `compression` | `{"enabled": true, "html": false}`: gzip for answers that the origin sends unpacked, pages only with `html`. See below. |
| `cache` | `{"enabled": true, "paths": ["/assets/"], "max_mb": 64, "stale_if_error": 86400}`: answers for everybody are kept in memory. See below. |

**Hot-reload:** it polls `sites.json` and rebuilds the routing table atomically on
change - a Console "Save & Apply" propagates within `RELOAD_SECONDS`, no restart.

## Try it alone
```bash
cd deployment/dev/coraza
docker compose up -d --build     # the engine with sites.sample.json and a small test application

curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: demo.local' "http://localhost:8090/"                    # 200
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: demo.local' "http://localhost:8090/?id=1'%20OR%20'1'='1" # 403, SQL injection
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: demo.local' "http://localhost:8090/?q=<script>alert(1)</script>" # 403, XSS
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: nope.local'  "http://localhost:8090/"                    # 404, no such site
```
Change `sites.sample.json` while it runs, for example `mode` to `monitor`: it counts a few seconds later. For real
sites use `deployment/server`, where the Console writes them.

Tests: `go vet ./... && go test ./...`, then `tests/engine/run.sh` and `tests/crs/run.sh` in the main folder.

## Config (env)
| Var | Default | Meaning |
|---|---|---|
| `SITES_JSON` | `/data/sites.json` | Console site store (source of truth) |
| `INGRESS_SITES_JSON` | *(unset)* | Sites of the ingress controller, same format plus `routes`. A site of `SITES_JSON` with the same name wins. |
| `PORT` | `8080` | Listen port (container) |
| `HEALTH_PORT` | `18081` | Plain internal `/healthz`; returns 503 while draining |
| `RELOAD_SECONDS` | `5` | Store poll / hot-reload interval |
| `DEFAULT_POLICY` | `standard` | Fallback level when a site omits `policy` |
| `DEFAULT_LANG` | `id` | Language (`id` or `en`) of error and block pages for visitors whose program sends no `Accept-Language`. The block page setting of the Console, when it names a language, counts more. |
| `ENGINE_OVERRIDE` | *(unset)* | Force `On`/`DetectionOnly`/`Off` for ALL sites (else per-site `mode`). `/status` says so in `config.engine_override` (an unknown word in `config.engine_override_unknown`), `/metrics` in `aerish_engine_override{mode}` |
| `CLICKHOUSE_URL` | *(unset)* | ClickHouse HTTP endpoint for the event pipeline (e.g. `http://default:pw@db:8123`). Unset = events disabled. |
| `CLICKHOUSE_DB` | `aerish` | ClickHouse database (table `waf_events`). Rows go there every 5 seconds or 5,000 at a time, an attack within about a second. A batch that is sent again, because the answer did not come, counts once: the table needs the setting `non_replicated_deduplication_window` (init.sql) and ClickHouse 22.2 or newer. |
| `WAF_NODE` / `TENANT_ID` / `APPLICATION_ID` | `coraza-<host>` / `demo` / `demo-app` | Event labels |
| `LAST_GOOD_FILE` | *(unset)* | File with the last settings of each site that worked, for a restart while the current ones are refused or `sites.json` cannot be read at all. In the second case it comes before `sites.json.bak`, which is older. Needs a folder the engine may write to; mode 0600, because it holds addresses and password hashes. |
| `RATE_LIMIT_REDIS_URL` | *(unset)* | Redis for rate limits and temporary bans of several engines. Without it, and while it is away or slow, each engine counts for itself. |
| `RATE_LIMIT_REDIS_PREFIX` | `aerish:waf:ratelimit` | Redis key namespace. Counters have hashed names; the list of bans (`<prefix>:{bans}`) holds the addresses. |
| `RATE_LIMIT_REDIS_TIMEOUT_MS` | `100` | Longest wait for Redis. Answers that take a fifth of it (at least 20 ms) on average for 5 seconds count as slow. |
| `HTTP2_CLEARTEXT` | `on` with an ingress controller, else `off` | Accept HTTP/2 without TLS on the HTTP port, for gRPC programs and load balancers that end TLS. |
| `AERISH_RULES_DIR` | `/etc/aerish/rules` | The Aerish rules (`deployment/local/waf`). The engine does not start when a file is missing, except `aerish-vpatch.conf`: without it there are no virtual patches, and `/status` says so. |
| `AERISH_RULES_OPTIONAL` | | `true` = start anyway, with OWASP CRS only and a warning in the log |
| `DRAIN_SECONDS` | `5` | Time readiness stays 503 before listener shutdown. Visitors are still served. One server without a load balancer: `0`, as in `deployment/server`. |
| `SHUTDOWN_TIMEOUT_SECONDS` | `20` | After that, maximum wait for open requests and WebSockets. New visitors are refused meanwhile, so one server alone waits only `5`. |
| `CLIENT_IDLE_SECONDS` | `60` | A visitor who sends or takes nothing for so long is disconnected. There is no limit for the whole transfer. At least 1. |
| `CLIENT_MIN_BODY_RATE` | `500` | Slowest accepted upload in bytes per second. `0` = no limit. |
| `CLIENT_MAX_BODY_SIZE` | `50m` | Largest request body of sites without `body_limit`. |
| `CLIENT_MAX_HEADER_SIZE` | `64k` | Largest request line with all headers and cookies, from `8k` to `1m`. More is answered with 431. |
| `GOMEMLIMIT` | 85% of the container's memory limit | From where on Go cleans up its memory all the time (cgroup v1 and v2). |
| `MAX_INSPECTIONS` | one for each processor | Inspections at the same time. Bodies over 64 KB and very many values have half as many turns of their own. `0` = no limit. |
| `INSPECTION_WAIT_MS` | `1000` | Longest wait for the turn of an inspection, then 503 with `Retry-After`. A queue that has just begun may take sixty times as long, so that many visitors at the same moment, a school behind one address for example, all get their page. |
| `LARGE_BODY_WAIT_SECONDS` | `5` | The same for bodies over 64 KB and very many values. A queue that has just begun may take twelve times as long, unless 70% of `BODY_MEMORY_MB` are taken. |
| `BODY_MEMORY_MB` | half of the memory limit; 512 without a limit | Memory that all request bodies may take together while they are read and checked, at least 16. Who needs more waits for up to 2 seconds, then gets 503 with `Retry-After`. `0` = no limit. |
| `RESPONSE_CACHE_MB` | an eighth of the memory limit, at most 512; 128 without a limit | Memory for the kept answers of all sites together (`cache`). 0 = nothing is kept. It is only taken when a site uses it. |
| `MAX_CONNECTIONS` | a quarter of the memory limit at 50 KB each, at least 1000; 20000 without a limit; never more than half of the files that may be open | Open connections of visitors. From 80% on those that have waited the longest for a request are closed. At 100% an address with more than 10% gets no new one, and for others one of its own is closed; without such an address new ones are refused. A WebSocket counts as one: it takes about 40 KB while it waits, and up to 95 KB after large messages with TLS on both sides. WebSockets get at most 90% of the places, so that pages stay open; further ones are answered with 503. Their visitor is known behind a trusted proxy as well. Of requests that run behind such a proxy (streams of events, long polling, slow bodies) one visitor gets no more from 80% on while 10% of the places are his: 503 for the new one, and those that run go on. Requests over HTTP/2 that wait for an origin or for their visitor have the same limits of their own, because one connection brings 128 of them. Name every proxy in `TRUSTED_PROXIES`, or all visitors of one count as a single one here. `0` = no limit. |
| `ALLOWED_PRIVATE_ORIGINS` | *(unset)* | Origins at which a cloud answers its own servers (link-local addresses, `100.100.100.200` and a few more) are never connected to, whatever a name leads to. Exceptions: names, `*.names`, addresses, ranges. The Console reads the same list. |
| `TRUSTED_PROXIES` | *(unset)* | Addresses that may send the PROXY protocol (HAProxy). |
| `HTTP_TRUSTED_PROXIES` | *(unset)* | Addresses whose `X-Forwarded-For` and `X-Forwarded-Proto` are believed. Private networks are not trusted by themselves. |
| `CERTS_DIR` | `/etc/aerish/certs` | Certificates by domain; `_.a.test` holds the one for `*.a.test`. |
| `ENGINE_SETTINGS` | next to `sites.json` | `engine-settings.json` of the Console: keys, block page, bans. |
| `SECURITY_LOG_DIR` | *(unset)* | Folder for `blocked-`, `detected-` and `stats-*.jsonl`. |
| `SECURITY_LOG_MAX_MB` / `_TOTAL_MB` / `_RETENTION_DAYS` | `50` / days × 2 × MAX_MB / `30` | One file, all files, age. The oldest files go first. |
| `SECURITY_LOG_STDOUT` | `false` | `true`: the same lines also on standard output, for `kubectl logs`. |
| `CLICKHOUSE_BUFFER_MB` | `32` | Events kept while ClickHouse is away; when full, ordinary traffic is dropped before attacks. |
| `AERISH_VERSION` | build | Version shown in `/status` and `/metrics`. `coraza-waf --version` shows it with that of the rules. |
| `CORAZA_PORT` | `8090` | Port on this computer for the `docker-compose.yml` here |

At each config reload, sites with identical immutable SecLang directives share one
compiled Coraza engine. Sites in effective `off` mode compile no CRS engine at all;
access/rate/body/custom protections still run. This keeps RAM growth tied mostly to
unique policy variants rather than raw domain count.

## Control port (`HEALTH_PORT`)
Only loopback and private networks may ask, except for `/healthz`. Do not publish the port. A visitor whom a site led
here gets 404: whoever may write origins could otherwise show him the names of all sites, also those of another gateway in
the cluster (`throughGateway` in `control.go`).

`GET /healthz`, `GET /status` (JSON), `GET /metrics` (Prometheus, prefix `aerish_`), `POST /validate`,
`POST /reload`, `POST /cache/purge`, `GET /bans`, `DELETE /bans/<ip>`, `GET /logs`, `GET /logs/<file>?from=<byte>`. Those after `/metrics`
need the header `X-Aerish-Key`.
`POST /cache/purge` with `{"site":"a.test"}` (the domain or the `id` of the Console) or `{}` for all sites empties the cache and
answers `{"purged":3}`, the number of answers that were kept. Answers that are under way are not kept either.
`coraza-waf --validate [file] [--json]` checks a `sites.json` on the command line.

Settings that do nothing as they are written are warnings, and the site is served: a rule with an unknown field, and
keys that the engine does not know, at any depth (`custom_rules[0].actoin`, `unknownkeys.go`). `/validate` and
`--validate` list them in `warnings` (`domain`, `field`, `message`), `/status` in `config.warnings`, at most 200 of
`config.warnings_total`. What the Console notes about a site (`dns_*`, `cert_*`, `created_at` ...) is known, and a key that
starts with `_` is a note for people.

## Routes (`routes`)
A site can send paths to different origins: `[{"match": "prefix|exact|regex", "path": "/api", "origins": [...]}]`.
The first route that matches wins, so the most specific one comes first (the ingress controller and the Console sort
them). A route without `origins` and `backends` has those of the site, with its connection settings, so that a path of the
same application can get a sign-in: `{"path": "/admin", "auth": {"basic": {"users": [{"name": "ana", "hash": "$2y$..."}]}}}`.
A site without origins of its own answers 503 there. A route can also have `replace_prefix`, `rewrite`, `allow_ips` and `block_ips` (`routes.go`), conditions
(`when`, `route_match.go`), header changes and redirects (`route_change.go`), weighted `backends` (`route_split.go`),
sign-in (`auth`, `route_auth.go`), `cors` and `grpc`. The order of all that is `serve` in `routes.go`. Origins of
gRPC services have the scheme `h2c` or `h2`.

Upper and lower case count when a route is chosen. A route with a sign-in or an address list is stricter about others: a
request that the application may read as this path (`/Admin`, `/admin/` for an exact `/admin`, `//admin`, `/x/..;/admin`,
`/%2561dmin`, `/index.php/admin`, `X-Original-URL`) gets 403 when the route it would take has not the same protection. A
route of its own for just that spelling (`/Admin` beside `/admin`) says that they are two pages. A deeper path without a
sign-in (`/admin/public`) stays open. `/admin` is not `/administrator` and not `/admin.php`. A sign-in without a user who
can sign in is closed for everybody, never open.

How it is used in a cluster: [Kubernetes](../../kubernetes/README.md).

## Origins
The state of each origin is in `/status` (`origins`, with the reason in `cause`) and in `aerish_origin_up`
and `aerish_origin_ejections_total{reason}` (`origin_health.go`):

- **unreachable:** no connection. It is tried again after 15 seconds, or by the health check.
- **silent:** connected, but no answer in time. It comes back after it has answered `GET /` with any status and then
  one visitor; the pause doubles from 15 seconds to 5 minutes.
- **errors:** of at least 20 answers in 10 seconds half are 500, 502, 503 or 504, while the other origins have less than
  half that rate. Never more than half of the origins; the pause grows from 10 seconds to 5 minutes. Visitors
  bound to it by `sticky` count only when they are at least three.
- **check:** the page of `health_check` does not answer with 2xx or 3xx.

"Down" is a preference: when no origin is left, they are used all the same. Only when none even accepts a connection
do a few visitors at a time try, and the others get 503 at once. A request reaches at most two origins, and a second one
only when repeating it does no harm.

**Names:** while the name server does not answer, an origin with a name keeps the address that worked last, for up to 10
minutes (`originnames.go`). "There is no such name" is an answer and counts at once. For a short name (`shop.ns.svc`)
it has to come for every domain of the search list in `/etc/resolv.conf`: in a cluster the last answer is that of the DNS outside.

**`sticky`:** the cookie `__aerish_srv` holds a keyed hash (the control key) per group of origins, so it tells nothing about
them and works on every engine with the same key. The application and the rules never see it. It is set when the visitor
gets another origin, but not on errors and on answers that a cache may keep for everybody.

**`maintenance`:** decided before all limits and the inspection. Open stay the ACME path, `/healthz` and visitors from `allow_ips` or
`access_rules.trusted_ips`, who are inspected as usual. `until` ends it without a reload. Such answers have the
action `maintenance` and count as no error.

**Several engines with one Redis:** all limits of a request are one question. After an error, or 5 seconds of slow answers, an
engine counts for itself for 5 seconds; then one request tries Redis again. See `shared_limits` in `/status`,
`aerish_shared_limits_up`, `_seconds` and `_fallback_total`. Temporary bans, and lifting them, reach the other engines within
about 2 seconds, and a restart does not forget them, neither one of an engine nor one of Redis.

## Compression (`compression`, off unless set)
Answers that an origin sends unpacked are packed with gzip (level 4: 100 KB of scripts take about 2 ms and become 36 KB). What
is packed already, with br for example, passes as it is.

| Kind of answer | Packed |
|---|---|
| CSS, JavaScript, SVG, icons, WebAssembly, `ttf`, `otf`, `eot` | always |
| JSON, XML and other text | unless another site may have caused the request: with cookies, a remembered password or a client certificate, and `Sec-Fetch-Site: cross-site` (older browsers: `Origin` or `Referer` of another host, or neither) |
| HTML | only with `html: true`, and then not what another site loads into its own page |

The reason is BREACH: from the size of packed answers an attacker can guess a secret in them, for example a CSRF token, when
the answer also repeats something he chooses. He needs thousands of requests that the visitor's browser sends for him from
another site, and those get plain answers. Another subdomain of the same domain counts as the own site. Leave `html` off for pages that repeat what was
searched for and also hold a token, unless the application masks its tokens.

Never packed: answers under 1400 bytes, other states than 200, 203, 404 and 410, `HEAD`, requests with `Range` or `Upgrade`, event streams,
gRPC, `Cache-Control: no-transform`, and the pages of the engine itself. The tag of a packed answer becomes `W/"...-wgz"`; in
`If-None-Match` and `If-Match` the application gets its own tag back. At most a 32nd of the memory limit is used for packing (8 to
256 answers at a time, 128 without a limit); what is over that goes out plain. `aerish_compressed_bytes_total{kind="in|out"}` counts before and after.

## Answers from memory (`cache`, off unless set)
An answer that the origin declares to be for everybody is kept in memory: the next visitor gets it without a question to the origin,
and for a while also when the origin fails (`cache.go`, `cache_rules.go`, `cache_memory.go`). The cache sits right in front of the
origins, so limits, sign-in, inspection, `dlp` and the client script work on every request as before.

| Field | Missing | Meaning |
|---|---|---|
| `paths` | nothing is kept | Beginnings of paths in whole folders: `/assets/` or `/assets`. Every other path passes by. |
| `max_mb` | 64 | Memory for this site, 1 to 65536, and never more than `RESPONSE_CACHE_MB`. What was not asked for the longest goes first. |
| `stale_if_error` | 86400 | So many seconds after its time an answer stands in when the origin cannot be reached or says 500, 502, 503 or 504. 0 = never. |

**Kept is only** a complete 200 answer to a `GET` of at most 1 MiB, with `Cache-Control: public, max-age=...` or `s-maxage=...`. **Never**
with `Set-Cookie`, `private`, `no-store`, `no-cache`, `Vary` on anything but `Accept-Encoding`, without a `Content-Type`, or when the type
does not fit the name (`/account/x.css` that is a page). Routes with a sign-in, gRPC routes, sites with `mtls` and pages that need a token
(`api_security.jwt`, also in `monitor`; its `exempt_paths` need none) keep nothing.

**Asks the origin and is not kept**: a request with a body, `Range`, `Authorization`, or any header that browsers and proxies do not send with an
ordinary visit, such as `X-Original-URL` or `X-Requested-With` (the list is `harmlessHeaders`), and a path that can be read in two ways. `Cache-Control: no-cache` of a visitor
does not count, or anybody could make the origin work.

**Cookies do not count**: the origin gets them, and only its answer decides. The same goes for `User-Agent`, `Referer` and the address of the
visitor. An application that calls an answer `public` although it depends on one of these, and does not say so in `Vary`, shows it to
everybody. List only paths where that cannot happen.

- Different answers are kept for host, `http` and `https`, the query exactly as sent, route, side of a split, the origin of a visitor with
  `sticky`, what he can unpack, `Origin`, country and `Sec-CH-Width` and the like; for pages, data and texts also `Accept`, `Accept-Language`,
  phone or not, `Purpose`, `DNT` and `Sec-GPC`; at most 32 for one address.
- An address with a query is kept from the second visit within a minute on, so that random queries do not push out the rest.
- While the origin answers, others who want the same wait for at most a second, and only for a complete answer. What turns out not to be for everybody is not
  waited for again for a minute.
- `must-revalidate`, `proxy-revalidate` and `s-maxage` forbid `stale_if_error`, unless `s-maxage` comes with `stale-if-error=...`, which also
  shortens the time. A failing origin gets one question for each address every 5 seconds.
- `If-None-Match` and `If-Modified-Since` are answered from memory. With `compression` one packed copy is kept too.
- A `POST`, `PUT`, `PATCH` or `DELETE` that works drops the answers of the same address. A change of names, origins, routes, `sticky`, `mtls`, `compression` or `cache`
  empties the cache of the site; other settings do not.
- Every engine has its own memory: with several of them `POST /cache/purge` has to reach each one.

`Age` says how old an answer is, and `X-Aerish-Cache: hit|stale|miss` where it came from; the header is missing when the cache had no part in it.
`aerish_cache_requests_total{result="hit|miss|stale|bypass"}`, `aerish_cache_bytes`, `aerish_cache_evictions_total`.

## Too much to do
One engine takes on only what it can finish (`overload.go`, `bodymemory.go`, `unfolding.go`, `connections.go`). What is over a limit gets a
short 503 with `Retry-After` and `X-Aerish-WAF: busy`, for gRPC the status 14, and never reaches the origin unchecked. Such
answers have the action `allowed` and the threat `overload`: they are counted but are no attack and lead to no ban. The
control port waits for nothing.

| Limit | Refused when | `aerish_overload_refused_total{reason}` |
|---|---|---|
| `MAX_INSPECTIONS` | no turn within `INSPECTION_WAIT_MS`, in a queue that has lasted for a minute. Turns go round the addresses that wait. There are 8,000 places for waiting; when they are taken, whoever comes gets the place of the last one in the longest line. | `inspection` |
| the same for large bodies, and for arguments and cookies over about 32 KB | no turn within `LARGE_BODY_WAIT_SECONDS`. They have half as many turns, but of their own. A queue that has just begun may last twelve times as long while there is memory. | `large_body` |
| `BODY_MEMORY_MB` | no memory within 2 seconds altogether, for one body | `body_memory` |
| a quarter of it for one address, from 70% on | the same | `body_memory_address` |
| a sixteenth of the memory limit for headers over 8 KB, until they were inspected | at once. Over HTTP/2 60 KB of cookies cost a visitor a few bytes. | `header_memory` |
| visitors who sent, or took of the answer, less than 16 KB per second in the last 10 to 20 seconds | only while others wait for memory, the slowest first; for the share of one address only its own | `slow_body` |

A few bytes of HTTP/2 can become many large headers before anybody can count them. So only a few connections of HTTP/2 are
unpacked at the same time (`unfolding.go`: one for each 128 MB of the memory limit, 4 to 64). The others wait and are never
refused for it; `aerish_http2_waiting` says how many. More than a few for longer than a moment is a flood.

What arrives over HTTP/2 for requests that have not begun is in no other count. While more than half of the memory is really in
use, a connection that has sent over 256 KB in ten seconds is read more slowly: each part waits for up to a second. What the
system keeps for connections (`sock` in `memory.stat`, cgroup v2 only) counts as bodies, up to half of `BODY_MEMORY_MB`, and Go
gets that much less, unless `GOMEMLIMIT` is set.

A body that breaks off is not checked, because the origin never has all of it. Only what computes takes a turn: requests that
wait for an origin, open WebSockets and quiet gRPC calls take none. What the rules remember of a request (80 KB and more) is given
back as soon as the status of the answer is known, and after a second when the origin or a slow body takes longer. A body that the origin has keeps only the memory of its
first 1 MiB of fields, until the answer ends; all quiet gRPC calls together keep at most a quarter of `BODY_MEMORY_MB`.
A message in a WebSocket whose site inspects them waits for its turn like a request that has begun.

Gauges: `aerish_inspections_running`, `aerish_inspections_waiting`, `aerish_body_memory_bytes`, `aerish_body_memory_limit_bytes`,
`aerish_connections{state}`, `aerish_connections_limit`, `aerish_memory_used_bytes`, `aerish_memory_limit_bytes` (only in a container with a limit), `aerish_goroutines`,
`aerish_requests_running` (open requests, WebSockets included).
Counters: `aerish_connections_refused_total{reason}` (`limit`, `address`), `aerish_connections_idle_closed_total`, `aerish_connections_replaced_total` (of an address with more than 10% while others found no place) and `aerish_cpu_seconds_total`.
`/metrics` is packed when the asker accepts gzip, as Prometheus does. Alert rules and a dashboard are in `deployment/monitoring`.
Refusals for `inspection` over a longer time mean that processors are missing, those for `body_memory` memory.

## Order of the checks
Client certificate, maintenance, connection and body limits, IP lists and countries, temporary bans, access
rules, custom rules, rate limits, API rules, path rules, token (JWT), API description (parameters and
content), GraphQL limits, browser check, then the attack inspection. The owner's own rules apply in every mode; a bypass rule switches off only the
attack inspection and the upload check.
The engine's own paths under `/__aerish/` (browser check, script of the dynamic protection) come after maintenance and count for
`conn_limit` and `rate_limit`; the lists, bans and `access_rules` apply to them, `custom_rules` and `rate_rules` do not.

## Custom rules
`{"when": [{"field": "path", "op": "prefix", "value": "/admin"}, {"field": "country", "op": "in", "value": ["RU", "KP"]}],
"action": "block", "enabled": true, "description": ""}`. All conditions must hold, at most 8. A rule with one condition can also
have `field`, `op`, `value` and `name` without `when`. The rules are read in order, in every mode of the site (`customrules.go`).

| `action` | Effect |
|---|---|
| `block` (default) | 403, and no further rule is read. |
| `challenge` | The browser check for this request, also on sites without `challenge` and on pages with a bypass rule; no further rule is read. Trusted addresses, verified search engines, `/robots.txt` and the like pass; programs get JSON with 403. |
| `log` | The request goes on and is recorded as `detected`; further rules are read. |

| `field` | What is compared |
|---|---|
| `path` | the path without the query, in every way an origin may read it. Upper and lower case do not matter; `prefix` means whole segments (`/admin` is not `/administrator`), as in `path_rules`. |
| `uri` | path and query, as sent and decoded |
| `host` | the name the visitor asked for, in lower case and without the port |
| `country` | the code of two letters; an empty text for unknown and private addresses. Without country data such a rule does nothing. |
| `ip`, `method` | the address of the visitor; the method, also one from `X-HTTP-Method-Override` |
| `arg`, `header`, `cookie` | each value under `name`. `arg` is a parameter of the query, not of a form. What is missing counts as an empty text. |

`op`: `equals`, `prefix`, `contains`, `in` (a JSON list, or a text with commas; for `ip` also networks), `regex`, `regex_i` (RE2).
Conditions about the same thing must hold for one and the same value: `?r=ad&r=min` is not `prefix ad` and `contains min`.
Several lines of one header also count together, joined with a comma, as most servers hand them on.
A rule with a part that does not work does nothing at all, and a warning names the part (`custom_rules[0].when[1].op`), because
without it the rule would match more. The site is served, also when the part is a number in place of a text. The threat of the events is `custom_rule`; the ACME path is always free.

## Attack inspection
OWASP CRS 4.25 LTS plus the files in `deployment/local/waf`. Some CRS rules match single words or
characters; they keep their number but must find more than that (`crs_tuned.go`, `evidence.go`).
The files of CRS are in `crs/rules`, unchanged. `crs/update.sh 4.25.4` replaces them with another
release after it has checked the signature. When one of the changed rules is not found any more or
looks different, the engine does not start. After an update run
`go test -run 'BothLists|Tuned|Variant|CRS|Quick|Silent|Joined|StaysCheap'`.

Request bodies are checked completely: the first 1 MiB before the origin hears of the request,
the rest piece by piece while it is sent. The limits are listed in `bodyguard.go`. The contents of
uploaded files are only searched for server scripts in pictures. A body called image, audio, video or font
that is readable text is checked as text. Calendars and contacts (`text/calendar`, `text/vcard`) are read line by
line, the names are `body.SUMMARY`, `body.ATTENDEE`, `body.ATTENDEE.2` and so on.

More than 250 cookies in one request are refused (rule 10000038); with `mode: monitor` that is only recorded.

Rules of our own beside CRS and `deployment/local/waf`: 10000040 to 10000042 look at names and passwords,
10000053 and 10000054 at commands and control characters in passwords,
10000043 and 10000044 at cookies with the name of a session and at `Authorization` (only complete SQL and
scripts, so that keys, signatures and JSON in them stay free), 10000045 and 10000046 at SQL and commands in the
path and the `Referer`, 10000047 at program code in `User-Agent` and `Referer`, 10000048 at commands in cookies,
10000058 at commands in a field that is encoded twice. PHP in a percent-encoded `Referer` or `User-Agent` counts from standard on.
A page or drawing (`text/html`, `image/svg+xml`) whose bytes are no UTF-8 text cannot be read and gets the points of an unknown type
(10000039), because a browser runs the script in it also when it is UTF-16. A `Range` that asks three times in a row for everything from
some point to the end is refused at every policy (10000059, CVE-2011-3192).
A search stands in the `Referer` of every picture of its result, so what a parameter may say must pass there too:
the policy `basic` only refuses complete injections and commands, and a sentence needs more than one piece of SQL.

Rules that guess from single signs do not look at a password or client secret without a blank (`secretnames.go` has
the names, such as `password_confirm` and `sandi_baru`); complete SQL, scripts and commands stay refused there. A value
that may be code, such as `9*'x'||1`, `x;date|x` or a word cut by `''`, keeps those rules (`codeAfterQuote` in
`secretbreaks.go`, `maybeCommand`), so a password of that kind can be refused from standard on. A `pin` is an ordinary field. `Content-Range` may only name a piece of a file (10000055), and not one for the stored sessions
of an old Tomcat (10000056, CVE-2025-24813). The types of files that a body may have are `contentTypes` in
`directives.go`: photos, films, sound, Office documents and archives, but no YAML, MessagePack or serialized Java.

`X-HTTP-Method-Override` and its relatives may name a method that the site accepts, but only in a POST (10000049,
10000050); path rules, rate rules and `allowed_methods` count that method too. A site whose `crs_allowed_methods` has
`PROPFIND` is taken for WebDAV: it also accepts the headers `If` and `Lock-Token` and every type of file with PUT,
and what is stored is still read by the rules. What the requests of WordPress, Nextcloud, Laravel and Next.js set off
is in `testdata/apps` and `apps_test.go` (`APPS_LINES=1 go test -v -run TestApplications` prints rule and field).

What keeps it cheap: all sites with the same rules share one compiled set (`aerish_waf_engines` counts the sets).
Exceptions and the names of passwords and tokens are looked up in each request (`exceptions.go`, `secretnames.go`), so
they need no set of their own and end on time without a reload. Values of a JSON body that can set off no rule are
handed to Coraza together (`quickrules.go`); any other value is checked alone, under its own name. Measure with
`go test -run '^$' -bench Inspect`; `TestInspectionStaysCheap` fails when a request needs clearly more allocations.

## Virtual patches (`aerish-vpatch.conf`)
Rules against single known holes in the software behind the WAF, for the time until it is updated. They are part of the
attack inspection: a site in mode `monitor` only records them, one with a bypass rule or without inspection has none.

| Rule | Looks for | Effect |
|---|---|---|
| 10060, 10065, 10066 | Java4Shell, CVE-2026-114938: Base64 of a wrong length in `Authorization`, in cookies and in some parameters and fields | records only |
| 10061, 10062 | PHP2Shell, CVE-2026-109618: file fields with 12 levels (`a[b][c]...`), text fields with 24 | 403 |
| 10068, 10069 | PHP2Shell, CVE-2026-109618: file fields with two or more levels that have more than 300 levels together, a field with a name of more than 1 MB | 403 |
| 10063 | PHP2Shell, CVE-2026-109619, and the usual way in for phpAfterShell, CVE-2026-126714, and CVE-2026-115560: the field `PHP_SESSION_UPLOAD_PROGRESS` in a form with files | 403 |
| 10064, 10067 | Ruby2Shell, CVE-2026-132825: 21 or more bytes DF in `_method`, also when only Rack finds this name in the part | 403 |

A rule exception of the site turns a single one off. `protection.injection: false` turns those for Java and PHP off,
`protection.rce: false` those for Ruby. The file says how a rule is written: numbers 10060 to 10099, the tag
`aerish-vpatch`, only `SecRule`, and no action that reaches other rules (`ctl`, `allow`, `skip`, `skipAfter`, `setvar`).

Of a body with more than 300 fields the other rules see the rest as one text (`bodyguard.go`). A field that a patch asks for, by its
name or by what is in it, stays on its own wherever it stands (`vpatchfields.go`): up to 100 matches and 500 values that only
Coraza can judge for each rule in each part of a body.

The file is read again when it changes, at the latest after `RELOAD_SECONDS`, or at once with `POST /reload` (`vpatch.go`). The rules
of all sites are compiled first and then exchanged together, without an interruption; for this moment the engine needs the
memory for both. When the new file has a mistake or is gone, the rules from before stay in use. `/status` shows
`config.virtual_patches` (`rules`, `sha256`, `loaded_at`, `last_error`), `/metrics` `aerish_virtual_patches` and
`aerish_virtual_patches_ok`. A restart with a broken file starts without virtual patches. The Coraza containers mount the folder, so
they see a file that an editor or git replaced. A container with single files mounted, as in the older nginx profiles,
sees it only after it was created again, and nginx reads rules only when it starts.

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

## Tokens (`api_security.jwt`, off unless set)
Only who holds a valid token of the owner's provider gets to the origin (`jwt.go`, `jwks.go`). `require_auth` is something else: it only
wants that a header is there.

| Field | Meaning | Missing |
|---|---|---|
| `mode` | `monitor` records and lets through, whatever the mode of the site is | `off` |
| `header`, `cookie` | where the token is: `Authorization: Bearer ...`, another header with or without `Bearer`, a cookie. With both, one is enough and two different ones are refused. | `Authorization`, none |
| `jwks_url` | where the provider publishes its keys. Of OpenID Connect it is the `jwks_uri` in `/.well-known/openid-configuration`. | |
| `jwks` | the keys as text: a set (`{"keys": [...]}`) or a single JWK. Used together with those of `jwks_url`. | |
| `issuer` | must be `iss`; a `/` at the end does not matter | any |
| `audience[]` | one of them must be in `aud`. Without it a token for another application of the same provider is accepted. | any |
| `algorithms[]` | of RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512, EdDSA (Ed25519). HMAC and `none` do not exist here. | RS256, ES256, EdDSA |
| `leeway` | seconds that clocks may differ, at most 300 | 60 |
| `exempt_paths[]` | need no token, with everything below. A path that an origin might read in another way is never exempt. | |

Always checked are the signature, `exp` (a token without it is refused) and `nbf`. The algorithm must fit the kind of the key; keys and addresses that a
token brings along (`jwk`, `jku`, `x5c`, `x5u`) are not looked at, and `crit` refuses. A token may have 8 KB. A refusal is
401 with `WWW-Authenticate: Bearer error="invalid_token"`; the reason is only in the event (threat `jwt`), never the token.
Preflights of browsers pass, trusted addresses (`trusted_ips`) do not.

`jwks_url` is fetched when the site goes live, every hour, and at most once a minute when a token names an unknown key
or its signature does not fit the known one (some providers change a key and leave it its name): up to 5 seconds, 1 MB and 100 keys, only from the same server after a redirect, and never from the machine of the WAF or the
services of a cloud; without https only in a private network. The last good keys stay in use while the provider is away, but not over a restart: who needs that writes
them into `jwks` as well. As long as there are no keys at all, `block` answers 503 with `Retry-After`. The log says why a
fetch failed.

A checked token is remembered (its SHA-256, 10,000 for each site) until it ends or the keys change, so only its first request costs
a signature. A token that the provider withdraws is therefore valid until `exp`, as everywhere without a question to the provider.

`aerish_jwks_up{site}` is 0 when a site has no keys to check with. `aerish_jwt_checks_total{result}`: `valid`, `remembered`, `missing`, `several`,
`malformed`, `algorithm`, `unknown_key`, `signature`, `expired`, `not_yet_valid`, `issuer`, `audience`, `no_keys`.

Not looked at: tokens in the address (`?access_token=`), encrypted tokens (JWE), and each message of a WebSocket after its start.

## GraphQL (`api_security.graphql`, off unless set)
One request can hold a thousand logins (`a1: login(...) a2: login(...)`) or ask for data a hundred levels deep, and no
limit of requests sees that. `{"mode": "monitor|block", "paths": ["/graphql"], "max_depth": 15, "max_aliases": 15,
"max_root_fields": 20, "max_batch": 10, "introspection": "allow|block"}`; the numbers are what a missing value means.

| Field | Counts | Possible |
|---|---|---|
| `paths` | where GraphQL is, with everything below, in any case and way to write it. With `/graphql` also every address with `?graphql`, where WordPress (WPGraphQL) answers as well. | |
| `max_depth` | fields in each other; `{ a { b } }` is 2. The question of GraphiQL about the schema is 15. | 1 to 200 |
| `max_aliases` | other names for fields (`x: login`), in one query | 0 to 100000 |
| `max_root_fields` | fields at the root of one query | 1 to 100000 |
| `max_batch` | queries in one request: a list, repeated `query`, a list of `variables` | 1 to 1000 |
| `introspection` | `block` refuses `__schema` and `__type` at every level, not `__typename` | |

A fragment counts at each place that uses it, but is worked out once, so fragments that multiply cost nothing
(`graphqltext.go`). Servers differ in where a quoted text ends, so a query with such a place is read as gqlgen, graphql-ruby, Hasura and the
others read it, and the largest numbers count. The limits are for one query: a request may hold `max_batch` times `max_aliases` logins, so
where people sign in through GraphQL set `max_batch` to what the application needs, often 1. Too much gets a 403, threat `graphql`,
and the event names the numbers, never the query. `monitor` records and lets through, whatever the mode of the site is.

A query is looked for in the address (`?query=`), in JSON, in plain text and in forms, whatever `Content-Type` says, and when
it stands there twice each one counts. What cannot be checked counts as too much: a body over 4 MB, a compressed one, an unusual
character set, more than 10,000 operations or fragments. Forms with files may be as large as the site allows: they are read up to the first file, the rest is
followed while it is sent, and a query behind the files breaks the upload off (`graphqlupload.go`).

Recorded but let through: a text that cannot be read, because the server will refuse it. Not checked: persisted queries that come
without a text, WebSocket subscriptions, gRPC, the total number of fields and directives, and what a field costs the server.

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

## Messages in WebSockets (`websocket`, off unless set)
Without this setting only the request that opens a WebSocket is inspected; behind it the engine copies bytes. With
`{"mode": "monitor|block", "max_message_kb": 64}` every message of the visitor is held back until the same rules have
seen all of it (`websocket.go`). What the application sends stays unread. Begin with `monitor`.

- **Text messages** are read by their form, whatever protocol was agreed on (`websocket_message.go`). JSON gives named
  values like a JSON body (`json.text`), also JSON inside of a value and behind the prefixes of Socket.IO
  (`42/admin,7[...]`). Several messages in one (SignalR) are read one by one. A frame of STOMP has its headers
  (`websocket.destination`) and its body. Everything else is one text with the name `websocket`. `rule_exceptions`
  count with these names and the path of the WebSocket.
- **Binary messages** pass in any size and are counted, except what is text, holds a JSON document (also in UTF-16, and
  with other bytes around it), or is readable for four fifths. Servers often accept JSON in binary messages as well, so
  otherwise that would be the way around the inspection.
- **`max_message_kb`** (1 to 4096) is for text messages and for binary ones that are text. Of other binary messages only
  that much is looked at: the description at the beginning of a file is judged, then all of it passes.
- **Compression** (`permessage-deflate`) is not offered to the application, so messages take more bandwidth. An
  application that uses an extension nobody asked for gets no connection.
- WebSockets over HTTP/2 (RFC 8441) are not offered; browsers open an HTTP/1.1 connection for each.

`block` ends the connection. The application gets an ordinary close frame (1000), the visitor one with the reason:

| Code | Why | Threat of the event |
|---|---|---|
| 1008 | an attack. Counts for `auto_ban`. | that of the rule |
| 1009 | larger than `max_message_kb` | `websocket` |
| 1002, 1007 | frames that break RFC 6455, text that is not UTF-8 | `websocket` |
| 1013 | no turn or no memory, see "Too much to do" | none |

`monitor` passes everything on, also what it cannot read, and changes no message. It records three messages for each
connection and minute; their numbers end with `-1`, `-2` ... behind the number of the connection. The event of a
refused message is that of its connection. `aerish_websocket_messages_total{result}` counts all: `passed`, `observed`
(a rule matched), `refused`, `binary`, `too_large`, and `unchecked` (passed unread by `monitor`: load, broken frames,
an extension, a message whose end does not come). With the site in `monitor`, `block` means `monitor`; with the site `off` nothing is read.

Ping and pong pass at once, also while a message is judged, unless 16 others wait already. When a visitor stops in the
middle of a message for `CLIENT_IDLE_SECONDS`, `block` disconnects him and `monitor` lets this message pass unread.
Between messages he may be silent for as long as he likes. A message with nothing in it that a rule looks for costs 20 to 70 microseconds, others about a millisecond like
a small form. A quiet connection takes about 7 KB more than the 190 KB without the setting, and no turn. Messages over
8 KB count in `BODY_MEMORY_MB`.

Not checked: what ping frames contain, binary formats that are not mostly text (compressed or packed by the
application itself), `upload_check`, limits for GraphQL, the number of messages, and an attack that is spread over
several messages. Of the 199 honest messages in `testdata/honest_messages.txt` `standard` refuses 18, and 24 when the
same texts come in a form. 15 of the 18 are commands and code that somebody pastes into a chat, 2 are among the 77 other
chat texts. Terminals, SQL consoles and code editors in the browser therefore need `monitor`, exceptions, or a bypass
for their path.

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
