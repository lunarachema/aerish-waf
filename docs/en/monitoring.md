# Monitoring

[Bahasa Indonesia](../pemantauan.md)

Aerish WAF has two ways to tell you when something is wrong. Start with the first one; the second is for those who use
Prometheus already, or want to.

| | Messages of the Console | Prometheus and Grafana |
|---|---|---|
| Good for | One server, few people | Many servers, charts over a long time, teams that have Prometheus |
| What you get | Email, Telegram, Slack, Teams, Discord or a webhook | Charts, 19 ready alerts, all numbers of the engine |
| What to install | Nothing | Prometheus, and Grafana for the charts |

## 1. Messages of the Console

Open **Alerts** in the Console, add one destination, then press **Send a test message**. The Console tells you, among
other things, when:

- the WAF engine does not answer, or refuses new settings;
- a server behind the WAF does not answer;
- a certificate is about to end or could not be renewed;
- there are suddenly many attacks, or many failed sign-ins to the Console;
- the disk is almost full, or a backup failed.

When the server itself dies, the Console dies with it and cannot send anything. So also set up one check **from outside**, with any
monitoring service, for this address. The answer `200` means that the WAF engine is alive and has loaded its sites:

```bash
curl -i http://IP-OF-YOUR-SERVER/healthz
```

This says nothing about your application, so watch one page of each important site as well. Does your firewall let in only Cloudflare? Then the
address above cannot be reached from outside; watch the pages only.

## 2. Prometheus on one server

### Open the port for the metrics

```bash
./aerish enable metrics
```

The WAF engine is started again once; the sites are unreachable for a few seconds. Look at the result:

```bash
curl -s http://127.0.0.1:18081/metrics | head
```

This port asks for no password and shows the names of all sites and their application servers. That is why it is only open to
programs on the server itself; do not open it to a network. With a Docker older than version 28, computers in the same local network
can still reach it; `./aerish` warns about that. Another port: `METRICS_PORT` in `.env`. To close it again:
`./aerish disable metrics`.

### You have a Prometheus on that server

Add this to `prometheus.yml`, then restart Prometheus:

```yaml
rule_files: [/etc/prometheus/aerish-alerts.yaml]
scrape_configs:
  - job_name: aerish-waf
    static_configs: [{ targets: ["127.0.0.1:18081"] }]
```

`aerish-alerts.yaml` is a copy of [deployment/monitoring/alerts.yaml](../../deployment/monitoring/alerts.yaml).
A Prometheus that runs in a container needs `network_mode: host`, so that `127.0.0.1` means that server, as below.

### You have none: Prometheus and Grafana with Docker

For Linux servers. Make a folder and copy the alert rules into it. Run this in the folder of Aerish WAF (`cd /opt/aerish-waf`):

```bash
mkdir -p ~/monitoring && cp deployment/monitoring/alerts.yaml ~/monitoring/aerish-alerts.yaml
```

```bash
cd ~/monitoring
```

Save the `prometheus.yml` from above as `~/monitoring/prometheus.yml`, and this as `~/monitoring/docker-compose.yml`:

```yaml
services:
  prometheus:
    image: prom/prometheus:v3
    network_mode: host        # so that 127.0.0.1:18081 can be reached
    command:
      - --config.file=/etc/prometheus/prometheus.yml
      - --storage.tsdb.path=/prometheus
      - --storage.tsdb.retention.time=30d
      - --web.listen-address=127.0.0.1:9090
    volumes:
      - ./prometheus.yml:/etc/prometheus/prometheus.yml:ro
      - ./aerish-alerts.yaml:/etc/prometheus/aerish-alerts.yaml:ro
      - prometheus:/prometheus
    restart: unless-stopped
  grafana:
    image: grafana/grafana:12.4
    network_mode: host
    environment:
      GF_SERVER_HTTP_ADDR: 127.0.0.1
      GF_SERVER_HTTP_PORT: "3000"
    volumes:
      - grafana:/var/lib/grafana
    restart: unless-stopped
volumes:
  prometheus:
  grafana:
```

```bash
docker compose up -d
```

Both are only open on the server itself. Reach them from your own computer over SSH, and leave that window open:

```bash
ssh -L 9090:127.0.0.1:9090 -L 3000:127.0.0.1:3000 NAME@IP-OF-YOUR-SERVER
```

On <http://localhost:9090/targets>, `aerish-waf` has to be `UP`. Grafana is on <http://localhost:3000>: sign in the first time with `admin` and
`admin`, and choose a password of your own. Alerts that are firing are on
<http://localhost:9090/alerts>. To send them as messages, Prometheus needs an Alertmanager; without one, the messages of the
Console (part 1) still work.

## 3. Prometheus in Kubernetes

Needs the Prometheus Operator, for example from kube-prometheus-stack. Add this to `aerish-values.yaml`
([guide for Kubernetes](../../deployment/kubernetes/README.en.md)). Replace `monitoring` with the name of the release and the
namespace of your Prometheus:

```yaml
metrics:
  serviceMonitor:
    enabled: true
    labels: { release: monitoring }      # name of the release of kube-prometheus-stack
  prometheusRule:
    enabled: true
    labels: { release: monitoring }
  dashboard:
    enabled: true                        # a ConfigMap for the sidecar of Grafana
networkPolicy:
  metricsFrom:
    - namespaceSelector:
        matchLabels: { kubernetes.io/metadata.name: monitoring }   # namespace of Prometheus
```

Then run the same install command (`CHART` is explained in part 1 of the guide for Kubernetes):

```bash
helm upgrade --install aerish-waf "$CHART" -n aerish-waf -f aerish-values.yaml
```

A Prometheus without the Operator, inside the cluster, finds all gateway pods by DNS. It still needs the `networkPolicy.metricsFrom` above:

```yaml
scrape_configs:
  - job_name: aerish-waf
    dns_sd_configs:
      - { names: [aerish-waf-gateway-control.aerish-waf.svc.cluster.local], type: A, port: 18081 }
```

Port 18082 of the same service has the standard numbers of the controller (work queue, requests to the API server); the alerts and the
dashboard here do not need them.

## 4. The Grafana dashboard

In Kubernetes the dashboard comes by itself. On one server:

1. **Connections → Data sources → Add data source → Prometheus**, address `http://127.0.0.1:9090`, then **Save & test**.
2. **Dashboards → New → Import**, upload
   [deployment/monitoring/grafana-aerish.json](../../deployment/monitoring/grafana-aerish.json), and choose that Prometheus.

The dashboard **Aerish WAF** answers four questions, from top to bottom: is it healthy, is it slow, who attacks, and what does it
cost (processors, memory, traffic). At the top you can choose one site or one engine.

## 5. Alerts

**critical**: visitors or the protection suffer now. **warning**: look at it today. Every alert brings its own explanation and
its own steps. The numbers are starting points; change them in your copy when they fire too often or too seldom.

| Alert | Level | Fires when | First step |
|---|---|---|---|
| `AerishEngineAway` | critical | An engine gives no numbers for 2 minutes | `./aerish status`, then `./aerish logs waf` |
| `AerishNoNumbers` | critical | Prometheus knows no engine at all, 10 minutes | The page Targets of Prometheus |
| `AerishRestarts` | critical | An engine starts more than twice within 30 minutes | The log before the start; too little memory? |
| `AerishProtectionSwitchedOff` | critical | `ENGINE_OVERRIDE` has kept all sites from blocking for 2 hours | Repair the cause, then take that line out of `.env` and run `./aerish start` |
| `AerishSiteNotServed` | critical | A site cannot be opened because its settings are wrong | The overview of the Console names the site and the reason |
| `AerishSettingsNotLoaded` | warning | New settings were refused, the old ones are still used | The overview of the Console |
| `AerishVirtualPatchesNotLoaded` | warning | `aerish-vpatch.conf` is missing or wrong | `./aerish logs waf` names the line |
| `AerishTokenKeysAway` | critical | The keys to check tokens (JWT) cannot be fetched | Open the `jwks_url` from that server |
| `AerishCertificateEnds` | warning | A certificate ends within 14 days | The page Certificates of the Console |
| `AerishCertificateEndsNow` | critical | A certificate ends within 3 days | Upload or request a new one now |
| `AerishApplicationAway` | critical | No server of a site answers | Is the application running? |
| `AerishServerOfApplicationAway` | warning | One of several servers does not answer, 10 minutes | Repair the server it names |
| `AerishApplicationErrors` | warning | More than 5% of the answers are 5xx errors | The log of the application |
| `AerishSlow` | warning | The WAF itself needs more than 0.1 seconds for the slowest hundredth of the requests | Processors busy? Large uploads? A slow Redis? |
| `AerishOverloaded` | critical | More than 10 requests or connections were refused within 10 minutes because it was full | An attack? If not, more processors or memory |
| `AerishMemoryNearLimit` | warning | Memory is above 88% of the limit | Raise `WAF_MEMORY` (Kubernetes: `gateway.resources.limits.memory`) |
| `AerishHttp2Flood` | warning | Many HTTP/2 connections wait for their turn | Find and block the address with the most connections |
| `AerishSharedLimitsAway` | warning | Redis does not answer, every engine counts for itself | Is Redis running, and is its password right? |
| `AerishEventsLost` | warning | Events are not written down | Disk full? ClickHouse away? |

The tests of the engine check these rules against the numbers it really gives. They have never been tried with a real Prometheus
Operator, Grafana or Prometheus, and neither have the files on this page; please tell us when something does not fit.

## 6. All metrics

All start at zero when the engine starts. An empty `site` means that the request used a name that belongs to no site.
Some common questions, for the page Query of Prometheus:

| Question | Query |
|---|---|
| Requests per second, by what happened to them | `sum by (action) (rate(aerish_requests_total[5m]))` |
| Attacks refused today, by kind | `sum by (threat) (increase(aerish_attacks_total{action="blocked"}[1d]))` |
| Time that the WAF adds, 99 of 100 requests | `histogram_quantile(0.99, sum by (le) (rate(aerish_waf_duration_seconds_bucket[5m])))` |
| Processors in use | `rate(aerish_cpu_seconds_total[5m])` |

### State of the engine

| Metric | Type | Meaning |
|---|---|---|
| `aerish_build_info{version,crs_version}` | gauge | Version of the engine and its rules; always 1 |
| `aerish_start_time_seconds` | gauge | When the engine started (unix time) |
| `aerish_draining` | gauge | 1 while the engine is stopping |
| `aerish_config_ok` | gauge | 0 when the last settings could not be read |
| `aerish_config_loaded_time_seconds` | gauge | When the settings in use were loaded (unix time) |
| `aerish_engine_override{mode}` | gauge | 1 for the mode that `ENGINE_OVERRIDE` forces on every site: `On` `DetectionOnly` `Off`. All 0 without it |
| `aerish_sites` | gauge | Sites being served |
| `aerish_site_errors` | gauge | Sites or extra names that are not served as they were set |
| `aerish_sites_unserved` | gauge | Sites that cannot be opened because their settings are wrong |
| `aerish_waf_engines` | gauge | Sets of rules in memory. Sites with the same settings share one |
| `aerish_virtual_patches` | gauge | Rules from `aerish-vpatch.conf` in use |
| `aerish_virtual_patches_ok` | gauge | 0 when that file is missing or wrong |
| `aerish_certificate_expiry_time_seconds{site}` | gauge | When a certificate ends (unix time) |
| `aerish_cpu_seconds_total` | counter | Processor time used |
| `aerish_memory_used_bytes` | gauge | Memory in use |
| `aerish_memory_limit_bytes` | gauge | Memory limit of the container. Not there without a limit |
| `aerish_goroutines` | gauge | Tasks inside the engine; every connection has some |

### Requests and attacks

| Metric | Type | Meaning |
|---|---|---|
| `aerish_requests_running` | gauge | Requests that are open now, WebSockets included |
| `aerish_requests_total{site,action}` | counter | Finished requests. `action`: `allowed` `blocked` `detected` (only recorded) `challenged` `redirect` `maintenance` |
| `aerish_responses_total{site,class}` | counter | Answers by `class`: `1xx` to `5xx`, `none` = no answer. Maintenance pages are not counted |
| `aerish_attacks_total{threat,action}` | counter | Requests that were refused or recorded, by kind of attack |
| `aerish_received_bytes_total{site}` | counter | Bodies received from visitors |
| `aerish_sent_bytes_total{site}` | counter | Bodies sent to visitors |
| `aerish_request_duration_seconds{site}` | histogram | Time of the whole request, without waiting for the visitor |
| `aerish_waf_duration_seconds` | histogram | The part that the WAF engine itself needed |

### The applications behind the WAF

| Metric | Type | Meaning |
|---|---|---|
| `aerish_origin_up{site,origin}` | gauge | 1 when an application server is used, 0 while it counts as down |
| `aerish_origin_ejections_total{site,origin,reason}` | counter | How often a server was taken out. `reason`: `unreachable` `silent` `errors` `check` |
| `aerish_origin_first_byte_seconds` | histogram | Time until the answer of the application started |

### Connections and load

| Metric | Type | Meaning |
|---|---|---|
| `aerish_connections{state}` | gauge | Connections of visitors: `new` `active` `idle` `upgraded` (WebSocket) |
| `aerish_connections_limit` | gauge | The most that may be open, 0 = no limit |
| `aerish_connections_refused_total{reason}` | counter | Connections closed at once: `limit` = too many altogether, `address` = of one address |
| `aerish_connections_idle_closed_total` | counter | Idle connections that were closed to make room |
| `aerish_connections_replaced_total` | counter | Connections in use, WebSockets first, closed because their address held more than a tenth of the places while others found none |
| `aerish_inspections_running` | gauge | Inspections being computed |
| `aerish_inspections_waiting` | gauge | Requests that wait for the turn of their inspection |
| `aerish_http2_waiting` | gauge | HTTP/2 connections whose data waits to be unpacked |
| `aerish_body_memory_bytes` | gauge | Memory for the contents of uploads and forms at the moment |
| `aerish_body_memory_limit_bytes` | gauge | The limit for all of them together, 0 = no limit |
| `aerish_overload_refused_total{reason}` | counter | Answered with 503 because it was full: `inspection` `large_body` `body_memory` `body_memory_address` `header_memory` `slow_body` |

### Shared rate limits (only with Redis)

| Metric | Type | Meaning |
|---|---|---|
| `aerish_shared_limits_up` | gauge | 1 while all engines count together, 0 while each counts for itself |
| `aerish_shared_limits_seconds` | histogram | Time until Redis answered |
| `aerish_shared_limits_fallback_total` | counter | Requests that were counted alone although there is a Redis |

### Cache, compression, WebSocket and tokens

| Metric | Type | Meaning |
|---|---|---|
| `aerish_cache_requests_total{result}` | counter | `hit` = from memory, `stale` = from memory because the application failed, `miss` = from the application, `bypass` = may not come from memory |
| `aerish_cache_bytes` | gauge | Memory of the kept answers |
| `aerish_cache_evictions_total` | counter | Answers thrown out because the memory was full |
| `aerish_compressed_bytes_total{kind}` | counter | Compressed answers: `in` = before, `out` = after |
| `aerish_websocket_messages_total{result}` | counter | Messages of visitors: `passed` `observed` `refused` `binary` `too_large` `unchecked` |
| `aerish_jwt_checks_total{result}` | counter | Results of the token check: `valid` `remembered` `missing` `several` `malformed` `algorithm` `unknown_key` `signature` `expired` `not_yet_valid` `issuer` `audience` `no_keys` |
| `aerish_jwks_up{site}` | gauge | 1 when the site has keys to check tokens with |

### Records of events

`sink` is where they go: `security_log` (files of the security log) or `clickhouse_events` (traffic charts).

| Metric | Type | Meaning |
|---|---|---|
| `aerish_sink_enabled{sink}` | gauge | 1 when events are written there |
| `aerish_sink_ok{sink}` | gauge | 0 after an error, until it works again |
| `aerish_sink_queued{sink}` | gauge | Events that wait to be written |
| `aerish_sink_written_total{sink}` | counter | Events written |
| `aerish_sink_dropped_total{sink}` | counter | Events lost |

## When something is wrong

- **The target is `DOWN` in Prometheus:** try `curl http://127.0.0.1:18081/metrics` on that server. It answers, but Prometheus still
  says `DOWN`? Then Prometheus runs in a container without `network_mode: host`.
- **Kubernetes, there is no target:** the label `release` does not match the release of your Prometheus. There is a target, but it is
  `DOWN`: `networkPolicy.metricsFrom` does not name the namespace of Prometheus yet.
- **The dashboard is empty:** choose the right data source and **Job** at the top of the dashboard.
- **`./aerish enable metrics` says that the port is taken:** choose another number in `METRICS_PORT`, then use that number in
  `prometheus.yml` too.

Do you use CrowdSec? The [bridge](../../deployment/integrations/crowdsec/README.md) passes its decisions on to the WAF.
