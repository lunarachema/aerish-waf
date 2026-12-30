# Aerish WAF in Kubernetes

[Bahasa Indonesia](README.md)

An ingress controller with a WAF inside. Use ordinary `Ingress` objects or the **Gateway API**; every request is checked
with the OWASP CRS rules before it is passed on to your pods.

| How to set it up | For whom |
|---|---|
| **Console**, page Kubernetes | Publish applications and set their protection in the browser |
| **Helm** | Install, update and configure the gateway |
| **YAML manifest** | `kubectl apply` or GitOps, without Helm |

You may mix all three, because all of them end in the same Kubernetes objects.

```
visitor ─► load balancer ─► gateway pod ─► application pod
                            ├ waf          WAF engine and proxy
                            └ controller   reads Ingress, Gateway API, WafPolicy, Service, Secret
           Console ◄──────► gateway        sites, certificates, events
```

**What you need:** Kubernetes 1.25 or newer (1.27 to use `gateway.minNodes`), Helm 3 or newer, or `kubectl`, storage (PVC) of 10 GB for
the Console, and a load balancer or a node that visitors can reach. Two gateway pods and the Console reserve about
0.5 processors and 1 GB of memory.

**Tested** on k3s (ARM64) and in a kind cluster with four nodes (x86_64). Clusters of cloud providers have not been tested yet.

## 1. Prepare the chart and the images

Fetch this repo once, because the examples below are in it. All commands of this guide are run in its folder:

```bash
git clone https://github.com/lunarachema/aerish-waf.git
```

```bash
cd aerish-waf
```

### From a release (recommended)

The chart of a release names finished images for amd64 and arm64 by their checksum. You need no registry of your own.

```bash
VERSION=0.1.0-rc.2
CHART=aerish-waf-$VERSION.tgz
curl -fLO https://github.com/lunarachema/aerish-waf/releases/download/v$VERSION/$CHART
```

Make an empty file for your own settings. Keep it; every later change is written there:

```bash
touch aerish-values.yaml
```

If `curl` answers 404, or the pods stop at `ErrImagePull` later, there are no finished images for that version. Use the next way.

### Build them yourself

There are two images: `waf-gateway` and `waf-console`. Send them to a registry that your cluster can reach, for amd64 and arm64 at once.
Sign in with `docker login` first, then:

```bash
VERSION=0.1.0-rc.2 REGISTRY=registry.example.com/team deployment/kubernetes/publish-images.sh
```

A version that is already there is never overwritten. For one kind of processor only, add `PLATFORMS=linux/amd64`.

Make your own settings file from the example, then fill in the address of the registry and the version (public registry: remove
`imagePullSecrets`). Keep it; every later change is written there:

```bash
CHART=deployment/kubernetes/chart/aerish-waf
cp deployment/kubernetes/examples/values-registry.yaml aerish-values.yaml
```

The chart in this repo names its images `aerish/...`. That name on Docker Hub is not ours, so they are never fetched from the internet: until
you give the address of a registry, the pods stop at `ErrImageNeverPull`. To try it without a registry, load the images onto every node
(`k3s ctr images import`, `kind load docker-image`).

## 2. Install

Make the namespace:

```bash
kubectl create namespace aerish-waf
```

Only for a private registry of your own: store the permission to fetch the images. Write a password or token that may only read into
the file `password.txt`, and delete that file afterwards:

```bash
kubectl -n aerish-waf create secret docker-registry registry-login --docker-server=registry.example.com --docker-username=NAME --docker-password="$(cat password.txt)"
```

Install. The same command is used again after every change of `aerish-values.yaml`. In a new terminal, set `CHART` again first (part 1):

```bash
helm upgrade --install aerish-waf "$CHART" -n aerish-waf -f aerish-values.yaml
```

Wait until the pods are ready. This is how it should look: two gateway pods `2/2 Running` and one Console `1/1 Running`.

```bash
kubectl -n aerish-waf get pods
```

Open the Console: leave this command running, then open <http://localhost:4000> and sign in as `admin`:

```bash
kubectl -n aerish-waf port-forward service/aerish-waf-console 4000:4000
```

The first password is in the log:

```bash
kubectl -n aerish-waf logs deployment/aerish-waf-console | grep "one-time password"
```

**Without Helm:** a release has the same as one file, with the namespace in it:

```bash
kubectl apply -f https://github.com/lunarachema/aerish-waf/releases/download/v$VERSION/aerish-waf.yaml
```

With images that you built yourself, make this file first. This needs Helm on your computer, not in the cluster:

```bash
VERSION=0.1.0-rc.2 REGISTRY=registry.example.com/team PULL_SECRET=registry-login deployment/kubernetes/build-manifest.sh
```

```bash
kubectl apply -f deployment/kubernetes/manifests/aerish-waf.yaml
```

All choices are in [values.yaml](chart/aerish-waf/values.yaml). Examples ready to use, added after your own file
(`-f aerish-values.yaml -f deployment/kubernetes/examples/values-metallb.yaml`):

| Example | For |
|---|---|
| [values-metallb.yaml](examples/values-metallb.yaml) | Your own servers with MetalLB or kube-vip |
| [values-bare-metal.yaml](examples/values-bare-metal.yaml) | Ports 80 and 443 of the node itself, without a load balancer |
| [values-aws-nlb.yaml](examples/values-aws-nlb.yaml) | A load balancer of AWS |
| [values-autoscaling.yaml](examples/values-autoscaling.yaml) | The number of pods follows the load |
| [values-shared-storage.yaml](examples/values-shared-storage.yaml) | A Console that moves to another node by itself |
| [values-gitops.yaml](examples/values-gitops.yaml) | Everything from Git, without the Console |

## 3. Publish an application

In the Console (**Kubernetes → Publish an application**) or with YAML: [ingress.yaml](examples/ingress.yaml).
Only `ingressClassName: aerish` matters. Point your DNS to this address:

```bash
kubectl -n aerish-waf get service aerish-waf-gateway
```

> A new host starts in the mode **monitor**: attacks are recorded, not refused yet. Look at the events for a few days, make
> exceptions where they are needed, then set `waf.aerish.com/mode: block`.
> See [Real visitors that are blocked](../../docs/en/false-positives.md).

Try it with a harmless attack. In the mode block the answer is `403`; in the mode monitor your application answers, and the
attack shows up in the Console on the page **Events**:

```bash
curl -s -o /dev/null -w '%{http_code}\n' 'https://shop.example.com/?id=1%20UNION%20SELECT%20username,password%20FROM%20users--'
```

**Certificates:** Secrets of the type `kubernetes.io/tls`, as usual. cert-manager works, also with HTTP-01. The annotation
`cert-manager.io/private-key-algorithm: ECDSA` on the Ingress makes each new HTTPS connection about three times lighter for the
processor of the gateway than the default RSA key. `console.acme` is only for sites made on the page Sites, not for Ingresses.

## 4. High availability

### How many pods

| Cluster | What to write in the values |
|---|---|
| One node | The default: `gateway.replicas: 2`. Updates without a break, but when the node dies everything is gone |
| Two nodes | `gateway.replicas: 2` and `gateway.minNodes: 2` |
| Three nodes or more | `gateway.minNodes: 2`, and `gateway.replicas` 2 or more, depending on the load |
| Every node takes visitors | `gateway.kind: DaemonSet`: one pod on every node |

`minNodes: 2` means that the gateway pods never all run on one node. When you have exactly `minNodes` nodes, keep `replicas` and
`autoscaling.maxReplicas` at that number, or a node cannot be drained.

### What happens when

| Event | Effect |
|---|---|
| An update, a node is drained, fewer pods | Nobody notices. A pod that leaves goes on serving for `gateway.drainSeconds` (30) seconds, until the load balancer sends it no more visitors. Needs Kubernetes 1.26 or newer |
| A node dies suddenly | Some visitors fail until the load balancer notices: the interval x the failures of its health check, plus the timeout of each check. The replacement pod is made after about one and a half minutes |
| The API server is away | Visitors are served with the last settings |
| The Console is away | Visitors notice nothing. Settings cannot be changed, and certificates of the Console are not renewed, until it runs again |
| The data of the Console is lost | Its sites are still served from a copy in a Secret. **Restore a backup first**: the first site that is saved in an empty Console replaces all the old ones |
| A new pod with many sites | It may take up to ten minutes to load them. Visitors are sent there only after that |

### Load balancer

`drainSeconds` has to be longer than the interval x the failures of its health check, for example 10 seconds x 2.
`terminationGracePeriodSeconds` grows with it by itself. What to set at your provider, with their own annotations of the Service:

- a TCP listener, and a health check to the `healthCheckNodePort` (providers usually choose it themselves);
- do not cut open connections to a node that is not healthy;
- `externalTrafficPolicy` stays `Local` (the default), so that the addresses of visitors are seen;
- HTTPS ends at the load balancer (ALB)? Put its subnets into `gateway.httpTrustedProxies`.

### Shared rate limits with Redis

Without Redis every pod counts for itself: with three pods, a visitor can send up to three times the limit you wrote.
With Redis all pods count together. Store its address in a Secret:

```bash
kubectl -n aerish-waf create secret generic aerish-redis --from-literal=redis-url='redis://:PASSWORD@redis.example:6379/0'
```

Add this below `gateway:` in `aerish-values.yaml`, then run the install command from above:

```yaml
gateway:
  sharedLimits:
    existingSecret: aerish-redis
```

Every pod writes `shared Redis enabled` into its log:

```bash
kubectl -n aerish-waf logs -l app.kubernetes.io/component=gateway -c waf --tail=-1 | grep "shared Redis"
```

A Redis that is away or slow does not stop your sites. Each pod counts for itself and tries again every few seconds.
`rediss://` uses TLS. When several installations share one Redis, give each its own `RATE_LIMIT_REDIS_PREFIX` in
`gateway.extraEnv`.

### What is the same on every pod

| | Without Redis | With Redis |
|---|---|---|
| Sites, certificates, protection | the same | the same |
| The cookies of the browser check and of "always the same pod" | valid on every pod | valid on every pod |
| Rate limits (`rate-limit`) | per pod | shared |
| Temporary bans, and lifting them | per pod, forgotten when the pod restarts | shared within about 2 seconds, and kept |
| Connections at once (`conn-limit`) | per pod | per pod |
| Kept answers (cache) | per pod. **Empty the memory** in the Console empties all pods | the same |
| State of the application pods (healthy or not) | per pod | per pod |
| Security log and metrics | per pod. The Console and Prometheus collect them | the same |

### Visitors stay on the same application pod

Only needed when the application keeps sessions in its own memory. Set it on the Ingress:

```yaml
metadata:
  annotations:
    waf.aerish.com/affinity: cookie
```

It lasts until the browser is closed or that pod is gone; then the visitor moves to another pod. You can also use
`settings.sticky: { mode: cookie }` in a WafPolicy, `sessionPersistence` in the Gateway API, or the Console: **Kubernetes →**
your application **→ Pods and maintenance**. The name and the lifetime of the cookie cannot be set.

### Maintenance page

Visitors get a page that tells them (503), you still get in. It ends by itself at the time `until`:

```yaml
apiVersion: waf.aerish.com/v1alpha1
kind: WafPolicy
metadata: { name: shop, namespace: shop }
spec:
  targetRefs: [{ kind: Ingress, name: shop }]
  settings:
    maintenance:
      enabled: true
      until: "2027-01-10T02:00:00+07:00"
      message: We are moving the shop.
      allow_ips: [203.0.113.7]
```

The Console has a switch for it, in the same place as the cookie above.

### Storage of the Console

The gateway pods store nothing; only the Console needs a disk. An ordinary network disk (ReadWriteOnce) is enough. When the node of
the Console dies, that disk moves only after some minutes, and a local disk of a node never moves. With a file share (NFS, see
[values-shared-storage.yaml](examples/values-shared-storage.yaml)) the Console moves by itself. With an ordinary disk, run this
**once the node is certainly dead**, and remove the mark when the node is back (the same command with `-` at the end):

```bash
kubectl taint nodes NODE-NAME node.kubernetes.io/out-of-service=nodeshutdown:NoExecute
```

There is no `console.replicas`: two Consoles would overwrite each other.

### Automatic number of pods

Needs metrics-server (`kubectl top pods` has to answer). Install with the ready example, 2 to 10 pods:

```bash
helm upgrade --install aerish-waf "$CHART" -n aerish-waf -f aerish-values.yaml -f deployment/kubernetes/examples/values-autoscaling.yaml
```

| Small requests per second | Pods, with that example (500m) | Pods, with the default (200m) |
|---|---|---|
| 250 | 2 | 3 |
| 1,000 | 4 | 10 |
| 2,000 | 8 | 10 |
| 2,600 | 10 | 10 |

These numbers are calculated from 750 requests per second and processor (see Sizes), not measured in a cloud. The next pod is made
when the engines use 70% of `gateway.resources.requests.cpu` on average; that is why `autoscaling.enabled: true` alone is not
enough. It grows to at most twice as many pods every 30 seconds, and shrinks after five quiet minutes, one pod per minute.
From Kubernetes 1.30 on only the WAF engine counts, before that the whole pod.

## 5. Sizes

| Part | Reserved | Limit |
|---|---|---|
| WAF engine, each gateway pod | 0.2 processors, 384 MB | 1 GB of memory, no limit for the processor on purpose |
| Controller, each gateway pod | 0.02 processors, 64 MB | 384 MB |
| Console | 0.05 processors, 128 MB | 512 MB |
| Disk of the Console | 10 GB | security log 90 days or 2 GB |

**Processor.** One whole processor checks about 750 small requests per second (Apple M5, one site, level `standard`). Count on
less on a rented server. Large forms and JSON need far more. Measure it yourself:

```bash
kubectl -n aerish-waf top pods --containers
```

**Memory.** The engine reads its own memory limit (`gateway.resources.limits.memory`) and sets the rest from it. What goes
beyond gets a 503 or is refused, so that the engine stays alive:

| Memory limit | All uploads at once | Connections at once | Kept answers |
|---|---|---|---|
| 512 MB | 256 MB | 2,600 | 64 MB |
| 1 GB (default) | 512 MB | 5,200 | 128 MB |
| 2 GB | 1 GB | 10,400 | 256 MB |
| 4 GB | 2 GB | 20,900 | 512 MB |

Each number can be set by itself in `gateway.extraEnv`; the list is in [values.yaml](chart/aerish-waf/values.yaml).

## 6. Watch it

- **Metrics, alerts and a dashboard** for Prometheus and Grafana: [Monitoring](../../docs/en/monitoring.md).
- **CrowdSec:** a [bridge](../integrations/crowdsec/README.md) that passes its decisions on to the temporary bans of the WAF.
- **Logs:** `kubectl -n aerish-waf logs -l app.kubernetes.io/component=gateway -c waf` (or `-c controller`).

## 7. Update

Make a backup in the Console first (**Backup**), and read [Upgrade](../../docs/en/upgrade.md). Then fetch the chart of the new version (part 1,
with the new number in `VERSION`). Did you build the images yourself? Run `git pull`, send the new images, and change both `tag` lines in
`aerish-values.yaml`. Then run the same install command:

```bash
helm upgrade --install aerish-waf "$CHART" -n aerish-waf -f aerish-values.yaml
```

```bash
kubectl -n aerish-waf rollout status deployment/aerish-waf-gateway
```

If the result is not good, `helm rollback aerish-waf -n aerish-waf` goes back to the version before. The data of the Console
does not go back with it; that is what the backup is for.

## Gateway API

The successor of Ingress, from Kubernetes itself. Its definitions (CRDs) are installed once for the whole cluster:

```bash
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.6.3/standard-install.yaml
```

The gateway notices them within a minute, without a restart. The next `helm upgrade` makes the GatewayClass `aerish`;
without Helm, take it from the example [gateway-api.yaml](examples/gateway-api.yaml).

| Supported | Remarks |
|---|---|
| Gateway | All share the address and the ports of the WAF (80 and 443). Listeners on other ports are refused in the status |
| HTTPRoute, GRPCRoute | Path, header, query, method; weights; change headers, redirect, rewrite, CORS |
| ReferenceGrant, BackendTLSPolicy | Certificates and Services of other namespaces; HTTPS to the pods |
| WafPolicy | `targetRefs` may be an Ingress, HTTPRoute, GRPCRoute or Gateway (for all hosts in it) |

- HTTP is **not** sent on to HTTPS by itself. Use the filter `RequestRedirect`, as in the example.
- Filters that are not supported (`RequestMirror`, `ExternalAuth`, `ExtensionRef`) make their rule answer 500; they are not skipped silently.
- `retry` has no effect. Timeouts are rounded to seconds and count until the answer starts.
- The annotations `waf.aerish.com/` for the protection also count on HTTPRoute and GRPCRoute.
- Two Gateways cannot serve the same host and path with different applications, because there is only one address. Use
  different hosts.

The official conformance test of Gateway API v1.6.3 (24 December 2026, k3s 1.33): HTTP core 35 of 36, HTTP extended 22 of 22, gRPC
core 14 of 14. The one that fails, `HTTPRouteMultipleGateways`, is the limit of one address above.

## Sign-in and CORS

Example: [auth.yaml](examples/auth.yaml). With annotations, a WafPolicy (`spec.auth`, `spec.cors`) or the Console.

- **Passwords:** a Secret with an htpasswd file under the key `auth`, in the same namespace. A new password counts within
  a minute. bcrypt is recommended (`htpasswd -nB name`).
- **A sign-in service** (for example oauth2-proxy): it is asked for every request. Only a 2xx answer opens the door.
- When the Secret or the service is missing, or an annotation has a typing mistake, that path is **closed** (503).
- Different from ingress-nginx: the origin `*` never gets cookies, and the certificate of an https `auth-url` is checked.
- Addresses that the application could read as a guarded path (`/x;/../admin`) are refused with 403. Upper and lower case
  still differ: if they are the same for your application, guard that path with `use-regex`.

## gRPC

Use a GRPCRoute, or `backend-protocol: GRPC` (`GRPCS` for TLS to the pods). Every message is held back until it is checked,
also in streams in both directions. A refusal reaches the program as `grpc-status`.

- Messages above 4 MiB are refused in the mode block (rule 10000035).
- The contents of messages are read without a `.proto` file. After a false alarm, make an exception for the number of the field,
  for example `ARGS:grpc.2.1`.
- Set `conn-limit` for public services: one stream counts as one connection.
- HTTP/2 without TLS is accepted on the HTTP port; switch it off with `HTTP2_CLEARTEXT=off` in `gateway.extraEnv`.

## Canary

Example: [canary.yaml](examples/canary.yaml). A second Ingress with the same host, path and path type gets a part of the
visitors: by header, then cookie, then weight. Sign-in and protection are always those of the main Ingress. When the canary
has no pod that is ready, all visitors go back to the main version. Every request is drawn anew, so use the cookie when
a visitor has to stay on the same version.

## Annotations

| `waf.aerish.com/...` | Value |
|---|---|
| `mode`, `level` | `off` `monitor` `block`; `basic` `standard` `strict` |
| `rate-limit`, `rate-limit-burst`, `conn-limit` | Requests per second of each visitor; a short extra; connections at once |
| `allow-ips`, `block-ips` | Addresses or ranges, separated by commas. They count for the paths of that Ingress |
| `allow-countries`, `block-countries` | Country codes, for example `ID,SG` |
| `body-size`, `tls-min` | For example `20m`; `1.2` |
| `ssl-redirect`, `force-ssl-redirect` | `true` `false`. Without the annotation: sent on when the host has a certificate |
| `backend-protocol`, `backend-tls-verify`, `backend-tls-name` | `HTTP` `HTTPS` `GRPC` `GRPCS`; check the certificate of the pods |
| `connect-timeout`, `response-timeout` | Seconds |
| `affinity` | `cookie` `off`: a visitor stays on the same application pod |
| `use-regex`, `rewrite-target`, `replace-prefix` | As in ingress-nginx; `replace-prefix: /` takes the start of the path away |
| `auth-type`, `auth-secret`, `auth-secret-type`, `auth-realm` | `basic`; name of the Secret; `auth-file` `auth-map`; text in the sign-in window |
| `auth-url`, `auth-signin`, `auth-signin-redirect-param`, `auth-method`, `auth-response-headers`, `auth-always-set-cookie` | Sign-in service. The headers of its answer are passed on to the application |
| `satisfy` | `all` `any`: all ways to sign in are needed, or one is enough |
| `enable-cors`, `cors-allow-origin`, `-methods`, `-headers`, `-credentials`, `cors-expose-headers`, `cors-max-age` | The defaults are those of ingress-nginx |
| `canary`, `canary-weight`, `-weight-total`, `-by-header`, `-by-header-value`, `-by-header-pattern`, `-by-cookie` | See Canary |
| `ignore-unsupported` | `true`: serve it although a security annotation is not supported |

The rest (your own rules, browser check, cache, compression, WebSocket, JWT, GraphQL and more) is in a **WafPolicy**:
[wafpolicy.yaml](examples/wafpolicy.yaml). All its fields: `kubectl explain wafpolicy.spec.settings --recursive`. What wins,
in this order: WafPolicy, annotations, `controller.siteDefaults`.

## Moving from ingress-nginx

These annotations `nginx.ingress.kubernetes.io/` are read as they are: `ssl-redirect`, `force-ssl-redirect`,
`backend-protocol`, `use-regex`, `rewrite-target`, `whitelist-/allowlist-/denylist-source-range`, `proxy-body-size`,
`proxy-connect-timeout`, `proxy-read-timeout`, `proxy-ssl-verify`, `proxy-ssl-name`, `server-alias`, `limit-rps`, `limit-rpm`,
`limit-connections`, `affinity`, and all annotations for sign-in, CORS and canary in the table above.

Install both side by side, change the `ingressClassName` of one Ingress after the other, then move the DNS.
Annotations that are not supported show up as events. When such an annotation is a **protection** (`auth-tls-*`,
`auth-snippet`, digest, `*-snippet`, `ssl-passthrough`), its paths answer 503: better closed than open without a password.

## When something is wrong

```bash
kubectl get events -A --field-selector type=Warning
```

| Event | Meaning |
|---|---|
| `UnsupportedAnnotation`, `InvalidAnnotation`, `UnknownAnnotation` | The annotation is not supported, its value is wrong, or its name has a typing mistake |
| `NotServed` | An annotation for a protection is not supported; see above |
| `ServiceNotFound`, `ServicePortNotFound` | The name or the port of the Service is wrong |
| `ExternalNameNotAllowed` | A Service of the type ExternalName; allow it with `controller.allowExternalName` |
| `SignInClosed` | The Secret or the sign-in service cannot be used, so the path is closed |
| `CanaryWithoutMain`, `CanaryNotReady`, `CanaryNotUsed` | A canary without a main Ingress, without a pod that is ready, or one that asks for its own protection |
| `RuleNotServed` | A rule of an HTTPRoute uses something that is not supported |
| `HostTaken`, `PathTaken` | An older Ingress already uses that host or path |
| `CertificateNotUsable` | The Secret does not exist, is not of the type TLS, or does not match |
| `EngineRefused` | The engine refused the settings; the last good ones stay in use, also after the engine restarts in the same pod. A new pod does not have them and answers 503 for this site |

There are more, for example when an annotation cannot be used together with another one. The text of each event says what is wrong.

- **Pods stop at `ErrImageNeverPull`:** the image is not on the node, and names `aerish/...` are not fetched from the internet
  on purpose. Use the chart of a release, or give the address of your registry, see part 1.
- **Pods stop at `ErrImagePull` or `ImagePullBackOff`:** `kubectl -n aerish-waf describe pod POD-NAME` says why: the images are not there, the
  registry asks for a login, or the cluster cannot reach it.
- **All visitors seem to have the same address:** `gateway.service.externalTrafficPolicy` has to be `Local`. With a
  load balancer or CDN in front, fill in `gateway.trustedProxies` or `gateway.httpTrustedProxies`.
- **Visitors over IPv6:** the cluster needs IPv4 and IPv6. Set `gateway.service.ipFamilyPolicy: PreferDualStack`,
  then point an AAAA record of your DNS to the IPv6 address of the load balancer. Rules for countries count for both.

## Security

- The controller keeps Secrets of the type TLS of the namespaces it watches, and reads a Secret with passwords only when an
  Ingress, route or WafPolicy of the same namespace names it. Narrow it down with `controller.watchNamespaces`.
- `console.kubernetesAccess: read` makes the page Kubernetes show things only; `none` removes it.
  The Console never has the right to read Secrets.
- When this namespace forbids everything that goes out, `networkPolicy.egress.enabled: true` opens what is needed: DNS, API server,
  application pods, and HTTPS, for example for the keys of tokens from a `jwks_url`. More, such as Redis, in `networkPolicy.egress.to`.
- When many teams share the cluster, `controller.crossNamespaceHosts: false` keeps one team from adding paths to a host of
  another team.
- The four-eyes principle counts for sites of the Console. While it is on, the page Kubernetes is read-only.

## Not there yet

Client certificates with annotations (`auth-tls-*`; use `settings.mtls` in a WafPolicy), copies of the traffic
(mirror), TCP/UDP other than HTTP, and a check of the answers of gRPC. `rewrite-target` cannot add a query (`?`).

## Uninstall

```bash
helm uninstall aerish-waf -n aerish-waf
```

The PVC of the Console and the kind WafPolicy stay on purpose, so that no data is lost.

## Development

| File | Contents |
|---|---|
| [controller/](controller) | Go code. `go test ./...` |
| [chart/aerish-waf/](chart/aerish-waf) | Source of Helm and of the manifest |
| `build-manifest.sh` | Makes `manifests/aerish-waf.yaml` from the chart; the CI uses `--check` |
| `files/site-settings.schema.json` | Fields of a WafPolicy, made from the engine: `UPDATE_SCHEMA=1 go test -run WafPolicySchema .` in `deployment/dev/coraza` |
| [test/chart.sh](test/chart.sh) | What the chart makes for several versions of Kubernetes, without a cluster, a few seconds |
| [test/e2e.js](test/e2e.js) | The whole product in a temporary k3s cluster, about four minutes |
| [test/ha.js](test/ha.js) | Four nodes behind a load balancer: update, a drained node, a dead node, a dead API server |
