# Test results

[Bahasa Indonesia](../bukti.md)

Every number on this page comes from our own tests, with the date, the version, the machine and the command that repeats it. A test
that passes is no guarantee: there are always new attacks, and your site may differ from our samples. You get other results? Write an
[issue](https://github.com/lunarachema/aerish-waf/issues).

Run the commands from the main folder of this repository. The tests of the engine need only bash and Go; Docker is needed only where it says so.

## Detection

Tested on 30 December 2026, code of 0.1.0-rc.2, OWASP CRS 4.25.3, Mac with Apple M5, mode **Block**, directly against the engine.

| Suite | Level | Attacks refused | Other requests passed | Repeat it |
| --- | --- | --- | --- | --- |
| `effectiveness.sh`: common attacks and requests of frameworks | Standard | 40 of 40 | 16 of 16 | `tests/waf/effectiveness.sh --target URL --host NAME` |
| `run.sh`: the first suite | Standard | 26 of 26 | 17 of 17 | `tests/waf/run.sh --target URL --host NAME` |
| `semantic.sh`: disguised SQL and scripts | Standard | 9 of 9 | 6 of 6 | `tests/waf/semantic.sh --target URL --host NAME` |
| Official tests of OWASP CRS 4.25.0, **through Aerish WAF** | Standard | 2,845 of 3,183 (89.4%) | 666 of 798 | `tests/crs/run.sh` |
| The same tests, **CRS without changes** | Standard | 3,126 of 3,183 (98.2%) | 561 of 798 | `UNCHANGED=1 tests/crs/run.sh` |
| Official tests of OWASP CRS 4.25.0, **through Aerish WAF** | Strict | 3,356 of 3,652 (91.9%) | 688 of 866 | `tests/crs/run.sh` |
| The same tests, **CRS without changes** | Strict | 3,641 of 3,652 (99.7%) | 496 of 866 | `UNCHANGED=1 tests/crs/run.sh` |

`URL` is the address of the WAF, such as `http://203.0.113.10` or `https://203.0.113.10`, and `NAME` the domain of a test site in mode Block.
Its DNS does not have to lead there. Run them only against a server of your own. You have no test
site yet? `tests/engine/run.sh` starts the engine by itself and sends the first suite. Some attacks are in more than one suite.

**How to read the tests of CRS.** They are 4,585 small requests, each made for one rule. CRS without changes refuses more of the sample
attacks, but also more of the requests that, by these tests, must not set off their rule. Not all of those are ordinary: some carry an
attack of another kind, so letting all of them pass is not the aim. Aerish WAF relaxes, on purpose, the rules
that often refuse ordinary visitors on real sites. At Standard 338 samples get through: 296 because of that, 41 also get through with
the original CRS, and one depends on a setting of the site. Each of them is listed with its reason in
[`tests/crs/known.txt`](../../tests/crs/known.txt).

Most of what gets through are samples of SQL injection (545 of 740 refused) and of the protocol (156 of 211). The SQL samples that get
through are mostly pieces: one word of SQL, a quote or the name of a function, without a complete command. The level Strict hardly
changes that, it refuses only four samples more. So an SQL hole that you know of has to be repaired in the application, not left to the WAF.

We also sent attacks over the internet to an application that is full of holes on purpose, with 0.1.0-rc.1:
[results with OWASP Juice Shop](../uji-juice-shop.md) (in Indonesian).

## False alarms

Tested on 30 December 2026, code of 0.1.0-rc.2, Mac with Apple M5, without exceptions. These are ordinary requests; the numbers say how
many were **refused**, so lower is better.

| Ordinary requests | Basic | Standard | Strict |
| --- | --- | --- | --- |
| Our own collection: forms, searches, articles, APIs | 0 of 246 | 3 of 246 | 8 of 246 |
| Laravel | 0 of 47 | 0 of 47 | 2 of 47 |
| Next.js | 0 of 44 | 0 of 44 | 4 of 44 |
| Nextcloud | 7 of 73 | 8 of 73 | 9 of 73 |
| WordPress | 3 of 63 | 6 of 63 | 7 of 63 |

The other side: of the 206 attacks in the same collection Standard and Strict refuse all, while Basic misses 21.

```bash
cd deployment/dev/coraza && go test -v -run 'TestRulesAgainstBothLists|TestApplications' .
```

The requests of the applications were recorded or rebuilt; they do not come from a running site. With the ready settings, at Standard,
WordPress still refuses 5 and Nextcloud 8. That is intended: what they carry really is a script, a command or SQL, for example when
you edit an `.sh` file in Nextcloud. The list is in [`presets_test.go`](../../deployment/dev/coraza/presets_test.go); how to let such
requests through is in [False positives](false-positives.md).

## Installation

Tested on 26 December 2026, 0.1.0-rc.1, on machines of GitHub Actions that are new every time, from source. Five of the ten had only 2 GB of RAM.

| What was tested | Result |
| --- | --- |
| Install, add a site, block attacks, back up, restore, upgrade, uninstall | 2,268 of 2,268 checks passed on 10 machines |
| Duration of `./aerish install`, with building the programs from source | 53 to 92 seconds |
| Interruption of the sites during `./aerish upgrade` | 0.9 to 3.6 seconds |
| Interruption when the engine of a new version stops before it serves, until the old version is back | 3.2 to 8.6 seconds |

The machines: Ubuntu 22.04, 24.04 (four setups, one of them ARM64) and 26.04 (two), Debian 12 and 13, and Rocky Linux 9 with SELinux.
[The whole record](https://github.com/lunarachema/aerish-waf/actions/runs/51911489142).

Repeat it on an empty server that may break, because this test installs and removes everything:

```bash
THROWAWAY=1 node tests/server/run.js
```

## High availability

Tested on 26 December 2026, 0.1.0-rc.1, on GitHub Actions (Ubuntu 24.04): Kubernetes with 4 nodes (kind) behind HAProxy. Six visitors and
one attacker kept sending requests during each disturbance. "Failed" also means an attack that was not refused.

| What happened | Requests | Failed |
| --- | --- | --- |
| The WAF was upgraded | 12,338 | 0 |
| A node was drained | 10,372 | 0 |
| Pods were added and removed | 14,680 | 0 |
| The control plane of Kubernetes was dead | 14,962 | 0 |
| A node died suddenly | 10,231 | 35, all within the first 20.9 seconds |

The replacement pod ran after 81 seconds. [The whole record](https://github.com/lunarachema/aerish-waf/actions/runs/51862195583).
This is true only for several pods in Kubernetes. With one server the sites cannot be reached while that server is down.

```bash
node deployment/kubernetes/test/ha.js
```

It needs Docker, kind, kubectl, helm, Node 20 and about 6 GB of free RAM. Clusters of cloud providers were not tried.

## Speed and capacity

Inspection costs processor time. How much a server can carry depends on its processor, the size of the requests and the level you choose,
so measure on your own server too. "Off" means passed on without inspection, "block" means inspected.

| Request | Mode | Requests/s | Per core | Added delay p50 | p95 | p99 | RAM |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Page (GET) | off | 49,642 | 13,831 | 0.23 ms | 0.27 ms | 0.38 ms | 49 MB |
| Page (GET) | block | 1,847 | 728 | 1.15 ms | 1.38 ms | 2.15 ms | 136 MB |
| Form, 2 KB | off | 44,423 | 11,902 | 0.25 ms | 0.37 ms | 0.40 ms | 50 MB |
| Form, 2 KB | block | 876 | 369 | 2.24 ms | 2.68 ms | 3.42 ms | 139 MB |
| JSON, 10 KB | off | 38,446 | 10,319 | 0.29 ms | 0.36 ms | 0.45 ms | 52 MB |
| JSON, 10 KB | block | 267 | 121 | 7.73 ms | 8.94 ms | 10.54 ms | 139 MB |
| JSON, 100 KB | off | 17,860 | 5,863 | 0.42 ms | 0.61 ms | 0.42 ms | 52 MB |
| JSON, 100 KB | block | 42 | 36 | 26.47 ms | 27.40 ms | 33.14 ms | 146 MB |
| Upload, 1 MB | off | 2,438 | 1,557 | 0.40 ms | 0.55 ms | 0.63 ms | 52 MB |
| Upload, 1 MB | block | 614 | 173 | 3.23 ms | 5.00 ms | 5.97 ms | 202 MB |

Measured on 30 December 2026 on a laptop (Apple M5, 10 cores, macOS), version 0.1.0-rc.2, level Standard, OWASP CRS 4.25.3. The WAF, a small
application and the measuring program share the laptop. The engine uses more threads than the two processors it was given, so **use the column
"Per core"** to compare. Rented servers are usually slower; there are no numbers for x86 servers yet.

Capacity by number of sites:

| Sites | Rules | Start | RAM after the start | One changed site is live after | RAM after that |
| ---: | --- | ---: | ---: | ---: | ---: |
| 1 | the same | 0.36 s | 108 MB | 1.04 s | 119 MB |
| 1 | each with its own exception | 0.38 s | 111 MB | 1.05 s | 122 MB |
| 500 | the same | 0.45 s | 164 MB | 0.88 s | 165 MB |
| 500 | each with its own exception | 0.47 s | 163 MB | 0.87 s | 164 MB |
| 5,000 | the same | 0.98 s | 299 MB | 0.91 s | 324 MB |
| 5,000 | each with its own exception | 1.02 s | 304 MB | 0.91 s | 346 MB |

The same laptop, which was also doing other things; measured three times with nearly the same result. Changes are looked for every second here
(`RELOAD_SECONDS=1`), every 5 seconds by default.

Repeat it on a machine that does nothing else. Only Go is needed:

```bash
tests/bench/run.sh
SITES="1 500 5000" tests/bench/run.sh
```

## Not tested yet

- The real services: Slack, Discord, Teams, Active Directory, S3 storage, certificates over DNS, CrowdSec, and oauth2-proxy, Authelia and
  Authentik. The functions were tested with stand-ins.
- WordPress, Nextcloud, Laravel and Next.js running behind the WAF.
- IPv6 on the internet; only in a simulated network.
- No outside party has examined the security of Aerish WAF.
- Detection of other products with the same suites. See the [comparison](comparison.md).
