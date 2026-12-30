# Changelog

What changes for people who run Aerish WAF. Each version ends with a short summary in Indonesian
(ringkasan bahasa Indonesia ada di akhir setiap versi).

The version is the number in `deployment/server/VERSION`; the program tells it with `coraza-waf --version`, in `./aerish status`
and in the Console. Numbers follow [Semantic Versioning](https://semver.org/). While the first number is 0, a new second number
(0.1 to 0.2) may break something, a new third number (0.1.0 to 0.1.1) does not. A name such as `0.1.0-rc.2` is a candidate: try it,
but do not expect it to be final.

**What counts as breaking**, and is then listed under "Before you upgrade":

- a name, a meaning or a default of a setting in `.env`, in `values.yaml` of the chart, in the annotations and `WafPolicy` of
  Kubernetes, or in `sites.json`, when an installation behaves differently without anybody having changed it;
- a command of `./aerish`, an address, a field or a role of the [Console API](docs/19-console-api.md);
- a name or label of a metric in `/metrics`, or a field in the security log;
- honest requests that passed before and are refused now, as far as we know them.

Not breaking: stricter rules against attacks, new fields and metrics, texts and pages of the Console, and everything inside
`deployment/dev/coraza` and `deployment/kubernetes/controller` as Go code.

## [0.1.0-rc.2] - 2026-12-30

### Security

- **Console:** whoever may change the company sign-in could point it at a server of their own and read the client secret there. A
  new address now asks for the secret again.
- **Console:** a company sign-in that is set up now lets in only people whose group has a role, and can be limited to e-mail
  domains. Before, everybody with an account at the provider could see all sites and events. One that is in use already keeps
  working as before, and the page warns about it.
- **Console:** with approval by a second administrator switched on, every change that weakens a site waits, also with an API
  key: switched off attack kinds, higher limits, shorter bans, removed names. Before, only the mode, bypass rules, exceptions
  and deleting did. Somebody who became an administrator after the request cannot approve it, and switching the approval off sends an alert.
- **Office sign-in and approval:** who changes the settings of the office sign-in (OIDC, LDAP) while approval is on cannot approve
  through an account from there. An alert goes out, the audit log keeps the old and the new address, and people from there sign in again.
  A backup is no way around it either: an account whose way in changes with the file, and an API key from it, count for whoever
  restored it, until the person has chosen a password of their own (with an office account: has set up the second step).
- **Console:** an API description of 600 bytes in YAML could grow to gigabytes and stop the Console. Its size is counted before anything is written.
- **Engine:** every request now has a bounded cost. Memory for uploads, large headers and connections, and the number of
  inspections at a time, follow from the memory limit and the processors. What is over that gets 503 with `Retry-After`, never the
  application unchecked.
- **Engine:** addresses where a cloud hands out access keys, such as 169.254.169.254, are never connected to, whatever the name of an
  application, a sign-in service or a `jwks_url` leads to.
- **Engine:** limits, address lists, bans and access rules now apply to the paths under `/__aerish/` too, and nobody can use up the
  browser check for other visitors.
- **Engine:** trailers sent by visitors reach the application only for gRPC, because they went around the inspection.
- **Kubernetes:** images with the name `aerish/...` are never fetched from the internet, because that name on Docker Hub is not ours
  and the gateway may read Secrets.

### Detection

- New rules against NoSQL operators, now also in password fields (10044), and packed Java, .NET and PHP objects (10045).
- Virtual patches in `aerish-vpatch.conf`: PHP2Shell (CVE-2026-109618, CVE-2026-109619) and Ruby2Shell (CVE-2026-132825) are refused,
  Java4Shell (CVE-2026-114938) is recorded. The usual way in for phpAfterShell (CVE-2026-126714) and CVE-2026-115560 is refused with
  them. The file is read again when it changes, without a restart.
- Found again: short attacks behind Chinese or Russian text in base64, attacks behind a `data:` address, and attacks in a body that
  calls itself a picture.
- Refused less often: PDFs and JPEGs in base64, sentences that look like SQL, file names and page codes of Next.js, square
  brackets in a path, XML-RPC and RSS, calendars and contacts.
- SQL and scripts inside session cookies and the header `Authorization` (10000043, 10000044), SQL and commands in the path and the
  `Referer` (10000045, 10000046), program code in the `User-Agent` (10000047), encoded commands in cookies (10000048), more Windows
  commands, JavaScript for MongoDB, and attacks in the names of empty JSON objects.
- A header such as `X-HTTP-Method-Override` may not name a method that the site does not accept (10000049), and only a POST may carry
  one (10000050), however its name is written with `-` and `_`.
- Commands in a field that is encoded twice (10000058), and a `Range` that asks for the same end of a file again and again (10000059,
  CVE-2011-3192).
- More shapes of CVE-2026-109618 (10068, 10069), counted as PHP itself reads the fields of an upload.
- Commands behind `time`, `env`, `sudo` or `nohup`, and `python -c` in a parameter.
- Fields for passwords: SQL, scripts and commands that need no blank, cut or coded commands (`x&mo''unt;`, `x;$'\x69\x64'`), and a second
  statement of SQL Server without a semicolon are refused. Of 200,000 made-up passwords and passphrases 1.2% are refused, before 2.5%;
  two thirds of those are English words such as `select` and `shutdown` with `;`, `|`, `&` or `'` between them.
- Refused less often: sentences such as "select an item from the list", and binary WebSocket messages that hold JSON next to other bytes.
- Refused less often, tried with 227 requests of WordPress, Nextcloud, Laravel and Next.js: the editor of WordPress, WooCommerce,
  WebDAV where the site allows `PROPFIND`, server actions of Next.js, Trix in Laravel, sign-in with Google, Stripe, PostHog, the
  default names of program libraries as `User-Agent`, and sentences such as "6 apples; peeled & cut".
- Text pasted from Word gets through. SQL, commands and scripts in it do not, nor does markup behind a comment that nobody closed.
- Pages (`text/html`) and drawings (`image/svg+xml`) may be sent as a body, and what is in them is inspected. From Standard on, one that
  is no readable text, for example UTF-16, is still refused (10000039).
- An address of the server itself in a field, such as `http://[::1]/` or `http://host.docker.internal/`, is refused as before. PHP code
  in the `Referer` is found from Standard on when it is percent-encoded, too.
- An attack that makes the application answer with an error is recorded under its own rule, and an answer that already went out is
  recorded as such, not as blocked.
- The 4585 regression tests of the OWASP Core Rule Set run against the engine (`tests/crs/run.sh`). Every result that differs is listed
  with its reason in `tests/crs/known.txt`.

### Added

- **Finished images and packages** for amd64 and arm64 on the release page: a server has nothing to compile. With checksums, a list of
  everything inside and a proof that this repository built them, see [SECURITY.md](SECURITY.md).

The new functions below are off until you switch them on.

- **Applications:** visitors stay with one server by cookie (`sticky`), a maintenance page (`maintenance`), gzip for unpacked answers
  (`compression`), answers from memory that also stand in when the application fails (`cache`).
- **APIs:** signed tokens (`api_security.jwt`) and limits for GraphQL (`api_security.graphql`), both with a mode that only watches.
- **WebSocket:** messages of visitors can go through the attack inspection (`websocket`).
- **Own rules:** up to 8 conditions, also path, host and country, and the actions block, log and ask for the browser check.
- **Bots:** `bot_block.ai_training` refuses crawlers that say they collect pages for training AI.
- **One server:** `./aerish enable ipv6`, `./aerish enable metrics` (Prometheus on 127.0.0.1), and the messages of `./aerish` in English or Indonesian.
- **Kubernetes:** visitors over IPv6, `sessionPersistence` and the annotation `affinity: cookie`, the example `values-autoscaling.yaml`.
- **Console:** a security test with 104 attack variants and a report to download; the reasons of new events in plain words; the
  rules that would probably stop the same request next, when you make an exception.
- **Console, paths and sign-in:** send single paths of a site to other servers, and put a sign-in in front of them: names and passwords,
  or a sign-in service such as oauth2-proxy, Authelia or Authentik.
- **Console, applications:** ready settings for Next.js and Nextcloud, better ones for WordPress and Laravel, and a way to try a site
  through the WAF before its DNS moves.
- **Console, settings:** pages for everything above that is new in the engine, also for sites in Kubernetes. The memory for answers
  can be emptied there. Settings that the engine does not use, and the virtual patches in force, are shown.
- **Backup:** a daily copy, encrypted, to S3-compatible storage. Not tried with a real provider yet.
- **Certificates over DNS,** also for `*.example.com` and for servers that nobody reaches on port 80. Not tried with a real provider yet.
- **Monitoring:** 19 alert rules and a Grafana dashboard in `deployment/monitoring`, also in the chart
  (`metrics.prometheusRule.enabled`, `metrics.dashboard.enabled`).
- **CrowdSec:** a bridge in `deployment/integrations/crowdsec` that takes over its decisions and passes on the security log.
- **Kubernetes:** `networkPolicy.egress.enabled` for namespaces where everything that goes out is forbidden.
- Country rules count for IPv6 too.
- Several engines with one Redis share temporary bans, not only rate limits.
- `coraza-waf --version`, licence texts in `/licenses` of every image, and metrics about load, memory, connections, origins and shared limits.

### Changed

- An ordinary request costs less: sites with the same rules share them, many small values are checked together, and names of
  secrets are looked up once.
- Settings the engine does not know, such as a typing error, are named in `/status`, by `--validate` and in the Console, instead of being
  ignored in silence.
- An application server that is silent or mostly answers with errors is left out until it answers again; a request reaches at most two.
- After a restart with settings that are refused, a site is served with the last ones that worked.
- **Traffic data** needs about a third of the space per request, and less processor time. Old data is converted in the background
  and shrinks fully as old days expire. The busiest paths of 7 and 30 days
  no longer fail with 1 GB of RAM.
- An idle WebSocket connection needs about 40 KB instead of 230. Measured with `tests/bench/run.sh`, the inspection of an ordinary page
  takes about a third less processor time than in 0.1.0-rc.1, a form a quarter less, JSON of 10 KB an eighth and an upload of 1 MB a fifth of it.
- A new installation takes its language and time zone from the server (`AERISH_LANG`, `TZ`). An old one stays Indonesian.
- Error and block pages for visitors whose program names no language follow the language of the installation, before always
  Indonesian; `DEFAULT_LANG` in `.env` or `gateway.language` in the chart sets another one.
- `./aerish restore` keeps the addresses of the server it runs on, and a port when another program uses the one in the backup, and
  names what differs.
- A release package holds the guides too, so they can be read on a server without internet.
- While `ENGINE_OVERRIDE` keeps all sites from blocking, every page of the Console, the reports, `./aerish status` and a new alert say so.
- `./aerish upgrade` deletes programs older than the previous version, and the same version once more no longer replaces the way back.
  Only images that it brought itself and that no container uses are deleted; names you gave yourself stay. The first upgrade to this
  version does not know yet what came before, so an older package can stay: `docker image ls` shows it.
- **Console:** error pages of the application have a kind of their own and no longer count as attacks, neither in the figures nor in the charts.
- Wrong values in `.env` or the chart, also an unknown `DEFAULT_POLICY` or `ENGINE_OVERRIDE`, are named in the log.
- When the key of a JWT service changes without a new name, tokens with the new key are accepted after at most a minute.
- Overload and maintenance have names of their own in the events and no longer count as attacks.
- The block page has a new picture.
- **Many visitors at the same moment:** a queue for the inspection that has just begun may last sixty times `INSPECTION_WAIT_MS`, a
  minute, so that a school behind one address that opens a page together gets it. For large uploads it is twelve times
  `LARGE_BODY_WAIT_SECONDS`, as long as there is memory. A queue that does not end keeps the limit, because that is a flood. When
  all 8,000 places for waiting are taken, the address with the longest line loses its last one, not the visitor who comes.
- **Many visitors behind one address:** an address with more than a tenth of the connections is refused a new one only when all are
  taken, no longer from 80% on.
- **HTTP/2:** floods of slow streams, slow forms and large uploads could use up the memory and have the engine stopped. Running
  requests over HTTP/2 now have a limit as large as `MAX_CONNECTIONS`, memory that the system keeps for connections counts, and a
  connection that sends much is read more slowly while the memory is nearly full.
- **WebSocket:** connections that do nothing can no longer lock others out. They get at most 90% of the places, and past that the
  address with more than a tenth of them loses its own first.
- **Behind a proxy of your own:** one visitor can no longer take all places with requests that stay open (streams of events, long
  polling, slow uploads). When 80% of them are taken, who has more than a tenth gets 503 for a new one.
- When the name server does not answer, an application keeps the address that worked last for up to 10 minutes.
- After a restart with a `sites.json` that cannot be read, the sites that were served last are served, and `/status` says so.

### Fixed

- `./aerish`: a second copy no longer takes over the first installation; the installer needs less memory and says what is missing.
- `./aerish`: when Docker Hub does not answer, a restore or a start leaves only the traffic charts off, not the WAF and the Console.
- `./aerish status` names the newest backup, also when one has a name of your own.
- The ready settings for Nextcloud no longer refuse files because of the ending of their name.
- Kubernetes: in our test no request failed while pods were replaced and a node was emptied, and a pod with many sites has ten minutes to load them.
- Certificates: an IP address among the names of a site no longer spoils the request.
- Certificates: a site that is set to **Automatic certificate** after somebody uploaded one kept the uploaded one until it had ended.
  Now an automatic one takes its place in time, and the page says when.
- The Console: an exception made with "This was a mistake" and **For good** ended after 90 days without a word. Now it has no end. Those
  made before keep their end, which is shown on the site under **Exceptions**. Blocking an address **For good** also ends an earlier time limit.
- The Console: request methods that a page has no box for, such as `MKCALENDAR`, are shown and no longer get lost when another box is changed.
- The Console: an Operator sees the button that lifts a temporary ban. The API allowed it before.
- Alerts name the rule and address they counted, and an application that answers with errors is no longer reported as an attack.
- The test of the Console counts an attack that was only recorded as one that got through.
- The Console explains every event in English too, and the counter of the event list no longer shows 0.
- A setting for paths or sign-in that Kubernetes decides is refused with the reason, instead of being ignored.
- A jump of the clock no longer deletes the security log by its age, and with a full disk the Console still lets you sign in and says that nothing can be saved.
- Refused less often: strong passwords that look like code, text pasted from Word, push events, uploads in pieces, and pages opened from search results.
- The report counts administrators with a second sign-in step.

### Before you upgrade

`./aerish upgrade` makes a backup and goes back by itself when the new version does not run. These things behave differently:

- **Uploaded certificates on a site set to Automatic certificate** are replaced by one from Let's Encrypt 30 days before they end, when
  automatic certificates are switched on. Files that another program puts into the certificate folder, and `*.example.com`, have until 7 days
  before. To keep your own, choose **Your own certificate** on the site.
- **Large headers:** all headers of a request together may have 64 KB, before 1 MB. Larger ones get 431. `CLIENT_MAX_HEADER_SIZE` changes it.
- **Cookies:** more than 250 cookies in one request are refused (rule 10000038).
- **Overload:** visitors can get 503 with `Retry-After`. If that happens on ordinary days, raise `WAF_MEMORY`, or `limits.memory` in the chart.
- **A site with settings that do not work** answers 503, before 404. Watch `aerish_sites_unserved`.
- **An application at an address that a cloud uses for its own services** (169.254.x.x and a few others) is no longer reached. If it really
  is yours, write it into `ALLOWED_PRIVATE_ORIGINS`.
- **PHP sites that show the progress of uploads** with `PHP_SESSION_UPLOAD_PROGRESS` need an exception for rule 10063.
- **Values that begin with a MongoDB operator in brackets**, such as `[$in]`, are refused in every field and cookie, now also in fields
  for passwords (rule 10044). An application that sends such values needs an exception.
- **Console API with approval switched on:** more changes answer 202 and wait. A script has to look at the status.
- **One server:** open requests get 5 seconds while the engine is replaced, before 20, so that the sites are back sooner. `SHUTDOWN_TIMEOUT_SECONDS` changes it.
- **Kubernetes:** without the address of your registry the pods stay at `ErrImageNeverPull` instead of trying Docker Hub. The ingress
  controller may use 384 MB, before 256.
- **Traffic charts:** response times now stand in `waf_events`; the engine no longer writes the table `waf_latency`. Update engine and
  dashboard together. After a crash up to 5 seconds of ordinary requests can be missing in the charts, before 2; the security log is not affected.
- **Metrics:** the value `sink="clickhouse_latency"` of `aerish_sink_*` is gone. Change alerts and charts that name it.
- **Going back to an older version:** it reads an own rule with `log` or `challenge` as one that blocks. Switch such rules off first.

### Ringkasan

Versi percobaan kedua. Yang terpenting: beban tiap permintaan dibatasi supaya banjir permintaan tidak mudah menjatuhkan mesin, akun
kantor hanya bisa masuk kalau grupnya punya peran, dan setiap perubahan yang melemahkan perlindungan bisa menunggu administrator kedua,
yang juga tidak bisa diakali lewat akun atau kunci API dari berkas cadangan.
Baru dan mati sampai Anda menyalakannya: sesi lengket, halaman pemeliharaan, kompresi, jawaban dari memori, pemeriksaan token dan
GraphQL, pemeriksaan pesan WebSocket, aturan sendiri dengan beberapa syarat, penolak perayap AI, IPv6, dan angka untuk Prometheus.
Di Console sekarang ada login untuk satu path, setelan siap pakai untuk Next.js dan Nextcloud, sertifikat lewat DNS, dan salinan cadangan
harian ke penyimpanan S3. Data lalu lintas memakai kira-kira sepertiga ruang sebelumnya.
Halaman galat dan blokir mengikuti bahasa pemasangan kalau program pengunjung tidak menyebut bahasa (`DEFAULT_LANG`). `./aerish restore`
tetap memakai alamat server tempat ia dijalankan, `./aerish upgrade` hanya menghapus program lama yang dipasangnya sendiri, `./aerish status` menyebut cadangan yang paling baru, dan paket rilis juga berisi semua
panduan. Mesin tidak pernah menghubungi alamat tempat cloud membagikan kunci akses, dan batas serta daftar alamat juga berlaku untuk
path `/__aerish/`. Banyak orang yang membuka situs pada saat yang sama tetap dilayani, juga satu sekolah di belakang
satu alamat dan saat jawaban panjang dikirim bersamaan. Banjir lewat HTTP/2 tidak lagi mudah menghabiskan memori mesin, dan sambungan WebSocket atau permintaan yang
dibiarkan terbuka tidak bisa mengunci pengunjung lain.
Lebih banyak serangan dikenali dan lebih sedikit permintaan wajar yang ditolak, juga di kolom kata sandi: kata sandi acak jauh lebih jarang
ditolak, sedangkan perintah dan SQL tanpa spasi di sana ditolak. Teks yang disalin dari Word lolos, tetapi serangan di dalamnya tetap ditolak.
Halaman HTML dan gambar SVG boleh dikirim dan isinya diperiksa; mulai tingkat Standar, yang isinya tidak terbaca sebagai teks ditolak. Sebelum memperbarui, baca "Before you upgrade": header
paling besar 64 KB, paling banyak 250 cookie, aplikasi di alamat 169.254.x.x perlu `ALLOWED_PRIVATE_ORIGINS`, situs yang pengaturannya rusak
menjawab 503, dan mesin serta dasbor lalu lintas harus diperbarui bersama.

## [0.1.0-rc.1] - 2026-12-24

The first public state of the code, without finished images. / Keadaan kode pertama yang dibuka untuk umum, tanpa image jadi.
