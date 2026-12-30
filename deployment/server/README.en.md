# Installing Aerish WAF on one server

[Bahasa Indonesia](README.md) · [What you need](../../docs/en/requirements.md) · [Upgrading](../../docs/en/upgrade.md) · [Visitors blocked by mistake](../../docs/en/false-positives.md)

This guide is for one Linux server with Docker. Visitors reach the WAF engine, are inspected, and are passed on to your application. You set
everything up in the Console, in your browser.

**Contents:** [Install](#install) · [Open the Console](#open-the-console) · [First site](#protect-your-first-site) ·
[Try it before the DNS moves](#try-it-before-the-dns-moves) · [HTTPS](#https) · [Backups](#backups) · [Upgrade](#upgrade-and-go-back) ·
[When something does not work](#when-something-does-not-work) · [Commands](#all-commands) · [Extras](#extras) · [Settings](#all-settings)

**You need:** 64-bit Linux (x86_64 or ARM64), Docker with Compose, 2 GB of RAM (3 GB with traffic charts), 10 GB of free disk, and ports 80
and 443 free. Docker: follow the [official instructions](https://docs.docker.com/engine/install/), Compose comes with it.

All commands below are run as root. Start with `sudo -i`.

## Install

### From a release package (recommended)

A package holds finished programs. The server builds nothing, and installing needs no internet.

1. Get the package. On an ARM server (`uname -m` answers `aarch64`), write `arm64` instead of `amd64`:

   ```bash
   VERSION=0.1.0-rc.2
   PACKAGE=aerish-waf-$VERSION-linux-amd64.tar.gz
   curl -fLO https://github.com/lunarachema/aerish-waf/releases/download/v$VERSION/$PACKAGE
   curl -fLO https://github.com/lunarachema/aerish-waf/releases/download/v$VERSION/SHA256SUMS
   ```

2. Check that the file is complete. The answer has to end with `OK`:

   ```bash
   sha256sum -c SHA256SUMS --ignore-missing
   ```

   To make sure that this repository really built the package, use the [GitHub CLI](https://cli.github.com), on any computer,
   after `gh auth login`:

   ```bash
   gh attestation verify $PACKAGE --repo lunarachema/aerish-waf
   ```

3. Unpack it and install:

   ```bash
   mkdir -p /opt/aerish-waf
   tar -xzf $PACKAGE -C /opt/aerish-waf --strip-components=1
   cd /opt/aerish-waf/deployment/server
   ./aerish install
   ```

The last command checks the server, makes the secret keys and starts everything. At the end you see:

```
Aerish WAF is running.
  Console : http://127.0.0.1:4000
  Sign in : user admin, one-time password ...
            You are asked to change it when you first sign in.
```

If `curl` answers 404, there is no package for that version on the
[releases page](https://github.com/lunarachema/aerish-waf/releases) yet. Use the next way.

### From source

The programs are built on your server. This needs internet, Docker Buildx 0.17 or newer, and about 700 MB of free RAM. On a busy server with
2 GB, add swap first.

```bash
git clone https://github.com/lunarachema/aerish-waf.git /opt/aerish-waf
cd /opt/aerish-waf/deployment/server
./aerish install
```

This is the newest state, which may hold unfinished work. For a released version, run `git checkout v0.1.0-rc.2` in that folder before you install.

The official Docker brings Buildx along. On Ubuntu with its own packages: `apt install docker.io docker-compose-v2 docker-buildx`.

## Open the Console

The Console can only be opened from the server itself. From your computer, make a way through SSH and leave it open:

```bash
ssh -L 4000:127.0.0.1:4000 user@SERVER-ADDRESS
```

Open <http://127.0.0.1:4000>, sign in as `admin` and change the password.

Do you have a VPN? Write the VPN address of the server into `CONSOLE_BIND` in `.env`, then run `./aerish start`. **Never write `0.0.0.0`:** ufw
does not close ports that Docker opens, so the Console would be open to everybody.

Is your Docker older than version 28 (`docker version`)? Then computers in the same local network can reach the Console too, although it only listens
on `127.0.0.1`. A newer Docker closes that.

## Protect your first site

Tell the Console the public address of this server first, so that it can show you the right DNS record and notice when a domain leads here. In
`.env`, then `./aerish start`:

```
WAF_PUBLIC_IP=203.0.113.10
```

In the Console: **Sites → Add a site**. There are three steps.

1. **Address.** Enter the domain, then the place where the application runs today:

   | Your application is on | Enter as address of the server | Prepare |
   | --- | --- | --- |
   | another server | its IP address or name | its firewall lets in only the WAF server |
   | this server | `host.docker.internal`, not `127.0.0.1` | the application listens on `0.0.0.0`, and a firewall closes its port |
   | a container on this server | the name of the container (`docker ps`) | put it into the network of the WAF, see below |

   **An application on this server.** With `0.0.0.0` everybody can reach its port, and so go around the WAF, unless a firewall closes it: ufw, or
   the firewall of your provider. ufw also refuses the containers of the WAF, so let in only their two networks (write the port of your
   application instead of 3000):

   ```bash
   for n in aerish_edge aerish_control; do
     ufw allow from "$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' $n)" to any port 3000 proto tcp
   done
   ```

   **An application in a container.** Add the network of the WAF to its own `docker-compose.yml`, and take away its line `ports:`, because Docker
   opens that port to everybody, past ufw. Then run `docker compose up -d` there:

   ```yaml
   services:
     app:                               # the name in your file
       networks: [default, aerish_edge]
   networks:
     aerish_edge: { external: true }
   ```

   Then write its name into `.env` of the WAF, `APP_CONTAINERS=NAME`, and run `./aerish start`. A container without a compose file:
   `docker network connect aerish_edge NAME`, again each time that the container is made anew.

2. **Protection.** Choose what runs on the site (WordPress, Laravel, Next.js, Nextcloud and others) and leave it at **Watch first**: attacks
   are recorded, no visitor is blocked. Notes for each application: [WordPress](../../docs/en/applications/wordpress.md),
   [Nextcloud](../../docs/en/applications/nextcloud.md), [Laravel](../../docs/en/applications/laravel.md), [Next.js](../../docs/en/applications/nextjs.md).
3. **Connect the domain.** The Console shows the DNS record to make. Try it first, then change the DNS.

After a few days, look at the page **Events**. If there are no honest requests on it, open the site, **Attack protection**, and change
**Watch only** to **Block**. Are honest visitors recorded too? See [Visitors blocked by mistake](../../docs/en/false-positives.md).

## Try it before the DNS moves

Your visitors still use the old address; only you go through the WAF. Change the name and the address in this example, or copy the line from
the Console, step 3:

```bash
curl -i -k --resolve www.example.com:443:203.0.113.10 https://www.example.com/
```

The first line should be `HTTP/2 200` (or whatever your application usually answers), followed by the page. `-k` skips the certificate
warning: until the DNS moves, the WAF uses a temporary certificate.

Now send one sample attack:

```bash
curl -i -k --resolve www.example.com:443:203.0.113.10 "https://www.example.com/?id=1%27%20OR%20%271%27=%271"
```

In Block mode the answer is `403`. In Watch mode the page still appears, and the attack shows up under **Events**.

To try it in a browser, add the line `203.0.113.10 www.example.com` to the hosts file of your computer (`/etc/hosts`, or
`C:\Windows\System32\drivers\etc\hosts`), and remove it afterwards.

The page does not appear? Open the site in the Console, **Address and server**, and press **Test**: you see whether the WAF reaches your
application. Everything fine? Point the DNS to this server. Lower its TTL a day earlier, so that you can go back quickly.

## HTTPS

**Automatic certificates from Let's Encrypt.** Switch them on once for the whole installation:

```bash
./aerish enable https email@company.example
```

Then choose **Automatic certificate** on the site, **HTTPS and certificate**. The domain has to lead to this server already, and port 80 has to
be open to the internet. The certificate arrives within a minute or two and is renewed by itself.

**Port 80 is closed, or you need `*.example.com`?** Prove over DNS that the domain is yours (DNS-01):

1. Run the command above, if you have not yet.
2. At your DNS provider, make an API key that may only change DNS records, if possible only for this domain.
3. In the Console: **Certificates → Certificates over DNS → Set up**. Choose the provider and enter the key. Cloudflare, Route 53 and more than
   a dozen others are in the list; any other provider works with its code from the [list of lego](https://go-acme.github.io/lego/dns/).
4. For a name such as `*.example.com`, add it on the site under **Other names of this site**.

The domain does not have to lead to this server yet. Providers that ask for a file instead of a value cannot be used from the Console.

**Your own certificate.** Upload the certificate and its private key (PEM) on the site, **HTTPS and certificate**. It is not renewed by itself: upload the
new one before it ends. Or choose **Automatic certificate**: yours stays in use until 30 days before its end, then an automatic one takes its place.

**Move visitors to HTTPS.** After either kind of certificate, `http://` goes on working as before. Once `https://` opens without a warning, switch on
**Move visitors to HTTPS** on the same page of the site. Until then whoever opens `http://` stays there, without encryption.

**Sites behind Cloudflare (orange cloud).** Keep it, but three things have to be right:

1. `HTTP_TRUSTED_PROXIES=cloudflare` in `.env`, then `./aerish start`. Without it the WAF sees the address of Cloudflare and not of the visitor,
   and one ban hits everybody.
2. SSL/TLS mode at Cloudflare: **Full (strict)**, with a certificate on the WAF (Let's Encrypt or an *origin certificate* of Cloudflare). The mode
   counts for the whole domain, so install certificates on all of its servers first.
3. Open ports 80 and 443 only to the [addresses of Cloudflare](https://www.cloudflare.com/ips/) in the firewall of your provider. Otherwise
   people can go around Cloudflare.

## Backups

Every day the Console keeps a copy of the settings on this server: the last 14 days and one per month for a year. That helps after a wrong
click, but **not when the server is lost**. For that you need a copy somewhere else. Choose one:

| | From the Console, to S3 storage | `./aerish backup` with cron |
| --- | --- | --- |
| Sites, users, certificates with keys, history of the sites | yes | yes |
| The file `.env` and the audit trail | no | yes |
| Encrypted | always | by restic or rclone |
| Security log and traffic charts | no | no |

### From the Console

You need a bucket at Amazon S3, Cloudflare R2, Backblaze B2, Wasabi, your own MinIO or something similar. The bucket has to exist and should not
be public. The access key only has to write, read and delete objects in that bucket.

1. **Backup → Copies outside this server → Set up**. Enter the address, the bucket, the keys and a password for the copies.
2. **Keep that password somewhere else too.** Without it nobody can open the copies.
3. Press **Send a copy now**. The Console sends it, reads it back and compares.

From then on every daily copy is sent as well, and the last 30 are kept. When it fails, the Console tries again every hour and says so on the
Overview.

### With cron and restic

[restic](https://restic.net) encrypts and stores to S3, to another server over SFTP, and to other places. Install it (`apt install restic`), then:

1. Make its password, and **keep a copy of it away from this server**:

   ```bash
   (umask 077; openssl rand -hex 32 > /root/.restic-aerish); cat /root/.restic-aerish
   ```

2. Save the address and the keys as `/root/aerish-offsite.env`:

   ```bash
   export RESTIC_REPOSITORY='s3:https://s3.eu-central-1.amazonaws.com/BUCKET-NAME'
   export RESTIC_PASSWORD_FILE=/root/.restic-aerish
   export AWS_ACCESS_KEY_ID='FILL-IN'
   export AWS_SECRET_ACCESS_KEY='FILL-IN'
   ```

   To another server over SSH: `RESTIC_REPOSITORY='sftp:user@ADDRESS:/srv/aerish'`, without the two `AWS_` lines.

3. Save this as `/root/aerish-offsite.sh`:

   ```bash
   #!/bin/sh
   set -eu
   . /root/aerish-offsite.env
   cd /opt/aerish-waf/deployment/server
   ./aerish backup nightly > /dev/null
   restic backup --quiet backups/nightly
   restic forget --quiet --keep-daily 30 --keep-monthly 12 --prune
   ```

   `nightly` is the name of the folder. It is overwritten every night, so that the disk of this server does not fill up; restic keeps the history.

4. Prepare the storage, run it once and look at the result:

   ```bash
   chmod 600 /root/aerish-offsite.env; chmod 700 /root/aerish-offsite.sh
   . /root/aerish-offsite.env
   restic init
   /root/aerish-offsite.sh
   restic snapshots
   ```

   The last line has to show one snapshot with the date of today.

5. Run it every night at 02:30. `crontab -e`, then add:

   ```
   30 2 * * * /root/aerish-offsite.sh 2>&1 | logger -t aerish-backup
   ```

   Its error messages: `journalctl -t aerish-backup`. Look at `restic snapshots` once a month: a silent cron job proves nothing.

Do you prefer [rclone](https://rclone.org)? Make a remote of the type `crypt` with `rclone config`, for example with the name `secret`, and write
this instead of the two `restic` lines:

```bash
rclone copy backups/nightly "secret:$(date +%F)"
rclone delete --rmdirs --min-age 30d secret:
```

Whoever takes over this server can use the key above to delete the copies. If your provider offers *versioning* for the bucket, switch it on.

### Restore

| Situation | What to do |
| --- | --- |
| A wrong change on one site | Open the site, **History**, and bring back an earlier version |
| More went wrong, the server is still there | **Backup → Automatic copies on this server**, or `./aerish restore backups/<date>` |
| The server is lost, you have a folder of `./aerish backup` | See below |
| The server is lost, you have a file from the bucket | `./aerish install` on the new server, then **Backup → Restore from a file**, with the password of the copies. Fill in `.env` by hand again |

On the new server: install as in [Install](#install), write `/root/aerish-offsite.env` and `/root/.restic-aerish` again, fetch the folder, then
restore it:

```bash
cd /opt/aerish-waf/deployment/server
. /root/aerish-offsite.env
restic restore latest --target .
./aerish restore backups/nightly
```

`./aerish restore` asks first, keeps the present data in `data/before-restore-...` and starts everything. Users, passwords, sites and certificates
are back as they were at the time of the backup, and so is `.env`. Only addresses (`CONSOLE_BIND`, `WAF_BIND`, `WAF_PUBLIC_IP`) and ports that
another program already uses stay those of this server; the command names what differs. Last, point the DNS to the new server.

Were the traffic charts on? Their database, ClickHouse, comes from Docker Hub and is fetched first. If that does not work, everything else starts all
the same and the command says so. Run `./aerish start` again later, or switch the charts off with `./aerish disable traffic`.

**Try it once before you really need it**, on a spare server. A backup that was never restored may not work.

## Upgrade and go back

Read the [version notes](../../docs/en/upgrade.md) first. The sites are unreachable for a few seconds while the engine is replaced.

**With a package:** get and check the new package as in [Install](#install), unpack it over the same folder, then upgrade:

```bash
tar -xzf $PACKAGE -C /opt/aerish-waf --strip-components=1
cd /opt/aerish-waf/deployment/server
./aerish upgrade
```

**With the source:** take a certain version, not `main`:

```bash
cd /opt/aerish-waf
git fetch --tags
git checkout v0.1.0-rc.2
cd deployment/server
./aerish upgrade
```

`.env`, `data/` and `backups/` are not touched. You may change from the source to a package. The other way round, delete `images.tar.gz`
first, because as long as that file is there, its content is installed.

`./aerish upgrade` makes a backup, then the new version reads your rules and sites while the old one still serves. If that or anything after it
fails, the old version runs again by itself.

After that the programs of two versions are on the disk, the new one and the previous one. `./aerish upgrade` deletes older ones that it
brought itself. Images that a container still uses, and names you gave yourself, stay; `docker image ls` shows them.

**Going back by hand**, when the new version runs but something is wrong. The previous version is still there:

```bash
sed -i 's/^AERISH_VERSION=.*/AERISH_VERSION=previous/; s/^AERISH_RELEASE=.*/AERISH_RELEASE=/' .env
./aerish start
```

`./aerish status` then says `version previous`. It stays in use until the next `./aerish upgrade`. If the settings have to go back too:
`./aerish restore backups/<date>`, with the backup that the upgrade made.

## When something does not work

Always begin here. This command names the part that has a problem:

```bash
./aerish status
```

**All sites are down and have to be back quickly.** Try these in order, and stop as soon as the sites are back:

1. `./aerish start`
2. `./aerish restart`
3. Point the DNS back to the application, or stop the WAF (`./aerish stop`) and let the application use ports 80 and 443 again. The sites are
   then not protected.

Afterwards look for the cause in peace: `./aerish logs waf` and `./aerish logs console`.

**The WAF runs but blocks too many people.** Add this one line to `.env`, then `./aerish start`. All sites only record; your own IP lists and
limits still count. Remove the line once the cause is repaired: as long as it is there, `./aerish status`, every page of the Console and the metrics
say that no site blocks attacks.

```
ENGINE_OVERRIDE=DetectionOnly
```

| What you see | What it means | What to do |
| --- | --- | --- |
| "Request blocked" (403) | The WAF takes it for an attack, or the address is blocked | Look up the reference number under **Events**, then [make an exception](../../docs/en/false-positives.md) |
| "Site not found" (404), or with `https` no secure connection at all | The WAF has no site with that name | Add the site, or its `www` under **Other names of this site** |
| "File too large" (413) | The upload is over the limit | **Largest upload (MB)** on the site, or `CLIENT_MAX_BODY_SIZE` |
| "The server of this site cannot be reached" (502) | The application is down or out of reach | **Address and server → Test**. On the same server: `host.docker.internal`, and the ufw rule above. In a container: is it still in the network `aerish_edge`? |
| "The site takes too long" (504) | The application is too slow | Check the application |
| 503 with the header `X-Aerish-WAF: busy` | The WAF has too much to do | Raise `WAF_MEMORY`, or add processors: [requirements](../../docs/en/requirements.md) |
| 503 on one site only | The engine refuses the settings of that site, or its maintenance page is on | `./aerish status`, then the page **System** |
| All visitors have the same address | There is a CDN or load balancer in front | `HTTP_TRUSTED_PROXIES` or `TRUSTED_PROXIES` |
| No certificate arrives | The DNS has not moved, port 80 is closed, or the limit of Let's Encrypt is used up | The exact message is on the page **Certificates** |
| The Console does not open | The SSH connection broke, or the VPN address was not there when Docker started | Run `ssh -L ...` again, then `./aerish start` |
| Forgotten password or lost phone | | `./aerish password NAME --reset-mfa` |
| "An upgrade was cut off" | The connection broke during an upgrade | `./aerish start` |
| The disk is full | | Delete old backups in `backups/`, lower `SECURITY_LOG_TOTAL_MB`. `docker system df` shows what Docker itself uses |
| "port 80 is used by another program" | Usually Nginx or Apache | `ss -ltnp 'sport = :80'` names it |

Still stuck? Open an issue in the repository with the output of `./aerish status` and the last lines of the log. Black out domain names, addresses
and passwords.

## All commands

| Command | What it does |
| --- | --- |
| `./aerish install` | install and start; safe to repeat |
| `./aerish status` | how all parts are doing; ends with code 1 when there is a problem |
| `./aerish start`, `stop`, `restart` | `start` also applies changes in `.env` |
| `./aerish logs [waf\|console\|dashboard\|clickhouse]` | log of the programs; leave with Ctrl-C |
| `./aerish backup [name]` | a backup in `backups/<date>`, or in `backups/<name>`, which is overwritten each time |
| `./aerish restore <folder>` | restore; the present data is kept first |
| `./aerish upgrade` | back up, install the new version, go back by itself if it fails |
| `./aerish password [user] [--reset-mfa]` | a new one-time password |
| `./aerish enable` or `disable` | `https <email>` (enable only), `ipv6`, `traffic`, `metrics` |
| `./aerish uninstall` | stop everything; data, `.env` and the programs (`docker image ls 'aerish/*'`) are not deleted |
| `./aerish help id` | this list in Indonesian |

## Extras

**Traffic charts:** `./aerish enable traffic`. Needs 1 GB more RAM, for ClickHouse. Kept for 30 days.

**Visitors over IPv6:** `./aerish enable ipv6`. Needs Docker 27 or newer and a server with an IPv6 address. After that, not before, make a DNS
record AAAA and open ports 80 and 443 for IPv6 in the firewall of your provider. The Docker network is made anew: the sites are
unreachable for a few seconds, and a ufw rule for an application on this server has to be made again.

**Metrics for Prometheus:** `./aerish enable metrics`. They are at `http://127.0.0.1:18081/metrics`, only from this server. Do not open them to other
computers: they name your sites and application servers. Alert rules and a Grafana dashboard: [Monitoring](../../docs/en/monitoring.md).

**WhatsApp:** `./aerish enable whatsapp` only exists when your package contains the program. The way is unofficial, and WhatsApp may block the
number. Use e-mail or Telegram for important alerts.

**Language.** The installer speaks the language of this server: Indonesian, or English for everything else. The choice is in `.env` (`AERISH_LANG`)
and is the language the Console starts with. Everybody can switch on the page. Error and block pages follow the language of the visitor, or
`AERISH_LANG` when his program names none.

**Console over HTTPS.** Put a reverse proxy with HTTPS in front of it. Set `COOKIE_SECURE=true`, write the address of that proxy into
`CONSOLE_TRUSTED_PROXIES`, then run `./aerish start`.

**Another CDN or a load balancer in front.** Write its addresses into `HTTP_TRUSTED_PROXIES` (CDN) or `TRUSTED_PROXIES` (your own load balancer).

**Long downloads that must not be cut.** When the engine is replaced, open requests get 5 seconds. Raise `SHUTDOWN_TIMEOUT_SECONDS`; the break
gets longer with it. You need no break at all? Use [Kubernetes](../kubernetes/README.en.md).

### Two folders on one server

`./aerish` refuses to work from a second copy, because that copy would take over the first installation. If the second folder is meant to replace
the first, move `.env`, `data/`, `backups/` and `docker-compose.override.yml` (if there is one) into it.

You want two separate installations? Prepare the second one first: `cp .env.example .env`, then set `COMPOSE_PROJECT_NAME` and
`AERISH_REGISTRY` in that `.env` to one new name, for example `aerish-test`, and other ports in `WAF_HTTP_PORT`, `WAF_HTTPS_PORT` and `CONSOLE_PORT`.
With the same `AERISH_REGISTRY` both would share the images for going back. Its network is then called `aerish-test_edge`. A backup of the first installation may be restored here: name and ports stay those of this one.

## What is stored

Everything is in `DATA_DIR` (default `./data`). The security log holds time, IP address, site, page address and the rule that matched. The content
of forms, cookies and the part of an address behind the question mark are never stored. Entries are deleted after 90 days, or earlier when
they exceed 2 GB.

With traffic charts (`./aerish enable traffic`), **every** request is stored for 30 days, not only attacks: time, IP address, site, page address
and the name of the browser. Again without forms, cookies and the part behind the question mark. Tell your visitors if your privacy rules ask for it.

`data/security-logs/.last-good.json` is no log but the last settings of each site that the engine accepted. If the WAF restarts while the
settings of a site are refused, that site is still served with the content of this file.

## All settings

They are all in `.env`, explained in `.env.example`. After a change: `./aerish start`. An empty value means the default. `./aerish start` names
numbers that are none, and uses the default for them. The settings of each site are in the Console, not here.

**Language, network and addresses**

| Name | Default | What it does |
| --- | --- | --- |
| `AERISH_LANG`, `CONSOLE_LANG` | language of the server | `id` or `en`: messages of `./aerish`, and the language the Console starts with |
| `DEFAULT_LANG` | as `CONSOLE_LANG` | error and block pages for visitors whose program names no language: `id` or `en` |
| `TZ` | zone of the server | time zone of the Console, for example `Europe/Berlin` |
| `WAF_HTTP_PORT`, `WAF_HTTPS_PORT` | 80, 443 | ports for visitors |
| `WAF_BIND`, `WAF_BIND6` | all | take visitors only on this address of the server |
| `AERISH_IPV6` | `false` | changed by `./aerish enable ipv6` |
| `WAF_PUBLIC_IP`, `WAF_PUBLIC_HOSTNAME` | empty | public address or name of this server, to check the DNS of sites |
| `HTTP_TRUSTED_PROXIES` | empty | `cloudflare`, or the addresses of a CDN in front of the WAF |
| `TRUSTED_PROXIES` | `127.0.0.0/8` | addresses of your own load balancer in front of the WAF |
| `APP_CONTAINERS` | empty | names of containers that may be the address of an application |
| `ALLOWED_PRIVATE_ORIGINS` | empty | private addresses that are usually refused but may be used |

**Console and accounts**

| Name | Default | What it does |
| --- | --- | --- |
| `CONSOLE_BIND`, `CONSOLE_PORT` | 127.0.0.1, 4000 | where the Console can be opened |
| `CONSOLE_USER` | `admin` | the first user |
| `CONSOLE_SECRET` | made for you | locks the sessions; a new value signs everybody out |
| `SESSION_TTL_HOURS` | 8 | longest time somebody stays signed in, in hours |
| `COOKIE_SECURE`, `CONSOLE_TRUSTED_PROXIES` | empty | for a Console behind an HTTPS proxy |
| `LOGIN_MAX_FAILS`, `LOGIN_LOCKOUT_MINUTES`, `LOGIN_FAIL_WINDOW_MINUTES` | 5, 15, 15 | wait after wrong passwords |
| `API_TOKEN_TTL_DAYS`, `API_TOKEN_MAX_TTL_DAYS` | 90, 3650 | how long API tokens are valid |
| `OIDC_...`, `LDAP_...` | off | sign-in with an office account; easier on the page Users |
| `AERISH_LICENSE_PUBKEY` | empty | public key to check a licence |

**Certificates and DNS**

| Name | Default | What it does |
| --- | --- | --- |
| `ACME_ENABLED`, `ACME_EMAIL` | `false`, empty | filled in by `./aerish enable https` |
| `ACME_DIRECTORY` | Let's Encrypt | where certificates are requested; `.env.example` has an address for tests |
| `CERT_RENEW_THRESHOLD_DAYS` | 30 | renewed so many days before the end |
| `DNS_CHECK_SERVERS` | `1.1.1.1,8.8.8.8` | DNS servers to check the addresses of sites |

**Logs, history and backups**

| Name | Default | What it does |
| --- | --- | --- |
| `DATA_DIR` | `./data` | where all data is |
| `SECURITY_LOG_RETENTION_DAYS` | 90 | how long the security log is kept, in days |
| `SECURITY_LOG_MAX_MB`, `SECURITY_LOG_TOTAL_MB` | 100, 2048 | size of one file, and of all together |
| `SECURITY_LOG_STDOUT` | `false` | the log also goes to `./aerish logs waf` |
| `AUDIT_RETENTION_DAYS` | 365 | how long the audit trail is kept; 0 = for ever |
| `REVISIONS_MAX`, `REVISIONS_SITE_MB` | 50, 20 | history of each site: versions that stay even after a year (never fewer than 50), and the most MB for one site |
| `BACKUP_MAX_MB` | 200 | all automatic copies of the Console on this server |

**Strength and limits**

| Name | Default | What it does |
| --- | --- | --- |
| `WAF_MEMORY`, `CONSOLE_MEMORY`, `CLICKHOUSE_MEMORY` | 1g, 512m, 1g | memory limits. Other limits below follow `WAF_MEMORY` |
| `CLIENT_MAX_BODY_SIZE` | 50m | largest upload for sites without a limit of their own |
| `CLIENT_MAX_HEADER_SIZE` | 64k | all headers of a request together; larger ones get 431 |
| `CLIENT_IDLE_SECONDS`, `CLIENT_MIN_BODY_RATE` | 60, 500 | visitors who are silent for so many seconds, or upload fewer bytes per second, are disconnected |
| `MAX_CONNECTIONS` | a quarter of `WAF_MEMORY` | connections open at the same time, about 5,200 per GB; requests over HTTP/2 that are still running have a limit of the same size |
| `BODY_MEMORY_MB` | half of `WAF_MEMORY` | memory for all uploads and forms |
| `MAX_INSPECTIONS`, `INSPECTION_WAIT_MS` | from the processors, 1000 | requests inspected at the same time, and how long others wait; a queue that has just begun may take sixty times as long, so that a whole school gets its page |
| `LARGE_BODY_WAIT_SECONDS` | 5 | how long a large upload waits for its turn; a queue that has just begun may take twelve times as long while there is memory |
| `RESPONSE_CACHE_MB` | an eighth of `WAF_MEMORY` | memory for kept answers |
| `GOMEMLIMIT` | 85% of `WAF_MEMORY` | memory the engine tries to stay below |
| `CLICKHOUSE_BUFFER_MB` | 32 | events that are kept while ClickHouse does not answer |
| `HTTP2_CLEARTEXT` | `off` | HTTP/2 without TLS, for gRPC behind a load balancer |

**Protection for all sites**

| Name | Default | What it does |
| --- | --- | --- |
| `DEFAULT_POLICY` | `standard` | level for sites that name none: `basic`, `standard`, `strict` |
| `ENGINE_OVERRIDE` | empty | emergency: one mode for all sites (`DetectionOnly`, `Off`, `On`) |
| `THREAT_INTEL_ENFORCE` | `false` | also refuse addresses from public lists of attackers |
| `THREAT_INTEL_FEEDS`, `THREAT_INTEL_REFRESH_HOURS` | FireHOL and Spamhaus, 12 | those lists, and the hours between two fetches |
| `ABUSEIPDB_KEY`, `ABUSEIPDB_CONFIDENCE` | empty, 90 | one more list, from AbuseIPDB |
| `TOR_EXIT_LIST_URL`, `VPN_DC_FEED_URLS` | built in | lists of Tor and data centre addresses |
| `RATE_LIMIT_REDIS_URL`, `RATE_LIMIT_REDIS_PREFIX`, `RATE_LIMIT_REDIS_TIMEOUT_MS` | off | a Redis of yours for limits that several engines share |

**Version and restart**

| Name | Default | What it does |
| --- | --- | --- |
| `AERISH_VERSION`, `AERISH_RELEASE` | filled in by `./aerish` | name of the images, and the version number that is shown |
| `AERISH_REGISTRY`, `COMPOSE_PROJECT_NAME` | `aerish` | name of this installation, for a second one on the same server |
| `COMPOSE_PROFILES` | empty | extra parts that are on; changed by `./aerish enable` |
| `AERISH_METRICS`, `METRICS_PORT` | `false`, 18081 | port for Prometheus; changed by `./aerish enable metrics` |
| `SHUTDOWN_TIMEOUT_SECONDS`, `DRAIN_SECONDS` | 5, 0 | how long to wait while the engine is replaced; together at most 30 |
| `LAST_GOOD_FILE` | in `data/security-logs` | the last settings that were accepted; an empty line switches it off |
