# Moving from ModSecurity, NGINX or Apache

[Bahasa Indonesia](../pindah-dari-modsecurity.md) · [Server guide](../../deployment/server/README.en.md) · [Kubernetes guide](../../deployment/kubernetes/README.en.md) · [Comparison](comparison.md)

For one server with NGINX or Apache in front of the application, with or without ModSecurity. Aerish WAF first goes **behind** the old one and
only watches. Once it fits, it takes over ports 80 and 443. Until then, going back is a single line.

Run all commands as root on that server (`sudo -i`). `./aerish` and `.env` are in `/opt/aerish-waf/deployment/server`. Put your own name and port in
place of `www.example.com` and the port of the application.

## What to know first

- **`SecRule` lines cannot be imported.** You make the exceptions again in the Console, usually fewer than you had: see
  [the table](#exceptions-and-secrule).
- **The rules of CRS are the same:** OWASP CRS 4.25.3, with the same rule numbers. Some are loosened, and there are rules on top.
- **You still need NGINX or Apache** if it serves files, runs PHP, or uses `rewrite`, `return` and `error_page`. Aerish WAF only passes requests on.
- **Not there:** HTTP/3, passing on TCP or UDP (`stream`), ports for visitors other than one HTTP and one HTTPS port, CRS plugins, and an audit
  log with whole requests.

## 1. Install side by side

Keep a copy of the old settings. For Apache the folder is `/etc/apache2` or `/etc/httpd`:

```bash
cp -a /etc/nginx /root/nginx-old
```

Get and unpack the package as in the [server guide](../../deployment/server/README.en.md#install), but choose free ports **before** `./aerish install`:

```bash
cd /opt/aerish-waf/deployment/server
cp .env.example .env
sed -i 's/^WAF_HTTP_PORT=.*/WAF_HTTP_PORT=8081/; s/^WAF_HTTPS_PORT=.*/WAF_HTTPS_PORT=8444/' .env
echo 'WAF_BIND=127.0.0.1' >> .env
./aerish install
```

The WAF can now be reached from this server only, at `127.0.0.1:8081`. Visitors notice nothing yet.

## 2. Add the site

In the Console, **Sites → Add a site**:

| Step | What to enter |
| --- | --- |
| Domain | the first name in `server_name` or `ServerName` |
| Other names of this site | **all the other names**, with and without `www` as well. A name that is not listed is answered with 404 |
| Server | `host.docker.internal`, and the port of the application. An application in a container: [this is how](../../deployment/server/README.en.md#protect-your-first-site) |
| Kind of application | choose it if it is there: WordPress, Laravel, Next.js, Nextcloud, Moodle, API |
| Mode | **Watch first** |
| HTTPS | **No HTTPS**, for now. The old one still takes care of it |

The application has to listen on `0.0.0.0`, not only on `127.0.0.1`. **Without a firewall, that port is then open to the whole internet**, and people can
go around the WAF. With ufw, allow the networks of the WAF and nothing else. Put the port of your application in place of 3000:

```bash
for n in $(docker network inspect aerish_edge aerish_control -f '{{(index .IPAM.Config 0).Subnet}}'); do
  ufw allow from $n to any port 3000 proto tcp
done
```

Check from another computer: `curl -m 5 http://SERVER-ADDRESS:3000/` must not get an answer.

Open the site, **Address and server**, and press **Test**: the WAF has to reach the application.

**Set two limits to what you had, now.** Both count even while the WAF only watches:

- Uploads over 50 MB are refused (413). Is your `client_max_body_size` or `LimitRequestBody` higher? Fill in **Limits and bots → Largest upload (MB)**.
- The WAF waits 60 seconds for an answer of the application. Is your `proxy_read_timeout` or `ProxyTimeout` longer? Fill in **Address and server → Connection
  details → Wait for an answer (seconds)**.

<details>
<summary><b>NGINX or Apache itself serves the files or PHP</b></summary>

Move the contents to a second block on another port, without HTTPS. The WAF passes requests on to `host.docker.internal`, port `8082`.

```nginx
server {
    listen 8082;
    server_name www.example.com;
    set_real_ip_from 172.18.0.0/16;      # network of the WAF, from the command above; one line for each network
    real_ip_header X-Forwarded-For;
    root /var/www/site;
    # ... location, fastcgi_pass, rewrite and so on, as in the old block
}
```

In Apache: `Listen 8082`, `<VirtualHost *:8082>` with the old contents, and the module `remoteip` (Debian and Ubuntu: `a2enmod remoteip`):

```apache
RemoteIPHeader X-Forwarded-For
RemoteIPInternalProxy 172.18.0.0/16
```

- Port 8082 must not be open to the internet. Repeat the ufw command and the check above for this port.
- A PHP application learns from the header `X-Forwarded-Proto` that the visitor uses HTTPS. If yours only reads the variable `HTTPS`, add
  `fastcgi_param HTTPS on;` in NGINX, or `SetEnvIf X-Forwarded-Proto https HTTPS=on` in Apache.

</details>

## 3. Send the visitors through the WAF

**First tell the WAF who stands in front of it.** Without this all visitors seem to have one address, and the application thinks that they do not use
HTTPS: many applications then redirect without end.

```bash
G=$(docker network inspect aerish_edge aerish_control -f '{{(index .IPAM.Config 0).Gateway}}' | paste -sd, -)
sed -i "s/^HTTP_TRUSTED_PROXIES=.*/HTTP_TRUSTED_PROXIES=$G/" .env
grep HTTP_TRUSTED_PROXIES .env
./aerish start
```

The result is two addresses, for example `172.18.0.1,172.19.0.1`: this server, as the Docker networks see it.

**Then change the destination.** In the old block, the certificate and ModSecurity stay as they are.

**NGINX.** The `map` line goes outside `server`:

```nginx
map $http_upgrade $connection_upgrade { default upgrade; '' close; }
```

Inside `server`, replace `location /`. **Other `location` blocks, for example for `.php` or pictures, win over `location /` and do not go through the WAF.** Move
them to the server behind, or remove them. Only `/.well-known/acme-challenge/` of certbot stays:

```nginx
location / {
    proxy_pass http://127.0.0.1:8081;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;
}
```

```bash
nginx -t && nginx -s reload
```

**Apache.** Needs the modules `proxy`, `proxy_http` and `headers` (Debian and Ubuntu: `a2enmod proxy proxy_http headers`). Inside `<VirtualHost *:443>`,
in place of the old `ProxyPass`:

```apache
ProxyPreserveHost On
RequestHeader set X-Forwarded-Proto "https"
ProxyPass "/" "http://127.0.0.1:8081/"
ProxyPassReverse "/" "http://127.0.0.1:8081/"
```

```bash
apachectl configtest && apachectl graceful
```

Does the application use WebSocket? Add `upgrade=websocket` at the end of the `ProxyPass` line (Apache 2.4.47 or newer).

**Check.** Open the site as usual, sign in, and upload something. Then send a harmless example of an attack, from your own computer, not from the server:

```bash
curl -o /dev/null -w '%{http_code}\n' "https://www.example.com/?id=1%27%20OR%20%271%27=%271"
```

In the Console, page **Events**, it appears as **Recorded only**, and **From** shows your own address. Does it show one of the addresses from `.env`? Then the
header `X-Forwarded-For` above is missing. Is the answer 403? ModSecurity has refused it already and the WAF does not see it. Set ModSecurity to
`DetectionOnly` while you try this.

**It does not work?** Set `proxy_pass` or `ProxyPass` back to the old destination and reload. That is all.

## 4. Compare for some days

ModSecurity goes on blocking, and the WAF records what it let through. Once a day open **Events**, **Recorded only**: let ordinary visitors through with
**This was a mistake**, [this is how](false-positives.md#while-you-are-still-watching). Move [the other settings](#table-of-settings) as well.

## 5. Take over

Choose a quiet hour. The site cannot be reached for a few seconds.

Does your domain have a DNS record AAAA (IPv6)? First read the box below step 3. Without it, visitors over IPv6 do not get through.

1. **Certificate.** On the page of the site, **HTTPS and certificate**, choose **Your own certificate** and upload the current one, for example
   `fullchain.pem` and `privkey.pem`. Switch on **Move visitors to HTTPS**.
2. **`.env`:** set the ports back and empty the other two lines.

   ```bash
   WAF_BIND=
   WAF_HTTP_PORT=80
   WAF_HTTPS_PORT=443
   HTTP_TRUSTED_PROXIES=
   ```

   Do not leave `HTTP_TRUSTED_PROXIES` filled in, unless there is a CDN in front: an address in there is trusted to say who the visitor is.
3. **Free ports 80 and 443, then start the WAF there.**

   - You no longer need NGINX or Apache: `systemctl disable --now nginx`, or `apache2`, or `httpd`.
   - You still need it for the block on 8082: switch off all blocks with `listen 80` and `listen 443`, on Debian and Ubuntu by removing their links in
     `/etc/nginx/sites-enabled/`, then `nginx -t && nginx -s reload`. In Apache also switch off the lines `Listen 80` and `Listen 443`, then
     `apachectl configtest && systemctl restart apache2`.

   ```bash
   ss -ltnp | grep -E ':(80|443) '
   ./aerish start
   ```

   The first line must show nothing. If it does, first stop the program that it names. Does `./aerish start` fail because the port is in use? The site is
   down until you have freed the port and repeated it.

   > **With an AAAA record:** run `./aerish enable ipv6` in place of `./aerish start`, not before. It needs Docker 27 or newer. The Docker networks are made
   > anew and can get other numbers, so repeat the ufw command of step 2 and, if you have them, the lines `set_real_ip_from` or
   > `RemoteIPInternalProxy`. You do not want IPv6? Remove the AAAA record a day before.
4. **Check:**

   ```bash
   curl -I https://www.example.com/
   ```

   The answer is the usual one, without a certificate warning. Also open the sign-in page and upload a file.
5. **Block.** On the page of the site, **Attack protection**, choose **Block**, then **Save and apply**. Test it with **Summary → Deep security test**.

> **A certificate that you uploaded is not renewed by itself.** certbot with `--nginx` or `--apache` stops working too, because port 80 now belongs to
> the WAF. Upload the new one before the old one ends, or choose the
> [Automatic certificate](../../deployment/server/README.en.md#https): the uploaded one stays in use until 30 days before its end, then an automatic one
> takes its place. **HTTPS and certificate** shows the date, or why it will not happen. A site without any certificate shows visitors a warning until the
> automatic one arrives, one or two minutes.

## Going back

| Up to step | How |
| --- | --- |
| 3 and 4 | Set `proxy_pass` or `ProxyPass` back to the old destination, then reload |
| 5 | Fill in the three lines of `.env` from step 1 again, repeat the command for `HTTP_TRUSTED_PROXIES` from step 3, and run `./aerish start`. Then switch the old blocks of NGINX or Apache on again |

**Do not leave out `HTTP_TRUSTED_PROXIES`.** While **Move visitors to HTTPS** is on, browsers are redirected without end when that line is missing. Did you
switch IPv6 on? First run `./aerish disable ipv6`, then the ufw command of step 2.

Nothing in the WAF is lost, neither settings nor records. Remove `/root/nginx-old` and ModSecurity only after some weeks without trouble.

**The WAF on another server?** Then you do not need the side-by-side way. Install it there,
[try it with `curl --resolve`](../../deployment/server/README.en.md#try-it-before-the-dns-moves), lower the TTL a day before, then move the DNS. Back:
move the DNS again.

## Exceptions and SecRule

Find what you have:

```bash
grep -rnE '^[^#]*(SecRuleRemove|SecRuleUpdateTarget|ctl:rule)' /etc /usr/share/modsecurity-crs --include='*.conf' 2>/dev/null
```

Lines from `REQUEST-901`, `REQUEST-905`, `REQUEST-941` and `REQUEST-999-COMMON` belong to CRS itself. Ignore them.

**Do not move all of them.** Start without exceptions, watch, and make only those that really show up in **Events**. Exceptions for common applications
come with the kind of application you choose. One number is often not enough: other rules, among them the additional ones of Aerish (numbers 10xxx), can
notice the same thing. **This was a mistake** at the event collects all of them at once. If you are sure that you need one: page of the site,
**Attack protection → Exceptions → Add an exception**, then type the rule number.

| ModSecurity | Aerish WAF |
| --- | --- |
| `ctl:ruleRemoveTargetById=942100;ARGS:q` with `REQUEST_URI "@beginsWith /search"` | exception for rule 942100, **Page address** `/search`, "This address and below", one form field `q` |
| `SecRuleUpdateTargetById 942100 "!ARGS:q"` | the same, with an empty **Page address** |
| `ctl:ruleRemoveById=942100` for one page | exception for rule 942100, the whole page |
| `SecRuleRemoveById 942100` | exception **For the whole site** |
| `SecRuleRemoveByTag "attack-sqli"` | one of the **Attack types** switched off. Better not |
| `ctl:ruleEngine=Off` for one page address | **Your own rules → Pages that are not inspected** |
| `ctl:ruleEngine=Off` for one IP | there too: page address `/`, "This address and below", and the IP in **Only for these visitor addresses** |
| A `SecRule` of your own: IP, country, page address, parameter in the address, header, cookie, method | **Your own rules**, up to 8 conditions. Form fields cannot be a condition |

<details>
<summary>A long list? Use the API</summary>

Create one of the **API tokens** with the role Operator on the page **Users**. `SITE-ID` is in the address of the browser while the site is open, after
`/sites/`. One command for each place, with at most 50 rules:

```bash
read -rs AERISH_TOKEN   # paste the token, then Enter; this way it does not stay in the history of your shell
curl -X POST http://127.0.0.1:4000/api/sites/SITE-ID/exceptions \
  -H "Authorization: Bearer $AERISH_TOKEN" -H 'Content-Type: application/json' \
  -d '{"path":"/search","path_match":"prefix","param":"ARGS:q","rules":[942100,942190],"expires_at":null,"reason":"from ModSecurity"}'
```

The answer says how many were made, for example `"added":2`. Without `expires_at` an exception ends after 90 days; `null` means for good.
More in the [API reference](../19-console-api.md#2-api-console) (in Indonesian).

</details>

## Levels and thresholds

| What you had in CRS | Choose in Aerish WAF |
| --- | --- |
| paranoia level 1, threshold 5 (default of CRS) | **Standard**, a little stricter. That is why you watch first. **Basic** only for an old application that is disturbed too often |
| paranoia level 1, threshold 10 or more | **Basic** |
| paranoia level 2, threshold 5 | **Standard** |
| paranoia level 3 | **Strict**, with threshold 3 |
| paranoia level 4 | **Strict**. There is no level 4 |

You cannot set a threshold of your own. The CRS rules for answers of the application (*outbound*) only record, they do not block.
[What each level means](false-positives.md#how-strict).

## Table of settings

All of it is on the page of the site, unless it says otherwise. **Differences that can surprise you** are in bold.

| ModSecurity | Aerish WAF |
| --- | --- |
| `SecRuleEngine On`, `DetectionOnly`, `Off` | **Attack protection**: Block, Watch only, Off |
| `SecRequestBodyLimit` | **Limits and bots → Largest upload (MB)**. **50 MB by default**; ModSecurity 128 MB, or 12.5 MB in its sample file |
| `SecAuditLog` | **Events**, and **System → Log forwarding**. The contents of forms are not stored |

| NGINX | Apache | Aerish WAF |
| --- | --- | --- |
| `server_name` | `ServerName`, `ServerAlias` | Domain, **Other names of this site**. **`*.example.com` is one level only** and can only be another name. A name that is not listed is answered with 404 |
| `proxy_pass`, `upstream` | `ProxyPass`, `balancer://` | **Address and server → Server behind the WAF**, several if you like |
| `backup` | `status=+H` | tick Spare at that server |
| `proxy_set_header Host` | `ProxyPreserveHost` | **Connection details → Host name sent to the server**. The name of the site by default |
| `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Proto` | `RequestHeader` | always sent. Those that a visitor forged are removed |
| `proxy_read_timeout` | `ProxyTimeout` | **Connection details → Wait for an answer (seconds)**. 60 by default |
| `proxy_ssl_verify` | `SSLProxyVerify` | **Check the certificate of the server**. **On by default**, off in NGINX |
| `location /api { proxy_pass … }` | `ProxyPass "/api" …` | **Paths and sign-in → Add a path** |
| `auth_basic`, `auth_request` | `AuthType Basic` | **Paths and sign-in**: Names and passwords, or A sign-in service |
| `allow`, `deny` | `Require ip` | **Visitor access** |
| `client_max_body_size` | `LimitRequestBody` | **Limits and bots → Largest upload (MB)**. 50 MB by default; NGINX 1 MB; Apache 1 GB, no limit up to version 2.4.53 |
| `limit_req` | another module | **Limits and bots → Request limit**, or Limits for single pages. **What is above it gets 429**, nothing is delayed |
| `limit_conn` | another module | **Limits and bots → Open connections per address** |
| `ssl_certificate` | `SSLCertificateFile` | **HTTPS and certificate** |
| `ssl_protocols` | `SSLProtocol` | **Oldest TLS version**: 1.2 or 1.3 |
| `ssl_verify_client` | `SSLVerifyClient` | **Ask for a client certificate** |
| `return 301 https://…` | `Redirect` to HTTPS | **Move visitors to HTTPS** |
| `gzip` | `mod_deflate` | **Speed → Pack answers** |
| `proxy_cache` | `mod_cache` | **Speed → Keep answers in memory**. **Only answers that the application marks with `Cache-Control: public`**. Never mark personal pages like that |
| `add_header` for security | `Header set` | **Data and browser → Browser security headers** |
| `Upgrade` for WebSocket | `upgrade=websocket` | automatic |
| `root`, `fastcgi_pass`, `rewrite`, `error_page` | `DocumentRoot`, `RewriteRule`, `ErrorDocument` | not there. Leave them to the server behind |
| `stream`, `http3` | | not there |

**From ingress-nginx on Kubernetes?** The annotations it understands are in the
[Kubernetes guide](../../deployment/kubernetes/README.en.md#moving-from-ingress-nginx).

## What was tried, and what was not

Tried from the package in containers, with other port numbers: steps 1 to 5 and the way back, also with IPv6, with NGINX in front. Step 3 with Apache as
well. The visitor's address, the HTTPS mark and WebSocket reached the application, and attacks were recorded. Exceptions were tried in the Console and over
the API. Not tried: a real server with an installed ModSecurity, ufw, and the commands `systemctl` and `a2enmod`.
Names and defaults of the settings were looked up on 30 December 2026 in the documentation of
[NGINX](https://nginx.org/en/docs/), [Apache](https://httpd.apache.org/docs/2.4/mod/),
[ModSecurity](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-(v3.x)) and [CRS](https://coreruleset.org/docs/).
