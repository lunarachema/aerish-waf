# WordPress behind Aerish WAF

[Bahasa Indonesia](../../aplikasi/wordpress.md) · [Other applications](../features.md#guides-for-applications)

For WordPress and WooCommerce. Aerish WAF is already [installed](../../../deployment/server/README.en.md) on the same server.

## 1. Run WordPress in the network of the WAF

**Do you have a WordPress already?**

- In Docker: add the network `aerish_edge` to its service as below, and remove its `ports`.
- Outside of Docker: go to step 2, and use `host.docker.internal` with its port as the address of the server ([what it needs](../../../deployment/server/README.en.md#protect-your-first-site)).
  Close that port to the internet in the firewall. Otherwise people can open WordPress without going through the WAF.

Make three files in a new folder. `compose.yaml`:

```yaml
services:
  wordpress:
    image: wordpress:apache
    restart: unless-stopped
    environment:
      WORDPRESS_DB_HOST: db
      WORDPRESS_DB_NAME: wordpress
      WORDPRESS_DB_USER: wordpress
      WORDPRESS_DB_PASSWORD: ${DB_PASSWORD:?set DB_PASSWORD in .env}
    volumes:
      - wordpress:/var/www/html
      - ./uploads.ini:/usr/local/etc/php/conf.d/uploads.ini:ro
    networks: [default, aerish_edge]   # no "ports": visitors can only come through the WAF
    depends_on: [db]
  db:
    image: mariadb:lts
    restart: unless-stopped
    environment:
      MARIADB_DATABASE: wordpress
      MARIADB_USER: wordpress
      MARIADB_PASSWORD: ${DB_PASSWORD:?set DB_PASSWORD in .env}
      MARIADB_RANDOM_ROOT_PASSWORD: "1"
    volumes:
      - db:/var/lib/mysql

networks:
  aerish_edge:
    external: true                     # the network of Aerish WAF

volumes:
  wordpress:
  db:
```

The two other files, then start:

```bash
(umask 077; echo "DB_PASSWORD=$(openssl rand -hex 24)" > .env)
printf 'upload_max_filesize = 48M\npost_max_size = 50M\n' > uploads.ini
docker compose up -d
docker compose ps
```

You should see `wordpress` and `db` with the state `Up`. Run the first line only once: the database keeps the old password. Keep a copy of `.env` in a safe place too.

## 2. Add the site

1. In `deployment/server/.env` of the WAF set `APP_CONTAINERS=wordpress` (several names with commas). Then in that folder:

   ```bash
   ./aerish start
   ```

2. In the Console: **Sites**, **Add a site**.

   | Field | Value |
   | --- | --- |
   | Domain | `www.example.com`, and `example.com` as another name |
   | Server behind the WAF | `http`, `wordpress`, port `80`. Press **Test** |
   | What runs on this site? | **WordPress** |
   | How should it start? | **Watch first** |

3. Point the DNS of the domain to this server; the Console shows the record in its last step. Then switch certificates on, once for all sites:

   ```bash
   ./aerish enable https email@example.com
   ```

   On the site, **HTTPS and certificate**: **Automatic certificate**. When the certificate is there, switch on **Move visitors to HTTPS**. [More about it](../../../deployment/server/README.en.md#https)
4. Finish the installation of WordPress at `https://www.example.com` at once. Until then, whoever opens it first can take it over.
5. Use it for some days as usual: write, upload pictures, place an order. Look at **Events**, then change to **Block**.

The preset for WordPress sets this, once, when the site is created:

- it records more than 20 sign-in attempts per minute from one address at `/wp-login.php`, and 20 calls of `/xmlrpc.php`. It only records, because an office often shares one address;
- it closes `/wp-content/debug.log`;
- it allows samples of commands in the text of posts and pages (rule 932260, only the field `content`).

Sites that exist already do not change. Add it yourself under **Limits and bots**, **Visitor access**, and from events that were a mistake.

## 3. HTTPS and the address of the visitor

**The official image `wordpress` needs nothing.** It already reads `X-Forwarded-Proto` and takes the address of the visitor from `X-Forwarded-For`.

Other installations: without this the page turns in circles (*too many redirects*). Add it to `wp-config.php`, above the line `/* That's all, stop editing!`
([WordPress documentation](https://developer.wordpress.org/advanced-administration/security/https/)):

```php
define( 'FORCE_SSL_ADMIN', true );
if ( strpos( $_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '', 'https' ) !== false ) {
    $_SERVER['HTTPS'] = 'on';
}
```

For comments and security plugins to see the address of the visitor and not that of the WAF, use
[mod_remoteip](https://httpd.apache.org/docs/2.4/mod/mod_remoteip.html) (Apache) or
[real_ip](https://nginx.org/en/docs/http/ngx_http_realip_module.html) (nginx) with the header `X-Forwarded-For`.

## 4. Size of uploads

The smallest limit wins. The WAF takes 50 MB; change it under **Limits and bots**, **Largest upload (MB)**. PHP in the official image takes only 2 MB, that is
what `uploads.ini` is for. Raise both, then `docker compose up -d --force-recreate wordpress`.

## 5. What is still refused

Checked on 30 December 2026 with 63 honest requests modelled on WordPress and WooCommerce, level Standard, mode Block, preset WordPress: 58 pass, 5 are refused.
Not yet tried with a running WordPress.

| What is refused | Why | What you can do |
| --- | --- | --- |
| Code of a statistics service or `<script>` inside a post | An attacker with the stolen account of an editor writes the same | An exception made from the event; 7 days are enough to save it |
| An SVG drawing inside a post | SVG can hold scripts | Use PNG or WebP, or an exception |
| Saving with a page builder such as Elementor | One field holds the whole page, and several rules get suspicious at once | An exception made from the event |
| The list of authors (`/wp-json/wp/v2/users`) | Strangers use it to find sign-in names. The editor uses it for the choice of the author | An exception, or leave it |
| A comment with `1=1` and `--` | The shape of an SQL injection, in a field for strangers | Leave it |

**Make an exception:** **Events**, open the event, press **This was a mistake**. It is narrow from the start: one page and one field. Stopped again? Another rule noticed it; press the same button in the new event. More:
[false positives](../false-positives.md). Do not switch the protection off for all of `/wp-admin`.

## 6. When something goes wrong

| What you see | Cause |
| --- | --- |
| *Too many redirects* | Part 3 is missing, or the address of the site in WordPress is still `http://` |
| The browser warns about the certificate | Step 2.3. Until the certificate arrives, the WAF uses a temporary one |
| 502 or 504 | The WAF does not reach `wordpress`. Press **Test** under **Address and server**, look at `docker compose ps` |
| The Console refuses the name `wordpress` | `APP_CONTAINERS` is not set, or `./aerish start` was not run |
| 413 when uploading | Part 4 |
| 403 with an event number | Search for that number under **Events** |

Next: [what you can switch on](../features.md), for example closing `/xmlrpc.php` and PHP in the upload folder.
