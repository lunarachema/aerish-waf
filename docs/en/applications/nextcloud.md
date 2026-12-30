# Nextcloud behind Aerish WAF

[Bahasa Indonesia](../../aplikasi/nextcloud.md) · [Other applications](../features.md#guides-for-applications)

For files, calendars and contacts, also with the apps of Nextcloud for computers and phones. Aerish WAF is already
[installed](../../../deployment/server/README.en.md) on the same server.

**Read this first:** in the mode Block, files that contain program code (`.php`, `.sh`, `.html`, `.js`, `.sql`) are **usually refused**. The WAF cannot tell them from an attack.
If you keep code in your Nextcloud, stay with **Watch only**. [More about it](#5-what-is-still-refused).

## 1. Run Nextcloud in the network of the WAF

Do you have a Nextcloud in Docker already? Add the network `aerish_edge` and what is under `environment` below to its service, and remove its `ports`.

First look up the address of the network of the WAF:

```bash
docker network inspect aerish_edge -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}'
```

You see for example `172.20.0.0/16`. In a new folder, make `.env` with that address:

```bash
(umask 077; echo "DB_PASSWORD=$(openssl rand -hex 24)" > .env)
echo "WAF_SUBNET=172.20.0.0/16" >> .env
```

`compose.yaml`:

```yaml
services:
  nextcloud:
    image: nextcloud:apache
    restart: unless-stopped
    environment: &nextcloud
      MYSQL_HOST: db
      MYSQL_DATABASE: nextcloud
      MYSQL_USER: nextcloud
      MYSQL_PASSWORD: ${DB_PASSWORD:?set DB_PASSWORD in .env}
      REDIS_HOST: redis
      OVERWRITEPROTOCOL: https
      OVERWRITECLIURL: https://cloud.example.com
      APACHE_DISABLE_REWRITE_IP: "1"
      TRUSTED_PROXIES: ${WAF_SUBNET:?set WAF_SUBNET in .env}
      PHP_UPLOAD_LIMIT: 1G
    volumes:
      - nextcloud:/var/www/html
    networks: [default, aerish_edge]   # no "ports": visitors can only come through the WAF
    depends_on: [db, redis]
  cron:
    image: nextcloud:apache
    restart: unless-stopped
    entrypoint: /cron.sh
    environment: *nextcloud
    volumes:
      - nextcloud:/var/www/html
    depends_on: [db, redis]
  db:
    image: mariadb:lts
    restart: unless-stopped
    command: --transaction-isolation=READ-COMMITTED
    environment:
      MARIADB_DATABASE: nextcloud
      MARIADB_USER: nextcloud
      MARIADB_PASSWORD: ${DB_PASSWORD:?set DB_PASSWORD in .env}
      MARIADB_RANDOM_ROOT_PASSWORD: "1"
    volumes:
      - db:/var/lib/mysql
  redis:
    image: redis:alpine
    restart: unless-stopped

networks:
  aerish_edge:
    external: true                     # the network of Aerish WAF

volumes:
  nextcloud:
  db:
```

```bash
docker compose up -d
docker compose ps
```

You should see four lines with the state `Up`. Run the line with `DB_PASSWORD` only once: the database keeps the old password.

## 2. Add the site

1. In `deployment/server/.env` of the WAF set `APP_CONTAINERS=nextcloud` (several names with commas), then run `./aerish start` in that folder.
2. In the Console: **Sites**, **Add a site**. Domain `cloud.example.com`, server `http`, `nextcloud`, port `80`, application **Nextcloud**, **Watch first**.
3. Point the DNS of the domain to this server and install a certificate: `./aerish enable https email@example.com`, then under **HTTPS and certificate** choose **Automatic certificate**. When the certificate is there, switch on
   **Move visitors to HTTPS**. [More about it](../../../deployment/server/README.en.md#https). Without a valid certificate the apps of Nextcloud warn on every device.
4. Open `https://cloud.example.com` and make the admin account at once, before somebody else does.
5. Under **Address and server**, **Connection details**, set **Wait for an answer (seconds)** to `600`. Large files are put together at the end of the upload, and that can take longer than 60 seconds.
6. Connect the apps on computers and phones, use them for some days, look at **Events**, then choose the mode.

The preset for Nextcloud sets this, once, when the site is created: the methods of WebDAV, uploads up to 1 GB, a record of more than 20 sign-in attempts per minute from one address, `/data` and `/config` are closed, and
files and public links may have names such as `.key` (Keynote), `.log`, `.db` and `.ini`. What is in the files is still inspected.

**Sites that exist already** do not change. Without the methods of WebDAV the synchronisation is refused with 403. Set this on the page of the site:

1. **API**, **Unusual request methods**: tick all of them. `MKCALENDAR` is for new calendars.
2. **Limits and bots**, **Largest upload (MB)**: enter `1024`.
3. **Attack protection**, **Exceptions**, **Add an exception**: under **What was stopped by mistake?** search for `920440` and tick the result, enter the page address `/remote.php/dav/files/`, choose **This address and below**, press **Done**.
   Do you share files with public links? Make one more for `/public.php/dav/files/` and one for `/s/`.
4. **Save and apply**.

## 3. HTTPS and the address of the visitor

The compose file above does it. In other installations the same goes into `config/config.php`
([Nextcloud documentation](https://docs.nextcloud.com/server/latest/admin_manual/configuration_server/reverse_proxy_configuration.html)):

```php
'trusted_domains'   => ['cloud.example.com'],
'trusted_proxies'   => ['172.20.0.0/16'],
'overwriteprotocol' => 'https',
'overwrite.cli.url' => 'https://cloud.example.com',
```

Write the address of the network and not the name of a container: Nextcloud does not look up names. Without `trusted_proxies` all visitors seem to have one address, and one person's wrong password slows down the sign-in for everybody.

## 4. Size of uploads

The apps and the pages of Nextcloud send large files in pieces, 100 MB each by default
([documentation](https://docs.nextcloud.com/server/latest/admin_manual/configuration_files/big_file_upload_configuration.html)), so 1 GB in the WAF is enough for files that are much
larger. The limit of the WAF: **Limits and bots**, **Largest upload (MB)**. The limit of Nextcloud: `PHP_UPLOAD_LIMIT`.

## 5. What is still refused

Checked on 30 December 2026 with 73 honest requests modelled on the web pages, the desktop app and the phone apps, level Standard, mode Block, preset Nextcloud: 65 pass, 8 are refused.
Not yet tried with a running Nextcloud.

| What is refused | Why |
| --- | --- |
| Storing `.php`, `.sh`, `.html`, `.js`, `.sql`; short files sometimes pass | They contain program code, the same that an attacker sends |
| Notes in `.md` or `.txt` full of sample commands or SQL | The same |
| Names that begin with a dot, for example `.gitignore`, and names such as `web.config` or with `.env`, `.pass`, `.pwd` at the end | Such names are usually settings or passwords of a server |

Photos, films, PDF, office documents, calendars and contacts pass.

Names such as `.key`, `.log`, `.ini`, `.conf`, `.db`, `.dat`, `.bak` and `.old` pass only where Nextcloud keeps or shares files. Elsewhere they stay refused, because on an ordinary site they are files of the server that nobody should download.
Was the site created with an older version, or without the preset? Then step 3 under "Sites that exist already" (part 2) is still missing.

- **Do not** switch the inspection off for `/remote.php/dav`. All files and the passwords of the apps go through that path.
- For the one person who stores code: put it into a `.zip` first, or use **Watch only** for this site.
- Other events that were a mistake: [false positives](../false-positives.md).

## 6. When something goes wrong

| What you see | Cause |
| --- | --- |
| The synchronisation fails with 403 | The methods of WebDAV are not allowed (part 2), or the file belongs to part 5. **Events** says which |
| *Access through untrusted domain* | Nextcloud was installed with another domain. Add this one: `docker compose exec -u www-data nextcloud php occ config:system:set trusted_domains 1 --value=cloud.example.com` |
| The phone app stops at the sign-in page | `OVERWRITEPROTOCOL` is not `https` |
| 504 at the end of a large upload | Step 2.5 |
| The calendar is not found by itself | Enter the full address in the app: `https://cloud.example.com/remote.php/dav` |

Next: [what you can switch on](../features.md). Answers from memory are of no use for the files of Nextcloud, because each belongs to one person.
