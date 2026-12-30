# Laravel behind Aerish WAF

[Bahasa Indonesia](../../aplikasi/laravel.md) · [Other applications](../features.md#guides-for-applications)

For Laravel 11 or newer, also with Livewire, Inertia and Filament. Aerish WAF is already [installed](../../../deployment/server/README.en.md) on the same server.

## 1. Run the application in the network of the WAF

The WAF speaks HTTP, not FastCGI. An image with only `php-fpm` needs nginx, Caddy or FrankenPHP inside the container.

`compose.yaml`, with a `Dockerfile` of your own that answers HTTP on port 8080:

```yaml
services:
  shop:
    build: .
    restart: unless-stopped
    environment:
      APP_ENV: production
      APP_DEBUG: "false"
      APP_KEY: ${APP_KEY:?set APP_KEY in .env}
      APP_URL: https://shop.example.com
      SESSION_SECURE_COOKIE: "true"
      DB_CONNECTION: mariadb
      DB_HOST: db
      DB_DATABASE: shop
      DB_USERNAME: shop
      DB_PASSWORD: ${DB_PASSWORD:?set DB_PASSWORD in .env}
    networks: [default, aerish_edge]   # no "ports": visitors can only come through the WAF
    depends_on: [db]
  db:
    image: mariadb:lts
    restart: unless-stopped
    environment:
      MARIADB_DATABASE: shop
      MARIADB_USER: shop
      MARIADB_PASSWORD: ${DB_PASSWORD:?set DB_PASSWORD in .env}
      MARIADB_RANDOM_ROOT_PASSWORD: "1"
    volumes:
      - db:/var/lib/mysql

networks:
  aerish_edge:
    external: true                     # the network of Aerish WAF

volumes:
  db:
```

`APP_KEY` and `DB_PASSWORD` are read from `.env` in the same folder. No key yet? `php artisan key:generate --show`.
Write `.env` into the file `.dockerignore`. Otherwise `COPY . .` in the `Dockerfile` stores the passwords inside the image.

```bash
docker compose up -d --build
docker compose ps
docker compose exec shop php artisan migrate --force
```

You should see `shop` and `db` with the state `Up`, then the list of migrations. *Connection refused*? The database is not ready yet; run the last command again half a minute later.

## 2. Trust the WAF as a proxy

Without this Laravel makes links with `http://`, and all visitors seem to have one address, so `throttle` locks everybody out at once.

Look up the address of the network of the WAF:

```bash
docker network inspect aerish_edge -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}'
```

Write it into `bootstrap/app.php` ([Laravel documentation](https://laravel.com/docs/requests#configuring-trusted-proxies)):

```php
->withMiddleware(function (Middleware $middleware): void {
    $middleware->trustProxies(at: ['172.20.0.0/16']);
})
```

Laravel 10 and older: set `$proxies` in `app/Http/Middleware/TrustProxies.php` to the same address.

## 3. Add the site

1. In `deployment/server/.env` of the WAF set `APP_CONTAINERS=shop` (several names with commas), then run `./aerish start` in that folder.
2. In the Console: **Sites**, **Add a site**. Domain `shop.example.com`, server `http`, `shop`, port `8080`, application **Laravel**, **Watch first**.
3. Point the DNS of the domain to this server and install a certificate: `./aerish enable https email@example.com`, then under **HTTPS and certificate** choose **Automatic certificate**. When the certificate is there, switch on
   **Move visitors to HTTPS**. [More about it](../../../deployment/server/README.en.md#https)
4. Under **Address and server**, **Connection details**, set **Page for the health check** to `/up`. Laravel has that page already.
5. Use it for some days, look at **Events**, then change to **Block**.

The preset for Laravel sets this, once, when the site is created: it records more than 20 sign-in attempts per minute from one address at `/login`, and closes `/.env` and everything below `/.git`.
Is your sign-in somewhere else, for example at `/admin/login`? Add it under **Limits and bots**, **Limit a page**.

## 4. Size of uploads

The smallest limit wins: the WAF 50 MB (**Limits and bots**, **Largest upload (MB)**), PHP `upload_max_filesize` (2 MB by default) and `post_max_size` (8 MB), and the rule `max:` in your validation.

## 5. What is still refused

Checked on 30 December 2026 with 47 honest requests modelled on Laravel, Livewire, Inertia and Trix: **none is refused** at the level Standard, so this preset has no exceptions.
Not yet tried with a running application.

At the level **Strict** 2 of 47 are refused: a list with a repeated parameter (`status[]=open&status[]=paid`) and a long text with many punctuation marks. Use Standard, or make an exception from the event:
[false positives](../false-positives.md).

Fields that accept HTML or code on purpose, for example an editor for administrators, can be stopped. Make an exception for that field only.

## 6. When something goes wrong

| What you see | Cause |
| --- | --- |
| Links and CSS files use `http://` | Part 2 |
| 419 *Page Expired* | `SESSION_SECURE_COOKIE` is on but the site was opened with `http://`. Switch on **Move visitors to HTTPS** |
| 429 from Laravel for everybody | Part 2 |
| 502 | `shop` does not answer HTTP on port 8080, or listens only on `127.0.0.1` |
| 403 with an event number | Search for that number under **Events** |

Next: [what you can switch on](../features.md), for example answers from memory for `/build/` (the files of Vite).
