# Laravel di belakang Aerish WAF

[English](../en/applications/laravel.md) · [Aplikasi lain](../fitur.md#panduan-per-aplikasi)

Untuk Laravel 11 atau lebih baru, juga dengan Livewire, Inertia, dan Filament. Aerish WAF sudah [terpasang](../../deployment/server/README.md) di server yang sama.

## 1. Jalankan aplikasi di jaringan WAF

WAF berbicara HTTP, bukan FastCGI. Image yang hanya berisi `php-fpm` perlu nginx, Caddy, atau FrankenPHP di dalam kontainernya.

`compose.yaml`, dengan `Dockerfile` Anda sendiri yang menjawab HTTP di port 8080:

```yaml
services:
  toko:
    build: .
    restart: unless-stopped
    environment:
      APP_ENV: production
      APP_DEBUG: "false"
      APP_KEY: ${APP_KEY:?isi APP_KEY di .env}
      APP_URL: https://toko.contoh.id
      SESSION_SECURE_COOKIE: "true"
      DB_CONNECTION: mariadb
      DB_HOST: db
      DB_DATABASE: toko
      DB_USERNAME: toko
      DB_PASSWORD: ${DB_PASSWORD:?isi DB_PASSWORD di .env}
    networks: [default, aerish_edge]   # tanpa "ports": pengunjung hanya bisa masuk lewat WAF
    depends_on: [db]
  db:
    image: mariadb:lts
    restart: unless-stopped
    environment:
      MARIADB_DATABASE: toko
      MARIADB_USER: toko
      MARIADB_PASSWORD: ${DB_PASSWORD:?isi DB_PASSWORD di .env}
      MARIADB_RANDOM_ROOT_PASSWORD: "1"
    volumes:
      - db:/var/lib/mysql

networks:
  aerish_edge:
    external: true                     # jaringan milik Aerish WAF

volumes:
  db:
```

`APP_KEY` dan `DB_PASSWORD` dibaca dari `.env` di folder yang sama. Belum punya kunci? `php artisan key:generate --show`.
Tulis `.env` di berkas `.dockerignore`. Kalau tidak, `COPY . .` di `Dockerfile` ikut menyimpan kata sandinya di dalam image.

```bash
docker compose up -d --build
docker compose ps
docker compose exec toko php artisan migrate --force
```

Yang terlihat: `toko` dan `db` berstatus `Up`, lalu daftar migrasi. Muncul *Connection refused*? Database masih disiapkan; ulangi perintah terakhir setengah menit kemudian.

## 2. Percayai WAF sebagai proxy

Tanpa ini Laravel membuat tautan `http://`, dan semua pengunjung tampak sebagai satu alamat, jadi `throttle` mengunci semua orang sekaligus.

Lihat alamat jaringan WAF:

```bash
docker network inspect aerish_edge -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}'
```

Tulis di `bootstrap/app.php` ([dokumentasi Laravel](https://laravel.com/docs/requests#configuring-trusted-proxies)):

```php
->withMiddleware(function (Middleware $middleware): void {
    $middleware->trustProxies(at: ['172.20.0.0/16']);
})
```

Laravel 10 ke bawah: isi `$proxies` di `app/Http/Middleware/TrustProxies.php` dengan alamat yang sama.

## 3. Daftarkan situsnya

1. Di `deployment/server/.env` milik WAF, isi `APP_CONTAINERS=toko` (beberapa nama dipisah koma), lalu jalankan `./aerish start` di folder itu.
2. Di Console: **Situs**, **Tambah situs**. Domain `toko.contoh.id`, server `http`, `toko`, port `8080`, aplikasi **Laravel**, **Pantau dulu**.
3. Arahkan DNS domainnya ke server ini dan pasang sertifikat: `./aerish enable https email@contoh.id`, lalu di **HTTPS dan sertifikat** pilih **Sertifikat otomatis**. Sesudah sertifikatnya datang, nyalakan
   **Alihkan pengunjung ke HTTPS**. [Selengkapnya](../../deployment/server/README.md#https)
4. Di **Alamat dan server**, **Rincian koneksi**, isi **Halaman untuk pemeriksaan kesehatan** dengan `/up`. Halaman itu sudah ada di Laravel.
5. Pakai beberapa hari, periksa **Kejadian**, lalu ganti ke **Blokir**.

Preset Laravel mengatur ini, sekali saja saat situs dibuat: mencatat lebih dari 20 percobaan login per menit dari satu alamat di `/login`, dan menutup `/.env` serta semua di bawah `/.git`.
Login Anda di alamat lain, misalnya `/admin/login`? Tambahkan di **Batas dan bot**, **Batasi halaman**.

## 4. Ukuran unggahan

Yang terkecil menang: WAF 50 MB (**Batas dan bot**, **Unggahan terbesar (MB)**), PHP `upload_max_filesize` (bawaan 2 MB) dan `post_max_size` (8 MB), dan aturan `max:` di validasi Anda.

## 5. Yang tetap ditolak

Diperiksa 30 Desember 2026 dengan 47 permintaan wajar yang ditiru dari Laravel, Livewire, Inertia, dan Trix: **tidak ada yang ditolak** di tingkat Standar, jadi preset ini tanpa pengecualian.
Belum diuji dengan aplikasi yang berjalan.

Di tingkat **Ketat** 2 dari 47 ditolak: daftar dengan parameter berulang (`status[]=open&status[]=paid`) dan teks panjang dengan banyak tanda baca. Pakai Standar, atau buat pengecualian dari kejadiannya:
[salah blokir](../salah-blokir.md).

Isian yang memang menerima HTML atau kode, misalnya editor untuk admin, bisa tertahan. Buat pengecualian untuk isian itu saja.

## 6. Kalau ada yang salah

| Gejala | Sebab |
| --- | --- |
| Tautan dan berkas CSS memakai `http://` | Bagian 2 |
| 419 *Page Expired* | `SESSION_SECURE_COOKIE` menyala tetapi situs dibuka lewat `http://`. Nyalakan **Alihkan pengunjung ke HTTPS** |
| 429 dari Laravel untuk semua orang | Bagian 2 |
| 502 | `toko` tidak menjawab HTTP di port 8080, atau hanya mendengarkan di `127.0.0.1` |
| 403 dengan nomor kejadian | Cari nomor itu di **Kejadian** |

Berikutnya: [apa yang bisa dinyalakan](../fitur.md), misalnya simpanan untuk `/build/` (berkas Vite).
