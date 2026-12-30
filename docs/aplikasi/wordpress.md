# WordPress di belakang Aerish WAF

[English](../en/applications/wordpress.md) · [Aplikasi lain](../fitur.md#panduan-per-aplikasi)

Untuk WordPress dan WooCommerce. Aerish WAF sudah [terpasang](../../deployment/server/README.md) di server yang sama.

## 1. Jalankan WordPress di jaringan WAF

**Sudah punya WordPress?**

- Di Docker: tambahkan jaringan `aerish_edge` ke layanannya seperti di bawah, dan hapus `ports`-nya.
- Di luar Docker: lewati ke langkah 2, dan pakai `host.docker.internal` dengan portnya sebagai alamat server ([syaratnya](../../deployment/server/README.md#lindungi-situs-pertama)).
  Tutup port itu dari internet di firewall. Kalau tidak, orang bisa membuka WordPress tanpa melewati WAF.

Di folder baru, buat tiga berkas. `compose.yaml`:

```yaml
services:
  wordpress:
    image: wordpress:apache
    restart: unless-stopped
    environment:
      WORDPRESS_DB_HOST: db
      WORDPRESS_DB_NAME: wordpress
      WORDPRESS_DB_USER: wordpress
      WORDPRESS_DB_PASSWORD: ${DB_PASSWORD:?isi DB_PASSWORD di .env}
    volumes:
      - wordpress:/var/www/html
      - ./unggahan.ini:/usr/local/etc/php/conf.d/unggahan.ini:ro
    networks: [default, aerish_edge]   # tanpa "ports": pengunjung hanya bisa masuk lewat WAF
    depends_on: [db]
  db:
    image: mariadb:lts
    restart: unless-stopped
    environment:
      MARIADB_DATABASE: wordpress
      MARIADB_USER: wordpress
      MARIADB_PASSWORD: ${DB_PASSWORD:?isi DB_PASSWORD di .env}
      MARIADB_RANDOM_ROOT_PASSWORD: "1"
    volumes:
      - db:/var/lib/mysql

networks:
  aerish_edge:
    external: true                     # jaringan milik Aerish WAF

volumes:
  wordpress:
  db:
```

Kedua berkas lainnya, lalu jalankan:

```bash
(umask 077; echo "DB_PASSWORD=$(openssl rand -hex 24)" > .env)
printf 'upload_max_filesize = 48M\npost_max_size = 50M\n' > unggahan.ini
docker compose up -d
docker compose ps
```

Yang terlihat: `wordpress` dan `db` berstatus `Up`. Jalankan baris pertama sekali saja: database tetap memakai kata sandi yang lama. Simpan juga salinan `.env` di tempat aman.

## 2. Daftarkan situsnya

1. Di `deployment/server/.env` milik WAF, isi `APP_CONTAINERS=wordpress` (beberapa nama dipisah koma). Lalu di folder itu:

   ```bash
   ./aerish start
   ```

2. Di Console: **Situs**, **Tambah situs**.

   | Isian | Isi |
   | --- | --- |
   | Domain | `www.contoh.id`, dan `contoh.id` sebagai nama lain |
   | Server di belakang WAF | `http`, `wordpress`, port `80`. Tekan **Uji** |
   | Apa yang berjalan di situs ini? | **WordPress** |
   | Mulai dengan cara apa? | **Pantau dulu** |

3. Arahkan DNS domainnya ke server ini; Console menunjukkan isinya di langkah terakhir. Lalu nyalakan sertifikat, sekali untuk semua situs:

   ```bash
   ./aerish enable https email@contoh.id
   ```

   Di situsnya, **HTTPS dan sertifikat**: **Sertifikat otomatis**. Sesudah sertifikatnya datang, nyalakan **Alihkan pengunjung ke HTTPS**. [Selengkapnya](../../deployment/server/README.md#https)
4. Selesaikan pemasangan WordPress di `https://www.contoh.id` segera. Selama belum selesai, siapa pun yang membukanya lebih dulu bisa mengambil alih.
5. Pakai seperti biasa beberapa hari: menulis, mengunggah gambar, memesan barang. Periksa **Kejadian**, lalu ganti ke **Blokir**.

Preset WordPress mengatur ini, sekali saja saat situs dibuat:

- mencatat lebih dari 20 percobaan login per menit dari satu alamat di `/wp-login.php`, dan 20 panggilan ke `/xmlrpc.php`. Hanya mencatat, karena satu kantor sering memakai satu alamat;
- menutup `/wp-content/debug.log`;
- mengizinkan contoh perintah di isi tulisan dan halaman (aturan 932260, hanya isian `content`).

Situs yang sudah ada tidak ikut berubah. Tambahkan sendiri di **Batas dan bot**, **Akses pengunjung**, dan dari kejadian yang keliru.

## 3. HTTPS dan alamat pengunjung

**Image resmi `wordpress`: tidak ada yang perlu diatur.** Ia sudah membaca `X-Forwarded-Proto` dan mengambil alamat pengunjung dari `X-Forwarded-For`.

Pemasangan lain: tanpa ini halaman berputar terus (*too many redirects*). Tambahkan di `wp-config.php`, sebelum baris `/* That's all, stop editing!`
([dokumentasi WordPress](https://developer.wordpress.org/advanced-administration/security/https/)):

```php
define( 'FORCE_SSL_ADMIN', true );
if ( strpos( $_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '', 'https' ) !== false ) {
    $_SERVER['HTTPS'] = 'on';
}
```

Supaya komentar dan plugin keamanan melihat alamat pengunjung, bukan alamat WAF, nyalakan
[mod_remoteip](https://httpd.apache.org/docs/2.4/mod/mod_remoteip.html) (Apache) atau
[real_ip](https://nginx.org/en/docs/http/ngx_http_realip_module.html) (nginx) dengan header `X-Forwarded-For`.

## 4. Ukuran unggahan

Yang terkecil menang. WAF menerima 50 MB; ubah di **Batas dan bot**, **Unggahan terbesar (MB)**. PHP di image resmi hanya menerima 2 MB, karena itu
ada `unggahan.ini`. Naikkan keduanya, lalu `docker compose up -d --force-recreate wordpress`.

## 5. Yang tetap ditolak

Diperiksa 30 Desember 2026 dengan 63 permintaan wajar yang ditiru dari WordPress dan WooCommerce, tingkat Standar, mode Blokir, preset WordPress: 58 lolos, 5 ditolak.
Belum diuji dengan WordPress yang berjalan.

| Yang ditolak | Sebabnya | Yang bisa dilakukan |
| --- | --- | --- |
| Kode statistik atau `<script>` di dalam tulisan | Itu juga yang ditulis penyerang dengan akun editor curian | Pengecualian dari kejadiannya, 7 hari cukup untuk menyimpan |
| Gambar SVG di dalam tulisan | SVG bisa berisi skrip | Pakai PNG atau WebP, atau pengecualian |
| Menyimpan lewat page builder seperti Elementor | Satu isian berisi seluruh halaman, dan beberapa aturan sekaligus curiga | Pengecualian dari kejadiannya |
| Daftar penulis (`/wp-json/wp/v2/users`) | Orang asing memakainya untuk mencari nama login. Editor memakainya untuk pilihan Penulis | Pengecualian, atau biarkan |
| Komentar berisi `1=1` dan `--` | Bentuk injeksi SQL, di isian untuk orang asing | Biarkan |

**Membuat pengecualian:** **Kejadian**, buka kejadiannya, tekan **Ini keliru**. Cakupannya sudah sempit: satu halaman dan satu isian. Tertahan lagi? Aturan lain yang kena; tekan tombol yang sama di kejadian baru. Selengkapnya:
[salah blokir](../salah-blokir.md). Jangan matikan perlindungan untuk seluruh `/wp-admin`.

## 6. Kalau ada yang salah

| Gejala | Sebab |
| --- | --- |
| *Too many redirects* | Bagian 3 belum dipasang, atau alamat situs di WordPress masih `http://` |
| Browser memperingatkan soal sertifikat | Langkah 2.3. Sampai sertifikatnya datang, WAF memakai sertifikat sementara |
| 502 atau 504 | WAF tidak sampai ke `wordpress`. Tekan **Uji** di **Alamat dan server**, periksa `docker compose ps` |
| Console menolak nama `wordpress` | `APP_CONTAINERS` belum diisi, atau `./aerish start` belum dijalankan |
| 413 saat mengunggah | Bagian 4 |
| 403 dengan nomor kejadian | Cari nomor itu di **Kejadian** |

Berikutnya: [apa yang bisa dinyalakan](../fitur.md), misalnya menutup `/xmlrpc.php` dan PHP di folder unggahan.
