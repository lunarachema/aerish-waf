# Nextcloud di belakang Aerish WAF

[English](../en/applications/nextcloud.md) · [Aplikasi lain](../fitur.md#panduan-per-aplikasi)

Untuk berkas, kalender, dan kontak, juga lewat aplikasi Nextcloud di komputer dan ponsel. Aerish WAF sudah
[terpasang](../../deployment/server/README.md) di server yang sama.

**Baca dulu:** dalam mode Blokir, berkas yang isinya kode program (`.php`, `.sh`, `.html`, `.js`, `.sql`) **biasanya ditolak**. WAF tidak bisa membedakannya dari serangan.
Kalau Nextcloud Anda dipakai menyimpan kode, tetaplah di mode **Hanya pantau**. [Selengkapnya](#5-yang-tetap-ditolak).

## 1. Jalankan Nextcloud di jaringan WAF

Sudah punya Nextcloud di Docker? Tambahkan jaringan `aerish_edge` dan isi `environment` seperti di bawah ke layanannya, dan hapus `ports`-nya.

Lihat dulu alamat jaringan WAF:

```bash
docker network inspect aerish_edge -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}'
```

Yang terlihat misalnya `172.20.0.0/16`. Di folder baru, buat `.env` dengan alamat itu:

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
      MYSQL_PASSWORD: ${DB_PASSWORD:?isi DB_PASSWORD di .env}
      REDIS_HOST: redis
      OVERWRITEPROTOCOL: https
      OVERWRITECLIURL: https://cloud.contoh.id
      APACHE_DISABLE_REWRITE_IP: "1"
      TRUSTED_PROXIES: ${WAF_SUBNET:?isi WAF_SUBNET di .env}
      PHP_UPLOAD_LIMIT: 1G
    volumes:
      - nextcloud:/var/www/html
    networks: [default, aerish_edge]   # tanpa "ports": pengunjung hanya bisa masuk lewat WAF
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
      MARIADB_PASSWORD: ${DB_PASSWORD:?isi DB_PASSWORD di .env}
      MARIADB_RANDOM_ROOT_PASSWORD: "1"
    volumes:
      - db:/var/lib/mysql
  redis:
    image: redis:alpine
    restart: unless-stopped

networks:
  aerish_edge:
    external: true                     # jaringan milik Aerish WAF

volumes:
  nextcloud:
  db:
```

```bash
docker compose up -d
docker compose ps
```

Yang terlihat: empat baris berstatus `Up`. Baris `DB_PASSWORD` dijalankan sekali saja: database tetap memakai kata sandi yang lama.

## 2. Daftarkan situsnya

1. Di `deployment/server/.env` milik WAF, isi `APP_CONTAINERS=nextcloud` (beberapa nama dipisah koma), lalu jalankan `./aerish start` di folder itu.
2. Di Console: **Situs**, **Tambah situs**. Domain `cloud.contoh.id`, server `http`, `nextcloud`, port `80`, aplikasi **Nextcloud**, **Pantau dulu**.
3. Arahkan DNS domainnya ke server ini dan pasang sertifikat: `./aerish enable https email@contoh.id`, lalu di **HTTPS dan sertifikat** pilih **Sertifikat otomatis**. Sesudah sertifikatnya datang, nyalakan
   **Alihkan pengunjung ke HTTPS**. [Selengkapnya](../../deployment/server/README.md#https). Tanpa sertifikat yang sah, aplikasi Nextcloud memberi peringatan di setiap perangkat.
4. Buka `https://cloud.contoh.id` dan buat akun admin segera, sebelum orang lain melakukannya.
5. Di **Alamat dan server**, **Rincian koneksi**, isi **Tunggu jawaban (detik)** dengan `600`. Berkas besar digabungkan di akhir unggahan, dan itu bisa lebih lama dari 60 detik.
6. Hubungkan aplikasi di komputer dan ponsel, pakai beberapa hari, periksa **Kejadian**, lalu pilih mode.

Preset Nextcloud mengatur ini, sekali saja saat situs dibuat: metode WebDAV, unggahan sampai 1 GB, mencatat lebih dari 20 percobaan login per menit dari satu alamat, menutup `/data` dan `/config`, dan
membolehkan nama seperti `.key` (Keynote), `.log`, `.db`, dan `.ini` untuk berkas dan tautan publik. Isi berkas tetap diperiksa.

**Situs yang sudah ada** tidak ikut berubah. Tanpa metode WebDAV, sinkronisasi ditolak dengan 403. Atur ini di halaman situsnya:

1. **API**, **Metode permintaan yang tidak umum**: centang semuanya. `MKCALENDAR` dipakai untuk membuat kalender baru.
2. **Batas dan bot**, **Unggahan terbesar (MB)**: isi `1024`.
3. **Perlindungan serangan**, **Pengecualian**, **Tambah pengecualian**: di **Apa yang keliru dihentikan?** cari `920440` dan centang hasilnya, isi alamat halaman `/remote.php/dav/files/`, pilih **Alamat ini dan semua di bawahnya**, tekan **Selesai**.
   Anda membagikan berkas lewat tautan publik? Buat satu lagi untuk `/public.php/dav/files/` dan satu untuk `/s/`.
4. **Simpan dan terapkan**.

## 3. HTTPS dan alamat pengunjung

Pada compose di atas sudah diatur. Untuk pemasangan lain, isinya sama di `config/config.php`
([dokumentasi Nextcloud](https://docs.nextcloud.com/server/latest/admin_manual/configuration_server/reverse_proxy_configuration.html)):

```php
'trusted_domains'   => ['cloud.contoh.id'],
'trusted_proxies'   => ['172.20.0.0/16'],
'overwriteprotocol' => 'https',
'overwrite.cli.url' => 'https://cloud.contoh.id',
```

Pakai alamat jaringan, bukan nama kontainer: Nextcloud tidak mencari alamat dari nama. Tanpa `trusted_proxies`, semua pengunjung tampak sebagai satu alamat, dan salah sandi satu orang memperlambat login semua orang.

## 4. Ukuran unggahan

Aplikasi Nextcloud dan halamannya mengirim berkas besar dalam potongan, bawaannya 100 MB
([dokumentasi](https://docs.nextcloud.com/server/latest/admin_manual/configuration_files/big_file_upload_configuration.html)), jadi 1 GB di WAF cukup juga untuk berkas yang jauh
lebih besar. Batas WAF: **Batas dan bot**, **Unggahan terbesar (MB)**. Batas di Nextcloud: `PHP_UPLOAD_LIMIT`.

## 5. Yang tetap ditolak

Diperiksa 30 Desember 2026 dengan 73 permintaan wajar yang ditiru dari halaman web, aplikasi komputer, dan aplikasi ponsel, tingkat Standar, mode Blokir, preset Nextcloud: 65 lolos, 8 ditolak.
Belum diuji dengan Nextcloud yang berjalan.

| Yang ditolak | Sebabnya |
| --- | --- |
| Menyimpan `.php`, `.sh`, `.html`, `.js`, `.sql`; berkas pendek kadang lolos | Isinya kode program, sama dengan yang dikirim penyerang |
| Catatan `.md` atau `.txt` yang penuh contoh perintah atau SQL | Sama |
| Nama yang diawali titik, misalnya `.gitignore`, dan nama seperti `web.config` atau yang berakhiran `.env`, `.pass`, `.pwd` | Nama seperti itu biasanya pengaturan atau kata sandi server |

Foto, video, PDF, dokumen kantor, kalender, dan kontak lolos.

Nama seperti `.key`, `.log`, `.ini`, `.conf`, `.db`, `.dat`, `.bak`, dan `.old` hanya lolos di tempat Nextcloud menyimpan atau membagikan berkas. Di tempat lain tetap ditolak, karena di situs biasa itu berkas server yang tidak boleh diunduh.
Situsnya dibuat dengan versi lama, atau tanpa preset? Berarti langkah 3 di "Situs yang sudah ada" (bagian 2) belum dikerjakan.

- **Jangan** mematikan pemeriksaan untuk `/remote.php/dav`. Lewat path itu semua berkas dan kata sandi aplikasi melintas.
- Untuk satu orang yang menyimpan kode: kemas dalam `.zip` dulu, atau pakai mode **Hanya pantau** untuk situs ini.
- Kejadian lain yang keliru: [salah blokir](../salah-blokir.md).

## 6. Kalau ada yang salah

| Gejala | Sebab |
| --- | --- |
| Sinkronisasi gagal dengan 403 | Metode WebDAV belum diizinkan (bagian 2), atau berkasnya termasuk bagian 5. **Kejadian** menyebut yang mana |
| *Access through untrusted domain* | Nextcloud dipasang dengan domain lain. Tambahkan yang ini: `docker compose exec -u www-data nextcloud php occ config:system:set trusted_domains 1 --value=cloud.contoh.id` |
| Aplikasi di ponsel berhenti di halaman login | `OVERWRITEPROTOCOL` belum `https` |
| 504 di akhir unggahan besar | Langkah 2.5 |
| Kalender tidak ditemukan otomatis | Isi alamat lengkap di aplikasinya: `https://cloud.contoh.id/remote.php/dav` |

Berikutnya: [apa yang bisa dinyalakan](../fitur.md). Simpanan jawaban tidak berguna untuk berkas Nextcloud, karena semuanya milik satu orang.
