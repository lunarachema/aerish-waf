# Memasang Aerish WAF di satu server

[English](README.en.md) · [Yang perlu disiapkan](../../docs/kebutuhan.md) · [Naik versi](../../docs/naik-versi.md) · [Pengunjung salah blokir](../../docs/salah-blokir.md)

Panduan ini untuk satu server Linux dengan Docker. Pengunjung masuk ke mesin WAF, diperiksa, lalu diteruskan ke aplikasi Anda. Semua
diatur lewat Console di browser.

**Isi:** [Pasang](#pasang) · [Buka Console](#buka-console) · [Situs pertama](#lindungi-situs-pertama) ·
[Coba sebelum DNS pindah](#coba-sebelum-dns-pindah) · [HTTPS](#https) · [Cadangan](#cadangan) · [Memperbarui](#memperbarui-dan-kembali) ·
[Kalau ada yang tidak jalan](#kalau-ada-yang-tidak-jalan) · [Perintah](#semua-perintah) · [Tambahan](#tambahan) · [Pengaturan](#semua-pengaturan)

**Yang diperlukan:** Linux 64-bit (x86_64 atau ARM64), Docker dengan Compose, RAM 2 GB (3 GB dengan grafik lalu lintas), disk kosong
10 GB, port 80 dan 443 kosong. Docker: ikuti [petunjuk resminya](https://docs.docker.com/engine/install/), Compose ikut terpasang.

Semua perintah di bawah dijalankan sebagai root. Mulai dengan `sudo -i`.

## Pasang

### Dengan paket rilis (disarankan)

Paket berisi program jadi. Server tidak membangun apa pun, dan pemasangannya tidak perlu internet.

1. Ambil paket. Untuk server ARM (`uname -m` menjawab `aarch64`), ganti `amd64` dengan `arm64`:

   ```bash
   VERSI=0.1.0-rc.2
   PAKET=aerish-waf-$VERSI-linux-amd64.tar.gz
   curl -fLO https://github.com/lunarachema/aerish-waf/releases/download/v$VERSI/$PAKET
   curl -fLO https://github.com/lunarachema/aerish-waf/releases/download/v$VERSI/SHA256SUMS
   ```

2. Periksa apakah berkasnya utuh. Jawabannya harus berakhir dengan `OK`:

   ```bash
   sha256sum -c SHA256SUMS --ignore-missing
   ```

   Untuk memastikan paket itu benar dibuat oleh repo ini, pakai [GitHub CLI](https://cli.github.com), boleh di komputer lain,
   sesudah `gh auth login`:

   ```bash
   gh attestation verify $PAKET --repo lunarachema/aerish-waf
   ```

3. Buka paketnya, lalu pasang:

   ```bash
   mkdir -p /opt/aerish-waf
   tar -xzf $PAKET -C /opt/aerish-waf --strip-components=1
   cd /opt/aerish-waf/deployment/server
   ./aerish install
   ```

Perintah terakhir memeriksa server, membuat kunci rahasia, dan menyalakan semuanya. Di akhir Anda melihat:

```
Aerish WAF berjalan.
  Console : http://127.0.0.1:4000
  Masuk   : pengguna admin, kata sandi sekali pakai ...
            Anda diminta menggantinya saat pertama masuk.
```

Kalau `curl` menjawab 404, paket untuk versi itu belum ada di
[halaman rilis](https://github.com/lunarachema/aerish-waf/releases). Pakai cara berikut.

### Dari kode sumber

Program dibangun di server Anda. Perlu internet, Docker Buildx 0.17 atau lebih baru, dan RAM kosong sekitar 700 MB. Di server 2 GB yang
sudah ramai, tambahkan swap dulu.

```bash
git clone https://github.com/lunarachema/aerish-waf.git /opt/aerish-waf
cd /opt/aerish-waf/deployment/server
./aerish install
```

Ini keadaan terbaru, yang bisa berisi pekerjaan yang belum selesai. Untuk versi rilis, jalankan `git checkout v0.1.0-rc.2` di folder itu sebelum memasang.

Buildx ikut terpasang dengan Docker resmi. Di Ubuntu dengan paket bawaannya: `apt install docker.io docker-compose-v2 docker-buildx`.

## Buka Console

Console hanya bisa dibuka dari server itu sendiri. Dari komputer Anda, buat jalan lewat SSH dan biarkan terbuka:

```bash
ssh -L 4000:127.0.0.1:4000 pengguna@ALAMAT-SERVER
```

Buka <http://127.0.0.1:4000>, masuk sebagai `admin`, lalu ganti kata sandinya.

Punya VPN? Isi `CONSOLE_BIND` di `.env` dengan alamat VPN server, lalu `./aerish start`. **Jangan isi `0.0.0.0`:** ufw tidak menutup
port yang dibuka Docker, jadi Console akan terbuka untuk semua orang.

Docker Anda lebih lama dari versi 28 (`docker version`)? Maka komputer di jaringan lokal yang sama juga bisa mencapai Console, walau ia hanya
mendengarkan di `127.0.0.1`. Docker yang lebih baru menutupnya.

## Lindungi situs pertama

Beri tahu Console dulu alamat publik server ini, supaya ia bisa menampilkan catatan DNS yang benar dan tahu kapan sebuah domain sudah mengarah ke
sini. Di `.env`, lalu `./aerish start`:

```
WAF_PUBLIC_IP=203.0.113.10
```

Di Console: **Situs → Tambah situs**. Ada tiga langkah.

1. **Alamat.** Isi domain, lalu tempat aplikasinya berjalan sekarang:

   | Aplikasi Anda ada di | Isi sebagai alamat server | Yang perlu disiapkan |
   | --- | --- | --- |
   | server lain | IP atau namanya | firewall di sana hanya menerima server WAF |
   | server ini | `host.docker.internal`, bukan `127.0.0.1` | aplikasi mendengarkan di `0.0.0.0`, dan firewall menutup port-nya |
   | kontainer di server ini | nama kontainernya (`docker ps`) | masukkan ke jaringan WAF, lihat di bawah |

   **Aplikasi di server ini.** Dengan `0.0.0.0` semua orang bisa mencapai port-nya, jadi bisa melewati WAF, kecuali firewall menutupnya: ufw, atau
   firewall penyedia server. ufw juga menolak kontainer WAF, jadi izinkan kedua jaringannya saja (ganti 3000 dengan port aplikasi):

   ```bash
   for n in aerish_edge aerish_control; do
     ufw allow from "$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' $n)" to any port 3000 proto tcp
   done
   ```

   **Aplikasi di dalam kontainer.** Tambahkan jaringan WAF di `docker-compose.yml` milik aplikasi itu, dan hapus baris `ports:`-nya, karena Docker
   membuka port itu untuk semua orang, melewati ufw. Lalu jalankan `docker compose up -d` di sana:

   ```yaml
   services:
     app:                               # nama di berkas Anda
       networks: [default, aerish_edge]
   networks:
     aerish_edge: { external: true }
   ```

   Lalu tulis namanya di `.env` milik WAF, `APP_CONTAINERS=NAMA`, dan jalankan `./aerish start`. Kontainer tanpa berkas compose:
   `docker network connect aerish_edge NAMA`, lagi setiap kali kontainernya dibuat ulang.

2. **Perlindungan.** Pilih apa yang berjalan di situs itu (WordPress, Laravel, Next.js, Nextcloud, dan lainnya) dan biarkan
   **Pantau dulu**: serangan dicatat, tidak ada pengunjung yang diblokir. Catatan per aplikasi: [WordPress](../../docs/aplikasi/wordpress.md),
   [Nextcloud](../../docs/aplikasi/nextcloud.md), [Laravel](../../docs/aplikasi/laravel.md), [Next.js](../../docs/aplikasi/nextjs.md).
3. **Hubungkan domain.** Console menampilkan catatan DNS yang harus dibuat. Coba dulu, baru ubah DNS-nya.

Setelah beberapa hari, lihat halaman **Kejadian**. Kalau tidak ada permintaan wajar di sana, buka situsnya, **Perlindungan serangan**, dan ganti
**Hanya pantau** menjadi **Blokir**. Ada pengunjung yang ikut tercatat? Lihat [Pengunjung salah blokir](../../docs/salah-blokir.md).

## Coba sebelum DNS pindah

Pengunjung masih memakai alamat lama; hanya Anda yang lewat WAF. Ganti nama dan alamat di contoh ini, atau salin dari Console, langkah 3:

```bash
curl -i -k --resolve www.contoh.id:443:203.0.113.10 https://www.contoh.id/
```

Baris pertama harus `HTTP/2 200` (atau jawaban lain yang biasa diberikan aplikasi Anda), lalu isi halamannya. `-k` melewati
peringatan sertifikat: sampai DNS pindah, WAF memakai sertifikat sementara.

Sekarang kirim satu serangan contoh:

```bash
curl -i -k --resolve www.contoh.id:443:203.0.113.10 "https://www.contoh.id/?id=1%27%20OR%20%271%27=%271"
```

Dalam mode Blokir jawabannya `403`. Dalam mode Pantau halamannya tetap tampil dan serangannya muncul di **Kejadian**.

Untuk mencoba di browser, tambahkan baris `203.0.113.10 www.contoh.id` ke berkas hosts di komputer Anda (`/etc/hosts`, atau
`C:\Windows\System32\drivers\etc\hosts`), dan hapus lagi sesudahnya.

Halamannya tidak muncul? Buka situsnya di Console, **Alamat dan server**, tekan **Uji**: Anda melihat apakah WAF bisa mencapai aplikasi.
Semuanya baik? Arahkan DNS ke server ini. Turunkan TTL-nya sehari sebelumnya, supaya cepat kembali kalau perlu.

## HTTPS

**Sertifikat otomatis dari Let's Encrypt.** Nyalakan sekali untuk seluruh pemasangan:

```bash
./aerish enable https email@perusahaan.id
```

Lalu pilih **Sertifikat otomatis** di situsnya, **HTTPS dan sertifikat**. Domain harus sudah mengarah ke server ini dan port 80 harus terbuka dari
internet. Sertifikat datang dalam satu atau dua menit dan diperpanjang sendiri.

**Port 80 tertutup, atau perlu `*.contoh.id`?** Buktikan kepemilikan domain lewat DNS (DNS-01):

1. Jalankan perintah di atas, kalau belum.
2. Di penyedia DNS Anda, buat kunci API yang hanya boleh mengubah catatan DNS, kalau bisa hanya untuk domain ini.
3. Di Console: **Sertifikat → Sertifikat lewat DNS → Siapkan**. Pilih penyedianya dan isi kuncinya. Cloudflare, Route 53, dan belasan lain
   sudah ada di daftar; penyedia lain memakai kode dari [daftar lego](https://go-acme.github.io/lego/dns/).
4. Untuk nama `*.contoh.id`, tambahkan nama itu di situsnya, **Nama lain situs ini**.

Domainnya tidak harus mengarah ke server ini dulu. Penyedia yang meminta berkas, bukan nilai, tidak bisa dipakai dari Console.

**Sertifikat sendiri.** Unggah sertifikat dan kunci privatnya (PEM) di situsnya, **HTTPS dan sertifikat**. Sertifikat ini tidak diperpanjang sendiri:
unggah yang baru sebelum yang lama habis. Atau pilih **Sertifikat otomatis**: milik Anda tetap dipakai sampai 30 hari sebelum habis, lalu digantikan yang otomatis.

**Alihkan pengunjung ke HTTPS.** Setelah salah satu sertifikat di atas terpasang, `http://` tetap jalan seperti sebelumnya. Kalau `https://` sudah
terbuka tanpa peringatan, nyalakan **Alihkan pengunjung ke HTTPS** di halaman yang sama pada situsnya. Sebelum itu, siapa pun yang membuka
`http://` tetap di sana, tanpa enkripsi.

**Situs lewat Cloudflare (awan oranye).** Tetap dipakai saja, tetapi tiga hal harus benar:

1. `HTTP_TRUSTED_PROXIES=cloudflare` di `.env`, lalu `./aerish start`. Tanpa itu WAF melihat alamat Cloudflare, bukan pengunjung, dan satu
   blokir mengenai semua orang.
2. Mode SSL/TLS di Cloudflare: **Full (strict)**, dengan sertifikat di WAF (Let's Encrypt atau *origin certificate* dari Cloudflare). Mode
   itu berlaku untuk seluruh domain, jadi pasang dulu sertifikat di semua servernya.
3. Buka port 80 dan 443 hanya untuk [alamat Cloudflare](https://www.cloudflare.com/ips/) di firewall penyedia server. Kalau tidak,
   orang bisa melewati Cloudflare.

## Cadangan

Setiap hari Console menyimpan salinan pengaturan di server ini: 14 hari terakhir dan satu per bulan selama setahun. Itu menolong kalau ada
yang salah klik, tetapi **tidak kalau servernya hilang**. Untuk itu perlu salinan di tempat lain. Pilih salah satu:

| | Lewat Console, ke penyimpanan S3 | `./aerish backup` dengan cron |
| --- | --- | --- |
| Situs, pengguna, sertifikat dan kuncinya, riwayat situs | ya | ya |
| Berkas `.env` dan jejak audit | tidak | ya |
| Terenkripsi | selalu | oleh restic atau rclone |
| Catatan keamanan dan grafik lalu lintas | tidak | tidak |

### Lewat Console

Perlu bucket di Amazon S3, Cloudflare R2, Backblaze B2, Wasabi, MinIO sendiri, atau yang sejenis. Bucket harus sudah ada dan tidak publik. Kunci
aksesnya cukup boleh menulis, membaca, dan menghapus objek di bucket itu.

1. **Cadangan → Salinan di luar server ini → Siapkan**. Isi alamat, bucket, kunci, dan kata sandi untuk salinan.
2. **Simpan kata sandi itu di tempat lain juga.** Tanpa itu salinannya tidak bisa dibuka oleh siapa pun.
3. Tekan **Kirim salinan sekarang**. Console mengirim, membaca kembali, dan mencocokkannya.

Sesudah itu setiap salinan harian ikut dikirim dan 30 yang terakhir disimpan. Kalau gagal, Console mencoba lagi tiap jam dan
memperlihatkannya di Ringkasan.

### Dengan cron dan restic

[restic](https://restic.net) mengenkripsi dan menyimpan ke S3, server lain lewat SFTP, atau tempat lain. Pasang dulu (`apt install restic`), lalu:

1. Buat kata sandinya, dan **simpan salinannya di luar server ini**:

   ```bash
   (umask 077; openssl rand -hex 32 > /root/.restic-aerish); cat /root/.restic-aerish
   ```

2. Simpan alamat dan kuncinya sebagai `/root/aerish-ke-luar.env`:

   ```bash
   export RESTIC_REPOSITORY='s3:https://s3.eu-central-1.amazonaws.com/NAMA-BUCKET'
   export RESTIC_PASSWORD_FILE=/root/.restic-aerish
   export AWS_ACCESS_KEY_ID='ISI-DI-SINI'
   export AWS_SECRET_ACCESS_KEY='ISI-DI-SINI'
   ```

   Ke server lain lewat SSH: `RESTIC_REPOSITORY='sftp:pengguna@ALAMAT:/srv/aerish'`, tanpa kedua baris `AWS_`.

3. Simpan ini sebagai `/root/aerish-ke-luar.sh`:

   ```bash
   #!/bin/sh
   set -eu
   . /root/aerish-ke-luar.env
   cd /opt/aerish-waf/deployment/server
   ./aerish backup malam > /dev/null
   restic backup --quiet backups/malam
   restic forget --quiet --keep-daily 30 --keep-monthly 12 --prune
   ```

   `malam` adalah nama foldernya. Isinya ditimpa setiap malam, supaya disk server ini tidak penuh; riwayatnya disimpan restic.

4. Siapkan penyimpanannya, jalankan sekali, lalu lihat hasilnya:

   ```bash
   chmod 600 /root/aerish-ke-luar.env; chmod 700 /root/aerish-ke-luar.sh
   . /root/aerish-ke-luar.env
   restic init
   /root/aerish-ke-luar.sh
   restic snapshots
   ```

   Baris terakhir harus menampilkan satu salinan dengan tanggal hari ini.

5. Jalankan setiap malam pukul 02.30. `crontab -e`, lalu tambahkan:

   ```
   30 2 * * * /root/aerish-ke-luar.sh 2>&1 | logger -t aerish-cadangan
   ```

   Pesan kesalahannya: `journalctl -t aerish-cadangan`. Lihat `restic snapshots` sekali sebulan: cron yang diam bukan bukti.

Lebih suka [rclone](https://rclone.org)? Buat remote jenis `crypt` dengan `rclone config`, misalnya bernama `rahasia`, lalu ganti kedua
baris `restic` dengan:

```bash
rclone copy backups/malam "rahasia:$(date +%F)"
rclone delete --rmdirs --min-age 30d rahasia:
```

Siapa pun yang menguasai server ini bisa memakai kunci tadi untuk menghapus salinannya. Kalau penyedia bucket punya *versioning*, nyalakan.

### Memulihkan

| Keadaan | Langkah |
| --- | --- |
| Salah mengubah satu situs | Buka situsnya, **Riwayat**, dan kembalikan versi sebelumnya |
| Salah lebih banyak, server masih ada | **Cadangan → Salinan otomatis di server ini**, atau `./aerish restore backups/<tanggal>` |
| Server hilang, ada folder `./aerish backup` | Cara di bawah |
| Server hilang, ada berkas dari bucket | `./aerish install` di server baru, lalu **Cadangan → Pulihkan dari berkas**, dengan kata sandi salinannya. Isian `.env` dibuat ulang dengan tangan |

Di server baru: pasang seperti di [Pasang](#pasang), tulis lagi `/root/aerish-ke-luar.env` dan `/root/.restic-aerish`, ambil foldernya, lalu
pulihkan:

```bash
cd /opt/aerish-waf/deployment/server
. /root/aerish-ke-luar.env
restic restore latest --target .
./aerish restore backups/malam
```

`./aerish restore` bertanya dulu, menyimpan data yang sekarang di `data/before-restore-...`, lalu menyalakan semuanya. Pengguna, kata sandi, situs, dan
sertifikat kembali seperti saat dicadangkan, begitu juga `.env`. Hanya alamat (`CONSOLE_BIND`, `WAF_BIND`, `WAF_PUBLIC_IP`) dan port yang sudah
dipakai program lain tetap milik server ini; perintah itu menyebut yang berbeda. Terakhir, arahkan DNS ke server baru.

Dulu grafik lalu lintas menyala? Basis datanya, ClickHouse, berasal dari Docker Hub dan diambil lebih dulu. Kalau tidak berhasil, yang lain tetap
menyala dan perintah itu mengatakannya. Jalankan `./aerish start` lagi nanti, atau matikan grafiknya dengan `./aerish disable traffic`.

**Cobalah sekali sebelum benar-benar perlu**, di server percobaan. Cadangan yang belum pernah dipulihkan belum tentu bisa dipakai.

## Memperbarui dan kembali

Baca dulu [catatan versinya](../../docs/naik-versi.md). Situs tidak terjangkau beberapa detik saat mesin diganti.

**Dengan paket:** ambil dan periksa paket baru seperti di [Pasang](#pasang), buka di atas folder yang sama, lalu perbarui:

```bash
tar -xzf $PAKET -C /opt/aerish-waf --strip-components=1
cd /opt/aerish-waf/deployment/server
./aerish upgrade
```

**Dengan kode sumber:** ambil versi tertentu, bukan `main`:

```bash
cd /opt/aerish-waf
git fetch --tags
git checkout v0.1.0-rc.2
cd deployment/server
./aerish upgrade
```

`.env`, `data/`, dan `backups/` tidak tersentuh. Pindah dari kode sumber ke paket boleh. Sebaliknya, hapus dulu
`images.tar.gz`, karena selama berkas itu ada, isinya yang dipasang.

`./aerish upgrade` membuat cadangan, lalu versi baru membaca aturan dan situs Anda selagi versi lama masih melayani. Kalau gagal, di sana atau
sesudahnya, versi lama jalan lagi dengan sendirinya.

Sesudahnya ada program dari dua versi di disk: yang baru dan yang sebelumnya. `./aerish upgrade` menghapus yang
lebih lama, tetapi hanya yang dipasangnya sendiri. Image yang masih dipakai kontainer dan nama buatan Anda tetap ada; lihat dengan `docker image ls`.

**Kembali dengan tangan**, kalau versi baru jalan tetapi ada yang tidak beres. Versi sebelumnya masih tersimpan:

```bash
sed -i 's/^AERISH_VERSION=.*/AERISH_VERSION=previous/; s/^AERISH_RELEASE=.*/AERISH_RELEASE=/' .env
./aerish start
```

`./aerish status` lalu menyebut `versi previous`. Versi itu tetap dipakai sampai `./aerish upgrade` berikutnya. Kalau pengaturannya juga
harus kembali: `./aerish restore backups/<tanggal>`, dengan cadangan yang dibuat pembaruan tadi.

## Kalau ada yang tidak jalan

Mulai selalu dari sini. Perintah ini menyebut bagian mana yang bermasalah:

```bash
./aerish status
```

**Semua situs mati dan harus cepat hidup lagi.** Coba berurutan, berhenti begitu situs kembali:

1. `./aerish start`
2. `./aerish restart`
3. Arahkan DNS kembali ke aplikasi, atau matikan WAF (`./aerish stop`) dan biarkan aplikasi memakai port 80 dan 443 lagi. Situs lalu tidak dilindungi.

Sesudah itu cari sebabnya dengan tenang: `./aerish logs waf` dan `./aerish logs console`.

**WAF jalan, tetapi memblokir terlalu banyak orang.** Tambahkan satu baris ini di `.env`, lalu `./aerish start`. Semua situs hanya mencatat; daftar
IP dan batas Anda sendiri tetap berlaku. Hapus barisnya setelah penyebabnya diperbaiki: selama baris itu ada, `./aerish status`, setiap halaman
Console, dan metriknya mengatakan bahwa tidak ada situs yang memblokir serangan.

```
ENGINE_OVERRIDE=DetectionOnly
```

| Yang terlihat | Artinya | Yang dilakukan |
| --- | --- | --- |
| "Permintaan ditolak" (403) | WAF menganggapnya serangan, atau alamatnya diblokir | Cari nomor referensinya di **Kejadian**, lalu [buat pengecualian](../../docs/salah-blokir.md) |
| "Situs tidak ditemukan" (404), atau dengan `https` tidak ada sambungan aman sama sekali | Tidak ada situs dengan nama itu di WAF | Tambahkan situsnya, atau `www`-nya di **Nama lain situs ini** |
| "Berkas terlalu besar" (413) | Unggahan melewati batas | **Unggahan terbesar (MB)** di situsnya, atau `CLIENT_MAX_BODY_SIZE` |
| "Server situs ini tidak dapat dihubungi" (502) | Aplikasi mati atau tidak terjangkau | **Alamat dan server → Uji**. Aplikasi di server yang sama: `host.docker.internal`, dan aturan ufw di atas. Di dalam kontainer: masih ada di jaringan `aerish_edge`? |
| "Situs terlalu lama menjawab" (504) | Aplikasi terlalu lambat | Periksa aplikasinya |
| 503 dengan header `X-Aerish-WAF: busy` | WAF kelebihan beban | Naikkan `WAF_MEMORY`, atau tambah prosesor: [kebutuhan](../../docs/kebutuhan.md) |
| 503 di satu situs saja | Pengaturan situs itu ditolak mesin, atau halaman pemeliharaannya menyala | `./aerish status`, lalu halaman **Sistem** |
| Semua pengunjung beralamat sama | Ada CDN atau load balancer di depan | `HTTP_TRUSTED_PROXIES` atau `TRUSTED_PROXIES` |
| Sertifikat tidak datang | DNS belum pindah, port 80 tertutup, atau jatah Let's Encrypt habis | Pesan lengkapnya di halaman **Sertifikat** |
| Console tidak terbuka | Jalan SSH terputus, atau alamat VPN belum ada saat Docker mulai | Ulangi `ssh -L ...`, lalu `./aerish start` |
| Lupa kata sandi atau kehilangan ponsel | | `./aerish password NAMA --reset-mfa` |
| "Pembaruan terputus" | Sambungan putus saat memperbarui | `./aerish start` |
| Disk penuh | | Hapus cadangan lama di `backups/`, turunkan `SECURITY_LOG_TOTAL_MB`. `docker system df` menunjukkan yang dipakai Docker sendiri |
| "port 80 sudah dipakai program lain" | Biasanya Nginx atau Apache | `ss -ltnp 'sport = :80'` menyebut programnya |

Masih macet? Buat laporan di **Issues** repo dengan isi `./aerish status` dan baris terakhir catatannya. Samarkan nama domain, alamat, dan
kata sandi.

## Semua perintah

| Perintah | Guna |
| --- | --- |
| `./aerish install` | pasang dan nyalakan; aman diulang |
| `./aerish status` | keadaan semua bagian; keluar dengan kode 1 kalau ada masalah |
| `./aerish start`, `stop`, `restart` | `start` juga menerapkan perubahan di `.env` |
| `./aerish logs [waf\|console\|dashboard\|clickhouse]` | catatan program; keluar dengan Ctrl-C |
| `./aerish backup [nama]` | cadangan di `backups/<tanggal>`, atau `backups/<nama>` yang ditimpa tiap kali |
| `./aerish restore <folder>` | pulihkan; data yang sekarang disimpan dulu |
| `./aerish upgrade` | cadangkan, pasang versi baru, kembali sendiri kalau gagal |
| `./aerish password [pengguna] [--reset-mfa]` | kata sandi sekali pakai yang baru |
| `./aerish enable` atau `disable` | `https <email>` (hanya enable), `ipv6`, `traffic`, `metrics` |
| `./aerish uninstall` | hentikan semuanya; data, `.env`, dan programnya (`docker image ls 'aerish/*'`) tidak dihapus |
| `./aerish help en` | daftar ini dalam bahasa Inggris |

## Tambahan

**Grafik lalu lintas:** `./aerish enable traffic`. Perlu RAM 1 GB lagi, untuk ClickHouse. Disimpan 30 hari.

**Pengunjung lewat IPv6:** `./aerish enable ipv6`. Perlu Docker 27 atau lebih baru dan server dengan alamat IPv6. Sesudah itu, bukan
sebelumnya, buat catatan DNS AAAA dan buka port 80 dan 443 untuk IPv6 di firewall penyedia server. Jaringan Docker dibuat ulang: situs
tidak terjangkau beberapa detik, dan aturan ufw untuk aplikasi di server ini perlu dibuat lagi.

**Metrik untuk Prometheus:** `./aerish enable metrics`. Alamatnya `http://127.0.0.1:18081/metrics`, hanya dari server ini. Jangan membukanya untuk
komputer lain: isinya nama situs dan server aplikasi Anda. Aturan peringatan dan dasbor Grafana: [Pemantauan](../../docs/pemantauan.md).

**WhatsApp:** `./aerish enable whatsapp` hanya ada kalau paket Anda berisi programnya. Caranya tidak resmi dan nomornya bisa diblokir
WhatsApp. Pakai email atau Telegram untuk peringatan penting.

**Bahasa.** Pemasang memakai bahasa server ini: Indonesia, atau English untuk semua yang lain. Pilihannya tertulis di `.env` (`AERISH_LANG`) dan
menjadi bahasa awal Console. Tiap orang bisa menggantinya di halaman. Halaman galat dan blokir mengikuti bahasa pengunjung, atau `AERISH_LANG` kalau
programnya tidak menyebut bahasa.

**Console lewat HTTPS.** Pasang reverse proxy ber-HTTPS di depannya. Isi `COOKIE_SECURE=true` dan `CONSOLE_TRUSTED_PROXIES` dengan alamat
proxy itu, lalu `./aerish start`.

**CDN lain atau load balancer di depan.** Isi alamatnya di `HTTP_TRUSTED_PROXIES` (CDN) atau `TRUSTED_PROXIES` (load balancer Anda sendiri).

**Unduhan panjang yang tidak boleh terputus.** Saat mesin diganti, permintaan yang masih berjalan ditunggu 5 detik. Naikkan
`SHUTDOWN_TIMEOUT_SECONDS`, dengan akibat jeda yang lebih lama. Perlu tanpa jeda sama sekali? Pakai
[Kubernetes](../kubernetes/README.md).

### Dua folder di satu server

`./aerish` menolak bekerja dari salinan kedua, karena salinan itu akan mengambil alih pemasangan yang pertama. Kalau folder kedua memang
penggantinya, pindahkan `.env`, `data/`, `backups/`, dan `docker-compose.override.yml` (kalau ada) ke sana.

Mau dua pemasangan terpisah? Siapkan dulu yang kedua: `cp .env.example .env`, lalu isi di `.env` itu `COMPOSE_PROJECT_NAME` dan
`AERISH_REGISTRY` dengan satu nama baru, misalnya `aerish-uji`, serta port lain di `WAF_HTTP_PORT`, `WAF_HTTPS_PORT`, dan `CONSOLE_PORT`.
Dengan `AERISH_REGISTRY` yang sama, keduanya memakai image yang sama untuk kembali ke versi sebelumnya. Jaringannya lalu bernama `aerish-uji_edge`. Cadangan pemasangan pertama boleh dipulihkan di sini: nama dan port tetap yang ini.

## Data yang disimpan

Semua ada di `DATA_DIR` (bawaan `./data`). Catatan keamanan berisi waktu, alamat IP, situs, alamat halaman, dan aturan yang cocok. Isi
formulir, cookie, dan bagian alamat setelah tanda tanya tidak pernah disimpan. Catatan dihapus setelah 90 hari, atau lebih cepat kalau
melewati 2 GB.

Dengan grafik lalu lintas (`./aerish enable traffic`), **setiap** permintaan disimpan 30 hari, bukan hanya serangan: waktu, alamat IP, situs, alamat
halaman, dan nama browser. Juga tanpa formulir, cookie, dan bagian setelah tanda tanya. Beri tahu pengunjung kalau aturan privasi Anda memintanya.

`data/security-logs/.last-good.json` bukan catatan, melainkan pengaturan terakhir tiap situs yang diterima mesin. Kalau WAF mulai ulang
selagi pengaturan sebuah situs ditolak, situs itu tetap dilayani dengan isi berkas ini.

## Semua pengaturan

Semuanya di `.env`, dengan penjelasan di `.env.example`. Sesudah mengubah: `./aerish start`. Nilai kosong berarti bawaan. Angka yang
salah tulis disebut oleh `./aerish start`, dan bawaannya yang dipakai. Pengaturan tiap situs ada di Console, bukan di sini.

**Bahasa, jaringan, dan alamat**

| Nama | Bawaan | Guna |
| --- | --- | --- |
| `AERISH_LANG`, `CONSOLE_LANG` | bahasa server | `id` atau `en`: pesan `./aerish`, dan bahasa awal Console |
| `DEFAULT_LANG` | seperti `CONSOLE_LANG` | halaman galat dan blokir untuk pengunjung yang programnya tidak menyebut bahasa: `id` atau `en` |
| `TZ` | zona server | zona waktu Console, misalnya `Asia/Jakarta` |
| `WAF_HTTP_PORT`, `WAF_HTTPS_PORT` | 80, 443 | port untuk pengunjung |
| `WAF_BIND`, `WAF_BIND6` | semua | hanya terima pengunjung di alamat server ini |
| `AERISH_IPV6` | `false` | diubah oleh `./aerish enable ipv6` |
| `WAF_PUBLIC_IP`, `WAF_PUBLIC_HOSTNAME` | kosong | alamat atau nama publik server ini, untuk memeriksa DNS situs |
| `HTTP_TRUSTED_PROXIES` | kosong | `cloudflare`, atau alamat CDN di depan WAF |
| `TRUSTED_PROXIES` | `127.0.0.0/8` | alamat load balancer Anda sendiri di depan WAF |
| `APP_CONTAINERS` | kosong | nama kontainer yang boleh menjadi alamat aplikasi |
| `ALLOWED_PRIVATE_ORIGINS` | kosong | alamat pribadi yang biasanya ditolak tetapi tetap boleh dipakai |

**Console dan akun**

| Nama | Bawaan | Guna |
| --- | --- | --- |
| `CONSOLE_BIND`, `CONSOLE_PORT` | 127.0.0.1, 4000 | tempat Console bisa dibuka |
| `CONSOLE_USER` | `admin` | pengguna pertama |
| `CONSOLE_SECRET` | dibuat sendiri | mengunci sesi masuk; mengganti nilainya mengeluarkan semua orang |
| `SESSION_TTL_HOURS` | 8 | paling lama masuk, dalam jam |
| `COOKIE_SECURE`, `CONSOLE_TRUSTED_PROXIES` | kosong | untuk Console di belakang proxy HTTPS |
| `LOGIN_MAX_FAILS`, `LOGIN_LOCKOUT_MINUTES`, `LOGIN_FAIL_WINDOW_MINUTES` | 5, 15, 15 | jeda setelah salah kata sandi |
| `API_TOKEN_TTL_DAYS`, `API_TOKEN_MAX_TTL_DAYS` | 90, 3650 | masa berlaku token API |
| `OIDC_...`, `LDAP_...` | mati | masuk dengan akun kantor; lebih mudah lewat halaman Pengguna |
| `AERISH_LICENSE_PUBKEY` | kosong | kunci publik untuk memeriksa lisensi |

**Sertifikat dan DNS**

| Nama | Bawaan | Guna |
| --- | --- | --- |
| `ACME_ENABLED`, `ACME_EMAIL` | `false`, kosong | diisi oleh `./aerish enable https` |
| `ACME_DIRECTORY` | Let's Encrypt | tempat meminta sertifikat; ada alamat percobaan di `.env.example` |
| `CERT_RENEW_THRESHOLD_DAYS` | 30 | diperpanjang sekian hari sebelum habis |
| `DNS_CHECK_SERVERS` | `1.1.1.1,8.8.8.8` | server DNS untuk memeriksa alamat situs |

**Catatan, riwayat, dan cadangan**

| Nama | Bawaan | Guna |
| --- | --- | --- |
| `DATA_DIR` | `./data` | tempat semua data |
| `SECURITY_LOG_RETENTION_DAYS` | 90 | lama catatan keamanan, dalam hari |
| `SECURITY_LOG_MAX_MB`, `SECURITY_LOG_TOTAL_MB` | 100, 2048 | ukuran satu berkas, dan semuanya |
| `SECURITY_LOG_STDOUT` | `false` | catatan juga masuk ke `./aerish logs waf` |
| `AUDIT_RETENTION_DAYS` | 365 | lama jejak audit; 0 = selamanya |
| `REVISIONS_MAX`, `REVISIONS_SITE_MB` | 50, 20 | riwayat tiap situs: versi yang tetap ada walau lebih dari setahun (tidak pernah kurang dari 50), dan ruang satu situs dalam MB |
| `BACKUP_MAX_MB` | 200 | semua salinan otomatis Console di server ini |

**Kekuatan dan batas**

| Nama | Bawaan | Guna |
| --- | --- | --- |
| `WAF_MEMORY`, `CONSOLE_MEMORY`, `CLICKHOUSE_MEMORY` | 1g, 512m, 1g | batas memori. Batas lain di bawah mengikuti `WAF_MEMORY` |
| `CLIENT_MAX_BODY_SIZE` | 50m | unggahan terbesar untuk situs tanpa batas sendiri |
| `CLIENT_MAX_HEADER_SIZE` | 64k | semua header satu permintaan; yang lebih besar dijawab 431 |
| `CLIENT_IDLE_SECONDS`, `CLIENT_MIN_BODY_RATE` | 60, 500 | pengunjung yang diam sekian detik, atau mengunggah lebih lambat dari sekian byte per detik, diputus |
| `MAX_CONNECTIONS` | seperempat `WAF_MEMORY` | koneksi terbuka bersamaan, sekitar 5.200 per GB; permintaan HTTP/2 yang masih berjalan punya batas sendiri yang sama besar |
| `BODY_MEMORY_MB` | setengah `WAF_MEMORY` | memori untuk semua unggahan dan formulir |
| `MAX_INSPECTIONS`, `INSPECTION_WAIT_MS` | menurut prosesor, 1000 | permintaan yang diperiksa bersamaan, dan lama menunggu giliran; antrean yang baru saja mulai boleh enam puluh kali lebih lama, supaya satu sekolah penuh tetap mendapat halamannya |
| `LARGE_BODY_WAIT_SECONDS` | 5 | lama unggahan besar menunggu giliran; antrean yang baru saja mulai boleh dua belas kali lebih lama selama memori cukup |
| `RESPONSE_CACHE_MB` | seperdelapan `WAF_MEMORY` | memori untuk jawaban yang disimpan |
| `GOMEMLIMIT` | 85% `WAF_MEMORY` | memori yang coba dipertahankan mesin |
| `CLICKHOUSE_BUFFER_MB` | 32 | kejadian yang ditahan selama ClickHouse tidak menjawab |
| `HTTP2_CLEARTEXT` | `off` | HTTP/2 tanpa TLS, untuk gRPC di belakang load balancer |

**Perlindungan untuk semua situs**

| Nama | Bawaan | Guna |
| --- | --- | --- |
| `DEFAULT_POLICY` | `standard` | tingkat untuk situs yang tidak menyebutkannya: `basic`, `standard`, `strict` |
| `ENGINE_OVERRIDE` | kosong | darurat: satu mode untuk semua situs (`DetectionOnly`, `Off`, `On`) |
| `THREAT_INTEL_ENFORCE` | `false` | tolak juga alamat dari daftar penyerang publik |
| `THREAT_INTEL_FEEDS`, `THREAT_INTEL_REFRESH_HOURS` | FireHOL dan Spamhaus, 12 | daftar itu, dan tiap berapa jam diambil |
| `ABUSEIPDB_KEY`, `ABUSEIPDB_CONFIDENCE` | kosong, 90 | daftar tambahan dari AbuseIPDB |
| `TOR_EXIT_LIST_URL`, `VPN_DC_FEED_URLS` | bawaan program | daftar alamat Tor dan pusat data |
| `RATE_LIMIT_REDIS_URL`, `RATE_LIMIT_REDIS_PREFIX`, `RATE_LIMIT_REDIS_TIMEOUT_MS` | mati | Redis Anda untuk batas yang dipakai bersama beberapa mesin |

**Versi dan mulai ulang**

| Nama | Bawaan | Guna |
| --- | --- | --- |
| `AERISH_VERSION`, `AERISH_RELEASE` | diisi `./aerish` | nama image, dan nomor versi yang tampil |
| `AERISH_REGISTRY`, `COMPOSE_PROJECT_NAME` | `aerish` | nama pemasangan ini, untuk yang kedua di satu server |
| `COMPOSE_PROFILES` | kosong | bagian tambahan yang aktif; diubah oleh `./aerish enable` |
| `AERISH_METRICS`, `METRICS_PORT` | `false`, 18081 | port untuk Prometheus; diubah oleh `./aerish enable metrics` |
| `SHUTDOWN_TIMEOUT_SECONDS`, `DRAIN_SECONDS` | 5, 0 | lama menunggu saat mesin diganti; jumlahnya paling banyak 30 |
| `LAST_GOOD_FILE` | di `data/security-logs` | pengaturan terakhir yang diterima; baris kosong mematikannya |
