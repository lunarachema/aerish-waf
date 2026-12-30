# Yang perlu disiapkan

[English](en/requirements.md) · [Panduan server](../deployment/server/README.md) · [Panduan Kubernetes](../deployment/kubernetes/README.md)

Untuk kebanyakan orang ini cukup: satu server Linux 64-bit dengan Docker, **2 prosesor, RAM 2 GB, disk kosong 10 GB**, port 80 dan 443
kosong. Sisanya di halaman ini untuk memastikan ukurannya, dan menyiapkan yang lain sebelum hari pemasangan.

## Ukuran server

| | Kecil | Sedang | Besar |
| --- | --- | --- | --- |
| Misalnya | beberapa situs kantor atau sekolah | puluhan situs, toko daring | ratusan situs |
| Permintaan per detik, di jam tersibuk | sampai 100 | sampai 500 | sampai 2.000 |
| Prosesor | 2 | 4 | 8 atau lebih |
| RAM server | 2 GB | 4 GB | 8 GB |
| `WAF_MEMORY` di `.env` | `1g` (bawaan) | `2g` | `4g` |
| Disk kosong | 10 GB | 20 GB | 40 GB |
| Dengan grafik lalu lintas | RAM +1 GB | RAM +1 GB | RAM +1 GB, disk lihat di bawah |

Satu halaman yang dibuka biasanya 20 sampai 50 permintaan: halamannya, gambar, dan skripnya. Jadi 500 siswa yang membuka halaman yang sama dalam
satu menit berarti sekitar 300 permintaan per detik.

Tabel ini hitungan dari pengukuran di bawah, dengan cadangan yang longgar. Server sebesar kolom "Sedang" dan "Besar" belum kami uji
dengan beban penuh.

## Dari mana angkanya

Semua diukur 25 sampai 30 Desember 2026. **Kecepatannya diukur di laptop** (Apple M5, mesin WAF dibatasi 2 prosesor) yang juga sedang mengerjakan hal
lain. Prosesor server sewaan biasanya lebih lambat, jadi tabel di atas memakai sekitar sepertiganya atau kurang. Angka untuk server x86 belum ada.

| Satu permintaan, tingkat Standar | Waktu satu prosesor |
| --- | --- |
| Membuka halaman atau gambar | 0,8 sampai 1,4 milidetik |
| Formulir 2 KB | 1 sampai 3 milidetik |
| JSON 10 KB | 3,5 sampai 12 milidetik |
| JSON 100 KB | 16 sampai 33 milidetik |
| Unggahan 1 MB | sekitar 6 milidetik |
| Situs dengan perlindungan dimatikan | kurang dari 0,1 milidetik |

Yang membuat WAF bekerja keras adalah **isi yang harus diperiksa**, bukan jumlah pengunjung. API dengan JSON besar perlu prosesor jauh lebih
banyak daripada situs berita.

| Memori | Terpakai |
| --- | --- |
| Mesin WAF dengan 1 situs, sesudah menyala | sekitar 100 MB |
| 500 situs | sekitar 140 MB |
| 5.000 situs | sekitar 280 MB |
| Saat ramai, dalam uji kecepatan | 130 sampai 180 MB; paling tinggi yang pernah terlihat 245 MB. Unggahan yang sedang berjalan menambahnya |
| Satu WebSocket yang diam | sekitar 40 KB |
| Console, saat diam | 30 sampai 60 MB (batasnya 512 MB) |
| ClickHouse, untuk grafik | batasnya 1 GB; diuji dengan 20 juta permintaan tersimpan |

Batas mesin mengikuti `WAF_MEMORY`: sekitar 5.200 koneksi terbuka per GB, dan setengahnya untuk isi unggahan dan formulir. Permintaan yang
melebihi batas mendapat jawaban 503 dan diminta mencoba lagi, dan koneksi yang melebihi batas ditutup. Keduanya tidak pernah diteruskan tanpa diperiksa.

| Disk | Terpakai |
| --- | --- |
| Paket yang diunduh | 85 sampai 100 MB |
| Program, dua versi (yang sekarang dan yang sebelumnya) | sekitar 1,2 GB |
| Catatan keamanan | paling banyak 2 GB (`SECURITY_LOG_TOTAL_MB`) |
| Salinan otomatis Console | paling banyak 200 MB (`BACKUP_MAX_MB`) |
| Program ClickHouse, kalau grafik dinyalakan | sekitar 1 GB |
| Data grafik, 30 hari | 25 sampai 50 byte per permintaan: 1 juta permintaan per hari menjadi 0,8 sampai 1,5 GB |
| Membangun dari kode sumber | beberapa GB lagi. Pemasang memberi peringatan di bawah 5 GB |

**Cek di server Anda sendiri**, sesudah beberapa hari:

```bash
docker stats --no-stream
df -h /opt/aerish-waf
```

Prosesor mesin WAF sering di atas 70% di jam ramai? Tambah prosesor. Memorinya mendekati batas, atau pengunjung mendapat 503? Naikkan `WAF_MEMORY`.
Untuk mengukur kecepatan di mesin Anda: `tests/bench/run.sh` di kode sumber (perlu Go).

## Sistem yang sudah dicoba

Ubuntu 22.04, 24.04, dan 26.04, Debian 12 dan 13, Rocky Linux 9 (semua x86_64), dan Ubuntu 24.04 di ARM64, dipasang dari kode sumber di
server kosong pada 26 Desember 2026. Enam di antaranya mesin virtual dengan RAM 2 atau 3 GB. Pemasangannya 1 sampai 1,5 menit, dan situs terputus
0,9 sampai 3,6 detik saat diperbarui. Sistem lain belum dicoba.

## Jaringan

| Port | Arah | Untuk |
| --- | --- | --- |
| 80 dan 443 | masuk, dari internet | pengunjung; port 80 juga untuk Let's Encrypt |
| 22 | masuk, dari Anda | SSH, sekaligus jalan ke Console |
| 443 | keluar | Let's Encrypt, daftar penyerang, pemberitahuan. Memasang dari paket tidak perlu internet |
| 53 | keluar | memeriksa DNS situs Anda |
| 465 atau 587 | keluar | hanya untuk pemberitahuan lewat email |

- Nginx atau Apache di server ini? Pindahkan ke port lain dulu.
- **Jangan buka port 4000 ke internet.** ufw tidak menutup port yang dibuka Docker. Biarkan `CONSOLE_BIND` di `127.0.0.1` atau alamat VPN.
- Aplikasi Anda sebaiknya hanya menerima kunjungan dari server WAF. Kalau tidak, penyerang bisa melewatinya.

## Yang dicatat untuk setiap situs

- Nama domainnya, dan siapa yang bisa mengubah DNS-nya. Turunkan TTL sehari sebelumnya.
- Alamat aplikasinya: `http` atau `https`, host, dan port.
- Halaman masuk, unggahan, dan API-nya, untuk dicoba selama mode Pantau.
- Unggahan terbesar. Bawaannya 50 MB.
- Sertifikat: email untuk Let's Encrypt, atau berkas PEM milik Anda. Port 80 tertutup atau perlu `*.contoh.id`? Siapkan kunci API dari penyedia
  DNS. Lihat [HTTPS](../deployment/server/README.md#https).
- Lewat Cloudflare? Baca [tiga hal ini](../deployment/server/README.md#https) dulu.

## Untuk tim dan keadaan darurat

- Akun untuk tiap orang, dengan verifikasi 2 langkah. Akun kantor: data OIDC, atau alamat server LDAP/AD.
- Pemberitahuan: server email (SMTP), atau token Telegram, Slack, Discord, atau Teams.
- Tempat di luar server untuk [cadangan](../deployment/server/README.md#cadangan): bucket S3, atau server lain dengan SSH.

## Rencana hari pertama

1. Pasang, masuk ke Console, ganti kata sandi.
2. Tambahkan satu situs, dan [coba sebelum DNS pindah](../deployment/server/README.md#coba-sebelum-dns-pindah).
3. Arahkan DNS. Situs berada di mode Pantau.
4. Siapkan cadangan di luar server.
5. Beberapa hari kemudian: periksa Kejadian, [buat pengecualian](salah-blokir.md) kalau perlu, lalu ganti ke Blokir.

Ada masalah? Kembalikan DNS ke aplikasi, atau ubah situs ke **Hanya pantau**.
