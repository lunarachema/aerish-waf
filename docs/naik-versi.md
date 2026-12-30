# Naik versi

[English](en/upgrade.md) · [Panduan server](../deployment/server/README.md) · [Panduan Kubernetes](../deployment/kubernetes/README.md) · [Semua perubahan](../CHANGELOG.md)

Halaman ini menjelaskan cara memperbarui dengan aman, dan apa yang berubah di tiap versi. Versi yang Anda pakai sekarang: `./aerish status`,
atau halaman **Sistem** di Console.

## Sebelum mulai

1. Baca [catatan versinya](#catatan-versi) sampai versi yang Anda pakai.
2. Periksa keadaan sekarang. Perbaiki dulu kalau ada yang bermasalah:

   ```bash
   ./aerish status
   ```

3. Pastikan ada salinan di luar server ini. Pembaruan membuat cadangan sendiri, tetapi di disk yang sama. Caranya:
   [Cadangan](../deployment/server/README.md#cadangan).
4. Pilih jam sepi. Situs tidak terjangkau beberapa detik.

## Satu server

Ambil dan periksa paket versi baru seperti di [Pasang](../deployment/server/README.md#dengan-paket-rilis-disarankan), lalu:

```bash
tar -xzf $PAKET -C /opt/aerish-waf --strip-components=1
cd /opt/aerish-waf/deployment/server
./aerish upgrade
```

Memasang dari kode sumber? Di `/opt/aerish-waf`: `git fetch --tags`, `git checkout v0.1.0-rc.2`, lalu `./aerish upgrade` di `deployment/server`. Pakai tag versi, bukan `main`: `main` bisa
berisi pekerjaan yang belum selesai.

Yang harus Anda lihat di akhir: `Versi baru berjalan: versi 0.1.0-rc.2, ... situs`. Kalau versi baru gagal, versi lama jalan lagi dengan
sendirinya dan alasannya tertulis di layar.

## Kubernetes

Pod gateway diganti satu per satu, jadi pengunjung tidak terputus. Buat dulu cadangan di Console (**Cadangan**), lalu ikuti
[Perbarui](../deployment/kubernetes/README.md#7-perbarui) di panduan Kubernetes. Kembali: `helm rollback aerish-waf -n aerish-waf`.

## Sesudahnya

1. `./aerish status` menyebut versi baru dan tidak ada masalah.
2. Buka satu atau dua situs, dan masuk ke aplikasinya.
3. Halaman **Sistem** di Console: tidak ada isi di "Pengaturan yang tidak berfungsi seperti tertulis".
4. Halaman **Kejadian**, sesudah beberapa jam: ada permintaan wajar yang baru ditolak? [Buat pengecualian](salah-blokir.md).

## Kembali ke versi lama

Versi sebelumnya tetap tersimpan sampai pembaruan berikutnya:

```bash
cd /opt/aerish-waf/deployment/server
sed -i 's/^AERISH_VERSION=.*/AERISH_VERSION=previous/; s/^AERISH_RELEASE=.*/AERISH_RELEASE=/' .env
./aerish start
```

`./aerish status` lalu menyebut `versi previous`. Pengaturan tetap yang sekarang. Kalau itu juga harus kembali, pakai cadangan yang dibuat
pembaruan tadi: `./aerish restore backups/<tanggal>`.

Mau mencoba versi baru lagi? `./aerish upgrade`.

## Catatan versi

### Dari 0.1.0-rc.1 ke 0.1.0-rc.2

`0.1.0-rc.1` adalah kode di `main` sampai akhir Desember 2026, tanpa paket dan tanpa tag. Kalau Anda memasang dengan `git clone` waktu itu,
inilah versi Anda. Bahasa `./aerish` tetap Indonesia.

**Periksa sebelumnya**

| Kalau Anda punya | Yang berubah | Yang dilakukan |
| --- | --- | --- |
| Aplikasi PHP yang memperlihatkan kemajuan unggahan (`PHP_SESSION_UPLOAD_PROGRESS`) | ditolak oleh tambalan untuk CVE-2026-109618 | [pengecualian](salah-blokir.md) untuk aturan 10063 |
| Aplikasi yang mengirim isian seperti `[$in]` atau `[$ne]` | ditolak di semua isian dan cookie | pengecualian untuk aturan 10044 |
| Header lebih dari 64 KB, atau lebih dari 250 cookie | ditolak (431, dan aturan 10000038) | `CLIENT_MAX_HEADER_SIZE`; untuk cookie, pengecualian |
| Server kecil yang ramai | permintaan yang tidak sempat diperiksa mendapat 503, bukan diteruskan | naikkan `WAF_MEMORY`: [kebutuhan](kebutuhan.md) |
| Unduhan panjang | saat mesin diganti ditunggu 5 detik, dulu 20 | `SHUTDOWN_TIMEOUT_SECONDS` |
| Pemantau yang mencari jawaban 404 untuk situs yang rusak | situs yang pengaturannya ditolak menjawab 503, dulu 404 | sesuaikan pemantaunya, atau pakai `aerish_sites_unserved` |
| Grafik atau peringatan dengan label `clickhouse_latency` | label itu tidak ada lagi | hapus dari grafiknya |
| Skrip ke API Console, dengan persetujuan orang kedua menyala | lebih banyak perubahan dijawab 202 dan menunggu | skrip harus membaca statusnya |
| Kubernetes tanpa alamat registry | pod berhenti di `ErrImageNeverPull`, tidak lagi mencoba Docker Hub. Batas memori controller 384 MB, dulu 256 | pakai chart dari rilis, atau isi alamat registry di berkas nilai Helm |
| Aplikasi di alamat yang dipakai cloud untuk layanannya sendiri (169.254.x.x dan beberapa lainnya) | mesin tidak lagi menghubunginya, karena di sana kunci akses bisa diambil | kalau itu memang aplikasi Anda: `ALLOWED_PRIVATE_ORIGINS` |
| Kueri sendiri ke tabel ClickHouse `waf_latency` | tabel itu tidak diisi lagi; waktu jawab ada di `waf_events` | ubah kuerinya |
| Masuk dengan akun kantor yang belum dipakai siapa pun | hanya orang yang grupnya punya peran yang boleh masuk | isi peran grupnya; yang sudah dipakai tidak berubah |

**Yang terjadi sekali saja**

- Riwayat situs dipindah dari satu berkas menjadi satu berkas per situs. Kalau Anda kembali dengan cara di atas, riwayatnya tetap tampil.
  Kalau Anda menyalin berkas lama dengan tangan, riwayatnya kosong sampai pembaruan berikutnya. Tidak ada yang hilang.
- Dengan grafik lalu lintas: tabelnya diubah di latar belakang, tanpa kehilangan data. Ruang yang dihemat baru terasa penuh setelah 30 hari.

**Kalau Anda kembali ke rc.1**

Versi lama tidak mengenal pengaturan baru dan mengabaikannya: halaman pemeliharaan, sesi lengket, pemeriksaan token, dan lainnya berhenti bekerja.
Satu yang berbahaya: aturan Anda sendiri dengan tindakan "hanya catat" atau "periksa browser" dibaca sebagai **blokir**. Matikan aturan
itu dulu.

**Yang baru** ada di [CHANGELOG.md](../CHANGELOG.md). Semuanya mati sampai Anda menyalakannya, kecuali perbaikan dan aturan serangan.
