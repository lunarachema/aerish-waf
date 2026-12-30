# Bukti uji

[English](en/proof.md)

Semua angka di halaman ini berasal dari uji kami sendiri, dengan tanggal, versi, mesin, dan perintah untuk mengulangnya. Uji yang
lulus bukan jaminan: serangan baru selalu ada, dan situs Anda bisa berbeda dari contoh kami. Hasil Anda berbeda? Tulis di
[Issues](https://github.com/lunarachema/aerish-waf/issues).

Perintahnya dijalankan dari folder utama repo ini. Untuk uji mesin cukup bash dan Go; Docker hanya perlu di tempat yang disebut.

## Deteksi

Diuji 30 Desember 2026, kode 0.1.0-rc.2, OWASP CRS 4.25.3, Mac dengan Apple M5, mode **Blokir**, langsung ke mesin WAF.

| Koleksi | Tingkat | Serangan ditolak | Permintaan lain diloloskan | Ulangi |
| --- | --- | --- | --- | --- |
| `effectiveness.sh`: serangan umum dan permintaan framework | Standar | 40 dari 40 | 16 dari 16 | `tests/waf/effectiveness.sh --target URL --host NAMA` |
| `run.sh`: koleksi pertama | Standar | 26 dari 26 | 17 dari 17 | `tests/waf/run.sh --target URL --host NAMA` |
| `semantic.sh`: SQL dan skrip yang disamarkan | Standar | 9 dari 9 | 6 dari 6 | `tests/waf/semantic.sh --target URL --host NAMA` |
| Tes resmi OWASP CRS 4.25.0, **lewat Aerish WAF** | Standar | 2.845 dari 3.183 (89,4%) | 666 dari 798 | `tests/crs/run.sh` |
| Tes yang sama, **CRS tanpa perubahan** | Standar | 3.126 dari 3.183 (98,2%) | 561 dari 798 | `UNCHANGED=1 tests/crs/run.sh` |
| Tes resmi OWASP CRS 4.25.0, **lewat Aerish WAF** | Ketat | 3.356 dari 3.652 (91,9%) | 688 dari 866 | `tests/crs/run.sh` |
| Tes yang sama, **CRS tanpa perubahan** | Ketat | 3.641 dari 3.652 (99,7%) | 496 dari 866 | `UNCHANGED=1 tests/crs/run.sh` |

`URL` adalah alamat WAF, misalnya `http://203.0.113.10` atau `https://203.0.113.10`, dan `NAMA` domain situs uji dalam mode Blokir.
DNS-nya tidak harus sudah mengarah ke sana. Jalankan hanya ke server milik Anda sendiri. Belum punya situs uji?
`tests/engine/run.sh` menyalakan mesinnya sendiri dan mengirim koleksi pertama. Sebagian serangan ada di lebih dari satu koleksi.

**Cara membaca tes CRS.** Isinya 4.585 permintaan kecil, masing-masing dibuat untuk satu aturan. CRS tanpa perubahan menolak lebih banyak
contoh serangan, tetapi juga lebih banyak permintaan yang menurut tes itu tidak boleh memicu aturannya. Permintaan itu tidak semuanya
wajar: sebagian berisi serangan jenis lain, jadi meloloskan semuanya bukan tujuannya. Aerish WAF sengaja melonggarkan
aturan yang di situs nyata sering menolak pengunjung biasa. Di tingkat Standar ada 338 contoh yang lolos: 296 karena pelonggaran itu, 41 juga lolos di CRS
asli, dan satu tergantung setelan situs. Setiap contoh tercatat dengan alasannya di [`tests/crs/known.txt`](../tests/crs/known.txt).

Yang paling banyak lolos adalah contoh injeksi SQL (545 dari 740 ditolak) dan protokol (156 dari 211). Contoh SQL yang lolos kebanyakan
potongan: satu kata SQL, tanda kutip, atau nama fungsi tanpa perintah lengkap. Tingkat Ketat hampir tidak mengubahnya, hanya empat contoh
lagi yang ditolak. Karena itu celah SQL yang sudah Anda ketahui harus diperbaiki di aplikasinya, bukan dititipkan ke WAF.

Kami juga mengirim serangan ke aplikasi yang sengaja dibuat bercelah, lewat internet, dengan 0.1.0-rc.1:
[hasil di OWASP Juice Shop](uji-juice-shop.md).

## Salah blokir

Diuji 30 Desember 2026, kode 0.1.0-rc.2, Mac dengan Apple M5, tanpa pengecualian. Isinya permintaan yang wajar; angka menunjukkan
berapa yang **ditolak**, jadi makin kecil makin baik.

| Kumpulan permintaan wajar | Dasar | Standar | Ketat |
| --- | --- | --- | --- |
| Kumpulan kami: formulir, pencarian, artikel, API | 0 dari 246 | 3 dari 246 | 8 dari 246 |
| Laravel | 0 dari 47 | 0 dari 47 | 2 dari 47 |
| Next.js | 0 dari 44 | 0 dari 44 | 4 dari 44 |
| Nextcloud | 7 dari 73 | 8 dari 73 | 9 dari 73 |
| WordPress | 3 dari 63 | 6 dari 63 | 7 dari 63 |

Imbangannya: dari 206 serangan di kumpulan yang sama, Standar dan Ketat menolak semuanya, sedangkan Dasar melewatkan 21.

```bash
cd deployment/dev/coraza && go test -v -run 'TestRulesAgainstBothLists|TestApplications' .
```

Permintaan aplikasi itu direkam atau disusun ulang, bukan dari situs yang sedang berjalan. Dengan setelan siap pakai di tingkat Standar,
WordPress masih menolak 5 dan Nextcloud 8. Itu disengaja: isinya memang skrip, perintah, atau SQL, misalnya menyunting berkas `.sh`
di Nextcloud. Daftarnya ada di [`presets_test.go`](../deployment/dev/coraza/presets_test.go), cara meloloskannya di
[Salah blokir](salah-blokir.md).

## Pemasangan

Diuji 26 Desember 2026, 0.1.0-rc.1, di mesin GitHub Actions yang selalu baru, dari kode sumber. Lima dari sepuluh mesin hanya punya RAM 2 GB.

| Yang diuji | Hasil |
| --- | --- |
| Pasang, tambah situs, blokir serangan, cadangkan, pulihkan, perbarui, hapus | 2.268 dari 2.268 pemeriksaan lulus di 10 mesin |
| Lama `./aerish install`, termasuk membuat program dari kode | 53 sampai 92 detik |
| Jeda situs saat `./aerish upgrade` | 0,9 sampai 3,6 detik |
| Jeda kalau mesin versi baru berhenti sebelum melayani, sampai versi lama kembali | 3,2 sampai 8,6 detik |

Mesinnya: Ubuntu 22.04, 24.04 (empat susunan, satu di antaranya ARM64), dan 26.04 (dua), Debian 12 dan 13, serta Rocky Linux 9 dengan SELinux.
[Catatan lengkap](https://github.com/lunarachema/aerish-waf/actions/runs/51911489142).

Ulangi di server kosong yang boleh rusak, karena uji ini memasang dan menghapus semuanya:

```bash
THROWAWAY=1 node tests/server/run.js
```

## Ketersediaan tinggi

Diuji 26 Desember 2026, 0.1.0-rc.1, di GitHub Actions (Ubuntu 24.04): Kubernetes dengan 4 node (kind) di belakang HAProxy. Enam pengunjung
dan satu penyerang terus mengirim permintaan selama gangguan. "Gagal" juga berarti serangan yang tidak ditolak.

| Yang terjadi | Permintaan | Gagal |
| --- | --- | --- |
| Memperbarui WAF | 12.338 | 0 |
| Mengosongkan satu node | 10.372 | 0 |
| Menambah dan mengurangi pod | 14.680 | 0 |
| Pengatur Kubernetes (control plane) mati | 14.962 | 0 |
| Satu node mati mendadak | 10.231 | 35, semuanya dalam 20,9 detik pertama |

Pod pengganti berjalan setelah 81 detik. [Catatan lengkap](https://github.com/lunarachema/aerish-waf/actions/runs/51862195583).
Ini hanya berlaku untuk beberapa pod di Kubernetes. Dengan satu server, situs tidak terjangkau selama server itu mati.

```bash
node deployment/kubernetes/test/ha.js
```

Perlu Docker, kind, kubectl, helm, Node 20, dan RAM kosong sekitar 6 GB. Cluster dari penyedia cloud belum dicoba.

## Kecepatan dan kapasitas

Pemeriksaan memakai prosesor. Jumlah yang sanggup dilayani tergantung prosesor, ukuran permintaan, dan tingkat yang dipilih, jadi ukur juga
di server Anda sendiri. "Off" berarti diteruskan tanpa diperiksa, "block" berarti diperiksa.

| Permintaan | Mode | Permintaan/detik | Per inti prosesor | Tambahan waktu p50 | p95 | p99 | RAM |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Halaman (GET) | off | 49.642 | 13.831 | 0,23 ms | 0,27 ms | 0,38 ms | 49 MB |
| Halaman (GET) | block | 1.847 | 728 | 1,15 ms | 1,38 ms | 2,15 ms | 136 MB |
| Formulir, 2 KB | off | 44.423 | 11.902 | 0,25 ms | 0,37 ms | 0,40 ms | 50 MB |
| Formulir, 2 KB | block | 876 | 369 | 2,24 ms | 2,68 ms | 3,42 ms | 139 MB |
| JSON, 10 KB | off | 38.446 | 10.319 | 0,29 ms | 0,36 ms | 0,45 ms | 52 MB |
| JSON, 10 KB | block | 267 | 121 | 7,73 ms | 8,94 ms | 10,54 ms | 139 MB |
| JSON, 100 KB | off | 17.860 | 5.863 | 0,42 ms | 0,61 ms | 0,42 ms | 52 MB |
| JSON, 100 KB | block | 42 | 36 | 26,47 ms | 27,40 ms | 33,14 ms | 146 MB |
| Unggahan, 1 MB | off | 2.438 | 1.557 | 0,40 ms | 0,55 ms | 0,63 ms | 52 MB |
| Unggahan, 1 MB | block | 614 | 173 | 3,23 ms | 5,00 ms | 5,97 ms | 202 MB |

Diukur 30 Desember 2026 di laptop (Apple M5, 10 inti, macOS), versi 0.1.0-rc.2, tingkat Standar, OWASP CRS 4.25.3. WAF, aplikasi tiruan, dan
program pengukurnya berbagi laptop yang sama. Mesin WAF memakai lebih banyak utas daripada dua prosesor yang diminta, jadi **pakai kolom "Per inti
prosesor"** untuk membandingkan. Server sewaan biasanya lebih lambat; angka untuk server x86 belum ada.

Kapasitas menurut jumlah situs:

| Situs | Aturan | Mulai | RAM setelah mulai | Perubahan satu situs berlaku setelah | RAM sesudahnya |
| ---: | --- | ---: | ---: | ---: | ---: |
| 1 | sama semua | 0,36 detik | 108 MB | 1,04 detik | 119 MB |
| 1 | masing-masing punya pengecualian | 0,38 detik | 111 MB | 1,05 detik | 122 MB |
| 500 | sama semua | 0,45 detik | 164 MB | 0,88 detik | 165 MB |
| 500 | masing-masing punya pengecualian | 0,47 detik | 163 MB | 0,87 detik | 164 MB |
| 5.000 | sama semua | 0,98 detik | 299 MB | 0,91 detik | 324 MB |
| 5.000 | masing-masing punya pengecualian | 1,02 detik | 304 MB | 0,91 detik | 346 MB |

Laptop yang sama, yang juga sedang mengerjakan hal lain; tiga kali diukur, hasilnya hampir sama. Di sini perubahan dicari setiap detik
(`RELOAD_SECONDS=1`), bawaannya setiap 5 detik.

Ulangi di mesin yang tidak mengerjakan hal lain. Hanya perlu Go:

```bash
tests/bench/run.sh
SITES="1 500 5000" tests/bench/run.sh
```

## Yang belum diuji

- Layanan aslinya: Slack, Discord, Teams, Active Directory, penyimpanan S3, sertifikat lewat DNS, CrowdSec, serta oauth2-proxy,
  Authelia, dan Authentik. Fungsinya sudah diuji dengan pengganti tiruan.
- WordPress, Nextcloud, Laravel, dan Next.js yang sedang berjalan di belakang WAF.
- IPv6 di internet; baru di jaringan tiruan.
- Pemeriksaan keamanan oleh pihak luar belum pernah dilakukan.
- Tingkat deteksi produk lain dengan koleksi yang sama. Lihat [perbandingan](perbandingan.md).
