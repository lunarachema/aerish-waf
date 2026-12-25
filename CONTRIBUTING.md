# Ikut membantu

Boleh dalam bahasa Indonesia atau Inggris.

## Laporan yang paling berguna

- **Permintaan wajar terblokir:** nomor aturan dan nama parameter dari halaman Kejadian, serta contoh isinya yang sudah
  disamarkan.
- **Serangan yang lolos:** permintaan lengkapnya, tingkat perlindungan, dan mode situsnya. Kalau bentuknya bisa melewati
  *semua* aturan, ikuti [SECURITY.md](SECURITY.md).

Jangan menempelkan kata sandi, cookie, token, atau data pribadi.

## Mengubah kode

**Pull request dari luar belum kami gabungkan.** Kami sedang menyiapkan perjanjian kontributor, supaya proyek ini nanti juga
bisa dirilis dengan lisensi lain di samping AGPL. Sampai perjanjian itu ada, tulis usulan Anda di Issues. Anda tetap bebas
mengubah dan membagikan salinan sendiri sesuai AGPL.

Cara menguji perubahan:

| Bagian | Folder | Tes |
| --- | --- | --- |
| Mesin WAF (Go) | `deployment/dev/coraza` | `go vet ./... && go test ./...` |
| Console (Node.js, tanpa paket npm) | `deployment/local/console` | `node --test` |
| Grafik lalu lintas | `deployment/local/dashboard` | `node --test` |
| Aturan | `deployment/local/waf` | `tests/engine/run.sh` dari folder utama |

1. Buat branch, ubah satu hal saja.
2. Tambahkan tes. Aturan baru perlu satu serangan yang harus diblokir dan satu permintaan mirip yang harus lolos.
3. Jalankan tes bagian yang diubah, dan `tests/engine/run.sh` kalau menyentuh mesin atau aturan.
4. Jelaskan di pull request apa yang berubah bagi pengguna.

Console sengaja tidak memakai paket npm. Komponen Go baru perlu alasan yang kuat dan baris di
[THIRD_PARTY.md](THIRD_PARTY.md).

---

**English:** issues are welcome in English. Pull requests from outside are not merged yet: we are preparing a contributor
agreement, so that the project can later also be released under another licence besides the AGPL. You are free to change and
share your own copy under the [AGPL-3.0](LICENSE).
