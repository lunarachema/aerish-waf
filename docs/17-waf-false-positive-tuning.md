# 17 - Salah blokir / False positives

**Bahasa Indonesia.** Pengunjung biasa ikut ditolak WAF? Langkahnya ada di [Salah blokir](salah-blokir.md): mencari kejadiannya,
meloloskan satu isian di satu halaman, dan memilih tingkat perlindungan.

**English.** The WAF refuses an ordinary visitor? Read [False positives](en/false-positives.md): how to find the event, how to let one
field through on one page, and which level of protection to choose.

Dua halaman itu ada di folder `docs` pada repo publik. / Both pages are in the folder `docs` of the public repository.

| Mengubah aturannya sendiri / Changing the rules themselves | Berkas / File |
| --- | --- |
| Aturan CRS yang dilonggarkan, dengan alasannya / CRS rules that are relaxed, with the reasons | `deployment/dev/coraza/crs_tuned.go` |
| Contoh permintaan wajar yang tidak boleh ditolak / Ordinary requests that must not be refused | `deployment/dev/coraza/testdata/honest_requests.txt`, `deployment/dev/coraza/testdata/apps` |
| Uji setelah mengubah / Test after a change | `tests/engine/run.sh`, `tests/crs/run.sh` |
