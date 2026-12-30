# shellcheck shell=bash
# Semua teks ./aerish dalam bahasa Indonesia. Kunci dan urutan %s sama dengan en.sh
# (diuji di deployment/local/console/test/installer-language.test.js). %% = tanda persen.
M_mark='[awas]'
M_failed='Gagal:'
M_lang_unknown='AERISH_LANG berisi %s. Yang dikenal: id dan en. English dipakai.'
M_lang_chosen='Bahasa: Indonesia. In English: AERISH_LANG=en di .env, lalu ./aerish start'
M_zone_chosen='Zona waktu: %s, dari server ini. Ganti dengan TZ di .env'

M_put_value='nilai untuk %s tidak boleh berisi tanda petik tunggal atau baris baru'
M_env_write='.env tidak bisa ditulis, isinya tidak diubah. Periksa ruang disk.'
M_other_folder='Aerish WAF sudah terpasang di %s. Jalankan ./aerish di folder itu. Mau dua pemasangan di server ini, atau folder ini penggantinya? Baca "Dua folder di satu server" di README.md.%s'
M_other_folder_hidden=' Akun ini tidak boleh melihat folder itu. Kalau isinya sudah Anda pindahkan ke sini, jalankan sekali dengan sudo.'

M_no_docker='Docker belum terpasang. Petunjuk: https://docs.docker.com/engine/install/'
M_docker_silent='Docker tidak menjawab. Jalankan Docker, atau pakai akun yang boleh memakai Docker.'
M_no_compose='Docker Compose v2 belum terpasang.'
M_no_buildx='Docker Buildx 0.17 atau lebih baru belum terpasang. Pasang paket docker-buildx-plugin (dari Docker) atau docker-buildx (dari Ubuntu atau Debian), lalu ulangi.'
M_docker_there='Docker dan Docker Compose tersedia'
M_little_memory='RAM hanya %s MB. Sebaiknya paling sedikit 2 GB.'
M_little_disk='Ruang disk tersisa %s GB. Sebaiknya paling sedikit 10 GB.'
M_disk_free='Ruang disk tersisa %s GB'

M_no_env='berkas .env belum ada. Jalankan: ./aerish install'
M_env_unreadable='akun %s tidak boleh membaca .env di folder ini. Pakai akun yang memasangnya, atau sudo.'
M_short_secret='CONSOLE_SECRET di .env kosong atau terlalu pendek (minimal 32 karakter).'
M_no_clickhouse_password='kata sandi ClickHouse belum ada. Jalankan: ./aerish enable traffic'
M_console_open='Console bisa dibuka dari semua jaringan. Aturan ufw tidak menutup port yang dibuka Docker. Pakai 127.0.0.1 atau alamat VPN.'
M_not_a_number='%s di .env bukan angka. Nilai itu tidak dipakai, bawaan program yang berlaku.'
M_not_a_choice='%s di .env berisi %s. Yang dikenal: %s.'
M_no_protection='ENGINE_OVERRIDE=%s di .env: tidak ada situs yang memblokir serangan. Setelah keadaan darurat selesai, hapus baris itu, lalu ./aerish start.'
M_compose_broken='docker-compose.yml atau .env tidak bisa dibaca.'
M_data_folder='folder data di %s tidak bisa disiapkan.'

M_engine='versi %s, %s situs'
M_engine_bad=', %s situs bermasalah'
M_engine_refused=', pengaturan terakhir ditolak: %s'
M_engine_no_log=', CATATAN KEAMANAN TIDAK BISA DITULIS: %s'
M_engine_silent='tidak menjawab: %s'
M_engine_forced=', TIDAK ADA SITUS YANG MEMBLOKIR SERANGAN: ENGINE_OVERRIDE=%s'

M_upgrade_runs='pembaruan masih berjalan (proses %s). Tunggu sampai selesai.'
M_upgrade_was_cut='Pembaruan sebelumnya terputus. Memakai versi lama.'
M_keep_failed='Berkas versi ini tidak bisa disimpan di %s. Kembali otomatis mungkin tidak lengkap.'

M_checking='Memeriksa server'
M_env_made='Berkas .env dibuat, kunci rahasia dibuat acak'
M_port_taken='port %s sudah dipakai program lain. Matikan program itu, atau ganti port di .env.'
M_ports_free='Port yang diperlukan kosong'
M_preparing='Menyiapkan program (pertama kali bisa beberapa menit)'
M_unhealthy='layanan tidak sehat. Catatannya ada di atas. Sesudah penyebabnya diperbaiki: ./aerish restart, lalu ./aerish install.'
M_runs='Aerish WAF berjalan.'
M_console_at='  Console : %s'
M_first_login='  Masuk   : pengguna %s, kata sandi sekali pakai %s'
M_first_login_change='            Anda diminta menggantinya saat pertama masuk.'
M_login='  Masuk   : dengan kata sandi Anda. Lupa atau belum punya? ./aerish password'
M_from_your_computer='  Dari komputer Anda: ssh -L 4000:127.0.0.1:%s %s@<alamat-server>, lalu buka http://127.0.0.1:4000'

M_stays_previous='  Tetap memakai versi sebelumnya. Versi baru dipasang dengan ./aerish upgrade.'
M_no_version='berkas VERSION tidak berisi nomor versi.'
M_images_damaged='images.tar.gz rusak atau berubah.'
M_wrong_processor='paket ini untuk prosesor %s, sedangkan server ini %s. Ambil paket untuk %s.'
M_build_failed='Program tidak bisa dibuat. Pesan dari Docker ada di atas. Periksa internet dan ruang disk, lalu ulangi.'

M_switch_cut='Pembaruan terputus di tengah pergantian. Situs mungkin tidak terjangkau. Jalankan ./aerish start untuk kembali ke versi lama.'
M_upgrade_unfinished='Pembaruan tidak selesai. Versi lama tetap berjalan.'
M_old_rules_lost='Aturan versi lama tidak tersimpan. Kalau versi baru gagal, salin kembali berkas versi lama ke folder ini.'
M_new_compose_broken='docker-compose.yml versi baru tidak bisa dibaca.'
M_new_not_ready='versi baru tidak bisa disiapkan.'
M_new_refuses='mesin versi baru menolak aturan atau situs. Alasannya ada di atas.'
M_switching='Mengganti versi. Situs tidak terjangkau beberapa detik.'
M_new_runs='Versi baru berjalan: %s'
M_new_unhealthy='Versi baru tidak sehat. Kembali ke versi sebelumnya.'
M_old_runs='Versi sebelumnya berjalan lagi (tanda: %s, dulu %s).'
M_no_old_history='Riwayat perubahan situs belum tampil di versi lama. Tidak ada yang hilang: pembaruan berikutnya menampilkannya lagi.'
M_old_does_not_run='Versi sebelumnya belum berjalan. Jalankan ./aerish start. Kalau tetap gagal, salin kembali berkas versi lama ke folder ini, lalu ./aerish upgrade.'

M_nothing_here='belum ada pemasangan di folder ini.'
M_backup_failed='cadangan tidak bisa dibuat.'
M_backup_unreadable='cadangan tidak bisa dibaca kembali.'
M_backup_made='Cadangan dibuat: %s (%s). Isinya kunci sertifikat dan kata sandi: simpan di tempat aman, di luar server ini.'
M_restore_usage='pakai: ./aerish restore backups/<tanggal>'
M_restore_install_first='belum ada pemasangan di folder ini. Jalankan ./aerish install dulu, lalu ulangi.'
M_restore_no_console='program Console belum ada di server ini. Jalankan ./aerish install dulu, lalu ulangi.'
M_restore_damaged='berkas cadangan rusak. Tidak ada yang berubah.'
M_restore_question='Pengaturan sekarang diganti dengan cadangan %s. Data sekarang disimpan di folder lain. Lanjutkan? [ketik ya] '
M_restore_cancelled='dibatalkan, tidak ada yang berubah.'
M_env_copy='.env tidak bisa disalin. Periksa ruang disk. Tidak ada yang berubah.'
M_not_running_again='Belum berjalan lagi. Jalankan ./aerish start.'
M_restore_not_opened='cadangan tidak bisa dibuka, mungkin disk penuh. Pengaturan semula tetap dipakai.'
M_restore_not_running='cadangan sudah dipulihkan, tetapi program belum berjalan. Catatannya: ./aerish logs. Pengaturan sebelumnya ada di %s'
M_restored='Cadangan dipulihkan. Data sebelumnya ada di %s'
M_restore_place='Yang berikut tetap seperti di server ini. Mau memakai nilai dari cadangan? Tulis di .env, lalu ./aerish start.'
M_restore_kept='%s tetap %s. Di cadangan: %s'
M_empty='kosong'

M_status_cut='Pembaruan terputus. Jalankan ./aerish start untuk kembali ke versi lama.'
M_part_unhealthy='%s tidak sehat. Catatannya: ./aerish logs %s'
M_part_stopped='%s tidak berjalan. Jalankan ./aerish start, catatannya: ./aerish logs %s'
M_status_engine='Mesin WAF : %s'
M_status_silent='tidak menjawab'
M_status_console='Console   : %s'
M_status_ipv6='IPv6      : aktif'
M_status_no_ipv6='IPv6 diminta di .env, tetapi jaringannya belum. Jalankan ./aerish enable ipv6.'
M_status_metrics='Metrik    : %s'
M_status_no_metrics='Metrik diminta di .env, tetapi portnya belum dibuka. Jalankan ./aerish start.'
M_status_backup='Cadangan  : %s'
M_status_no_backup='belum ada, buat dengan ./aerish backup'
M_status_disk='Disk      : %s terpakai, sisa %s GB'

M_connect_yourself='Sambungkan sendiri: docker network connect %s %s'
M_network_again='Jaringan dibuat ulang. Situs tidak terjangkau beberapa detik.'
M_back_to_before='Tidak berhasil. Kembali ke pengaturan sebelumnya.'
M_ipv6_failed='pengaturan IPv6 tidak berubah. Pesan dari Docker ada di atas.'
M_ipv6_docker='IPv6 perlu Docker 27 atau lebih baru. Di sini: %s.'
M_unknown='tidak diketahui'
M_ipv6_bind='WAF_BIND di .env membatasi alamat yang dibuka. Isi juga WAF_BIND6, misalnya ::1 atau alamat IPv6 server.'
M_ipv6_on='IPv6 aktif.'
M_ipv6_now_on='Aktif: ipv6. Tambahkan catatan DNS AAAA ke alamat IPv6 server ini, lalu buka port 80 dan 443 untuk IPv6 di firewall penyedia server.'
M_ipv6_off='Mati: ipv6. Hapus juga catatan DNS AAAA yang menunjuk ke server ini.'

M_previous_in_use='versi sebelumnya sedang dipakai. Jalankan ./aerish upgrade dulu.'
M_not_running='belum berjalan. Pesan dari Docker ada di atas.'
M_no_whatsapp='program WhatsApp (deployment/local/wa-bridge) tidak ikut paket ini. Pengaturan tidak diubah.'
M_https_usage='pakai: ./aerish enable https email@perusahaan.id'
M_https_on='Sertifikat otomatis aktif. Aktifkan per situs di Console.'
M_enable_usage='pakai: ./aerish enable traffic%s | metrics | ipv6 | https <email>'
M_disable_usage='pakai: ./aerish disable traffic | whatsapp | metrics | ipv6'
M_part_not_running='%s belum berjalan. Catatannya: ./aerish logs. Matikan lagi dengan ./aerish disable %s, lalu coba lagi nanti.'
M_part_left_out='%s tetap mati: programnya tidak ada di server ini dan sekarang tidak bisa diambil atau dibuat. Pesan Docker ada di atas. Yang lain berjalan. Coba lagi dengan ./aerish start, atau matikan dengan ./aerish disable %s.'
M_on='Aktif: %s'
M_off='Mati: %s. Datanya tetap ada di %s.'

M_metrics_port='METRICS_PORT di .env harus nomor port dari 1 sampai 65535.'
M_metrics_short_break='Mesin WAF dimulai ulang. Situs tidak terjangkau beberapa detik.'
M_metrics_failed='port untuk angka tidak bisa dibuka. Pesan dari Docker ada di atas. Pengaturan sebelumnya dipakai lagi.'
M_metrics_on='Aktif: metrics. Angka mesin untuk Prometheus: %s
Untuk Prometheus di server ini, tambahkan di prometheus.yml:
  scrape_configs:
    - job_name: aerish-waf
      static_configs: [{ targets: ["127.0.0.1:%s"] }]
Port ini hanya untuk program di server ini. Jangan membukanya ke jaringan lain: tanpa kata sandi ia memperlihatkan nama semua situs dan keadaannya.
Aturan peringatan dan dashboard Grafana ada di deployment/monitoring.'
M_metrics_old_docker='Docker %s: komputer di jaringan lokal yang sama bisa mencapai port 127.0.0.1 yang dibuka Docker, juga port Console. Sejak Docker 28 tidak lagi.'
M_metrics_off='Mati: metrics. Port untuk angka mesin ditutup.'

M_no_new_password='kata sandi tidak diganti.'
M_new_password='Kata sandi sekali pakai untuk %s: %s'
M_all_stopped='Semua program berhenti. Data dan .env tidak dihapus:'

HELP='Aerish WAF

  ./aerish install                 pasang dan jalankan
  ./aerish status                  keadaan semua bagian
  ./aerish upgrade                 cadangkan, pasang versi baru, kembali sendiri kalau gagal
  ./aerish backup                  buat cadangan pengaturan dan sertifikat
  ./aerish restore <folder>        pulihkan dari cadangan
  ./aerish enable https <email>    sertifikat otomatis dari Let'"'"'s Encrypt
  ./aerish enable ipv6             terima juga pengunjung lewat IPv6 (perlu Docker 27)
  ./aerish enable traffic          grafik lalu lintas (ClickHouse, perlu 1 GB RAM lagi)
  ./aerish enable metrics          angka untuk Prometheus di server ini
  ./aerish enable whatsapp         notifikasi lewat WhatsApp (tidak resmi, baca README)
  ./aerish disable ipv6            kunjungan lewat IPv6 dimatikan
  ./aerish disable traffic         grafik lalu lintas dimatikan
  ./aerish disable metrics         port untuk Prometheus ditutup
  ./aerish disable whatsapp        notifikasi WhatsApp dimatikan
  ./aerish password [pengguna] [--reset-mfa]
                                   kata sandi baru kalau tidak bisa masuk
  ./aerish logs [bagian]           catatan program (waf, console, dashboard, clickhouse)
  ./aerish stop | start | restart
  ./aerish uninstall               hentikan semuanya, data tidak dihapus

In English: ./aerish help en. Bahasa semua pesan: AERISH_LANG di .env (id atau en)'
