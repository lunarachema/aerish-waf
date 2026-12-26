# Aerish WAF di Kubernetes

Ingress controller dengan WAF di dalamnya. Pakai objek `Ingress` atau **Gateway API** biasa; setiap permintaan diperiksa
OWASP CRS sebelum diteruskan ke pod Anda. Bisa diatur dengan tiga cara yang saling cocok, karena
semuanya berakhir di objek Kubernetes yang sama:

| Cara | Untuk siapa |
|---|---|
| **Console**, halaman Kubernetes | Publikasikan aplikasi dan atur perlindungan lewat browser |
| **Helm** | Memasang, memperbarui, dan mengatur gateway |
| **Manifest YAML** | `kubectl apply` atau GitOps, tanpa Helm |

## Isinya

```
pengunjung ─► Service (LoadBalancer) ─► pod gateway ─► pod aplikasi
                                        ├ waf          mesin WAF dan proxy
                                        └ controller   membaca Ingress, Gateway API, WafPolicy, Service, Secret
              Console (opsional) ◄─────► gateway       situs, sertifikat, kejadian
```

- Setiap pod gateway bekerja sendiri. Console boleh mati tanpa mengganggu pengunjung: gateway
  menyimpan salinan situs Console di sebuah Secret, dan pod baru memakainya.
- Perubahan pod aplikasi langsung diikuti tanpa memuat ulang aturan WAF.
- Gateway berjalan tanpa root, disk hanya baca, dan kunci privat hanya ada di memori.

**Yang diperlukan:** Kubernetes 1.25 ke atas (1.27 untuk `gateway.minNodes`), penyimpanan (PVC) 10 GB untuk Console, dan load balancer
atau node yang bisa dijangkau dari internet.

## 1. Siapkan image

Ada dua image: `waf-gateway` dan `waf-console`. Bangun dari repo ini dan kirim ke registry yang bisa dijangkau cluster
Anda, untuk amd64 dan arm64 sekaligus. Masuk dulu dengan `docker login`, lalu:

```bash
VERSION=0.1.0 REGISTRY=registry.example.com/team deployment/kubernetes/publish-images.sh
```

Versi yang sudah ada tidak pernah ditimpa. Untuk satu jenis prosesor saja, tambahkan `PLATFORMS=linux/amd64`.

## 2. Pasang

**Izin mengambil image**, sekali per cluster, hanya kalau registry-nya privat. Perintah ini memakai login
Docker di komputer Anda, jadi berkasnya harus berisi login registry itu saja:

```bash
kubectl create namespace aerish-waf
```

```bash
kubectl -n aerish-waf create secret generic registry-login --type=kubernetes.io/dockerconfigjson --from-file=.dockerconfigjson=config.json
```

**Dengan Helm.** Isi alamat registry dan versinya di [values-registry.yaml](examples/values-registry.yaml), lalu:

```bash
helm install aerish-waf deployment/kubernetes/chart/aerish-waf -n aerish-waf --create-namespace -f deployment/kubernetes/examples/values-registry.yaml
```

**Dengan manifest YAML:**

```bash
VERSION=0.1.0 REGISTRY=registry.example.com/team PULL_SECRET=registry-login deployment/kubernetes/build-manifest.sh
```

```bash
kubectl apply -f deployment/kubernetes/manifests/aerish-waf.yaml
```

**Buka Console:**

```bash
kubectl -n aerish-waf port-forward service/aerish-waf-console 4000:4000
```

```bash
kubectl -n aerish-waf logs deployment/aerish-waf-console | grep "one-time password"
```

Lalu buka <http://localhost:4000> dengan pengguna `admin`.

Semua pilihan ada di [values.yaml](chart/aerish-waf/values.yaml). Contoh siap pakai:
[server sendiri dengan MetalLB atau kube-vip](examples/values-metallb.yaml),
[port 80 dan 443 langsung di node](examples/values-bare-metal.yaml),
[semua dari Git tanpa Console](examples/values-gitops.yaml).

## 3. Publikasikan aplikasi

Lewat Console (**Kubernetes → Publikasikan aplikasi**) atau dengan YAML: [ingress.yaml](examples/ingress.yaml).
Yang penting hanya `ingressClassName: aerish`.

> Host baru mulai dalam mode **monitor**: serangan dicatat, belum ditolak. Lihat kejadiannya
> beberapa hari, buat pengecualian bila perlu, lalu pasang `waf.aerish.com/mode: block`.

**Sertifikat:** Secret `kubernetes.io/tls` seperti biasa. cert-manager berfungsi, termasuk HTTP-01.
`console.acme` hanya untuk situs yang dibuat di halaman Situs, bukan untuk Ingress.

## Gateway API

Penerus Ingress dari Kubernetes. Definisinya (CRD) dipasang sekali untuk seluruh cluster:

```bash
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.6.3/standard-install.yaml
```

Gateway mengenalinya dalam satu menit tanpa mulai ulang. `helm upgrade` berikutnya membuat GatewayClass `aerish`;
tanpa Helm, ambil dari contoh [gateway-api.yaml](examples/gateway-api.yaml).

| Didukung | Catatan |
|---|---|
| Gateway | Semua berbagi alamat dan port WAF (80 dan 443). Listener di port lain ditolak lewat status |
| HTTPRoute, GRPCRoute | Path, header, query, metode; bobot; ubah header, redirect, rewrite, CORS |
| ReferenceGrant, BackendTLSPolicy | Sertifikat dan Service dari namespace lain; HTTPS ke pod |
| WafPolicy | `targetRefs` boleh Ingress, HTTPRoute, GRPCRoute, atau Gateway (untuk semua host di dalamnya) |

- HTTP **tidak** otomatis diarahkan ke HTTPS. Pakai filter `RequestRedirect` seperti di contoh.
- Filter yang tidak didukung (`RequestMirror`, `ExternalAuth`, `ExtensionRef`) membuat aturannya dijawab 500, tidak diam-diam dilewati.
- `retry` dan `sessionPersistence` tidak berpengaruh. Timeout dibulatkan ke detik dan dihitung sampai jawaban mulai.
- Anotasi `waf.aerish.com/` untuk perlindungan juga berlaku di HTTPRoute dan GRPCRoute.
- Dua Gateway tidak bisa melayani host dan path yang sama dengan aplikasi berbeda, karena alamatnya satu. Pakai host yang
  berbeda.

Uji kesesuaian resmi Gateway API v1.6.3 (24 Desember 2026, k3s 1.33): HTTP inti 35 dari 36, HTTP tambahan 22 dari 22, gRPC
inti 14 dari 14. Yang gagal, `HTTPRouteMultipleGateways`, adalah batas satu alamat di atas.

## Login dan CORS

Contoh: [auth.yaml](examples/auth.yaml). Bisa lewat anotasi, WafPolicy (`spec.auth`, `spec.cors`), atau Console.

- **Kata sandi:** Secret berisi berkas htpasswd dengan kunci `auth`, di namespace yang sama. Sandi baru berlaku dalam satu
  menit. bcrypt dianjurkan (`htpasswd -nB nama`).
- **Layanan login** (misalnya oauth2-proxy): ditanya untuk setiap permintaan. Hanya jawaban 2xx yang membuka pintu.
- Kalau Secret atau layanannya tidak ada, atau anotasinya salah ketik, path itu **tertutup** (503).
- Berbeda dari ingress-nginx: asal `*` tidak pernah mendapat cookie, dan sertifikat `auth-url` https diperiksa.
- Alamat yang bisa dibaca aplikasi sebagai path yang dijaga (`/x;/../admin`) ditolak dengan 403. Huruf besar dan kecil
  tetap dibedakan: kalau aplikasi Anda tidak membedakannya, jaga path itu dengan `use-regex`.

## gRPC

Pakai GRPCRoute, atau `backend-protocol: GRPC` (`GRPCS` untuk TLS ke pod). Setiap pesan ditahan sampai selesai diperiksa,
termasuk di stream dua arah. Penolakan sampai ke program sebagai `grpc-status`.

- Pesan di atas 4 MiB ditolak dalam mode block (aturan 10000035).
- Isi pesan dibaca tanpa berkas `.proto`. Kalau ada salah tolak, buat pengecualian untuk nomor field-nya, misalnya `ARGS:grpc.2.1`.
- Pasang `conn-limit` untuk layanan publik: satu stream dihitung satu koneksi.
- HTTP/2 tanpa TLS diterima di port HTTP; matikan dengan `HTTP2_CLEARTEXT=off` di `gateway.extraEnv`.

## Canary

Contoh: [canary.yaml](examples/canary.yaml). Ingress kedua dengan host, path, dan jenis path yang sama mendapat sebagian
pengunjung: menurut header, lalu cookie, lalu bobot. Login dan perlindungannya selalu milik Ingress utama. Kalau canary
tidak punya pod yang siap, semua pengunjung kembali ke versi utama. Setiap permintaan diundi lagi, jadi pakai cookie kalau
seorang pengunjung harus tetap di versi yang sama.

## Anotasi

| `waf.aerish.com/...` | Nilai |
|---|---|
| `mode`, `level` | `off` `monitor` `block`; `basic` `standard` `strict` |
| `rate-limit`, `rate-limit-burst`, `conn-limit` | Permintaan per detik tiap pengunjung; tambahan sesaat; koneksi bersamaan |
| `allow-ips`, `block-ips` | Alamat atau rentang, dipisah koma. Berlaku untuk path di Ingress itu |
| `allow-countries`, `block-countries` | Kode negara, misalnya `ID,SG` |
| `body-size`, `tls-min` | Misalnya `20m`; `1.2` |
| `ssl-redirect`, `force-ssl-redirect` | `true` `false`. Tanpa anotasi: diarahkan bila host punya sertifikat |
| `backend-protocol`, `backend-tls-verify`, `backend-tls-name` | `HTTP` `HTTPS` `GRPC` `GRPCS`; periksa sertifikat pod |
| `connect-timeout`, `response-timeout` | Detik |
| `use-regex`, `rewrite-target`, `replace-prefix` | Seperti ingress-nginx; `replace-prefix: /` membuang awalan path |
| `auth-type`, `auth-secret`, `auth-secret-type`, `auth-realm` | `basic`; nama Secret; `auth-file` `auth-map`; teks di jendela login |
| `auth-url`, `auth-signin`, `auth-signin-redirect-param`, `auth-method`, `auth-response-headers`, `auth-always-set-cookie` | Layanan login. Header jawabannya diteruskan ke aplikasi |
| `satisfy` | `all` `any`: perlu semua cara login, atau cukup salah satu |
| `enable-cors`, `cors-allow-origin`, `-methods`, `-headers`, `-credentials`, `cors-expose-headers`, `cors-max-age` | Bawaannya sama dengan ingress-nginx |
| `canary`, `canary-weight`, `-weight-total`, `-by-header`, `-by-header-value`, `-by-header-pattern`, `-by-cookie` | Lihat Canary |
| `ignore-unsupported` | `true`: tetap layani walau ada anotasi pengaman yang tidak didukung |

Selebihnya (aturan sendiri, pemeriksaan browser, dan lain-lain) ada di **WafPolicy**:
[wafpolicy.yaml](examples/wafpolicy.yaml). Urutan yang menang: WafPolicy, anotasi, `controller.siteDefaults`.

## Pindah dari ingress-nginx

Anotasi `nginx.ingress.kubernetes.io/` berikut dibaca langsung: `ssl-redirect`, `force-ssl-redirect`,
`backend-protocol`, `use-regex`, `rewrite-target`, `whitelist-/allowlist-/denylist-source-range`, `proxy-body-size`,
`proxy-connect-timeout`, `proxy-read-timeout`, `proxy-ssl-verify`, `proxy-ssl-name`, `server-alias`, `limit-rps`, `limit-rpm`,
`limit-connections`, serta semua anotasi login, CORS, dan canary di tabel atas.

Pasang keduanya berdampingan, ganti `ingressClassName` satu Ingress demi satu, lalu pindahkan DNS.
Anotasi yang tidak didukung muncul sebagai event. Kalau anotasi itu **pengaman** (`auth-tls-*`,
`auth-snippet`, digest, `*-snippet`, `ssl-passthrough`), path-nya dijawab 503: lebih baik tertutup daripada terbuka tanpa kata sandi.

## Ketersediaan tinggi

Beberapa pod gateway di beberapa node, di belakang load balancer. Dengan dua node atau lebih:

```yaml
gateway:
  replicas: 2
  minNodes: 2        # pod gateway tidak pernah berkumpul di satu node
```

Dengan tiga node atau lebih, `replicas` boleh lebih banyak. Kalau jumlah node sama dengan `minNodes`, `replicas` dan
`autoscaling.maxReplicas` jangan lebih dari `minNodes`: node tidak akan bisa dikosongkan.

| Kejadian | Yang terjadi |
|---|---|
| Pembaruan, node dikosongkan, pod dikurangi | Pod yang pergi tetap melayani `gateway.drainSeconds` (30) detik, sampai load balancer berhenti mengirim pengunjung. Perlu Kubernetes 1.26 atau lebih baru |
| Node mati mendadak | Load balancer masih mengirim pengunjung ke sana selama jarak x jumlah gagal pemeriksaannya, ditambah batas waktu tiap pemeriksaan. Pod pengganti dibuat setelah sekitar satu setengah menit |
| Console mati | Pengunjung tidak terganggu. Pengaturan tidak bisa diubah, dan sertifikat Console tidak diperpanjang, sampai ia jalan lagi |
| Data Console hilang | Situsnya tetap dilayani. **Pulihkan cadangan dulu**: situs pertama yang disimpan di Console kosong menggantikan semua situs lama |

**Load balancer.** `drainSeconds` harus lebih lama dari jarak x jumlah gagal pemeriksaan kesehatannya, misalnya 10 detik
x 2. Contoh untuk AWS: [values-aws-nlb.yaml](examples/values-aws-nlb.yaml). Di penyedia lain atur dengan anotasi Service milik mereka:
listener TCP, `externalTrafficPolicy: Local`, pemeriksaan ke `healthCheckNodePort` (dipilih sendiri oleh penyedia), dan
jangan putus koneksi yang sedang berjalan ke node yang tidak sehat. HTTPS berakhir di load balancer (ALB)? Isi subnet-nya di
`gateway.httpTrustedProxies`.

**Penyimpanan.** Pod gateway tidak menyimpan apa pun. Hanya Console yang perlu disk, dan disk jaringan biasa (ReadWriteOnce)
cukup. Kalau node Console mati, disk itu baru pindah setelah beberapa menit, dan disk lokal node tidak pernah pindah. Supaya pindah
sendiri: berkas bersama (NFS), lihat [values-shared-storage.yaml](examples/values-shared-storage.yaml). Console baru tidak mulai
selama yang lama masih menulis di sana, dan yang lama berhenti kalau sudah digantikan. Dengan disk biasa,
**setelah node itu pasti mati**:

```bash
kubectl taint nodes NAMA-NODE node.kubernetes.io/out-of-service=nodeshutdown:NoExecute
```

Hapus tanda itu saat node kembali (perintah yang sama dengan `-` di akhir). `console.replicas` tidak ada: dua Console akan
saling menimpa.

**Batas laju bersama.** Isi `gateway.sharedLimits.existingSecret` dengan Secret berisi `redis-url`. Redis mati tidak
menghentikan situs; tiap pod menghitung sendiri selama itu.

## Kalau ada masalah

```bash
kubectl get events -A --field-selector type=Warning
```

| Event | Artinya |
|---|---|
| `NotServed` | Anotasi pengaman tidak didukung; lihat di atas |
| `ServiceNotFound`, `ServicePortNotFound` | Nama atau port Service salah |
| `SignInClosed` | Secret atau layanan login tidak bisa dipakai, jadi path-nya tertutup |
| `CanaryWithoutMain`, `CanaryNotReady`, `CanaryNotUsed` | Canary tanpa Ingress utama, tanpa pod siap, atau meminta perlindungan sendiri |
| `RuleNotServed` | Sebuah aturan HTTPRoute memakai sesuatu yang tidak didukung |
| `HostTaken`, `PathTaken` | Ingress yang lebih lama sudah memakai host atau path itu |
| `CertificateNotUsable` | Secret tidak ada, bukan tipe TLS, atau tidak cocok |
| `EngineRefused` | Pengaturan ditolak mesin; keadaan terakhir yang benar tetap dipakai |

- **Semua pengunjung tampak dari alamat yang sama:** `gateway.service.externalTrafficPolicy` harus `Local`. Kalau ada
  load balancer atau CDN di depan, isi `gateway.trustedProxies` atau `gateway.httpTrustedProxies`.
- **Pengunjung lewat IPv6:** clusternya harus punya IPv4 dan IPv6. Isi `gateway.service.ipFamilyPolicy: PreferDualStack`,
  lalu arahkan catatan DNS AAAA ke alamat IPv6 load balancer. Aturan negara berlaku untuk keduanya.
- **Log:** `kubectl -n aerish-waf logs -l app.kubernetes.io/component=gateway -c waf` (atau `-c controller`).
- **Metrik Prometheus:** port 18081 dan 18082, atau `metrics.serviceMonitor.enabled`.

## Keamanan

- Controller menyimpan Secret bertipe TLS dari namespace yang diawasi, dan membaca Secret kata sandi hanya bila disebut oleh
  Ingress, rute, atau WafPolicy di namespace yang sama. Persempit dengan `controller.watchNamespaces`.
- `console.kubernetesAccess: read` membuat halaman Kubernetes hanya menampilkan; `none` menghilangkannya.
  Console tidak pernah punya hak membaca Secret.
- Bila banyak tim berbagi cluster, `controller.crossNamespaceHosts: false` mencegah satu tim menambah path di host
  tim lain.
- Prinsip empat mata berlaku untuk situs Console. Bila dinyalakan, halaman Kubernetes hanya bisa dibaca.

## Belum ada

Sesi lengket, sertifikat klien lewat anotasi (`auth-tls-*`; pakai `settings.mtls` di WafPolicy), salinan lalu lintas
(mirror), TCP/UDP selain HTTP, dan pemeriksaan jawaban gRPC. `rewrite-target` tidak bisa menambah query (`?`). Batas jumlah situs pada lisensi belum menghitung host dari Ingress.
Batas laju dihitung per pod, kecuali `gateway.sharedLimits.existingSecret` menunjuk ke Redis. `conn-limit` dan blokir
otomatis selalu dihitung per pod.

## Menghapus

```bash
helm uninstall aerish-waf -n aerish-waf
```

PVC Console dan jenis WafPolicy sengaja ditinggalkan supaya tidak ada data yang hilang.

## Mengembangkan

| Berkas | Isi |
|---|---|
| [controller/](controller) | Kode Go. `go test ./...` |
| [chart/aerish-waf/](chart/aerish-waf) | Sumber untuk Helm dan manifest |
| `build-manifest.sh` | Membuat `manifests/aerish-waf.yaml` dari chart; `--check` dipakai CI |
| `files/site-settings.schema.json` | Field WafPolicy, dibuat dari mesin: `UPDATE_SCHEMA=1 go test -run WafPolicySchema .` di `deployment/dev/coraza` |
| [test/e2e.js](test/e2e.js) | Seluruh produk di cluster k3s sementara, sekitar empat menit |
| [test/ha.js](test/ha.js) | Empat node di belakang load balancer: pembaruan, node dikosongkan, node mati, API server mati |
